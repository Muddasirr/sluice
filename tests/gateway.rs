//! End-to-end tests: a real gateway in front of a real upstream, over HTTP.

use axum::Router;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::routing::{any, get};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use sluice::{AppState, Config, router};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

const SECRET: &[u8] = b"test-secret-test-secret-test-sec";

/// An upstream that echoes back what it received.
async fn echo(req: Request) -> axum::Json<Value> {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let headers: serde_json::Map<String, Value> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), Value::from(v.to_str().unwrap_or(""))))
        .collect();
    axum::Json(json!({
        "method": parts.method.as_str(),
        "path": parts.uri.path(),
        "query": parts.uri.query(),
        "headers": headers,
        "body": String::from_utf8_lossy(&body),
    }))
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    addr
}

async fn upstream() -> SocketAddr {
    serve(
        Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    "late"
                }),
            )
            .fallback(any(echo)),
    )
    .await
}

fn config(upstream: SocketAddr, extra_routes: &str) -> Config {
    Config::parse(&format!(
        r#"
        listen = "127.0.0.1:0"
        admin_listen = "127.0.0.1:0"
        [auth]
        secret_env = "UNUSED_IN_TESTS"
        issuer = "codet"
        [plans.free]
        rate_per_sec = 1
        burst = 3
        [plans.pro]
        rate_per_sec = 1000
        burst = 1000
        [[routes]]
        prefix = "/orders"
        upstream = "http://{upstream}"
        timeout_ms = 300
        [[routes]]
        prefix = "/billing"
        upstream = "http://{upstream}"
        strip_prefix = true
        {extra_routes}
        "#
    ))
    .unwrap()
}

struct Gateway {
    url: String,
    state: Arc<AppState>,
    http: reqwest::Client,
}

async fn gateway(extra_routes: &str) -> (Gateway, SocketAddr) {
    let up = upstream().await;
    let state = Arc::new(AppState::new(&config(up, extra_routes), SECRET).unwrap());
    let addr = serve(router(state.clone())).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    (
        Gateway {
            url: format!("http://{addr}"),
            state,
            http,
        },
        up,
    )
}

fn token(tenant: &str, plan: &str) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let claims =
        json!({"sub": "user-1", "tenant": tenant, "plan": plan, "exp": exp, "iss": "codet"});
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(SECRET).unwrap(),
    )
    .unwrap()
}

impl Gateway {
    async fn get(&self, path: &str, token: Option<&str>) -> (u16, HeaderMap, Value) {
        let mut req = self.http.get(format!("{}{path}", self.url));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.unwrap();
        let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
        (status, headers, resp.json().await.unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn forwards_requests_with_verified_identity() {
    let (gw, _) = gateway("").await;
    let resp = gw
        .http
        .post(format!("{}/orders/7?expand=items", gw.url))
        .bearer_auth(token("acme", "pro"))
        .header("x-tenant-id", "evil-corp") // a client must not choose its tenant
        .header("x-request-id", "req-123")
        .header("connection", "x-hop")
        .header("x-hop", "should not pass")
        .body(r#"{"qty": 2}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-request-id"], "req-123");
    assert_eq!(resp.headers()["x-ratelimit-limit"], "1000");
    let seen: Value = resp.json().await.unwrap();

    assert_eq!(seen["method"], "POST");
    assert_eq!(seen["path"], "/orders/7");
    assert_eq!(seen["query"], "expand=items");
    assert_eq!(seen["body"], r#"{"qty": 2}"#);
    let h = &seen["headers"];
    assert_eq!(h["x-tenant-id"], "acme");
    assert_eq!(h["x-user-id"], "user-1");
    assert_eq!(h["x-plan"], "pro");
    assert_eq!(h["x-request-id"], "req-123");
    assert_eq!(h["x-forwarded-for"], "127.0.0.1");
    assert!(
        h.get("authorization").is_none(),
        "the token must stay at the gateway"
    );
    assert!(
        h.get("x-hop").is_none(),
        "headers named in Connection are hop-by-hop"
    );
}

#[tokio::test]
async fn generates_a_request_id_when_missing() {
    let (gw, _) = gateway("").await;
    let (status, headers, seen) = gw.get("/orders", Some(&token("acme", "pro"))).await;
    assert_eq!(status, 200);
    let id = headers["x-request-id"].to_str().unwrap();
    assert_eq!(id.len(), 36);
    assert_eq!(seen["headers"]["x-request-id"], id);
}

#[tokio::test]
async fn routes_on_whole_segments_and_strips_prefixes() {
    let (gw, _) = gateway("").await;
    let t = token("acme", "pro");
    assert_eq!(gw.get("/ordersx", Some(&t)).await.0, 404);
    assert_eq!(gw.get("/unknown", Some(&t)).await.0, 404);
    let (_, _, seen) = gw.get("/billing/invoices/9", Some(&t)).await;
    assert_eq!(seen["path"], "/invoices/9");
}

#[tokio::test]
async fn rejects_bad_credentials() {
    let (gw, _) = gateway("").await;
    assert_eq!(gw.get("/orders", None).await.0, 401);
    assert_eq!(gw.get("/orders", Some("garbage")).await.0, 401);

    let forged = encode(
        &Header::default(),
        &json!({"sub": "u", "tenant": "acme", "plan": "pro", "exp": 9_999_999_999u64, "iss": "codet"}),
        &EncodingKey::from_secret(b"not-the-secret-not-the-secret-xx").unwrap(),
    )
    .unwrap();
    assert_eq!(gw.get("/orders", Some(&forged)).await.0, 401);

    let (status, _, body) = gw.get("/orders", Some(&token("acme", "platinum"))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("unknown plan"))
    );
    assert_eq!(
        gw.get("/orders", Some(&token("Bad Tenant", "pro"))).await.0,
        403
    );
}

#[tokio::test]
async fn limits_each_tenant_by_plan() {
    let (gw, _) = gateway("").await;
    let free = token("small-co", "free"); // 1 request/s, burst 3
    for expected_remaining in ["2", "1", "0"] {
        let (status, headers, _) = gw.get("/orders", Some(&free)).await;
        assert_eq!(status, 200);
        assert_eq!(headers["x-ratelimit-remaining"], expected_remaining);
    }
    let (status, headers, body) = gw.get("/orders", Some(&free)).await;
    assert_eq!(status, 429);
    assert_eq!(headers["retry-after"], "1");
    assert_eq!(body["error"], "rate limit exceeded");

    // Another tenant on the same plan has its own allowance.
    assert_eq!(
        gw.get("/orders", Some(&token("other-co", "free"))).await.0,
        200
    );
}

#[tokio::test]
async fn maps_upstream_failures() {
    // A route to a port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (gw, _) = gateway(&format!(
        "[[routes]]\nprefix = \"/down\"\nupstream = \"http://{closed}\""
    ))
    .await;
    let (status, _, body) = gw.get("/down", Some(&token("acme", "pro"))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (502, Some("upstream unavailable"))
    );
}

#[tokio::test]
async fn times_out_slow_upstreams() {
    let (gw, up) = gateway("").await;
    // /orders has a 300 ms timeout; point a route at the upstream's slow handler.
    let mut cfg = config(
        up,
        "[[routes]]\nprefix = \"/slow\"\nupstream = \"http://127.0.0.1:1\"",
    );
    cfg.routes.last_mut().unwrap().upstream = format!("http://{up}");
    cfg.routes.last_mut().unwrap().timeout_ms = 200;
    gw.state.reload(&cfg, SECRET).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(gw.get("/slow", Some(&token("acme", "pro"))).await.0, 504);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn reload_swaps_routes_and_keeps_limits() {
    let (gw, up) = gateway("").await;
    let free = token("small-co", "free");
    for _ in 0..3 {
        gw.get("/orders", Some(&free)).await;
    }
    assert_eq!(gw.get("/inventory", Some(&free)).await.0, 404);

    let next = config(
        up,
        &format!("[[routes]]\nprefix = \"/inventory\"\nupstream = \"http://{up}\""),
    );
    gw.state.reload(&next, SECRET).unwrap();
    // The new route exists, and the tenant's spent allowance survived the reload.
    assert_eq!(gw.get("/inventory", Some(&free)).await.0, 429);
    assert_eq!(
        gw.get("/inventory", Some(&token("acme", "pro"))).await.0,
        200
    );

    // A bad reload is refused and the running config stays.
    assert!(gw.state.reload(&next, b"too-short").is_err());
    assert_eq!(
        gw.get("/inventory", Some(&token("acme", "pro"))).await.0,
        200
    );
}
