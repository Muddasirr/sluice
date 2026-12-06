//! The request pipeline: route, authenticate, rate-limit, forward.

use crate::auth::{Claims, Verifier};
use crate::config::Config;
use crate::limiter::{Clock, Decision, Limiter, MonotonicClock, Quota};
use crate::proxy::{self, HttpClient, Route};
use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use metrics::{counter, histogram};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const X_TENANT_ID: HeaderName = HeaderName::from_static("x-tenant-id");
const X_USER_ID: HeaderName = HeaderName::from_static("x-user-id");
const X_PLAN: HeaderName = HeaderName::from_static("x-plan");
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_RATELIMIT_LIMIT: HeaderName = HeaderName::from_static("x-ratelimit-limit");
const X_RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");

/// Everything that can change on a config reload, swapped as one unit so a
/// request never sees routes from one version and plans from another.
pub struct Runtime {
    routes: Vec<Route>,
    plans: HashMap<String, Quota>,
    verifier: Verifier,
}

impl Runtime {
    pub fn build(config: &Config, secret: &[u8]) -> anyhow::Result<Runtime> {
        let mut routes = config
            .routes
            .iter()
            .map(|r| {
                let uri: Uri = r.upstream.parse()?;
                Ok(Route {
                    prefix: r.prefix.as_str().into(),
                    scheme: uri
                        .scheme()
                        .cloned()
                        .unwrap_or(axum::http::uri::Scheme::HTTP),
                    authority: uri.authority().cloned().ok_or_else(|| {
                        anyhow::anyhow!("route {}: upstream has no host", r.prefix)
                    })?,
                    strip_prefix: r.strip_prefix,
                    timeout: Duration::from_millis(r.timeout_ms),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        // Longest prefix first, so /orders/admin wins over /orders.
        routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        let plans = config
            .plans
            .iter()
            .map(|(name, p)| (name.clone(), Quota::new(p.rate_per_sec, p.burst)))
            .collect();
        let a = &config.auth;
        let verifier = Verifier::new(
            secret,
            a.issuer.as_deref(),
            a.audience.as_deref(),
            a.leeway_secs,
        )?;
        Ok(Runtime {
            routes,
            plans,
            verifier,
        })
    }

    fn route(&self, path: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.matches(path))
    }
}

pub struct AppState<C: Clock = MonotonicClock> {
    runtime: ArcSwap<Runtime>,
    /// Kept across reloads, so a reload never resets anyone's rate limit.
    pub limiter: Limiter<C>,
    client: HttpClient,
}

impl AppState<MonotonicClock> {
    pub fn new(config: &Config, secret: &[u8]) -> anyhow::Result<Self> {
        Self::with_limiter(config, secret, Limiter::default())
    }
}

impl<C: Clock> AppState<C> {
    pub fn with_limiter(
        config: &Config,
        secret: &[u8],
        limiter: Limiter<C>,
    ) -> anyhow::Result<Self> {
        Ok(AppState {
            runtime: ArcSwap::from_pointee(Runtime::build(config, secret)?),
            limiter,
            client: proxy::client(),
        })
    }

    /// Validates and installs a new config. On error the old one stays.
    pub fn reload(&self, config: &Config, secret: &[u8]) -> anyhow::Result<()> {
        self.runtime
            .store(Arc::new(Runtime::build(config, secret)?));
        Ok(())
    }
}

/// The public gateway. Every path goes through the pipeline.
pub fn router<C: Clock>(state: Arc<AppState<C>>) -> Router {
    Router::new().fallback(gateway::<C>).with_state(state)
}

/// The admin listener: health and Prometheus metrics.
pub fn admin_router(render_metrics: Arc<dyn Fn() -> String + Send + Sync>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/metrics", get(move || async move { render_metrics() }))
}

async fn gateway<C: Clock>(
    State(state): State<Arc<AppState<C>>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let started = Instant::now();
    let runtime = state.runtime.load_full();
    let Some(route) = runtime.route(req.uri().path()) else {
        counter!("sluice_requests_total", "route" => "none", "status" => "404").increment(1);
        return error(StatusCode::NOT_FOUND, "no route for this path");
    };
    let label = route.prefix.to_string();

    let response = match pipeline(&state, &runtime, route, peer, req).await {
        Ok(r) | Err(r) => r,
    };
    counter!("sluice_requests_total", "route" => label.clone(), "status" => response.status().as_str().to_owned())
        .increment(1);
    histogram!("sluice_request_duration_seconds", "route" => label)
        .record(started.elapsed().as_secs_f64());
    response
}

async fn pipeline<C: Clock>(
    state: &AppState<C>,
    runtime: &Runtime,
    route: &Route,
    peer: SocketAddr,
    req: Request,
) -> Result<Response, Response> {
    let claims = runtime
        .verifier
        .verify(req.headers().get(header::AUTHORIZATION))
        .map_err(|e| {
            counter!("sluice_auth_failures_total", "reason" => e.label()).increment(1);
            error(e.status(), e.reason())
        })?;
    let quota = *runtime
        .plans
        .get(&claims.plan)
        .ok_or_else(|| error(StatusCode::FORBIDDEN, "unknown plan"))?;

    let remaining = match state.limiter.check(&claims.tenant, quota) {
        Decision::Allowed { remaining } => remaining,
        Decision::Limited { retry_after } => {
            counter!("sluice_rate_limited_total", "plan" => claims.plan.clone()).increment(1);
            let mut resp = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            let h = resp.headers_mut();
            h.insert(header::RETRY_AFTER, retry_after.as_secs().max(1).into());
            h.insert(X_RATELIMIT_LIMIT, quota.burst().into());
            h.insert(X_RATELIMIT_REMAINING, 0.into());
            return Err(resp);
        }
    };

    let request_id = req
        .headers()
        .get(&X_REQUEST_ID)
        .filter(|v| (1..=128).contains(&v.len()))
        .cloned()
        .unwrap_or_else(|| {
            HeaderValue::from_str(&uuid::Uuid::new_v4().to_string()).expect("uuid is ascii")
        });

    let (mut parts, body) = req.into_parts();
    parts.uri = route
        .upstream_uri(&parts.uri)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "bad request path"))?;
    prepare_upstream_headers(&mut parts.headers, &claims, &request_id, peer);
    let upstream = Request::from_parts(parts, body);

    let resp = match tokio::time::timeout(route.timeout, state.client.request(upstream)).await {
        Err(_) => {
            counter!("sluice_upstream_errors_total", "route" => route.prefix.to_string(), "kind" => "timeout")
                .increment(1);
            return Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"));
        }
        Ok(Err(e)) => {
            tracing::warn!(route = %route.prefix, error = %e, "upstream request failed");
            counter!("sluice_upstream_errors_total", "route" => route.prefix.to_string(), "kind" => "connect")
                .increment(1);
            return Err(error(StatusCode::BAD_GATEWAY, "upstream unavailable"));
        }
        Ok(Ok(resp)) => resp,
    };

    let (mut parts, body) = resp.into_parts();
    proxy::strip_hop_by_hop(&mut parts.headers);
    parts.headers.insert(X_REQUEST_ID, request_id);
    parts
        .headers
        .insert(X_RATELIMIT_LIMIT, quota.burst().into());
    parts
        .headers
        .insert(X_RATELIMIT_REMAINING, remaining.into());
    Ok(Response::from_parts(parts, Body::new(body)))
}

/// Sets what the upstream may trust: identity comes from the verified token,
/// never from headers the client sent.
fn prepare_upstream_headers(
    headers: &mut axum::http::HeaderMap,
    claims: &Claims,
    request_id: &HeaderValue,
    peer: SocketAddr,
) {
    proxy::strip_hop_by_hop(headers);
    headers.remove(header::HOST); // the client sets it from the upstream URI
    headers.remove(header::AUTHORIZATION); // the token stays at the edge
    for spoofable in [&X_TENANT_ID, &X_USER_ID, &X_PLAN] {
        headers.remove(spoofable);
    }
    let insert = |headers: &mut axum::http::HeaderMap, name: HeaderName, value: &str| {
        if let Ok(v) = HeaderValue::from_str(value) {
            headers.insert(name, v);
        }
    };
    insert(headers, X_TENANT_ID, &claims.tenant);
    insert(headers, X_USER_ID, &claims.sub);
    insert(headers, X_PLAN, &claims.plan);
    headers.insert(X_REQUEST_ID, request_id.clone());
    let forwarded = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(prior) => format!("{prior}, {}", peer.ip()),
        None => peer.ip().to_string(),
    };
    insert(headers, X_FORWARDED_FOR, &forwarded);
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static("http"));
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
}
