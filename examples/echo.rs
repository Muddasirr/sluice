//! A fast upstream for demos and benchmarks: cargo run --release --example echo -- 127.0.0.1:9000
use axum::{Router, extract::Request, routing::any};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:9000".into());
    let app = Router::new().fallback(any(|req: Request| async move {
        let tenant = req
            .headers()
            .get("x-tenant-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_owned();
        axum::Json(serde_json::json!({"path": req.uri().path(), "tenant": tenant}))
    }));
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("echo upstream on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
