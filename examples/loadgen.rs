//! A closed-loop load generator: N connections, each sending one request at a time.
//!
//!   cargo run --release --example loadgen -- <url> <connections> <seconds> [bearer-token]
//!
//! Prints throughput, latency percentiles and a count of responses by status.
use axum::body::Body;
use http_body_util::BodyExt;
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url: hyper::Uri = args
        .first()
        .ok_or_else(|| anyhow::anyhow!("url required"))?
        .parse()?;
    let conns: usize = args.get(1).map(|s| s.parse()).transpose()?.unwrap_or(32);
    let secs: u64 = args.get(2).map(|s| s.parse()).transpose()?.unwrap_or(10);
    let token = args.get(3).cloned();

    let client: Client<_, Body> = Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(conns)
        .build_http();
    let deadline = Instant::now() + Duration::from_secs(secs);
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (client, url, token) = (client.clone(), url.clone(), token.clone());
            tokio::spawn(async move {
                let mut lat = Vec::new();
                let mut codes: BTreeMap<u16, u64> = BTreeMap::new();
                while Instant::now() < deadline {
                    let mut req = Request::get(url.clone());
                    if let Some(t) = &token {
                        req = req.header("authorization", format!("Bearer {t}"));
                    }
                    let start = Instant::now();
                    match client.request(req.body(Body::empty()).unwrap()).await {
                        Ok(resp) => {
                            *codes.entry(resp.status().as_u16()).or_default() += 1;
                            let _ = resp.into_body().collect().await;
                            lat.push(start.elapsed().as_micros() as u32);
                        }
                        Err(_) => *codes.entry(0).or_default() += 1,
                    }
                }
                (lat, codes)
            })
        })
        .collect();

    let mut all = Vec::new();
    let mut codes: BTreeMap<u16, u64> = BTreeMap::new();
    for w in workers {
        let (lat, c) = w.await?;
        all.extend(lat);
        for (k, v) in c {
            *codes.entry(k).or_default() += v;
        }
    }
    all.sort_unstable();
    let pct = |p: f64| {
        all.get(((all.len() as f64 * p) as usize).min(all.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0) as f64
            / 1000.0
    };
    println!(
        "{} requests in {secs}s over {conns} connections: {:.0} req/s, p50 {:.2} ms, p90 {:.2} ms, p99 {:.2} ms, statuses {:?}",
        all.len(),
        all.len() as f64 / secs as f64,
        pct(0.50),
        pct(0.90),
        pct(0.99),
        codes
    );
    Ok(())
}
