use metrics_exporter_prometheus::PrometheusBuilder;
use sluice::{AppState, Config, admin_router, router};
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "sluice.toml".into());
    let config = Config::load(&path)?;
    let secret = read_secret(&config)?;
    let state = Arc::new(AppState::new(&config, &secret)?);

    let metrics = PrometheusBuilder::new()
        .set_buckets(&[
            0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0,
        ])?
        .install_recorder()?;
    let render = {
        let metrics = metrics.clone();
        Arc::new(move || metrics.render())
    };

    // Housekeeping: metric upkeep and dropping full limiter buckets.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            loop {
                tick.tick().await;
                metrics.run_upkeep();
                let evicted = state.limiter.evict_idle();
                metrics::gauge!("sluice_limiter_keys").set(state.limiter.len() as f64);
                tracing::debug!(evicted, "limiter sweep");
            }
        });
    }

    // SIGHUP reloads routes, plans and the secret without dropping connections.
    {
        let (state, path, listen) = (
            state.clone(),
            path.clone(),
            (config.listen, config.admin_listen),
        );
        let mut hup = signal(SignalKind::hangup())?;
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                match Config::load(&path).and_then(|c| {
                    if (c.listen, c.admin_listen) != listen {
                        tracing::warn!("listen addresses change only on restart");
                    }
                    let secret = read_secret(&c)?;
                    state.reload(&c, &secret)
                }) {
                    Ok(()) => tracing::info!("config reloaded"),
                    Err(e) => {
                        tracing::error!(error = %e, "reload failed; keeping the previous config")
                    }
                }
            }
        });
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        tracing::info!("shutting down: finishing in-flight requests");
        let _ = stop_tx.send(true);
    });
    let stopped = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    let gateway = TcpListener::bind(config.listen).await?;
    let admin = TcpListener::bind(config.admin_listen).await?;
    tracing::info!(listen = %config.listen, admin = %config.admin_listen, "sluice started");

    tokio::try_join!(
        axum::serve(
            gateway,
            router(state).into_make_service_with_connect_info::<SocketAddr>()
        )
        .with_graceful_shutdown(stopped(stop_rx.clone()))
        .into_future(),
        axum::serve(admin, admin_router(render))
            .with_graceful_shutdown(stopped(stop_rx))
            .into_future(),
    )?;
    Ok(())
}

fn read_secret(config: &Config) -> anyhow::Result<Vec<u8>> {
    std::env::var(&config.auth.secret_env)
        .map(String::into_bytes)
        .map_err(|_| anyhow::anyhow!("environment variable {} is not set", config.auth.secret_env))
}
