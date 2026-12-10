//! eKYC webhook dispatcher service binary.

use anyhow::Context;
use ekyc_storage::DbPool;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::signal;
use tracing_subscriber::EnvFilter;
use webhook::{
    LiveWebhookReadiness, MetricsState, WebhookDispatcher, WebhookSettings, build_metrics_router,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let settings = WebhookSettings::load().context("load webhook settings")?;
    init_tracing(&settings.log);

    let prometheus = PrometheusBuilder::new()
        .install_recorder()
        .context("install prometheus recorder")?;

    let db = DbPool::connect(&settings.database_url)
        .await
        .context("connect postgres")?;
    let redis_client =
        redis::Client::open(settings.redis_url.as_str()).context("configure redis client")?;

    let readiness = Arc::new(LiveWebhookReadiness {
        db: db.clone(),
        redis: redis_client.clone(),
    });

    let metrics_app = build_metrics_router(MetricsState {
        readiness,
        prometheus: Some(prometheus),
    });
    let metrics_listener = TcpListener::bind(&settings.metrics_addr)
        .await
        .with_context(|| format!("bind webhook metrics listener on {}", settings.metrics_addr))?;

    let dispatcher = WebhookDispatcher::new(db, redis_client, settings.clone())
        .context("initialize webhook dispatcher")?;

    tracing::info!(
        env = %settings.env,
        metrics_addr = %settings.metrics_addr,
        consumer = %settings.consumer_name,
        stream = %settings.webhook_stream,
        "eKYC webhook dispatcher listening"
    );

    let metrics_server =
        axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(shutdown_signal());
    let dispatch_loop = dispatcher.run(shutdown_signal());

    tokio::try_join!(
        async { metrics_server.await.context("metrics server error") },
        async { dispatch_loop.await.context("webhook dispatcher error") },
    )?;

    Ok(())
}

fn init_tracing(filter: &str) {
    let env_filter = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .json()
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
