//! eKYC asynchronous verification pipeline worker binary.

use anyhow::{Context, bail};
use ekyc_inference::{LicensePolicy, ModelManifest, verify_model_bytes};
use ekyc_pipeline::{PipelineConfig, PipelineEngines};
use ekyc_security::kms::{Kms, LocalKms};
use ekyc_storage::blob::{S3BlobStore, S3Config};
use ekyc_storage::{BlobStore, DbPool};
use metrics_exporter_prometheus::PrometheusBuilder;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::signal;
use tracing_subscriber::EnvFilter;
use worker::{LiveWorkerReadiness, MetricsState, WorkerApp, WorkerSettings, build_metrics_router};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let settings = WorkerSettings::load().context("load worker settings")?;
    init_tracing(&settings.log);

    validate_model_manifest(&settings)?;

    let prometheus = PrometheusBuilder::new()
        .install_recorder()
        .context("install prometheus recorder")?;

    let db = DbPool::connect(&settings.database_url)
        .await
        .context("connect postgres")?;
    let redis_client =
        redis::Client::open(settings.redis_url.as_str()).context("configure redis client")?;

    let kms = load_kms(&settings.kms)?;
    let s3_cfg = S3Config {
        endpoint: settings.s3_endpoint.clone(),
        bucket: settings.s3_bucket.clone(),
        access_key: settings.s3_access_key.clone(),
        secret_key: settings.s3_secret_key.clone(),
        region: settings.s3_region.clone(),
    };
    let blob: Arc<dyn BlobStore> = Arc::new(S3BlobStore::new(&s3_cfg, kms).await);

    let readiness = Arc::new(LiveWorkerReadiness {
        db: db.clone(),
        redis: redis_client.clone(),
        blob: Arc::clone(&blob),
    });

    let metrics_app = build_metrics_router(MetricsState {
        readiness,
        prometheus: Some(prometheus),
    });
    let metrics_listener = TcpListener::bind(&settings.metrics_addr)
        .await
        .with_context(|| format!("bind worker metrics listener on {}", settings.metrics_addr))?;

    let app = WorkerApp::new(
        db,
        redis_client,
        blob,
        PipelineEngines::default(),
        PipelineConfig::default(),
        settings.clone(),
    )
    .context("initialize worker app")?;

    tracing::info!(
        env = %settings.env,
        metrics_addr = %settings.metrics_addr,
        consumer = %settings.consumer_name,
        stream = %settings.pipeline_stream,
        "eKYC worker listening"
    );

    let metrics_server =
        axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(shutdown_signal());
    let worker_loop = app.run(shutdown_signal());

    tokio::try_join!(
        async { metrics_server.await.context("metrics server error") },
        async { worker_loop.await.context("worker consumer error") },
    )?;

    Ok(())
}

fn validate_model_manifest(settings: &WorkerSettings) -> anyhow::Result<()> {
    let manifest_path = Path::new(&settings.models_manifest);
    if !manifest_path.exists() {
        return Ok(());
    }
    let manifest = ModelManifest::from_file(manifest_path)
        .with_context(|| format!("parse model manifest {}", manifest_path.display()))?;
    let policy = LicensePolicy {
        env: settings.env.clone(),
        allow_noncommercial_models: settings.allow_noncommercial_models,
    };
    for entry in &manifest.model {
        let model_path = Path::new(&settings.models_dir).join(&entry.file);
        if model_path.exists() {
            let bytes = std::fs::read(&model_path)
                .with_context(|| format!("read model file {}", model_path.display()))?;
            verify_model_bytes(entry, &bytes, &policy)
                .with_context(|| format!("verify model {} license/checksum", entry.name))?;
        }
    }
    Ok(())
}

fn init_tracing(filter: &str) {
    let env_filter = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .json()
        .try_init();
}

fn load_kms(spec: &str) -> anyhow::Result<Arc<dyn Kms>> {
    if let Some(path) = spec.strip_prefix("local:") {
        let kms = LocalKms::from_file(Path::new(path))
            .with_context(|| format!("load local KEK from {path}"))?;
        Ok(Arc::new(kms))
    } else {
        bail!("unsupported EKYC_KMS scheme '{spec}' (expected local:<path>)")
    }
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
