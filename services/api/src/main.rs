//! eKYC HTTP API gateway and session service binary.

use anyhow::{Context, bail};
use api::middleware::rate_limit::RedisRateLimiter;
use api::openapi::ApiDoc;
use api::queue::RedisJobQueue;
use api::settings::Settings;
use api::state::{AppState, LiveReadinessProbe};
use api::{build_metrics_router, build_router};
use clap::{Parser, Subcommand};
use ekyc_security::kms::{Kms, LocalKms, VaultTransitKms};
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::blob::{S3BlobStore, S3Config};
use ekyc_storage::{BlobStore, DbPool};
use metrics_exporter_prometheus::PrometheusBuilder;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::signal;
use tracing_subscriber::EnvFilter;
use utoipa::OpenApi;

#[derive(Parser)]
#[command(name = "api", about = "eKYC HTTP API gateway")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Print OpenAPI 3.1 JSON specification to stdout.
    Openapi,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if matches!(cli.command, Some(Command::Openapi)) {
        let json = ApiDoc::openapi()
            .to_pretty_json()
            .context("serialize OpenAPI spec")?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{json}")?;
        return Ok(());
    }

    let settings = Settings::load().context("load settings")?;
    settings
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid settings: {e}"))?;
    init_tracing(&settings.log);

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
    let blob: Arc<dyn BlobStore> = Arc::new(S3BlobStore::new(&s3_cfg, kms.clone()).await);

    let token_issuer = load_paseto_issuer(&settings.paseto_key)?;
    let pub_key = token_issuer
        .public_key()
        .context("derive paseto public key")?;
    let token_verifier = SessionTokenVerifier::with_key(token_issuer.kid(), pub_key);

    let readiness = Arc::new(LiveReadinessProbe {
        db: db.clone(),
        redis: redis_client.clone(),
        blob: blob.clone(),
    });

    let state = AppState {
        auth_store: Arc::new(db.clone()),
        idempotency_store: Arc::new(db.clone()),
        session_store: Arc::new(db),
        blob_store: blob,
        kms,
        job_queue: Arc::new(RedisJobQueue::new(redis_client.clone())),
        rate_limiter: Arc::new(RedisRateLimiter::new(redis_client)),
        readiness,
        token_issuer,
        token_verifier,
        prometheus: Some(prometheus),
        settings: settings.clone(),
    };

    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    let api_listener = TcpListener::bind(&settings.bind_addr)
        .await
        .with_context(|| format!("bind public listener on {}", settings.bind_addr))?;
    let metrics_listener = TcpListener::bind(&settings.metrics_addr)
        .await
        .with_context(|| format!("bind metrics listener on {}", settings.metrics_addr))?;

    tracing::info!(
        env = %settings.env,
        bind_addr = %settings.bind_addr,
        metrics_addr = %settings.metrics_addr,
        "eKYC API listening"
    );

    let api_server = axum::serve(api_listener, app).with_graceful_shutdown(shutdown_signal());
    let metrics_server =
        axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(shutdown_signal());

    tokio::try_join!(api_server, metrics_server).context("http server error")?;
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
    } else if spec.starts_with("vault:") {
        let kms = VaultTransitKms::from_spec(spec).context("initialize vault transit KMS")?;
        Ok(Arc::new(kms))
    } else {
        bail!("unsupported EKYC_KMS scheme '{spec}' (expected local:<path> or vault:<url>)")
    }
}

fn load_paseto_issuer(spec: &str) -> anyhow::Result<SessionTokenIssuer> {
    if let Some(path) = spec.strip_prefix("local:") {
        SessionTokenIssuer::from_file("v1", Path::new(path))
            .with_context(|| format!("load local PASETO key from {path}"))
    } else {
        bail!("unsupported EKYC_PASETO_KEY scheme '{spec}' (expected local:<path>)")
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
