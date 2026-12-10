//! Internal health, readiness, and Prometheus metrics HTTP server (`:9092`).

use async_trait::async_trait;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use ekyc_storage::DbPool;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Serialize;
use std::sync::Arc;

/// Readiness probe contract for the `webhook` service.
#[async_trait]
pub trait WebhookReadiness: Send + Sync {
    /// Verify Postgres and Redis connectivity.
    async fn check(&self) -> Result<(), String>;
}

/// Live readiness probe verifying PostgreSQL and Redis.
pub struct LiveWebhookReadiness {
    /// PostgreSQL connection pool.
    pub db: DbPool,
    /// Redis client.
    pub redis: redis::Client,
}

#[async_trait]
impl WebhookReadiness for LiveWebhookReadiness {
    async fn check(&self) -> Result<(), String> {
        self.db
            .health_check()
            .await
            .map_err(|e| format!("postgres: {e}"))?;

        let mut conn = self
            .redis
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| format!("redis ping: {e}"))?;
        if pong != "PONG" {
            return Err(format!("redis unexpected ping response: {pong}"));
        }

        Ok(())
    }
}

/// Shared state for the webhook internal HTTP server.
#[derive(Clone)]
pub struct MetricsState {
    /// Readiness probe.
    pub readiness: Arc<dyn WebhookReadiness>,
    /// Optional Prometheus handle.
    pub prometheus: Option<PrometheusHandle>,
}

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

/// Build the internal webhook HTTP router (`GET /healthz`, `GET /readyz`, `GET /metrics`).
pub fn build_metrics_router(state: MetricsState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn healthz() -> Json<HealthBody> {
    Json(HealthBody {
        status: "ok",
        detail: None,
    })
}

async fn readyz(State(state): State<MetricsState>) -> impl IntoResponse {
    match state.readiness.check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(HealthBody {
                status: "ready",
                detail: None,
            }),
        ),
        Err(reason) => {
            tracing::warn!(reason = %reason, "webhook readiness probe failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(HealthBody {
                    status: "unavailable",
                    detail: Some(reason),
                }),
            )
        }
    }
}

async fn metrics(State(state): State<MetricsState>) -> impl IntoResponse {
    match &state.prometheus {
        Some(handle) => (StatusCode::OK, handle.render()).into_response(),
        None => (StatusCode::OK, String::new()).into_response(),
    }
}
