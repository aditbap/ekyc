//! Health, readiness, and Prometheus metrics endpoints.

use crate::error::ApiError;
use crate::middleware::request_id::RequestId;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;
use utoipa::ToSchema;

/// Simple health/readiness status payload.
#[derive(Debug, Serialize, ToSchema)]
pub struct HealthStatus {
    /// `"ok"` or `"ready"`.
    pub status: &'static str,
}

/// Liveness probe (`GET /healthz`).
#[utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "Service alive", body = HealthStatus))
)]
pub async fn healthz() -> Json<HealthStatus> {
    Json(HealthStatus { status: "ok" })
}

/// Readiness probe (`GET /readyz`) checking PostgreSQL, Redis, and S3/MinIO.
#[utoipa::path(
    get,
    path = "/readyz",
    responses(
        (status = 200, description = "All dependencies ready", body = HealthStatus),
        (status = 503, description = "Dependency unavailable", body = crate::error::ProblemDetails)
    )
)]
pub async fn readyz(
    State(state): State<AppState>,
    Extension(RequestId(trace_id)): Extension<RequestId>,
) -> impl IntoResponse {
    match state.readiness.check().await {
        Ok(()) => (StatusCode::OK, Json(HealthStatus { status: "ready" })).into_response(),
        Err(reason) => {
            tracing::warn!(trace_id = %trace_id, reason = %reason, "readiness probe failed");
            ApiError::Unavailable(format!("dependency check failed: {reason}"))
                .into_problem_response(&trace_id)
        }
    }
}

/// Prometheus metrics endpoint (`GET /metrics` on internal metrics port).
pub async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    match &state.prometheus {
        Some(handle) => (StatusCode::OK, handle.render()).into_response(),
        None => (StatusCode::OK, String::new()).into_response(),
    }
}
