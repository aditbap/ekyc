//! eKYC HTTP API gateway library: router construction, middleware, settings, and OpenAPI schema.

pub mod error;
pub mod middleware;
pub mod openapi;
pub mod routes;
pub mod settings;
pub mod state;

use crate::middleware::auth::{AuthPolicy, api_key_auth_middleware};
use crate::middleware::idempotency::idempotency_middleware;
use crate::middleware::request_id::request_id_middleware;
use crate::openapi::{docs_ui, openapi_json};
use crate::routes::{health, system};
use crate::state::AppState;
use axum::Router;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};
use std::time::Duration;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

const MAX_BODY_LIMIT_BYTES: usize = 12 * 1024 * 1024;

/// Build the public HTTP [`Router`] with all security, CORS, timeout, and OpenAPI middleware.
pub fn build_router(state: AppState) -> Router {
    let read_policy = AuthPolicy {
        required_scope: "sessions:read",
        bucket: "auth_read",
        limit_per_minute: 600,
    };
    let write_policy = AuthPolicy {
        required_scope: "sessions:write",
        bucket: "auth_write",
        limit_per_minute: 60,
    };

    let ping_route = Router::new()
        .route("/v1/auth/ping", get(system::auth_ping))
        .layer(from_fn_with_state(
            (state.clone(), read_policy),
            api_key_auth_middleware,
        ));

    let echo_route = Router::new()
        .route("/v1/auth/echo", post(system::auth_echo))
        .layer(from_fn_with_state(state.clone(), idempotency_middleware))
        .layer(from_fn_with_state(
            (state.clone(), write_policy),
            api_key_auth_middleware,
        ));

    let session_routes = Router::new().route("/v1/sessions/{id}/ping", get(system::session_ping));

    let mut router = Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .merge(ping_route)
        .merge(echo_route)
        .merge(session_routes);

    if state.settings.env != "prod" {
        router = router
            .route("/docs", get(docs_ui))
            .route("/docs/openapi.json", get(openapi_json));
    }

    let allowed_origins: Vec<HeaderValue> = state
        .settings
        .cors_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    let cors = if allowed_origins.is_empty() {
        CorsLayer::new()
    } else {
        CorsLayer::new().allow_origin(AllowOrigin::list(allowed_origins))
    };

    router
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(MAX_BODY_LIMIT_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(request_id_middleware))
}

/// Build the internal Prometheus metrics [`Router`] served on `:9090`.
pub fn build_metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(health::metrics))
        .with_state(state)
}
