//! eKYC HTTP API gateway library: router construction, middleware, settings, and OpenAPI schema.

pub mod error;
pub mod middleware;
pub mod openapi;
pub mod queue;
pub mod routes;
pub mod settings;
pub mod state;

use crate::middleware::auth::{AuthPolicy, api_key_auth_middleware};
use crate::middleware::idempotency::idempotency_middleware;
use crate::middleware::metrics::http_metrics_middleware;
use crate::middleware::request_id::request_id_middleware;
use crate::openapi::{docs_ui, openapi_json};
use crate::routes::{health, internal, sessions, system};
use crate::state::AppState;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post};
use std::time::Duration;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

const MAX_BODY_LIMIT_BYTES: usize = 64 * 1024 * 1024;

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

    let read_routes = Router::new()
        .route("/v1/auth/ping", get(system::auth_ping))
        .route("/v1/sessions/{id}", get(sessions::get_session))
        .route(
            "/v1/sessions/{id}/result",
            get(sessions::get_session_result),
        )
        .layer(from_fn_with_state(
            (state.clone(), read_policy),
            api_key_auth_middleware,
        ));

    let write_post_routes = Router::new()
        .route("/v1/auth/echo", post(system::auth_echo))
        .route("/v1/sessions", post(sessions::create_session))
        .route("/v1/sessions/{id}/cancel", post(sessions::cancel_session))
        .layer(from_fn_with_state(state.clone(), idempotency_middleware))
        .layer(from_fn_with_state(
            (state.clone(), write_policy),
            api_key_auth_middleware,
        ));

    let write_delete_routes = Router::new()
        .route(
            "/v1/sessions/{id}/data",
            delete(sessions::delete_session_data),
        )
        .layer(from_fn_with_state(
            (state.clone(), write_policy),
            api_key_auth_middleware,
        ));

    let capture_routes = Router::new()
        .route("/v1/sessions/{id}/ping", get(system::session_ping))
        .route("/v1/sessions/{id}/challenge", get(sessions::get_challenge))
        .route(
            "/v1/sessions/{id}/document",
            post(sessions::upload_document),
        )
        .route("/v1/sessions/{id}/selfie", post(sessions::upload_selfie))
        .route("/v1/sessions/{id}/submit", post(sessions::submit_session))
        .layer(DefaultBodyLimit::disable());

    let internal_routes = Router::new()
        .route("/internal/reviews", get(internal::list_reviews))
        .route("/internal/reviews/{id}", get(internal::get_review_detail))
        .route("/internal/reviews/{id}/claim", post(internal::claim_review))
        .route(
            "/internal/reviews/{id}/release",
            post(internal::release_review),
        )
        .route(
            "/internal/reviews/{id}/decision",
            post(internal::submit_review_decision),
        )
        .route("/internal/blocklist", post(internal::blocklist_session))
        .route(
            "/internal/artifacts/{id}",
            get(internal::get_signed_artifact),
        );

    let mut router = Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .merge(read_routes)
        .merge(write_post_routes)
        .merge(write_delete_routes)
        .merge(capture_routes)
        .merge(internal_routes);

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
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(allowed_origins))
            .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                HeaderName::from_static("x-reviewer-totp"),
                HeaderName::from_static("x-timestamp"),
                HeaderName::from_static("x-signature"),
                HeaderName::from_static("idempotency-key"),
                HeaderName::from_static("x-capture-mac"),
            ])
    };

    router
        .with_state(state)
        .layer(axum::middleware::from_fn(http_metrics_middleware))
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
