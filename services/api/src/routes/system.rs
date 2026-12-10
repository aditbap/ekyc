//! Authenticated skeleton endpoints used in Fase 0 to verify API key, HMAC, idempotency, and PASETO auth.

use crate::middleware::auth::{AuthenticatedSession, AuthenticatedTenant};
use axum::Json;
use axum::extract::{Extension, Path};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Response from `GET /v1/auth/ping`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuthPingResponse {
    /// Always `true`.
    pub ok: bool,
    /// Authenticated tenant ID (`ten_...`).
    pub tenant_id: String,
    /// Authenticated credential ID (`crd_...`).
    pub credential_id: String,
}

/// Request payload for `POST /v1/auth/echo`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EchoRequest {
    /// Arbitrary JSON message string.
    pub message: String,
}

/// Response from `POST /v1/auth/echo`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EchoResponse {
    /// Authenticated tenant ID.
    pub tenant_id: String,
    /// Echoed message.
    pub message: String,
}

/// Response from `GET /v1/sessions/{id}/ping`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SessionPingResponse {
    /// Always `true`.
    pub ok: bool,
    /// Authenticated session ID.
    pub session_id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
}

/// Verify server-to-server API key + HMAC authentication (`GET /v1/auth/ping`).
#[utoipa::path(
    get,
    path = "/v1/auth/ping",
    responses(
        (status = 200, description = "Authenticated", body = AuthPingResponse),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn auth_ping(
    Extension(tenant): Extension<AuthenticatedTenant>,
) -> Json<AuthPingResponse> {
    Json(AuthPingResponse {
        ok: true,
        tenant_id: tenant.tenant_id.to_string(),
        credential_id: tenant.credential_id.to_string(),
    })
}

/// Verify HMAC-signed `POST` + `Idempotency-Key` middleware (`POST /v1/auth/echo`).
#[utoipa::path(
    post,
    path = "/v1/auth/echo",
    request_body = EchoRequest,
    responses(
        (status = 200, description = "Echoed", body = EchoResponse),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 409, description = "Idempotency mismatch", body = crate::error::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn auth_echo(
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(body): Json<EchoRequest>,
) -> Json<EchoResponse> {
    Json(EchoResponse {
        tenant_id: tenant.tenant_id.to_string(),
        message: body.message,
    })
}

/// Verify client-side PASETO v4.public session token bound to `{id}` (`GET /v1/sessions/{id}/ping`).
#[utoipa::path(
    get,
    path = "/v1/sessions/{id}/ping",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    responses(
        (status = 200, description = "Session token valid", body = SessionPingResponse),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails)
    ),
    security(("session_token" = []))
)]
pub async fn session_ping(
    Path(_id): Path<String>,
    session: AuthenticatedSession,
) -> Json<SessionPingResponse> {
    Json(SessionPingResponse {
        ok: true,
        session_id: session.sid.to_string(),
        tenant_id: session.tid.to_string(),
    })
}
