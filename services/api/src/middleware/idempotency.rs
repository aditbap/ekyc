//! HTTP POST idempotency middleware (24-hour TTL keyed by `(tenant_id, Idempotency-Key)`).

use crate::error::{ApiError, FieldError};
use crate::middleware::auth::{AuthenticatedTenant, BufferedBody};
use crate::middleware::request_id::trace_id_from_extensions;
use crate::state::AppState;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// Header name for client-supplied idempotency keys.
pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";

const MAX_RESPONSE_CACHE_BYTES: usize = 1024 * 1024;

/// Enforce `Idempotency-Key` on authenticated `POST` requests.
///
/// Must run after [`crate::middleware::auth::api_key_auth_middleware`].
pub async fn idempotency_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::POST {
        return next.run(req).await;
    }

    let trace_id = trace_id_from_extensions(req.extensions());
    let tenant = match req.extensions().get::<AuthenticatedTenant>().cloned() {
        Some(t) => t,
        None => {
            tracing::error!(trace_id = %trace_id, "idempotency middleware invoked without authenticated tenant");
            return ApiError::Internal.into_problem_response(&trace_id);
        }
    };

    let key = match req
        .headers()
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
    {
        Some(k) => k.to_owned(),
        None => {
            return ApiError::Validation(vec![FieldError {
                field: "Idempotency-Key".to_owned(),
                code: "required".to_owned(),
            }])
            .into_problem_response(&trace_id);
        }
    };

    let body_bytes = req
        .extensions()
        .get::<BufferedBody>()
        .map(|b| b.0.clone())
        .unwrap_or_default();

    let path_with_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path(), |pq| pq.as_str());

    let mut hasher = Sha256::new();
    hasher.update(req.method().as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(path_with_query.as_bytes());
    hasher.update(b"\n");
    hasher.update(&body_bytes);
    let request_hash: Vec<u8> = hasher.finalize().to_vec();

    match state.idempotency_store.get(&tenant.tenant_id, &key).await {
        Ok(Some(existing)) => {
            if existing.request_hash != request_hash {
                return ApiError::Conflict {
                    slug: "idempotency-mismatch",
                    detail: "Idempotency-Key already used with a different request payload"
                        .to_owned(),
                }
                .into_problem_response(&trace_id);
            }

            let status =
                StatusCode::from_u16(existing.status_code as u16).unwrap_or(StatusCode::OK);
            let json_bytes = serde_json::to_vec(&existing.response_body).unwrap_or_default();
            let mut resp = Response::new(Body::from(json_bytes));
            *resp.status_mut() = status;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            return resp;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(error = %e, trace_id = %trace_id, "idempotency lookup failed");
            return ApiError::Internal.into_problem_response(&trace_id);
        }
    }

    let resp = next.run(req).await;
    let status = resp.status();
    if !status.is_success() {
        return resp;
    }

    let (parts, resp_body) = resp.into_parts();
    let resp_bytes = match to_bytes(resp_body, MAX_RESPONSE_CACHE_BYTES).await {
        Ok(b) => b,
        Err(_) => return ApiError::Internal.into_problem_response(&trace_id),
    };

    if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&resp_bytes) {
        let expires_at = OffsetDateTime::now_utc() + Duration::hours(24);
        let status_code = i16::try_from(status.as_u16()).unwrap_or(200);
        if let Err(e) = state
            .idempotency_store
            .put(
                &tenant.tenant_id,
                &key,
                &request_hash,
                status_code,
                &json_val,
                expires_at,
            )
            .await
        {
            tracing::warn!(error = %e, trace_id = %trace_id, "failed to persist idempotency key");
        }
    }

    Response::from_parts(parts, Body::from(resp_bytes))
}
