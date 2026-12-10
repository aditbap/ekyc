//! Server-to-server (API key + HMAC) and client-side (PASETO v4.public) authentication.

use crate::error::ApiError;
use crate::middleware::rate_limit::{RateLimitDecision, apply_rate_limit_headers};
use crate::middleware::request_id::trace_id_from_extensions;
use crate::state::AppState;
use axum::body::{Body, to_bytes};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use bytes::Bytes;
use ekyc_core::{CredentialId, SessionId, TenantId};
use ekyc_security::SecurityError;
use ekyc_security::apikey::{parse_api_key, verify_api_secret};
use ekyc_security::hmac_sig::verify_request;
use std::collections::HashMap;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum buffered JSON request body size for HMAC/idempotency middleware (1 MiB).
const MAX_AUTH_BODY_BYTES: usize = 1024 * 1024;

/// Header carrying Unix timestamp (seconds) for HMAC replay protection.
pub const HEADER_TIMESTAMP: &str = "x-timestamp";
/// Header carrying lowercase hex HMAC-SHA256 signature.
pub const HEADER_SIGNATURE: &str = "x-signature";

/// Verified tenant identity injected into request extensions by [`api_key_auth_middleware`].
#[derive(Debug, Clone)]
pub struct AuthenticatedTenant {
    /// Owning tenant ID.
    pub tenant_id: TenantId,
    /// Credential ID used for this request.
    pub credential_id: CredentialId,
    /// Scopes granted to the credential.
    pub scopes: Vec<String>,
    /// Rate limit decision attached to this request.
    pub rate_limit: Option<RateLimitDecision>,
}

/// Buffered request body stored in extensions so downstream idempotency/JSON extractors reuse it.
#[derive(Debug, Clone)]
pub struct BufferedBody(pub Bytes);

/// Per-route authorization and rate-limit configuration.
#[derive(Debug, Clone, Copy)]
pub struct AuthPolicy {
    /// Required API key scope (e.g. `sessions:read`, `sessions:write`).
    pub required_scope: &'static str,
    /// Rate limit bucket key.
    pub bucket: &'static str,
    /// Maximum requests per minute per tenant in this bucket.
    pub limit_per_minute: u32,
}

/// Middleware enforcing `Bearer sk_...` API key + Argon2id + HMAC-SHA256 request signing + rate limit.
pub async fn api_key_auth_middleware(
    State((state, policy)): State<(AppState, AuthPolicy)>,
    mut req: Request,
    next: Next,
) -> Response {
    let trace_id = trace_id_from_extensions(req.extensions());

    let auth_header = match req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v,
        None => {
            return ApiError::Unauthorized("missing Authorization header".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let raw_key = match auth_header.strip_prefix("Bearer ") {
        Some(k) => k.trim(),
        None => {
            return ApiError::Unauthorized("Authorization must use Bearer scheme".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let parsed = match parse_api_key(raw_key) {
        Ok(p) => p,
        Err(_) => {
            return ApiError::Unauthorized("malformed API key".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let cred = match state
        .auth_store
        .find_active_credential_by_prefix(&parsed.prefix)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return ApiError::Unauthorized("unknown or revoked API key".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => {
            tracing::error!(error = %e, trace_id = %trace_id, "credential lookup failed");
            return ApiError::Internal.into_problem_response(&trace_id);
        }
    };

    let secret_owned = parsed.secret.expose().clone();
    let hash_owned = cred.secret_hash.clone();
    let secret_valid =
        tokio::task::spawn_blocking(move || verify_api_secret(&secret_owned, &hash_owned)).await;
    match secret_valid {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            return ApiError::Unauthorized("invalid API key secret".to_owned())
                .into_problem_response(&trace_id);
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, trace_id = %trace_id, "argon2 verify error");
            return ApiError::Internal.into_problem_response(&trace_id);
        }
        Err(e) => {
            tracing::error!(error = %e, trace_id = %trace_id, "argon2 blocking task panicked");
            return ApiError::Internal.into_problem_response(&trace_id);
        }
    }

    if !cred.scopes.iter().any(|s| s == policy.required_scope) {
        return ApiError::Forbidden(format!(
            "missing required scope '{}'",
            policy.required_scope
        ))
        .into_problem_response(&trace_id);
    }

    let ts_raw = match req
        .headers()
        .get(HEADER_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v,
        None => {
            return ApiError::Unauthorized("missing X-Timestamp header".to_owned())
                .into_problem_response(&trace_id);
        }
    };
    let ts: i64 = match ts_raw.trim().parse() {
        Ok(v) => v,
        Err(_) => {
            return ApiError::Unauthorized("invalid X-Timestamp header".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let sig_hex = match req
        .headers()
        .get(HEADER_SIGNATURE)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v.trim().to_owned(),
        None => {
            return ApiError::Unauthorized("missing X-Signature header".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let method = req.method().as_str().to_owned();
    let path_with_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path(), |pq| pq.as_str())
        .to_owned();

    let (parts, body) = req.into_parts();
    let body_bytes = match to_bytes(body, MAX_AUTH_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return ApiError::PayloadTooLarge.into_problem_response(&trace_id),
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    if let Err(err) = verify_request(
        parsed.secret.expose(),
        &method,
        &path_with_query,
        ts,
        now_unix,
        &body_bytes,
        &sig_hex,
    ) {
        let msg = match err {
            SecurityError::TimestampExpired => "request timestamp outside ±300s window",
            _ => "invalid HMAC signature",
        };
        return ApiError::Unauthorized(msg.to_owned()).into_problem_response(&trace_id);
    }

    let rl_decision = match state
        .rate_limiter
        .check(&cred.tenant_id, policy.bucket, policy.limit_per_minute)
        .await
    {
        Ok(d) => d,
        Err(api_err) => return api_err.into_problem_response(&trace_id),
    };

    if !rl_decision.allowed {
        let retry_after = u32::try_from(rl_decision.reset_secs.max(1)).unwrap_or(60);
        let mut resp = ApiError::RateLimited { retry_after }.into_problem_response(&trace_id);
        apply_rate_limit_headers(&mut resp, rl_decision);
        return resp;
    }

    req = Request::from_parts(parts, Body::from(body_bytes.clone()));
    req.extensions_mut().insert(BufferedBody(body_bytes));
    req.extensions_mut().insert(AuthenticatedTenant {
        tenant_id: cred.tenant_id,
        credential_id: cred.id,
        scopes: cred.scopes,
        rate_limit: Some(rl_decision),
    });

    let mut resp = next.run(req).await;
    apply_rate_limit_headers(&mut resp, rl_decision);
    resp
}

/// Verified PASETO v4.public session token identity extracted on client capture routes.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    /// Bound verification session ID.
    pub sid: SessionId,
    /// Owning tenant ID.
    pub tid: TenantId,
    /// Granted scopes (always includes `"capture"`).
    pub scope: Vec<String>,
}

impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let trace_id = trace_id_from_extensions(&parts.extensions);

        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                ApiError::Unauthorized("missing Authorization header".to_owned())
                    .into_problem_response(&trace_id)
            })?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .map(str::trim)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                ApiError::Unauthorized("Authorization must use Bearer scheme".to_owned())
                    .into_problem_response(&trace_id)
            })?;

        let expected_sid =
            match Path::<HashMap<String, String>>::from_request_parts(parts, state).await {
                Ok(Path(map)) => match map.get("id") {
                    Some(raw_id) => Some(SessionId::from_str(raw_id).map_err(|_| {
                        ApiError::BadRequest("invalid session id in path".to_owned())
                            .into_problem_response(&trace_id)
                    })?),
                    None => None,
                },
                Err(_) => None,
            };

        let claims = state
            .token_verifier
            .verify(&token, expected_sid.as_ref())
            .map_err(|err| match err {
                SecurityError::TokenSessionMismatch => {
                    ApiError::Forbidden("session token does not match requested session".to_owned())
                        .into_problem_response(&trace_id)
                }
                _ => ApiError::Unauthorized("invalid or expired session token".to_owned())
                    .into_problem_response(&trace_id),
            })?;

        if !claims.scope.iter().any(|s| s == "capture") {
            return Err(
                ApiError::Forbidden("session token missing 'capture' scope".to_owned())
                    .into_problem_response(&trace_id),
            );
        }

        Ok(Self {
            sid: claims.sid,
            tid: claims.tid,
            scope: claims.scope,
        })
    }
}
