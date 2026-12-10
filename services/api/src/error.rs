//! RFC 9457 Problem Details error model for HTTP responses.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Field-level validation error entry inside [`ProblemDetails`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FieldError {
    /// Name of the offending request field or header.
    pub field: String,
    /// Machine-readable validation error code (e.g. `required`, `enum`, `range`).
    pub code: String,
}

/// RFC 9457 `application/problem+json` response body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    /// Problem type URI (`https://docs.ekyc.local/errors/<slug>`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Short human-readable summary.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Specific explanation for this occurrence.
    pub detail: String,
    /// Request trace/correlation identifier.
    pub trace_id: String,
    /// Optional per-field validation errors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<FieldError>>,
}

/// API error variants mapped deterministically to HTTP status codes and RFC 9457 slugs.
#[derive(Debug, Clone)]
pub enum ApiError {
    /// 400 Bad Request (`bad-request`).
    BadRequest(String),
    /// 401 Unauthorized (`unauthorized`).
    Unauthorized(String),
    /// 403 Forbidden (`forbidden`).
    Forbidden(String),
    /// 404 Not Found (`not-found`).
    NotFound(String),
    /// 409 Conflict (`invalid-state`, `idempotency-mismatch`, `incomplete-capture`).
    Conflict {
        /// Slug suffix under `/errors/<slug>`.
        slug: &'static str,
        /// Human-readable conflict description.
        detail: String,
    },
    /// 410 Gone (`session-expired`).
    SessionExpired,
    /// 413 Payload Too Large (`payload-too-large`).
    PayloadTooLarge,
    /// 415 Unsupported Media Type (`unsupported-media`).
    UnsupportedMedia,
    /// 422 Unprocessable Entity (`validation`).
    Validation(Vec<FieldError>),
    /// 429 Too Many Requests (`rate-limited`).
    RateLimited {
        /// Seconds until client may retry.
        retry_after: u32,
    },
    /// 500 Internal Server Error (`internal`).
    Internal,
    /// 503 Service Unavailable (`unavailable`).
    Unavailable(String),
}

impl ApiError {
    /// Convert this error into an RFC 9457 `application/problem+json` response with `trace_id`.
    #[must_use]
    pub fn into_problem_response(self, trace_id: &str) -> Response {
        let (status, slug, title, detail, errors, retry_after) = match self {
            Self::BadRequest(d) => (
                StatusCode::BAD_REQUEST,
                "bad-request",
                "Bad request",
                d,
                None,
                None,
            ),
            Self::Unauthorized(d) => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Unauthorized",
                d,
                None,
                None,
            ),
            Self::Forbidden(d) => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                d,
                None,
                None,
            ),
            Self::NotFound(d) => (
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                d,
                None,
                None,
            ),
            Self::Conflict { slug, detail } => {
                (StatusCode::CONFLICT, slug, "Conflict", detail, None, None)
            }
            Self::SessionExpired => (
                StatusCode::GONE,
                "session-expired",
                "Session expired",
                "Verification session has expired".to_owned(),
                None,
                None,
            ),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload-too-large",
                "Payload too large",
                "Request payload exceeds maximum allowed size".to_owned(),
                None,
                None,
            ),
            Self::UnsupportedMedia => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported-media",
                "Unsupported media type",
                "Only JPEG, PNG, and WebP images are supported".to_owned(),
                None,
                None,
            ),
            Self::Validation(fields) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                "One or more fields failed validation".to_owned(),
                Some(fields),
                None,
            ),
            Self::RateLimited { retry_after } => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                "Rate limit exceeded",
                format!("Too many requests; retry after {retry_after}s"),
                None,
                Some(retry_after),
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "Internal server error",
                "An unexpected internal error occurred".to_owned(),
                None,
                None,
            ),
            Self::Unavailable(d) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "Service unavailable",
                d,
                None,
                None,
            ),
        };

        let body = ProblemDetails {
            kind: format!("https://docs.ekyc.local/errors/{slug}"),
            title: title.to_owned(),
            status: status.as_u16(),
            detail,
            trace_id: trace_id.to_owned(),
            errors,
        };

        let json_bytes = serde_json::to_vec(&body).unwrap_or_else(|_| {
            b"{\"type\":\"https://docs.ekyc.local/errors/internal\",\"title\":\"Internal server error\",\"status\":500}".to_vec()
        });

        let mut resp = Response::new(axum::body::Body::from(json_bytes));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.into_problem_response("unknown")
    }
}
