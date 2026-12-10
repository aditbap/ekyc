//! Request ID propagation and extraction middleware.

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use uuid::Uuid;

/// Header name used for request correlation.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Correlation identifier stored in request extensions.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Extract `x-request-id` if valid ASCII (<= 64 bytes), otherwise generate a UUID v4.
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let trace_id = req
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map_or_else(|| Uuid::new_v4().to_string(), ToOwned::to_owned);

    req.extensions_mut().insert(RequestId(trace_id.clone()));

    let mut resp = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&trace_id) {
        resp.headers_mut().insert(REQUEST_ID_HEADER, val);
    }
    resp
}

/// Read [`RequestId`] from request extensions (or return `"unknown"`).
#[must_use]
pub fn trace_id_from_extensions(extensions: &axum::http::Extensions) -> String {
    extensions
        .get::<RequestId>()
        .map_or_else(|| "unknown".to_owned(), |r| r.0.clone())
}
