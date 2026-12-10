//! OpenAPI 3.1 specification generation and non-prod documentation endpoints.

use crate::error::{FieldError, ProblemDetails};
use crate::routes::health::HealthStatus;
use crate::routes::system::{AuthPingResponse, EchoRequest, EchoResponse, SessionPingResponse};
use axum::Json;
use axum::response::Html;
use utoipa::OpenApi;

/// OpenAPI 3.1 document generated from handler annotations.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "eKYC API",
        version = "1.0.0",
        description = "Electronic Know Your Customer (KTP-el & selfie) verification API."
    ),
    paths(
        crate::routes::health::healthz,
        crate::routes::health::readyz,
        crate::routes::system::auth_ping,
        crate::routes::system::auth_echo,
        crate::routes::system::session_ping,
    ),
    components(schemas(
        HealthStatus,
        ProblemDetails,
        FieldError,
        AuthPingResponse,
        EchoRequest,
        EchoResponse,
        SessionPingResponse,
    ))
)]
pub struct ApiDoc;

/// Serve the generated OpenAPI JSON at `/docs/openapi.json` (non-prod only).
pub async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

/// Serve a lightweight Swagger UI page at `/docs` pointing to `/docs/openapi.json` (non-prod only).
pub async fn docs_ui() -> Html<&'static str> {
    Html(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>eKYC API Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = () => {
      SwaggerUIBundle({ url: "/docs/openapi.json", dom_id: "#swagger-ui" });
    };
  </script>
</body>
</html>
"##,
    )
}
