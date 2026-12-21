//! OpenAPI 3.1 specification generation and non-prod documentation endpoints.

use crate::error::{FieldError, ProblemDetails};
use crate::routes::health::HealthStatus;
use crate::routes::internal::{
    BlocklistRequest, BlocklistResponse, ListReviewsResponse, ReviewActionResponse, ReviewCheckDto,
    ReviewDetailResponse, ReviewItemDto, ReviewSessionDto, ReviewerDecisionRequest,
    SignedArtifactDto,
};
use crate::routes::sessions::{
    CaptureSignals, ChallengeResponse, CreateSessionRequest, CreateSessionResponse, DecisionDto,
    DocumentForgeryDto, DocumentQualityDto, DocumentResultDto, DocumentValidationDto,
    DuplicatesResultDto, FaceInjectionDto, FaceLivenessDto, FaceMatchDto, FaceQualityDto,
    FaceResultDto, FrameMetaItem, SessionResponse, SessionResultResponse, SubmitSessionResponse,
    UploadDocumentMultipart, UploadDocumentResponse, UploadSelfieMultipart, UploadSelfieResponse,
};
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
        crate::routes::sessions::create_session,
        crate::routes::sessions::get_session,
        crate::routes::sessions::get_session_result,
        crate::routes::sessions::cancel_session,
        crate::routes::sessions::delete_session_data,
        crate::routes::sessions::get_challenge,
        crate::routes::sessions::upload_document,
        crate::routes::sessions::upload_selfie,
        crate::routes::sessions::submit_session,
        crate::routes::internal::list_reviews,
        crate::routes::internal::claim_review,
        crate::routes::internal::release_review,
        crate::routes::internal::get_review_detail,
        crate::routes::internal::get_signed_artifact,
        crate::routes::internal::submit_review_decision,
        crate::routes::internal::blocklist_session,
    ),
    components(schemas(
        HealthStatus,
        ProblemDetails,
        FieldError,
        AuthPingResponse,
        EchoRequest,
        EchoResponse,
        SessionPingResponse,
        CreateSessionRequest,
        CreateSessionResponse,
        SessionResponse,
        ChallengeResponse,
        DocumentQualityDto,
        UploadDocumentMultipart,
        UploadDocumentResponse,
        FrameMetaItem,
        CaptureSignals,
        UploadSelfieMultipart,
        UploadSelfieResponse,
        SubmitSessionResponse,
        DecisionDto,
        DocumentValidationDto,
        DocumentForgeryDto,
        DocumentResultDto,
        FaceQualityDto,
        FaceLivenessDto,
        FaceInjectionDto,
        FaceMatchDto,
        FaceResultDto,
        DuplicatesResultDto,
        SessionResultResponse,
        ReviewItemDto,
        ListReviewsResponse,
        ReviewActionResponse,
        SignedArtifactDto,
        ReviewCheckDto,
        ReviewSessionDto,
        ReviewDetailResponse,
        ReviewerDecisionRequest,
        BlocklistRequest,
        BlocklistResponse,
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
