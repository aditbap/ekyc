//! Verification session lifecycle and capture endpoints (`API_SPEC.md §3.1–3.10`).

use crate::error::{ApiError, FieldError};
use crate::middleware::auth::{AuthenticatedSession, AuthenticatedTenant, HEADER_TIMESTAMP};
use crate::middleware::request_id::trace_id_from_extensions;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Extension, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ekyc_core::{ArtifactId, SessionId, SessionStatus, Workflow};
use ekyc_document::{DocQualityConfig, check_quality};
use ekyc_imaging::{DecodeLimits, ImageFormat, ImagingError, decode_safe, phash_64, sniff_magic};
use ekyc_security::hmac_sig::verify_capture_mac;
use ekyc_storage::artifacts::NewArtifact;
use ekyc_storage::results::{CheckResultRecord, DecisionRecord};
use ekyc_storage::sessions::{NewSession, SessionRecord};
use ekyc_storage::{BlobContext, StorageError};
use rand::RngCore;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};

const MAX_DOCUMENT_BYTES: usize = 10 * 1024 * 1024;
const MAX_SELFIE_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_PART_BYTES: usize = 256 * 1024;
const MAX_METADATA_BYTES: usize = 4096;
const MIN_SELFIE_FRAMES: usize = 3;
const MAX_SELFIE_FRAMES: usize = 30;
const HEADER_CAPTURE_MAC: &str = "x-capture-mac";
const CHALLENGE_STEPS_POOL: [&str; 4] = ["turn_left", "turn_right", "look_up", "blink"];

/// Request body for `POST /v1/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateSessionRequest {
    /// Client-supplied user reference ID (1..=128 chars).
    pub reference_id: String,
    /// Verification workflow (`ktp_selfie`, `ktp_only`, `selfie_only`, `passport_selfie`).
    pub workflow: String,
    /// Accepted document types (default `["ktp_el"]`).
    #[serde(default)]
    pub document_types: Option<Vec<String>>,
    /// HTTPS redirect URL for hosted flow.
    #[serde(default)]
    pub redirect_url: Option<String>,
    /// HTTPS webhook override URL for this session.
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// UI locale (`id-ID` or `en-US`, default `id-ID`).
    #[serde(default)]
    pub locale: Option<String>,
    /// Session TTL in seconds (`300..=3600`, default `900`).
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    /// Decision policy identifier override.
    #[serde(default)]
    pub policy: Option<String>,
    /// Reference approved session ID (required when `workflow == "selfie_only"`).
    #[serde(default)]
    pub subject_ref: Option<String>,
    /// Opaque non-PII JSON object (`<= 4096` serialized bytes).
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

/// Response body for `POST /v1/sessions` (`201 Created`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateSessionResponse {
    /// Session identifier (`ses_...`).
    pub id: String,
    /// Initial lifecycle status (`"created"`).
    pub status: String,
    /// PASETO v4.public client capture token (max 15m TTL).
    pub session_token: String,
    /// Hosted verification URL.
    pub hosted_url: String,
    /// RFC 3339 UTC expiration timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Session status object returned by `GET /v1/sessions/{id}` and `POST /v1/sessions/{id}/cancel`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionResponse {
    /// Session identifier (`ses_...`).
    pub id: String,
    /// Current lifecycle status.
    pub status: String,
    /// Client-supplied user reference ID.
    pub reference_id: Option<String>,
    /// Workflow name.
    pub workflow: String,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expiration timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Completion timestamp once terminal (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

/// Response body for `GET /v1/sessions/{id}/challenge`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChallengeResponse {
    /// Base64url-encoded 16-byte random challenge nonce.
    pub nonce: String,
    /// Base64url-encoded 32-byte per-challenge MAC key.
    pub capture_key: String,
    /// Ordered active liveness steps.
    pub steps: Vec<String>,
    /// Optional flash sequence (reserved for future phases).
    pub flash_sequence: Option<Vec<String>>,
    /// Challenge expiration timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Synchronous document quality check summary.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DocumentQualityDto {
    /// Whether all fast synchronous quality checks passed.
    pub ok: bool,
    /// Flagged quality issue tags (`blur`, `glare`, `too_small`).
    pub issues: Vec<String>,
}

/// Response body for `POST /v1/sessions/{id}/document` (`201 Created`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UploadDocumentResponse {
    /// Newly stored encrypted artifact ID (`art_...`).
    pub artifact_id: String,
    /// Synchronous quality check summary.
    pub quality: DocumentQualityDto,
}

/// Multipart schema documentation for `POST /v1/sessions/{id}/document`.
#[derive(Debug, ToSchema)]
pub struct UploadDocumentMultipart {
    /// Document side (`"front"`).
    pub side: String,
    /// Document image bytes (JPEG/PNG/WebP `<= 10 MB`).
    #[schema(value_type = String, format = Binary)]
    pub image: Vec<u8>,
    /// Optional SDK capture signals JSON.
    pub capture_signals: Option<String>,
}

/// Per-frame timing and step metadata in `POST /v1/sessions/{id}/selfie`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FrameMetaItem {
    /// Zero-based frame index.
    pub index: usize,
    /// Relative capture timestamp in milliseconds.
    pub ts_ms: u64,
    /// Challenge step label (e.g. `"neutral"`, `"turn_left"`, `"blink"`).
    pub step: String,
}

/// SDK capture telemetry signals (`API_SPEC.md §3.6`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CaptureSignals {
    /// Capture channel (`web`, `android_native`, `ios_native`, `api`).
    #[serde(default)]
    pub channel: Option<String>,
    /// SDK semantic version string.
    #[serde(default)]
    pub sdk_version: Option<String>,
    /// Device metadata.
    #[serde(default)]
    pub device: Option<serde_json::Value>,
    /// Camera capabilities and settings.
    #[serde(default)]
    pub camera: Option<serde_json::Value>,
    /// Platform attestation token payload.
    #[serde(default)]
    pub attestation: Option<serde_json::Value>,
    /// Client-detected environment flags.
    #[serde(default)]
    pub env_flags: Option<Vec<String>>,
}

/// Multipart schema documentation for `POST /v1/sessions/{id}/selfie`.
#[derive(Debug, ToSchema)]
pub struct UploadSelfieMultipart {
    /// 3–30 JPEG selfie frames (`<= 2 MB` each).
    #[schema(value_type = Vec<String>, format = Binary)]
    pub frames: Vec<Vec<u8>>,
    /// JSON array of [`FrameMetaItem`].
    pub frame_meta: String,
    /// Optional SDK capture signals JSON.
    pub capture_signals: Option<String>,
}

/// Response body for `POST /v1/sessions/{id}/selfie` (`201 Created`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UploadSelfieResponse {
    /// Stored encrypted frame artifact IDs (`art_...`).
    pub artifact_ids: Vec<String>,
    /// Whether frames were decoded successfully for face processing.
    pub face_found: bool,
}

/// Response body for `POST /v1/sessions/{id}/submit` (`202 Accepted`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SubmitSessionResponse {
    /// Updated session status (`"submitted"`).
    pub status: String,
}

/// Query parameters for `GET /v1/sessions/{id}/result`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct ResultQuery {
    /// Optional unmask selector (`"nik"`), honored only when tenant allows and `pii:read` scope is present.
    #[serde(default)]
    pub unmask: Option<String>,
}

/// Final decision summary inside [`SessionResultResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DecisionDto {
    /// Decision outcome (`approved`, `rejected`, `manual_review`).
    pub outcome: String,
    /// Aggregate risk score (`0..=100`).
    pub risk_score: i32,
    /// Reason codes emitted by the decision engine or reviewer.
    pub reason_codes: Vec<String>,
    /// Policy identifier and version.
    pub policy: String,
    /// Decision actor (`engine` or reviewer ID).
    pub decided_by: String,
    /// Decision timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub decided_at: OffsetDateTime,
}

/// Document validation check states inside [`DocumentResultDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DocumentValidationDto {
    /// NIK structural check (`pass` | `fail` | `inconclusive`).
    pub nik_structure: String,
    /// NIK administrative region check (`pass` | `fail` | `inconclusive`).
    pub nik_region: String,
    /// NIK birth date vs printed field (`pass` | `fail` | `inconclusive`).
    pub nik_dob_consistency: String,
    /// NIK gender vs printed field (`pass` | `fail` | `inconclusive`).
    pub nik_gender_consistency: String,
    /// NIK region vs printed address (`pass` | `fail` | `inconclusive`).
    pub nik_address_consistency: String,
    /// Always `false` in v1 (no external Dukcapil registry lookup).
    pub registry_verified: bool,
}

/// Document forgery summary inside [`DocumentResultDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DocumentForgeryDto {
    /// Aggregate forgery score in `[0.0, 1.0]`.
    pub score: f32,
    /// Recapture classification (`genuine` | `screen` | `print` | `inconclusive`).
    pub recapture: String,
    /// Emitted forgery signal names.
    pub signals: Vec<String>,
}

/// Document verification sub-object inside [`SessionResultResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DocumentResultDto {
    /// Document type (`ktp_el`, `passport`).
    #[serde(rename = "type")]
    pub doc_type: String,
    /// Extracted fields (`{ "value": ..., "confidence": ... }`) with NIK masked by default.
    pub fields: serde_json::Value,
    /// NIK structural & cross-check validation summary.
    pub validation: DocumentValidationDto,
    /// Document forgery & recapture summary.
    pub forgery: DocumentForgeryDto,
}

/// Face quality scores inside [`FaceResultDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FaceQualityDto {
    /// Aligned selfie quality score.
    pub selfie: Option<f32>,
    /// Aligned document portrait quality score.
    pub document: Option<f32>,
}

/// Liveness summary inside [`FaceResultDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FaceLivenessDto {
    /// Whether liveness passed.
    pub passed: bool,
    /// Passive liveness median `P(real)` score.
    pub passive_score: Option<f32>,
    /// Active liveness result (`pass` | `fail` | `not_run`).
    pub active: String,
}

/// Injection detection summary inside [`FaceResultDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FaceInjectionDto {
    /// Whether injection or virtual camera was detected.
    pub detected: bool,
    /// SDK-reported capture channel.
    pub capture_channel: Option<String>,
    /// Whether hardware/platform attestation verified.
    pub attested: bool,
}

/// 1:1 face comparison summary inside [`FaceResultDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FaceMatchDto {
    /// Cosine similarity between document and selfie embeddings.
    pub similarity: f32,
    /// Policy similarity band (`match` | `borderline` | `mismatch`).
    pub band: String,
}

/// Face verification sub-object inside [`SessionResultResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FaceResultDto {
    /// Quality scores.
    pub quality: FaceQualityDto,
    /// Passive and active liveness outcomes.
    pub liveness: FaceLivenessDto,
    /// Injection and channel attestation signals.
    pub injection: FaceInjectionDto,
    /// 1:1 face match outcome.
    pub match_result: Option<FaceMatchDto>,
}

/// 1:N deduplication summary inside [`SessionResultResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DuplicatesResultDto {
    /// Matching face embedding hits under other identities.
    pub face_hits: u32,
    /// Matching document fingerprint hits in other sessions.
    pub document_hits: u32,
}

/// Full session verification result returned by `GET /v1/sessions/{id}/result`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionResultResponse {
    /// Session identifier (`ses_...`).
    pub id: String,
    /// Current lifecycle status.
    pub status: String,
    /// Final decision (`null` while session is not yet finished).
    pub decision: Option<DecisionDto>,
    /// Document OCR, validation, and forgery details.
    pub document: Option<DocumentResultDto>,
    /// Face quality, liveness, injection, and 1:1 match details.
    pub face: Option<FaceResultDto>,
    /// 1:N deduplication counts.
    pub duplicates: Option<DuplicatesResultDto>,
    /// Model versions executed for this session.
    pub models: BTreeMap<String, String>,
    /// Completion timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

impl FaceResultDto {
    // Serde rename handled cleanly via dedicated helper struct? No, rename field below!
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
struct FaceResultWire {
    pub quality: FaceQualityDto,
    pub liveness: FaceLivenessDto,
    pub injection: FaceInjectionDto,
    #[serde(rename = "match")]
    pub match_result: Option<FaceMatchDto>,
}

fn parse_session_id(raw: &str) -> Result<SessionId, ApiError> {
    SessionId::from_str(raw).map_err(|_| ApiError::BadRequest("invalid session id".to_owned()))
}

fn map_storage_err(trace_id: &str, err: StorageError) -> ApiError {
    match err {
        StorageError::NotFound => ApiError::NotFound("session not found".to_owned()),
        StorageError::Transition(_) => ApiError::Conflict {
            slug: "invalid-state",
            detail: err.to_string(),
        },
        other => {
            tracing::error!(error = %other, trace_id = %trace_id, "storage operation failed");
            ApiError::Internal
        }
    }
}

fn session_to_response(rec: &SessionRecord) -> SessionResponse {
    SessionResponse {
        id: rec.id.to_string(),
        status: rec.status.as_str().to_owned(),
        reference_id: rec.reference_id.clone(),
        workflow: rec.workflow.as_str().to_owned(),
        created_at: rec.created_at,
        expires_at: rec.expires_at,
        completed_at: rec.completed_at,
    }
}

fn check_capturable_and_not_expired(rec: &SessionRecord) -> Result<(), ApiError> {
    if rec.status == SessionStatus::Expired {
        return Err(ApiError::SessionExpired);
    }
    if !matches!(
        rec.status,
        SessionStatus::Created | SessionStatus::Capturing
    ) {
        return Err(ApiError::Conflict {
            slug: "invalid-state",
            detail: format!("action not allowed in status '{}'", rec.status),
        });
    }
    if rec.expires_at <= OffsetDateTime::now_utc() {
        return Err(ApiError::SessionExpired);
    }
    Ok(())
}

fn parse_json_body<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|err| {
        if err.is_syntax() || err.is_eof() {
            ApiError::BadRequest(format!("malformed JSON payload: {err}"))
        } else {
            ApiError::Validation(vec![FieldError {
                field: "body".to_owned(),
                code: "invalid".to_owned(),
            }])
        }
    })
}

fn validate_url_field(url: &str, env: &str) -> bool {
    if url.is_empty() || url.len() > 2048 {
        return false;
    }
    if url.starts_with("https://") {
        return true;
    }
    env != "prod" && (url.starts_with("http://localhost") || url.starts_with("http://127.0.0.1"))
}

fn validate_frame_meta(meta: &[FrameMetaItem], frame_count: usize) -> Result<(), Vec<FieldError>> {
    if meta.len() != frame_count {
        return Err(vec![FieldError {
            field: "frame_meta".to_owned(),
            code: "length".to_owned(),
        }]);
    }

    let mut ordered_ts: Vec<Option<u64>> = vec![None; frame_count];
    for item in meta {
        if item.step != "neutral" && !CHALLENGE_STEPS_POOL.contains(&item.step.as_str()) {
            return Err(vec![FieldError {
                field: "frame_meta".to_owned(),
                code: "enum".to_owned(),
            }]);
        }
        if item.index >= frame_count || ordered_ts[item.index].is_some() {
            return Err(vec![FieldError {
                field: "frame_meta".to_owned(),
                code: "range".to_owned(),
            }]);
        }
        ordered_ts[item.index] = Some(item.ts_ms);
    }

    let mut prev_ts = 0_u64;
    for (idx, ts_opt) in ordered_ts.into_iter().enumerate() {
        let ts = ts_opt.ok_or_else(|| {
            vec![FieldError {
                field: "frame_meta".to_owned(),
                code: "range".to_owned(),
            }]
        })?;
        if idx > 0 && ts < prev_ts {
            return Err(vec![FieldError {
                field: "frame_meta".to_owned(),
                code: "order".to_owned(),
            }]);
        }
        prev_ts = ts;
    }

    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn extract_timestamp(headers: &HeaderMap) -> Result<i64, ApiError> {
    let raw = headers
        .get(HEADER_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("missing X-Timestamp header".to_owned()))?;
    raw.trim()
        .parse::<i64>()
        .map_err(|_| ApiError::Unauthorized("invalid X-Timestamp header".to_owned()))
}

fn extract_capture_macs(headers: &HeaderMap) -> Result<Vec<String>, ApiError> {
    let mut macs = Vec::new();
    for val in headers.get_all(HEADER_CAPTURE_MAC) {
        let s = val
            .to_str()
            .map_err(|_| ApiError::Unauthorized("invalid X-Capture-Mac header".to_owned()))?;
        for part in s.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                macs.push(trimmed.to_owned());
            }
        }
    }
    if macs.is_empty() {
        return Err(ApiError::Unauthorized(
            "missing X-Capture-Mac header".to_owned(),
        ));
    }
    Ok(macs)
}

async fn unwrap_session_capture_key(
    state: &AppState,
    rec: &SessionRecord,
    kek_ref: &str,
    trace_id: &str,
) -> Result<(Vec<u8>, [u8; 32]), ApiError> {
    let (Some(nonce), Some(wrapped), Some(challenge_exp)) = (
        rec.challenge_nonce.as_ref(),
        rec.capture_key_wrapped.as_ref(),
        rec.challenge_expires_at,
    ) else {
        return Err(ApiError::Unauthorized(
            "no active capture challenge for session".to_owned(),
        ));
    };

    if challenge_exp <= OffsetDateTime::now_utc() {
        return Err(ApiError::Unauthorized(
            "capture challenge has expired".to_owned(),
        ));
    }

    let unwrapped = state.kms.unwrap(wrapped, kek_ref).await.map_err(|e| {
        tracing::error!(error = %e, trace_id = %trace_id, "failed to unwrap capture_key");
        ApiError::Internal
    })?;

    Ok((nonce.clone(), *unwrapped))
}

async fn read_bounded_field(
    mut field: axum::extract::multipart::Field<'_>,
    max_bytes: usize,
) -> Result<Vec<u8>, ApiError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| ApiError::BadRequest(format!("malformed multipart field: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::PayloadTooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn validate_capture_signals(signals: &CaptureSignals) -> Result<(), ApiError> {
    if let Some(channel) = &signals.channel
        && !matches!(
            channel.as_str(),
            "web" | "android_native" | "ios_native" | "api"
        )
    {
        return Err(ApiError::Validation(vec![FieldError {
            field: "capture_signals.channel".to_owned(),
            code: "enum".to_owned(),
        }]));
    }
    Ok(())
}

/// Mask an Indonesian NIK preserving the first 4 and last 4 characters (e.g. `3171********0001`).
#[must_use]
pub fn mask_nik(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() < 8 {
        return "****".to_owned();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    let stars = "*".repeat(chars.len() - 8);
    format!("{prefix}{stars}{suffix}")
}

fn sha256_bytes_vec(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// Create a new verification session (`POST /v1/sessions`).
#[utoipa::path(
    post,
    path = "/v1/sessions",
    request_body = CreateSessionRequest,
    responses(
        (status = 201, description = "Session created", body = CreateSessionResponse),
        (status = 400, description = "Malformed JSON", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 409, description = "Idempotency mismatch", body = crate::error::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::error::ProblemDetails),
        (status = 429, description = "Rate limited", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn create_session(
    State(state): State<AppState>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    extensions: axum::http::Extensions,
    body: Bytes,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let req: CreateSessionRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    let mut field_errors = Vec::new();

    if req.reference_id.trim().is_empty() || req.reference_id.len() > 128 {
        field_errors.push(FieldError {
            field: "reference_id".to_owned(),
            code: if req.reference_id.trim().is_empty() {
                "required".to_owned()
            } else {
                "length".to_owned()
            },
        });
    }

    let parsed_workflow = match Workflow::from_str(&req.workflow) {
        Ok(w) => Some(w),
        Err(_) => {
            field_errors.push(FieldError {
                field: "workflow".to_owned(),
                code: "enum".to_owned(),
            });
            None
        }
    };

    let ttl_seconds = req.ttl_seconds.unwrap_or(900);
    if !(300..=3600).contains(&ttl_seconds) {
        field_errors.push(FieldError {
            field: "ttl_seconds".to_owned(),
            code: "range".to_owned(),
        });
    }

    let locale = req.locale.as_deref().unwrap_or("id-ID");
    if !matches!(locale, "id-ID" | "en-US") {
        field_errors.push(FieldError {
            field: "locale".to_owned(),
            code: "enum".to_owned(),
        });
    }

    if let Some(ref meta) = req.metadata {
        if !meta.is_object() {
            field_errors.push(FieldError {
                field: "metadata".to_owned(),
                code: "type".to_owned(),
            });
        } else if serde_json::to_vec(meta).map_or(true, |b| b.len() > MAX_METADATA_BYTES) {
            field_errors.push(FieldError {
                field: "metadata".to_owned(),
                code: "size".to_owned(),
            });
        }
    }

    if let Some(Workflow::SelfieOnly) = parsed_workflow {
        match req.subject_ref.as_deref() {
            Some(s) if !s.trim().is_empty() && s.len() <= 128 => {}
            Some(s) if s.len() > 128 => field_errors.push(FieldError {
                field: "subject_ref".to_owned(),
                code: "length".to_owned(),
            }),
            _ => field_errors.push(FieldError {
                field: "subject_ref".to_owned(),
                code: "required".to_owned(),
            }),
        }
    } else if let Some(ref s) = req.subject_ref
        && s.len() > 128
    {
        field_errors.push(FieldError {
            field: "subject_ref".to_owned(),
            code: "length".to_owned(),
        });
    }

    let document_types = req
        .document_types
        .clone()
        .unwrap_or_else(|| vec!["ktp_el".to_owned()]);
    if document_types.is_empty()
        || document_types
            .iter()
            .any(|d| d.trim().is_empty() || d.len() > 64)
    {
        field_errors.push(FieldError {
            field: "document_types".to_owned(),
            code: "invalid".to_owned(),
        });
    }

    if let Some(ref url) = req.redirect_url
        && !validate_url_field(url, &state.settings.env)
    {
        field_errors.push(FieldError {
            field: "redirect_url".to_owned(),
            code: "url".to_owned(),
        });
    }
    if let Some(ref url) = req.webhook_url
        && !validate_url_field(url, &state.settings.env)
    {
        field_errors.push(FieldError {
            field: "webhook_url".to_owned(),
            code: "url".to_owned(),
        });
    }

    if !field_errors.is_empty() {
        return ApiError::Validation(field_errors).into_problem_response(&trace_id);
    }

    let Some(workflow) = parsed_workflow else {
        return ApiError::Internal.into_problem_response(&trace_id);
    };

    let tenant_rec = match state.session_store.get_tenant(&tenant.tenant_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::Unauthorized("unknown tenant".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let session_id = SessionId::new();
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(ttl_seconds);
    let policy_version = req
        .policy
        .as_deref()
        .unwrap_or(tenant_rec.default_policy.as_str());
    let webhook_url = req
        .webhook_url
        .as_deref()
        .or(tenant_rec.webhook_url.as_deref());

    let new_session = NewSession {
        id: &session_id,
        reference_id: Some(req.reference_id.as_str()),
        workflow,
        document_types: &document_types,
        policy_version: Some(policy_version),
        redirect_url: req.redirect_url.as_deref(),
        webhook_url,
        locale,
        subject_ref: req.subject_ref.as_deref(),
        metadata: req.metadata.as_ref(),
        expires_at,
    };

    let created = match state
        .session_store
        .create_session(&tenant.tenant_id, &new_session)
        .await
    {
        Ok(rec) => rec,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let token_ttl =
        std::time::Duration::from_secs(u64::try_from(ttl_seconds.min(900)).unwrap_or(900));
    let session_token =
        match state
            .token_issuer
            .issue(&created.id, &tenant.tenant_id, &["capture"], token_ttl)
        {
            Ok(tok) => tok,
            Err(e) => {
                tracing::error!(error = %e, trace_id = %trace_id, "failed to issue session token");
                return ApiError::Internal.into_problem_response(&trace_id);
            }
        };

    let audit_hash = sha256_bytes_vec(
        format!("{}:{}:{}", created.id, created.workflow, req.reference_id).as_bytes(),
    );
    if let Err(e) = state
        .session_store
        .append_audit(
            Some(&tenant.tenant_id),
            &tenant.credential_id.to_string(),
            "session.created",
            &created.id.to_string(),
            &audit_hash,
        )
        .await
    {
        tracing::error!(error = %e, trace_id = %trace_id, "failed to append audit log");
        return ApiError::Internal.into_problem_response(&trace_id);
    }

    let base = state.settings.hosted_base_url.trim_end_matches('/');
    let hosted_url = format!("{base}/s/{}", created.id);

    (
        StatusCode::CREATED,
        Json(CreateSessionResponse {
            id: created.id.to_string(),
            status: created.status.as_str().to_owned(),
            session_token,
            hosted_url,
            expires_at: created.expires_at,
        }),
    )
        .into_response()
}

/// Fetch session status (`GET /v1/sessions/{id}`).
#[utoipa::path(
    get,
    path = "/v1/sessions/{id}",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    responses(
        (status = 200, description = "Session object", body = SessionResponse),
        (status = 400, description = "Invalid session ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Not found", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn get_session(
    State(state): State<AppState>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let session_id = match parse_session_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    match state
        .session_store
        .get_session(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(Some(rec)) => (StatusCode::OK, Json(session_to_response(&rec))).into_response(),
        Ok(None) => {
            ApiError::NotFound("session not found".to_owned()).into_problem_response(&trace_id)
        }
        Err(e) => map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    }
}

/// Fetch session verification result (`GET /v1/sessions/{id}/result`).
#[utoipa::path(
    get,
    path = "/v1/sessions/{id}/result",
    params(
        ("id" = String, Path, description = "Session ID (ses_...)"),
        ResultQuery
    ),
    responses(
        (status = 200, description = "Session result", body = SessionResultResponse),
        (status = 400, description = "Invalid session ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Not found", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn get_session_result(
    State(state): State<AppState>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
    Query(query): Query<ResultQuery>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let session_id = match parse_session_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    let session = match state
        .session_store
        .get_session(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let tenant_rec = match state.session_store.get_tenant(&tenant.tenant_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::Unauthorized("unknown tenant".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let decision_rec = match state
        .session_store
        .get_decision(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(d) => d,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let checks = match state
        .session_store
        .list_check_results(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(c) => c,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let unmask_nik = query.unmask.as_deref() == Some("nik")
        && tenant_rec.allow_unmask_nik
        && tenant.scopes.iter().any(|s| s == "pii:read");

    let payload = build_result_json(&session, decision_rec.as_ref(), &checks, unmask_nik);
    (StatusCode::OK, Json(payload)).into_response()
}

pub(crate) fn build_result_json(
    session: &SessionRecord,
    decision: Option<&DecisionRecord>,
    checks: &[CheckResultRecord],
    unmask_nik: bool,
) -> serde_json::Value {
    let decision_json = decision.map(|d| {
        serde_json::to_value(DecisionDto {
            outcome: d.outcome.clone(),
            risk_score: d.risk_score,
            reason_codes: d.reason_codes.clone(),
            policy: d.policy.clone(),
            decided_by: d.decided_by.clone(),
            decided_at: d.decided_at,
        })
        .unwrap_or(serde_json::Value::Null)
    });

    let find_check = |module: &str| checks.iter().find(|c| c.module == module);

    let ocr_check = find_check("ocr_extract");
    let nik_check = find_check("nik_validate");
    let forgery_check = find_check("doc_forgery");

    let document_json = if ocr_check.is_some() || nik_check.is_some() || forgery_check.is_some() {
        let mut fields = ocr_check
            .and_then(|c| c.details.get("fields"))
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        if !unmask_nik
            && let Some(nik_obj) = fields.get_mut("nik").and_then(|v| v.as_object_mut())
            && let Some(raw_nik) = nik_obj.get("value").and_then(|v| v.as_str())
        {
            let masked = mask_nik(raw_nik);
            nik_obj.insert("value".to_owned(), serde_json::Value::String(masked));
        }

        let validation = build_document_validation(nik_check);
        let forgery = build_document_forgery(forgery_check);
        let doc_type = session
            .document_types
            .first()
            .cloned()
            .unwrap_or_else(|| "ktp_el".to_owned());

        Some(serde_json::json!({
            "type": doc_type,
            "fields": fields,
            "validation": validation,
            "forgery": forgery,
        }))
    } else {
        None
    };

    let selfie_q = find_check("selfie_quality");
    let doc_face_q = find_check("doc_face_quality");
    let passive_liveness = find_check("passive_liveness");
    let active_liveness = find_check("active_liveness");
    let injection = find_check("injection");
    let face_match = find_check("face_match");

    let face_json = if selfie_q.is_some()
        || doc_face_q.is_some()
        || passive_liveness.is_some()
        || face_match.is_some()
    {
        let passive_score = passive_liveness.and_then(|c| c.score);
        let liveness_passed = passive_liveness.and_then(|c| c.passed).unwrap_or(false)
            && active_liveness.and_then(|c| c.passed) != Some(false);
        let active_status = active_liveness
            .map(|c| match c.status.as_str() {
                "pass" => "pass",
                "fail" => "fail",
                _ => "not_run",
            })
            .unwrap_or("not_run");

        let injection_detected = injection
            .and_then(|c| c.details.get("detected").and_then(|v| v.as_bool()))
            .unwrap_or(false);
        let attested = injection
            .and_then(|c| c.details.get("attested").and_then(|v| v.as_bool()))
            .unwrap_or(false);

        let match_dto = face_match.and_then(|c| {
            let similarity = c.score?;
            let band = c
                .details
                .get("band")
                .and_then(|v| v.as_str())
                .unwrap_or("mismatch")
                .to_owned();
            Some(FaceMatchDto { similarity, band })
        });

        Some(
            serde_json::to_value(FaceResultWire {
                quality: FaceQualityDto {
                    selfie: selfie_q.and_then(|c| c.score),
                    document: doc_face_q.and_then(|c| c.score),
                },
                liveness: FaceLivenessDto {
                    passed: liveness_passed,
                    passive_score,
                    active: active_status.to_owned(),
                },
                injection: FaceInjectionDto {
                    detected: injection_detected,
                    capture_channel: session.capture_channel.clone(),
                    attested,
                },
                match_result: match_dto,
            })
            .unwrap_or(serde_json::Value::Null),
        )
    } else {
        None
    };

    let dedup = find_check("dedup");
    let integrity = find_check("integrity");
    let dedup_doc_hits = dedup
        .and_then(|c| c.details.get("document_hits"))
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok());
    let integrity_dup_hits = integrity
        .and_then(|c| c.details.get("duplicate_hits"))
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok());

    let duplicates_json = if dedup.is_some() || integrity_dup_hits.is_some() {
        let face_hits = dedup
            .and_then(|c| c.details.get("face_hits"))
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let document_hits = match dedup_doc_hits {
            Some(n) if n > 0 => n,
            _ => integrity_dup_hits.or(dedup_doc_hits).unwrap_or(0),
        };
        Some(serde_json::json!({
            "face_hits": face_hits,
            "document_hits": document_hits,
        }))
    } else {
        None
    };

    let mut models = BTreeMap::new();
    for check in checks {
        if check.model_name != "none" && !check.model_name.is_empty() {
            models.insert(
                check.module.clone(),
                format!("{}@{}", check.model_name, check.model_version),
            );
        }
    }

    let completed_at = session
        .completed_at
        .map(|dt| serde_json::to_value(TimeRfc3339(dt)).unwrap_or(serde_json::Value::Null));

    serde_json::json!({
        "id": session.id.to_string(),
        "status": session.status.as_str(),
        "decision": decision_json,
        "document": document_json,
        "face": face_json,
        "duplicates": duplicates_json,
        "models": models,
        "completed_at": completed_at,
    })
}

#[derive(Serialize)]
struct TimeRfc3339(#[serde(with = "time::serde::rfc3339")] OffsetDateTime);

fn flag_state(val: Option<bool>) -> String {
    match val {
        Some(true) => "pass".to_owned(),
        Some(false) => "fail".to_owned(),
        None => "inconclusive".to_owned(),
    }
}

fn build_document_validation(nik_check: Option<&CheckResultRecord>) -> DocumentValidationDto {
    let Some(c) = nik_check else {
        return DocumentValidationDto {
            nik_structure: "inconclusive".to_owned(),
            nik_region: "inconclusive".to_owned(),
            nik_dob_consistency: "inconclusive".to_owned(),
            nik_gender_consistency: "inconclusive".to_owned(),
            nik_address_consistency: "inconclusive".to_owned(),
            registry_verified: false,
        };
    };

    let valid = c.details.get("valid").and_then(|v| v.as_bool());
    let err_kind = c.details.get("error").and_then(|v| v.as_str());
    let nik_structure = if valid == Some(true) || err_kind == Some("region") {
        "pass".to_owned()
    } else {
        flag_state(valid)
    };
    let nik_region = if valid == Some(true) {
        "pass".to_owned()
    } else if err_kind == Some("region") {
        "fail".to_owned()
    } else {
        flag_state(valid)
    };

    DocumentValidationDto {
        nik_structure,
        nik_region,
        nik_dob_consistency: flag_state(c.details.get("dob_match").and_then(|v| v.as_bool())),
        nik_gender_consistency: flag_state(c.details.get("gender_match").and_then(|v| v.as_bool())),
        nik_address_consistency: flag_state(
            c.details.get("address_match").and_then(|v| v.as_bool()),
        ),
        registry_verified: false,
    }
}

fn build_document_forgery(forgery_check: Option<&CheckResultRecord>) -> DocumentForgeryDto {
    let Some(c) = forgery_check else {
        return DocumentForgeryDto {
            score: 0.0,
            recapture: "inconclusive".to_owned(),
            signals: Vec::new(),
        };
    };

    let recapture = c
        .details
        .get("recapture")
        .and_then(|v| v.as_str())
        .unwrap_or("inconclusive")
        .to_owned();
    let signals = c
        .details
        .get("signals")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    DocumentForgeryDto {
        score: c.score.unwrap_or(0.0),
        recapture,
        signals,
    }
}

/// Cancel a session before submission (`POST /v1/sessions/{id}/cancel`).
#[utoipa::path(
    post,
    path = "/v1/sessions/{id}/cancel",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    responses(
        (status = 200, description = "Session cancelled", body = SessionResponse),
        (status = 400, description = "Invalid session ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Invalid state or idempotency mismatch", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn cancel_session(
    State(state): State<AppState>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let session_id = match parse_session_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    let current = match state
        .session_store
        .get_session(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    if !matches!(
        current.status,
        SessionStatus::Created | SessionStatus::Capturing
    ) {
        return ApiError::Conflict {
            slug: "invalid-state",
            detail: format!("cannot cancel session in status '{}'", current.status),
        }
        .into_problem_response(&trace_id);
    }

    let updated = match state
        .session_store
        .update_session_status(
            &tenant.tenant_id,
            &session_id,
            current.status,
            SessionStatus::Cancelled,
        )
        .await
    {
        Ok(rec) => rec,
        Err(StorageError::NotFound) => {
            return ApiError::Conflict {
                slug: "invalid-state",
                detail: "session state changed concurrently".to_owned(),
            }
            .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let audit_hash = sha256_bytes_vec(session_id.to_string().as_bytes());
    if let Err(e) = state
        .session_store
        .append_audit(
            Some(&tenant.tenant_id),
            &tenant.credential_id.to_string(),
            "session.cancelled",
            &session_id.to_string(),
            &audit_hash,
        )
        .await
    {
        tracing::error!(error = %e, trace_id = %trace_id, "failed to append cancel audit log");
        return ApiError::Internal.into_problem_response(&trace_id);
    }

    (StatusCode::OK, Json(session_to_response(&updated))).into_response()
}

/// Erase raw uploaded artifacts and biometric embeddings for a session (`DELETE /v1/sessions/{id}/data`).
#[utoipa::path(
    delete,
    path = "/v1/sessions/{id}/data",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    responses(
        (status = 204, description = "Session media and biometrics erased"),
        (status = 400, description = "Invalid session ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Not found", body = crate::error::ProblemDetails)
    ),
    security(("api_key" = []))
)]
pub async fn delete_session_data(
    State(state): State<AppState>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let session_id = match parse_session_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    match state
        .session_store
        .get_session(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    }

    let keys = match state
        .session_store
        .soft_delete_artifacts_for_session(&tenant.tenant_id, &session_id)
        .await
    {
        Ok(k) => k,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    for key in &keys {
        if let Err(e) = state.blob_store.delete(key).await {
            tracing::error!(error = %e, key = %key, trace_id = %trace_id, "failed to delete blob");
            return ApiError::Unavailable("blob store unavailable".to_owned())
                .into_problem_response(&trace_id);
        }
    }

    if let Err(e) = state
        .session_store
        .delete_biometrics_for_session(&tenant.tenant_id, &session_id)
        .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    let audit_hash = sha256_bytes_vec(format!("{session_id}:{}", keys.len()).as_bytes());
    if let Err(e) = state
        .session_store
        .append_audit(
            Some(&tenant.tenant_id),
            &tenant.credential_id.to_string(),
            "session.data_deleted",
            &session_id.to_string(),
            &audit_hash,
        )
        .await
    {
        tracing::error!(error = %e, trace_id = %trace_id, "failed to append data deletion audit log");
        return ApiError::Internal.into_problem_response(&trace_id);
    }

    StatusCode::NO_CONTENT.into_response()
}

/// Issue an active liveness challenge and per-challenge MAC key (`GET /v1/sessions/{id}/challenge`).
#[utoipa::path(
    get,
    path = "/v1/sessions/{id}/challenge",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    responses(
        (status = 200, description = "Liveness challenge", body = ChallengeResponse),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Invalid session state", body = crate::error::ProblemDetails),
        (status = 410, description = "Session expired", body = crate::error::ProblemDetails)
    ),
    security(("session_token" = []))
)]
pub async fn get_challenge(
    State(state): State<AppState>,
    Path(_raw_id): Path<String>,
    session: AuthenticatedSession,
    extensions: axum::http::Extensions,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);

    let rec = match state
        .session_store
        .get_session(&session.tid, &session.sid)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    if let Err(e) = check_capturable_and_not_expired(&rec) {
        return e.into_problem_response(&trace_id);
    }

    let tenant_rec = match state.session_store.get_tenant(&session.tid).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::Unauthorized("unknown tenant".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let mut nonce = [0u8; 16];
    let mut capture_key = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    OsRng.fill_bytes(&mut capture_key);

    let wrapped_key = match state.kms.wrap(&capture_key, &tenant_rec.kek_ref).await {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(error = %e, trace_id = %trace_id, "failed to wrap capture_key");
            return ApiError::Internal.into_problem_response(&trace_id);
        }
    };

    let mut pool = CHALLENGE_STEPS_POOL;
    pool.shuffle(&mut OsRng);
    let steps: Vec<String> = pool.into_iter().take(3).map(str::to_owned).collect();

    let challenge_expires_at =
        (OffsetDateTime::now_utc() + Duration::minutes(5)).min(rec.expires_at);

    if let Err(e) = state
        .session_store
        .set_challenge(
            &session.tid,
            &session.sid,
            &nonce,
            &wrapped_key,
            &steps,
            challenge_expires_at,
        )
        .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    (
        StatusCode::OK,
        Json(ChallengeResponse {
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            capture_key: URL_SAFE_NO_PAD.encode(capture_key),
            steps,
            flash_sequence: None,
            expires_at: challenge_expires_at,
        }),
    )
        .into_response()
}

/// Upload front KTP-el document image (`POST /v1/sessions/{id}/document`).
#[utoipa::path(
    post,
    path = "/v1/sessions/{id}/document",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    request_body(content = UploadDocumentMultipart, content_type = "multipart/form-data"),
    responses(
        (status = 201, description = "Document uploaded and quality checked", body = UploadDocumentResponse),
        (status = 400, description = "Malformed multipart request", body = crate::error::ProblemDetails),
        (status = 401, description = "Invalid token, timestamp, or X-Capture-Mac", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Session not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Invalid session state", body = crate::error::ProblemDetails),
        (status = 410, description = "Session expired", body = crate::error::ProblemDetails),
        (status = 413, description = "Payload too large", body = crate::error::ProblemDetails),
        (status = 415, description = "Unsupported media type", body = crate::error::ProblemDetails),
        (status = 422, description = "Validation or decode error", body = crate::error::ProblemDetails)
    ),
    security(("session_token" = []))
)]
pub async fn upload_document(
    State(state): State<AppState>,
    Path(_raw_id): Path<String>,
    session: AuthenticatedSession,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    mut multipart: Multipart,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);

    let ts = match extract_timestamp(&headers) {
        Ok(v) => v,
        Err(e) => return e.into_problem_response(&trace_id),
    };
    let macs = match extract_capture_macs(&headers) {
        Ok(v) => v,
        Err(e) => return e.into_problem_response(&trace_id),
    };
    if macs.len() != 1 {
        return ApiError::Unauthorized("expected single X-Capture-Mac header".to_owned())
            .into_problem_response(&trace_id);
    }

    let rec = match state
        .session_store
        .get_session(&session.tid, &session.sid)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    if let Err(e) = check_capturable_and_not_expired(&rec) {
        return e.into_problem_response(&trace_id);
    }

    let tenant_rec = match state.session_store.get_tenant(&session.tid).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::Unauthorized("unknown tenant".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let (nonce, capture_key) =
        match unwrap_session_capture_key(&state, &rec, &tenant_rec.kek_ref, &trace_id).await {
            Ok(pair) => pair,
            Err(e) => return e.into_problem_response(&trace_id),
        };

    let mut side: Option<String> = None;
    let mut image_bytes: Option<Vec<u8>> = None;
    let mut signals: Option<CaptureSignals> = None;

    loop {
        let next = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                let status = e.status();
                if status == StatusCode::PAYLOAD_TOO_LARGE {
                    return ApiError::PayloadTooLarge.into_problem_response(&trace_id);
                }
                return ApiError::BadRequest(format!("malformed multipart body: {e}"))
                    .into_problem_response(&trace_id);
            }
        };

        let name = next.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "side" => {
                let bytes = match read_bounded_field(next, MAX_JSON_PART_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return e.into_problem_response(&trace_id),
                };
                side = Some(String::from_utf8_lossy(&bytes).trim().to_owned());
            }
            "image" => {
                let bytes = match read_bounded_field(next, MAX_DOCUMENT_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return e.into_problem_response(&trace_id),
                };
                image_bytes = Some(bytes);
            }
            "capture_signals" => {
                let bytes = match read_bounded_field(next, MAX_JSON_PART_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return e.into_problem_response(&trace_id),
                };
                if !bytes.is_empty() {
                    let parsed: CaptureSignals = match parse_json_body(&bytes) {
                        Ok(s) => s,
                        Err(e) => return e.into_problem_response(&trace_id),
                    };
                    if let Err(e) = validate_capture_signals(&parsed) {
                        return e.into_problem_response(&trace_id);
                    }
                    signals = Some(parsed);
                }
            }
            _ => {}
        }
    }

    if side.as_deref() != Some("front") {
        return ApiError::Validation(vec![FieldError {
            field: "side".to_owned(),
            code: if side.is_none() {
                "required".to_owned()
            } else {
                "enum".to_owned()
            },
        }])
        .into_problem_response(&trace_id);
    }

    let Some(image_bytes) = image_bytes else {
        return ApiError::Validation(vec![FieldError {
            field: "image".to_owned(),
            code: "required".to_owned(),
        }])
        .into_problem_response(&trace_id);
    };
    if image_bytes.is_empty() {
        return ApiError::Validation(vec![FieldError {
            field: "image".to_owned(),
            code: "empty".to_owned(),
        }])
        .into_problem_response(&trace_id);
    }

    if verify_capture_mac(&capture_key, &nonce, &image_bytes, ts, now_unix(), &macs[0]).is_err() {
        return ApiError::Unauthorized("invalid X-Capture-Mac or timestamp".to_owned())
            .into_problem_response(&trace_id);
    }

    if sniff_magic(&image_bytes).is_err() {
        return ApiError::UnsupportedMedia.into_problem_response(&trace_id);
    }

    let image_for_decode = image_bytes.clone();
    let decoded_res = tokio::task::spawn_blocking(move || {
        let decoded = decode_safe(&image_for_decode, &DecodeLimits::default())?;
        let phash = phash_64(&decoded.image).ok();
        let quality = check_quality(&decoded.image, &DocQualityConfig::default())
            .map_err(|e| ImagingError::Decode(e.to_string()))?;
        Ok::<_, ImagingError>((phash, quality))
    })
    .await;

    let (phash, quality_report) = match decoded_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(ImagingError::PayloadTooLarge { .. })) => {
            return ApiError::PayloadTooLarge.into_problem_response(&trace_id);
        }
        Ok(Err(ImagingError::UnsupportedFormat)) => {
            return ApiError::UnsupportedMedia.into_problem_response(&trace_id);
        }
        Ok(Err(_)) => {
            return ApiError::Validation(vec![FieldError {
                field: "image".to_owned(),
                code: "invalid_image".to_owned(),
            }])
            .into_problem_response(&trace_id);
        }
        Err(_) => return ApiError::Internal.into_problem_response(&trace_id),
    };

    let mut issues = Vec::new();
    for reason in &quality_report.reasons {
        if reason.contains("resolution") {
            issues.push("too_small".to_owned());
        } else if reason.contains("blur") {
            issues.push("blur".to_owned());
        } else if reason.contains("glare") {
            issues.push("glare".to_owned());
        }
    }

    let old_keys = match state
        .session_store
        .soft_delete_artifacts_for_session_kind(&session.tid, &session.sid, "doc_front")
        .await
    {
        Ok(k) => k,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };
    for old_key in &old_keys {
        let _ = state.blob_store.delete(old_key).await;
    }

    let artifact_id = ArtifactId::new();
    let stored = match state
        .blob_store
        .put_encrypted(
            BlobContext {
                tenant_id: &session.tid,
                session_id: &session.sid,
                artifact_id: &artifact_id,
                kind: "doc_front",
                kek_ref: &tenant_rec.kek_ref,
            },
            &image_bytes,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, trace_id = %trace_id, "failed to store encrypted document blob");
            return ApiError::Unavailable("blob store unavailable".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let meta_json = signals
        .as_ref()
        .and_then(|s| serde_json::to_value(s).ok())
        .map(|s| serde_json::json!({ "capture_signals": s }));
    let delete_after =
        OffsetDateTime::now_utc() + Duration::days(i64::from(tenant_rec.retention_days.max(1)));
    let phash_i64 = phash.map(|h| i64::from_ne_bytes(h.to_ne_bytes()));

    if let Err(e) = state
        .session_store
        .create_artifact(
            &session.tid,
            &NewArtifact {
                id: &artifact_id,
                session_id: &session.sid,
                kind: "doc_front",
                object_key: &stored.object_key,
                sha256: &stored.sha256,
                phash: phash_i64,
                wrapped_dek: &stored.wrapped_dek,
                meta: meta_json.as_ref(),
                delete_after,
            },
        )
        .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    if let Some(ref sig) = signals
        && let Some(ref ch) = sig.channel
        && let Err(e) = state
            .session_store
            .update_capture_channel(&session.tid, &session.sid, ch)
            .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    if rec.status == SessionStatus::Created
        && let Err(e) = state
            .session_store
            .update_session_status(
                &session.tid,
                &session.sid,
                SessionStatus::Created,
                SessionStatus::Capturing,
            )
            .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    (
        StatusCode::CREATED,
        Json(UploadDocumentResponse {
            artifact_id: artifact_id.to_string(),
            quality: DocumentQualityDto {
                ok: issues.is_empty(),
                issues,
            },
        }),
    )
        .into_response()
}

/// Upload selfie liveness frames (`POST /v1/sessions/{id}/selfie`).
#[utoipa::path(
    post,
    path = "/v1/sessions/{id}/selfie",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    request_body(content = UploadSelfieMultipart, content_type = "multipart/form-data"),
    responses(
        (status = 201, description = "Selfie frames uploaded", body = UploadSelfieResponse),
        (status = 400, description = "Malformed multipart request", body = crate::error::ProblemDetails),
        (status = 401, description = "Invalid token, timestamp, or X-Capture-Mac", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Session not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Invalid session state", body = crate::error::ProblemDetails),
        (status = 410, description = "Session expired", body = crate::error::ProblemDetails),
        (status = 413, description = "Frame payload too large", body = crate::error::ProblemDetails),
        (status = 415, description = "Unsupported media type (JPEG required)", body = crate::error::ProblemDetails),
        (status = 422, description = "Validation or decode error", body = crate::error::ProblemDetails)
    ),
    security(("session_token" = []))
)]
pub async fn upload_selfie(
    State(state): State<AppState>,
    Path(_raw_id): Path<String>,
    session: AuthenticatedSession,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    mut multipart: Multipart,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);

    let ts = match extract_timestamp(&headers) {
        Ok(v) => v,
        Err(e) => return e.into_problem_response(&trace_id),
    };
    let macs = match extract_capture_macs(&headers) {
        Ok(v) => v,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    let rec = match state
        .session_store
        .get_session(&session.tid, &session.sid)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    if let Err(e) = check_capturable_and_not_expired(&rec) {
        return e.into_problem_response(&trace_id);
    }

    let tenant_rec = match state.session_store.get_tenant(&session.tid).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::Unauthorized("unknown tenant".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let (nonce, capture_key) =
        match unwrap_session_capture_key(&state, &rec, &tenant_rec.kek_ref, &trace_id).await {
            Ok(pair) => pair,
            Err(e) => return e.into_problem_response(&trace_id),
        };

    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut frame_meta_bytes: Option<Vec<u8>> = None;
    let mut signals: Option<CaptureSignals> = None;

    loop {
        let next = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    return ApiError::PayloadTooLarge.into_problem_response(&trace_id);
                }
                return ApiError::BadRequest(format!("malformed multipart body: {e}"))
                    .into_problem_response(&trace_id);
            }
        };

        let name = next.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "frames[]" | "frames" => {
                if frames.len() >= MAX_SELFIE_FRAMES {
                    return ApiError::Validation(vec![FieldError {
                        field: "frames".to_owned(),
                        code: "range".to_owned(),
                    }])
                    .into_problem_response(&trace_id);
                }
                let bytes = match read_bounded_field(next, MAX_SELFIE_FRAME_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return e.into_problem_response(&trace_id),
                };
                frames.push(bytes);
            }
            "frame_meta" => {
                let bytes = match read_bounded_field(next, MAX_JSON_PART_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return e.into_problem_response(&trace_id),
                };
                frame_meta_bytes = Some(bytes);
            }
            "capture_signals" => {
                let bytes = match read_bounded_field(next, MAX_JSON_PART_BYTES).await {
                    Ok(b) => b,
                    Err(e) => return e.into_problem_response(&trace_id),
                };
                if !bytes.is_empty() {
                    let parsed: CaptureSignals = match parse_json_body(&bytes) {
                        Ok(s) => s,
                        Err(e) => return e.into_problem_response(&trace_id),
                    };
                    if let Err(e) = validate_capture_signals(&parsed) {
                        return e.into_problem_response(&trace_id);
                    }
                    signals = Some(parsed);
                }
            }
            _ => {}
        }
    }

    if !(MIN_SELFIE_FRAMES..=MAX_SELFIE_FRAMES).contains(&frames.len()) {
        return ApiError::Validation(vec![FieldError {
            field: "frames".to_owned(),
            code: "range".to_owned(),
        }])
        .into_problem_response(&trace_id);
    }

    let Some(meta_bytes) = frame_meta_bytes else {
        return ApiError::Validation(vec![FieldError {
            field: "frame_meta".to_owned(),
            code: "required".to_owned(),
        }])
        .into_problem_response(&trace_id);
    };

    let frame_meta: Vec<FrameMetaItem> = match parse_json_body(&meta_bytes) {
        Ok(m) => m,
        Err(e) => return e.into_problem_response(&trace_id),
    };
    if let Err(errors) = validate_frame_meta(&frame_meta, frames.len()) {
        return ApiError::Validation(errors).into_problem_response(&trace_id);
    }

    let now = now_unix();
    if macs.len() == frames.len() {
        for (frame, mac) in frames.iter().zip(macs.iter()) {
            if verify_capture_mac(&capture_key, &nonce, frame, ts, now, mac).is_err() {
                return ApiError::Unauthorized("invalid X-Capture-Mac or timestamp".to_owned())
                    .into_problem_response(&trace_id);
            }
        }
    } else if macs.len() == 1 {
        let total_len: usize = frames.iter().map(Vec::len).sum();
        let mut concat = Vec::with_capacity(total_len);
        for frame in &frames {
            concat.extend_from_slice(frame);
        }
        if verify_capture_mac(&capture_key, &nonce, &concat, ts, now, &macs[0]).is_err() {
            return ApiError::Unauthorized("invalid X-Capture-Mac or timestamp".to_owned())
                .into_problem_response(&trace_id);
        }
    } else {
        return ApiError::Unauthorized("X-Capture-Mac count does not match frames".to_owned())
            .into_problem_response(&trace_id);
    }

    for frame in &frames {
        match sniff_magic(frame) {
            Ok(ImageFormat::Jpeg) => {}
            Ok(_) | Err(_) => {
                return ApiError::UnsupportedMedia.into_problem_response(&trace_id);
            }
        }
    }

    let frames_for_decode = frames.clone();
    let phashes_res = tokio::task::spawn_blocking(move || {
        let limits = DecodeLimits {
            max_bytes: MAX_SELFIE_FRAME_BYTES,
            ..Default::default()
        };
        let mut phashes = Vec::with_capacity(frames_for_decode.len());
        for frame in &frames_for_decode {
            let decoded = decode_safe(frame, &limits)?;
            phashes.push(phash_64(&decoded.image).ok());
        }
        Ok::<_, ImagingError>(phashes)
    })
    .await;

    let phashes = match phashes_res {
        Ok(Ok(p)) => p,
        Ok(Err(ImagingError::PayloadTooLarge { .. })) => {
            return ApiError::PayloadTooLarge.into_problem_response(&trace_id);
        }
        Ok(Err(ImagingError::UnsupportedFormat)) => {
            return ApiError::UnsupportedMedia.into_problem_response(&trace_id);
        }
        Ok(Err(_)) => {
            return ApiError::Validation(vec![FieldError {
                field: "frames".to_owned(),
                code: "invalid_image".to_owned(),
            }])
            .into_problem_response(&trace_id);
        }
        Err(_) => return ApiError::Internal.into_problem_response(&trace_id),
    };

    let delete_after =
        OffsetDateTime::now_utc() + Duration::days(i64::from(tenant_rec.retention_days.max(1)));
    let mut artifact_ids = Vec::with_capacity(frames.len());

    for ((frame_bytes, meta_item), phash) in frames.iter().zip(frame_meta.iter()).zip(phashes) {
        let artifact_id = ArtifactId::new();
        let stored = match state
            .blob_store
            .put_encrypted(
                BlobContext {
                    tenant_id: &session.tid,
                    session_id: &session.sid,
                    artifact_id: &artifact_id,
                    kind: "selfie_frame",
                    kek_ref: &tenant_rec.kek_ref,
                },
                frame_bytes,
            )
            .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, trace_id = %trace_id, "failed to store encrypted selfie frame");
                return ApiError::Unavailable("blob store unavailable".to_owned())
                    .into_problem_response(&trace_id);
            }
        };

        let meta_json = serde_json::json!({
            "frame_meta": meta_item,
            "capture_signals": signals,
        });
        let phash_i64 = phash.map(|h| i64::from_ne_bytes(h.to_ne_bytes()));

        if let Err(e) = state
            .session_store
            .create_artifact(
                &session.tid,
                &NewArtifact {
                    id: &artifact_id,
                    session_id: &session.sid,
                    kind: "selfie_frame",
                    object_key: &stored.object_key,
                    sha256: &stored.sha256,
                    phash: phash_i64,
                    wrapped_dek: &stored.wrapped_dek,
                    meta: Some(&meta_json),
                    delete_after,
                },
            )
            .await
        {
            return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
        }

        artifact_ids.push(artifact_id.to_string());
    }

    if let Some(ref sig) = signals
        && let Some(ref ch) = sig.channel
        && let Err(e) = state
            .session_store
            .update_capture_channel(&session.tid, &session.sid, ch)
            .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    if rec.status == SessionStatus::Created
        && let Err(e) = state
            .session_store
            .update_session_status(
                &session.tid,
                &session.sid,
                SessionStatus::Created,
                SessionStatus::Capturing,
            )
            .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    (
        StatusCode::CREATED,
        Json(UploadSelfieResponse {
            artifact_ids,
            face_found: true,
        }),
    )
        .into_response()
}

/// Submit captured artifacts for asynchronous verification (`POST /v1/sessions/{id}/submit`).
#[utoipa::path(
    post,
    path = "/v1/sessions/{id}/submit",
    params(("id" = String, Path, description = "Session ID (ses_...)")),
    responses(
        (status = 202, description = "Session submitted for processing", body = SubmitSessionResponse),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 403, description = "Forbidden", body = crate::error::ProblemDetails),
        (status = 404, description = "Session not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Invalid state or incomplete capture", body = crate::error::ProblemDetails),
        (status = 410, description = "Session expired", body = crate::error::ProblemDetails)
    ),
    security(("session_token" = []))
)]
pub async fn submit_session(
    State(state): State<AppState>,
    Path(_raw_id): Path<String>,
    session: AuthenticatedSession,
    extensions: axum::http::Extensions,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);

    let rec = match state
        .session_store
        .get_session(&session.tid, &session.sid)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    if let Err(e) = check_capturable_and_not_expired(&rec) {
        return e.into_problem_response(&trace_id);
    }

    let artifacts = match state
        .session_store
        .list_artifacts(&session.tid, &session.sid)
        .await
    {
        Ok(list) => list,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let doc_front_count = artifacts.iter().filter(|a| a.kind == "doc_front").count();
    let selfie_count = artifacts
        .iter()
        .filter(|a| a.kind == "selfie_frame")
        .count();

    let complete = match rec.workflow {
        Workflow::KtpSelfie | Workflow::PassportSelfie => {
            doc_front_count >= 1 && selfie_count >= MIN_SELFIE_FRAMES
        }
        Workflow::KtpOnly => doc_front_count >= 1,
        Workflow::SelfieOnly => selfie_count >= MIN_SELFIE_FRAMES,
    };

    if !complete {
        return ApiError::Conflict {
            slug: "incomplete-capture",
            detail: format!(
                "workflow '{}' prerequisites not met (doc_front={}, selfie_frame={})",
                rec.workflow, doc_front_count, selfie_count
            ),
        }
        .into_problem_response(&trace_id);
    }

    if rec.status == SessionStatus::Created
        && let Err(e) = state
            .session_store
            .update_session_status(
                &session.tid,
                &session.sid,
                SessionStatus::Created,
                SessionStatus::Capturing,
            )
            .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    if let Err(e) = state
        .session_store
        .update_session_status(
            &session.tid,
            &session.sid,
            SessionStatus::Capturing,
            SessionStatus::Submitted,
        )
        .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    if let Err(e) = state
        .job_queue
        .enqueue_pipeline(&session.tid, &session.sid)
        .await
    {
        return e.into_problem_response(&trace_id);
    }

    let audit_hash = sha256_bytes_vec(session.sid.to_string().as_bytes());
    if let Err(e) = state
        .session_store
        .append_audit(
            Some(&session.tid),
            &session.sid.to_string(),
            "session.submitted",
            &session.sid.to_string(),
            &audit_hash,
        )
        .await
    {
        tracing::error!(error = %e, trace_id = %trace_id, "failed to append submit audit log");
        return ApiError::Internal.into_problem_response(&trace_id);
    }

    (
        StatusCode::ACCEPTED,
        Json(SubmitSessionResponse {
            status: SessionStatus::Submitted.as_str().to_owned(),
        }),
    )
        .into_response()
}
