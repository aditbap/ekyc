//! Internal manual review queue, signed artifact viewer, decisioning, and blocklist endpoints (`API_SPEC.md §6`).

use crate::error::{ApiError, FieldError};
use crate::middleware::request_id::trace_id_from_extensions;
use crate::routes::sessions::build_result_json;
use crate::state::AppState;
use axum::Json;
use axum::body::Body;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use ekyc_core::{ArtifactId, DeliveryId, ReviewId, SessionId, TenantId};
use ekyc_imaging::{ImageFormat, sniff_magic};
use ekyc_storage::reviews::{ReviewRecord, ReviewStatus};
use ekyc_storage::{BlobContext, StorageError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};

/// HTTP header carrying the 6-digit RFC 6238 TOTP code for reviewer authentication.
pub const HEADER_REVIEWER_TOTP: &str = "x-reviewer-totp";

const DEFAULT_REVIEW_LIST_LIMIT: i64 = 100;
const MAX_REVIEW_LIST_LIMIT: i64 = 500;
const MAX_NOTE_LEN: usize = 4096;
const MAX_REASON_LEN: usize = 2048;
const TOTP_STEP_SECS: u64 = 30;

/// Authenticated internal reviewer identity extracted from `Authorization: Bearer <token>`
/// (and optional `X-Reviewer-Totp`).
#[derive(Debug, Clone)]
pub struct AuthenticatedReviewer {
    /// Deterministic non-secret reviewer identifier (`rev_<hex12>`).
    pub reviewer_id: String,
}

impl FromRequestParts<AppState> for AuthenticatedReviewer {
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
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                ApiError::Unauthorized("Authorization must use non-empty Bearer token".to_owned())
                    .into_problem_response(&trace_id)
            })?;

        if state.settings.reviewer_tokens.is_empty() {
            return Err(ApiError::Unauthorized(
                "reviewer authentication not configured".to_owned(),
            )
            .into_problem_response(&trace_id));
        }

        let provided_digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut matched = false;
        for expected in &state.settings.reviewer_tokens {
            if expected.is_empty() {
                continue;
            }
            let expected_digest: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
            if ct_eq_32(&provided_digest, &expected_digest) {
                matched = true;
            }
        }

        if !matched {
            return Err(ApiError::Unauthorized("invalid reviewer token".to_owned())
                .into_problem_response(&trace_id));
        }

        if let Some(ref totp_secret) = state.settings.reviewer_totp_secret {
            let totp_header = parts
                .headers
                .get(HEADER_REVIEWER_TOTP)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .ok_or_else(|| {
                    ApiError::Unauthorized("missing X-Reviewer-Totp header".to_owned())
                        .into_problem_response(&trace_id)
                })?;

            if !verify_totp(totp_secret, totp_header, now_unix_u64()) {
                return Err(ApiError::Unauthorized("invalid X-Reviewer-Totp".to_owned())
                    .into_problem_response(&trace_id));
            }
        }

        let reviewer_id = derive_reviewer_id(&provided_digest);
        Ok(Self { reviewer_id })
    }
}

/// Derive a stable, non-secret reviewer identifier from the SHA-256 digest of a reviewer token.
fn derive_reviewer_id(token_sha256: &[u8; 32]) -> String {
    let encoded = hex::encode(token_sha256);
    format!("rev_{}", &encoded[..12])
}

/// Constant-time equality over fixed 32-byte arrays.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Constant-time equality over fixed 6-byte ASCII TOTP codes.
fn ct_eq_6(a: &[u8; 6], b: &[u8; 6]) -> bool {
    let mut diff = 0_u8;
    for i in 0..6 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn now_unix_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_unix_i64() -> i64 {
    i64::try_from(now_unix_u64()).unwrap_or(i64::MAX)
}

/// Compute RFC 2104 HMAC-SHA256 over `msg` with `key`.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut block_key = [0_u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; BLOCK_SIZE];
    let mut opad = [0x5c_u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Pure-Rust RFC 3174 SHA-1 implementation for RFC 6238 TOTP verification.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0_u32; 80];
        let (words, _) = chunk.as_chunks::<4>();
        for (slot, bytes) in w.iter_mut().zip(words.iter()) {
            *slot = u32::from_be_bytes(*bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute RFC 2104 HMAC-SHA1 over `msg` with `key`.
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut block_key = [0_u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha1_digest(key);
        block_key[..20].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; BLOCK_SIZE];
    let mut opad = [0x5c_u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner_buf = Vec::with_capacity(BLOCK_SIZE + msg.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(msg);
    let inner_digest = sha1_digest(&inner_buf);

    let mut outer_buf = Vec::with_capacity(BLOCK_SIZE + 20);
    outer_buf.extend_from_slice(&opad);
    outer_buf.extend_from_slice(&inner_digest);
    sha1_digest(&outer_buf)
}

/// Decode an RFC 4648 Base32 secret (case-insensitive, ignoring spaces and `=`),
/// or fall back to raw UTF-8 bytes if the secret is not Base32-encoded.
fn decode_totp_secret(secret: &str) -> Option<Vec<u8>> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return None;
    }

    let clean: Vec<u8> = trimmed
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if clean.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut valid_base32 = true;

    for byte in clean {
        let val = match byte.to_ascii_uppercase() {
            b'A'..=b'Z' => byte.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => {
                valid_base32 = false;
                break;
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    if valid_base32 && !out.is_empty() {
        Some(out)
    } else {
        Some(trimmed.as_bytes().to_vec())
    }
}

/// Compute a 6-digit RFC 6238 HMAC-SHA1 TOTP code for `counter`.
#[must_use]
pub fn compute_totp_for_counter(secret_bytes: &[u8], counter: u64) -> [u8; 6] {
    let digest = hmac_sha1(secret_bytes, &counter.to_be_bytes());
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let otp = binary % 1_000_000;
    let formatted = format!("{otp:06}");
    let bytes = formatted.as_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}

/// Verify a 6-digit RFC 6238 HMAC-SHA1 TOTP code within ±1 30-second window.
fn verify_totp(secret_str: &str, code: &str, now_unix: u64) -> bool {
    let code_bytes = code.as_bytes();
    if code_bytes.len() != 6 || !code_bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let Ok(provided) = <[u8; 6]>::try_from(code_bytes) else {
        return false;
    };
    let Some(secret_bytes) = decode_totp_secret(secret_str) else {
        return false;
    };
    let step = now_unix / TOTP_STEP_SECS;
    let mut valid = false;
    for delta in [-1_i64, 0, 1] {
        let Some(candidate_step) = step.checked_add_signed(delta) else {
            continue;
        };
        let expected = compute_totp_for_counter(&secret_bytes, candidate_step);
        if ct_eq_6(&expected, &provided) {
            valid = true;
        }
    }
    valid
}

/// Build the canonical HMAC-SHA256 input for `/internal/artifacts/{id}` signed URLs.
fn artifact_signature_payload(
    artifact_id: &str,
    tenant_id: &str,
    session_id: &str,
    exp: i64,
    reviewer_id: &str,
) -> String {
    format!("{artifact_id}\n{tenant_id}\n{session_id}\n{exp}\n{reviewer_id}")
}

/// Generate a time-limited HMAC-SHA256 signed URL for `/internal/artifacts/{artifact_id}`.
fn build_signed_artifact_url(
    secret: &str,
    artifact_id: &str,
    tenant_id: &str,
    session_id: &str,
    exp: i64,
    reviewer_id: &str,
) -> String {
    let payload = artifact_signature_payload(artifact_id, tenant_id, session_id, exp, reviewer_id);
    let sig = hex::encode(hmac_sha256(secret.as_bytes(), payload.as_bytes()));
    format!(
        "/internal/artifacts/{artifact_id}?tid={tenant_id}&sid={session_id}&exp={exp}&rev={reviewer_id}&sig={sig}"
    )
}

/// Query parameters for `GET /internal/reviews`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct ListReviewsQuery {
    /// Optional status filter (`open`, `claimed`, `done`).
    #[serde(default)]
    pub status: Option<String>,
    /// Optional tenant ID filter (`ten_...`).
    #[serde(default)]
    pub tenant: Option<String>,
    /// Maximum number of queue items to return (1..=500, default 100).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Manual review item representation returned by `/internal/reviews*`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReviewItemDto {
    /// Review ID (`rev_...`).
    pub id: String,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: String,
    /// Associated session ID (`ses_...`).
    pub session_id: String,
    /// Review status (`open`, `claimed`, `done`).
    pub status: String,
    /// Non-secret reviewer identifier currently or previously holding the lock.
    pub claimed_by: Option<String>,
    /// Lock acquisition timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339::option")]
    pub claimed_at: Option<OffsetDateTime>,
    /// Reviewer decision note when completed.
    pub note: Option<String>,
    /// Review creation timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Review last update timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// Current decision outcome on the session (`approved`, `rejected`, `manual_review`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_outcome: Option<String>,
    /// Aggregate risk score on the session (`0..=100`), if decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<i32>,
    /// Reason codes attached to the session decision.
    #[serde(default)]
    pub reason_codes: Vec<String>,
}

/// Response body for `GET /internal/reviews`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListReviewsResponse {
    /// Queue items ordered oldest-first.
    pub items: Vec<ReviewItemDto>,
}

/// Response wrapper for claim, release, and decision mutations.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReviewActionResponse {
    /// Updated review record.
    pub review: ReviewItemDto,
}

/// Signed artifact metadata entry returned in `GET /internal/reviews/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SignedArtifactDto {
    /// Artifact ID (`art_...`).
    pub id: String,
    /// Artifact kind (`doc_front`, `selfie_frame`, etc.).
    pub kind: String,
    /// Time-limited HMAC-SHA256 signed URL (`/internal/artifacts/...`).
    pub signed_url: String,
    /// Expiration timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Non-PII check summary row returned in `GET /internal/reviews/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReviewCheckDto {
    /// Check module name.
    pub name: String,
    /// Check status (`pass`, `fail`, `inconclusive`, `error`).
    pub status: String,
    /// Optional numeric score.
    pub score: Option<f32>,
    /// Reason codes emitted by this module.
    pub reason_codes: Vec<String>,
    /// Non-PII diagnostic detail summary.
    pub detail: String,
}

/// Session summary inside `GET /internal/reviews/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReviewSessionDto {
    /// Session ID (`ses_...`).
    pub id: String,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: String,
    /// Current session lifecycle status.
    pub status: String,
    /// Client-supplied reference ID.
    pub reference_id: Option<String>,
    /// Verification workflow name.
    pub workflow: String,
    /// Creation timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Session expiration timestamp (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Completion timestamp once terminal (RFC 3339 UTC).
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

/// Full manual review case detail returned by `GET /internal/reviews/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReviewDetailResponse {
    /// Manual review record.
    pub review: ReviewItemDto,
    /// Associated session metadata.
    pub session: Option<ReviewSessionDto>,
    /// Session decision summary, if present.
    pub decision: Option<serde_json::Value>,
    /// Non-PII module check results.
    pub checks: Vec<ReviewCheckDto>,
    /// PII-redacted document summary (confidence scores, validation, and forgery only).
    pub document: Option<serde_json::Value>,
    /// Face quality, liveness, injection, and 1:1 match summary.
    pub face: Option<serde_json::Value>,
    /// 1:N duplicate hit counters.
    pub duplicates: Option<serde_json::Value>,
    /// Time-limited signed URLs for encrypted image artifacts.
    pub artifacts: Vec<SignedArtifactDto>,
}

/// Request body for `POST /internal/reviews/{id}/decision`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReviewerDecisionRequest {
    /// Final manual decision (`"approved"` or `"rejected"`).
    pub outcome: String,
    /// Standardized reason codes explaining the decision.
    #[serde(default)]
    pub reason_codes: Vec<String>,
    /// Mandatory non-empty audit note from the reviewer.
    pub note: String,
}

/// Request body for `POST /internal/blocklist`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BlocklistRequest {
    /// Target session ID (`ses_...`).
    pub session_id: String,
    /// Biometric target to block (`"face"`, `"document"`, or `"both"`).
    pub target: String,
    /// Non-empty fraud reason recorded in the audit log.
    pub reason: String,
}

/// Response body for `POST /internal/blocklist`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BlocklistResponse {
    /// Target session ID (`ses_...`).
    pub session_id: String,
    /// Blocklisted biometric target (`"face"`, `"document"`, or `"both"`).
    pub target: String,
    /// Resulting status (`"blocked"`).
    pub status: String,
}

/// Query parameters on signed URL `GET /internal/artifacts/{id}`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct SignedArtifactQuery {
    /// Owning tenant ID (`ten_...`).
    pub tid: String,
    /// Owning session ID (`ses_...`).
    pub sid: String,
    /// Unix timestamp expiration.
    pub exp: i64,
    /// Reviewer identifier who requested the signed URL.
    pub rev: String,
    /// Hex-encoded HMAC-SHA256 signature.
    pub sig: String,
}

fn parse_review_id(raw: &str) -> Result<ReviewId, ApiError> {
    ReviewId::from_str(raw).map_err(|_| ApiError::BadRequest("invalid review id".to_owned()))
}

fn map_storage_err(trace_id: &str, err: StorageError) -> ApiError {
    match err {
        StorageError::NotFound => ApiError::NotFound("review or session not found".to_owned()),
        StorageError::Transition(_) => ApiError::Conflict {
            slug: "invalid-state",
            detail: err.to_string(),
        },
        StorageError::InvalidEnum(msg) => ApiError::Validation(vec![FieldError {
            field: "body".to_owned(),
            code: msg,
        }]),
        other => {
            tracing::error!(error = %other, trace_id = %trace_id, "internal review storage error");
            ApiError::Internal
        }
    }
}

fn review_to_dto(
    rec: &ReviewRecord,
    decision: Option<&ekyc_storage::results::DecisionRecord>,
) -> ReviewItemDto {
    ReviewItemDto {
        id: rec.id.to_string(),
        tenant_id: rec.tenant_id.to_string(),
        session_id: rec.session_id.to_string(),
        status: rec.status.as_str().to_owned(),
        claimed_by: rec.claimed_by.clone(),
        claimed_at: rec.claimed_at,
        note: rec.note.clone(),
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        decision_outcome: decision.map(|d| d.outcome.clone()),
        risk_score: decision.map(|d| d.risk_score),
        reason_codes: decision.map(|d| d.reason_codes.clone()).unwrap_or_default(),
    }
}

/// Strip raw OCR field `value` strings so the internal review API never exposes raw PII text.
fn redact_document_pii(doc: serde_json::Value) -> serde_json::Value {
    let mut obj = match doc {
        serde_json::Value::Object(map) => map,
        other => return other,
    };

    if let Some(serde_json::Value::Object(fields_map)) = obj.get("fields").cloned() {
        let mut safe_fields = serde_json::Map::new();
        for (field_name, entry) in fields_map {
            let confidence = match entry {
                serde_json::Value::Number(n) => serde_json::Value::Number(n),
                serde_json::Value::Object(map) => map
                    .get("confidence")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                _ => serde_json::Value::Null,
            };
            safe_fields.insert(field_name, serde_json::json!({ "confidence": confidence }));
        }
        obj.insert("fields".to_owned(), serde_json::Value::Object(safe_fields));
    }

    serde_json::Value::Object(obj)
}

/// List manual review queue items (`GET /internal/reviews`).
#[utoipa::path(
    get,
    path = "/internal/reviews",
    params(ListReviewsQuery),
    responses(
        (status = 200, description = "Manual review queue", body = ListReviewsResponse),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = crate::error::ProblemDetails)
    ),
    security(("reviewer_bearer" = []))
)]
pub async fn list_reviews(
    State(state): State<AppState>,
    _reviewer: AuthenticatedReviewer,
    extensions: axum::http::Extensions,
    Query(query): Query<ListReviewsQuery>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);

    let status = match query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match ReviewStatus::from_str(raw) {
            Ok(s) => Some(s),
            Err(_) => {
                return ApiError::Validation(vec![FieldError {
                    field: "status".to_owned(),
                    code: "enum".to_owned(),
                }])
                .into_problem_response(&trace_id);
            }
        },
        None => None,
    };

    let tenant_id = match query
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match TenantId::from_str(raw) {
            Ok(t) => Some(t),
            Err(_) => {
                return ApiError::Validation(vec![FieldError {
                    field: "tenant".to_owned(),
                    code: "invalid".to_owned(),
                }])
                .into_problem_response(&trace_id);
            }
        },
        None => None,
    };

    let limit = query
        .limit
        .unwrap_or(DEFAULT_REVIEW_LIST_LIMIT)
        .clamp(1, MAX_REVIEW_LIST_LIMIT);

    let reviews = match state
        .session_store
        .list_reviews(tenant_id.as_ref(), status, limit)
        .await
    {
        Ok(list) => list,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let mut items = Vec::with_capacity(reviews.len());
    for rev in &reviews {
        let decision = match state
            .session_store
            .get_decision(&rev.tenant_id, &rev.session_id)
            .await
        {
            Ok(d) => d,
            Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
        };
        items.push(review_to_dto(rev, decision.as_ref()));
    }

    (StatusCode::OK, Json(ListReviewsResponse { items })).into_response()
}

/// Atomically acquire a 15-minute claim lock on a manual review case (`POST /internal/reviews/{id}/claim`).
#[utoipa::path(
    post,
    path = "/internal/reviews/{id}/claim",
    params(("id" = String, Path, description = "Review ID (rev_...)")),
    responses(
        (status = 200, description = "Review claimed", body = ReviewActionResponse),
        (status = 400, description = "Invalid review ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 404, description = "Review not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Review already claimed or completed", body = crate::error::ProblemDetails)
    ),
    security(("reviewer_bearer" = []))
)]
pub async fn claim_review(
    State(state): State<AppState>,
    reviewer: AuthenticatedReviewer,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let review_id = match parse_review_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    match state.session_store.get_review_by_id(&review_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return ApiError::NotFound("review not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    }

    let ttl_secs = i64::try_from(state.settings.review_lock_ttl_seconds).unwrap_or(900);
    let claimed = match state
        .session_store
        .claim_review(&review_id, &reviewer.reviewer_id, ttl_secs)
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return ApiError::Conflict {
                slug: "invalid-state",
                detail: "review is already claimed by another reviewer or completed".to_owned(),
            }
            .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let decision = state
        .session_store
        .get_decision(&claimed.tenant_id, &claimed.session_id)
        .await
        .ok()
        .flatten();

    (
        StatusCode::OK,
        Json(ReviewActionResponse {
            review: review_to_dto(&claimed, decision.as_ref()),
        }),
    )
        .into_response()
}

/// Release an active manual review lock held by the caller (`POST /internal/reviews/{id}/release`).
#[utoipa::path(
    post,
    path = "/internal/reviews/{id}/release",
    params(("id" = String, Path, description = "Review ID (rev_...)")),
    responses(
        (status = 200, description = "Review released back to open queue", body = ReviewActionResponse),
        (status = 400, description = "Invalid review ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 404, description = "Review not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Review is not actively claimed by this reviewer", body = crate::error::ProblemDetails)
    ),
    security(("reviewer_bearer" = []))
)]
pub async fn release_review(
    State(state): State<AppState>,
    reviewer: AuthenticatedReviewer,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let review_id = match parse_review_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    match state.session_store.get_review_by_id(&review_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return ApiError::NotFound("review not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    }

    let released = match state
        .session_store
        .release_review(&review_id, &reviewer.reviewer_id)
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return ApiError::Conflict {
                slug: "invalid-state",
                detail: "review is not currently claimed by this reviewer".to_owned(),
            }
            .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let decision = state
        .session_store
        .get_decision(&released.tenant_id, &released.session_id)
        .await
        .ok()
        .flatten();

    (
        StatusCode::OK,
        Json(ReviewActionResponse {
            review: review_to_dto(&released, decision.as_ref()),
        }),
    )
        .into_response()
}

/// Fetch full PII-redacted case detail and 5-minute signed artifact URLs (`GET /internal/reviews/{id}`).
#[utoipa::path(
    get,
    path = "/internal/reviews/{id}",
    params(("id" = String, Path, description = "Review ID (rev_...)")),
    responses(
        (status = 200, description = "Manual review case detail", body = ReviewDetailResponse),
        (status = 400, description = "Invalid review ID", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 404, description = "Review not found", body = crate::error::ProblemDetails)
    ),
    security(("reviewer_bearer" = []))
)]
pub async fn get_review_detail(
    State(state): State<AppState>,
    reviewer: AuthenticatedReviewer,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let review_id = match parse_review_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    let review = match state.session_store.get_review_by_id(&review_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return ApiError::NotFound("review not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let session = match state
        .session_store
        .get_session(&review.tenant_id, &review.session_id)
        .await
    {
        Ok(s) => s,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let decision = match state
        .session_store
        .get_decision(&review.tenant_id, &review.session_id)
        .await
    {
        Ok(d) => d,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let check_records = match state
        .session_store
        .list_check_results(&review.tenant_id, &review.session_id)
        .await
    {
        Ok(c) => c,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let artifacts_records = match state
        .session_store
        .list_artifacts(&review.tenant_id, &review.session_id)
        .await
    {
        Ok(a) => a,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let result_json = session
        .as_ref()
        .map(|s| build_result_json(s, decision.as_ref(), &check_records, false));

    let decision_json = result_json
        .as_ref()
        .and_then(|v| v.get("decision"))
        .filter(|v| !v.is_null())
        .cloned();
    let document_json = result_json
        .as_ref()
        .and_then(|v| v.get("document"))
        .filter(|v| !v.is_null())
        .cloned()
        .map(redact_document_pii);
    let face_json = result_json
        .as_ref()
        .and_then(|v| v.get("face"))
        .filter(|v| !v.is_null())
        .cloned();
    let duplicates_json = result_json
        .as_ref()
        .and_then(|v| v.get("duplicates"))
        .filter(|v| !v.is_null())
        .cloned();

    let checks: Vec<ReviewCheckDto> = check_records
        .iter()
        .map(|c| ReviewCheckDto {
            name: c.module.clone(),
            status: c.status.clone(),
            score: c.score,
            reason_codes: c.reason_codes.clone(),
            detail: format!(
                "model={}@{}, latency_ms={}",
                c.model_name, c.model_version, c.latency_ms
            ),
        })
        .collect();

    let ttl_secs = i64::try_from(state.settings.signed_url_ttl_seconds)
        .unwrap_or(300)
        .max(1);
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(ttl_secs);
    let exp_unix = expires_at.unix_timestamp();

    let tid_str = review.tenant_id.to_string();
    let sid_str = review.session_id.to_string();
    let artifacts = artifacts_records
        .iter()
        .map(|art| {
            let art_id = art.id.to_string();
            let signed_url = build_signed_artifact_url(
                &state.settings.signed_url_secret,
                &art_id,
                &tid_str,
                &sid_str,
                exp_unix,
                &reviewer.reviewer_id,
            );
            SignedArtifactDto {
                id: art_id,
                kind: art.kind.clone(),
                signed_url,
                expires_at,
            }
        })
        .collect();

    let session_dto = session.as_ref().map(|s| ReviewSessionDto {
        id: s.id.to_string(),
        tenant_id: s.tenant_id.to_string(),
        status: s.status.as_str().to_owned(),
        reference_id: s.reference_id.clone(),
        workflow: s.workflow.as_str().to_owned(),
        created_at: s.created_at,
        expires_at: s.expires_at,
        completed_at: s.completed_at,
    });

    (
        StatusCode::OK,
        Json(ReviewDetailResponse {
            review: review_to_dto(&review, decision.as_ref()),
            session: session_dto,
            decision: decision_json,
            checks,
            document: document_json,
            face: face_json,
            duplicates: duplicates_json,
            artifacts,
        }),
    )
        .into_response()
}

/// Serve a decrypted artifact image via a 5-minute HMAC-SHA256 signed URL (`GET /internal/artifacts/{id}`).
///
/// Every access is verified against HMAC signature & expiration and recorded in `audit_log`
/// with `action = "review.artifact_viewed"`.
#[utoipa::path(
    get,
    path = "/internal/artifacts/{id}",
    params(
        ("id" = String, Path, description = "Artifact ID (art_...)"),
        SignedArtifactQuery
    ),
    responses(
        (status = 200, description = "Decrypted artifact bytes", content_type = "application/octet-stream"),
        (status = 400, description = "Invalid identifier", body = crate::error::ProblemDetails),
        (status = 401, description = "Invalid or expired signed URL", body = crate::error::ProblemDetails),
        (status = 404, description = "Artifact not found", body = crate::error::ProblemDetails)
    )
)]
pub async fn get_signed_artifact(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Path(raw_artifact_id): Path<String>,
    Query(query): Query<SignedArtifactQuery>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);

    let provided_sig_bytes = match hex::decode(query.sig.trim()) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return ApiError::Unauthorized("invalid artifact signature".to_owned())
                .into_problem_response(&trace_id);
        }
    };
    let Ok(provided_sig) = <[u8; 32]>::try_from(provided_sig_bytes.as_slice()) else {
        return ApiError::Unauthorized("invalid artifact signature".to_owned())
            .into_problem_response(&trace_id);
    };

    let payload = artifact_signature_payload(
        &raw_artifact_id,
        &query.tid,
        &query.sid,
        query.exp,
        &query.rev,
    );
    let expected_sig = hmac_sha256(
        state.settings.signed_url_secret.as_bytes(),
        payload.as_bytes(),
    );
    if !ct_eq_32(&expected_sig, &provided_sig) {
        return ApiError::Unauthorized("invalid artifact signature".to_owned())
            .into_problem_response(&trace_id);
    }

    if query.exp <= now_unix_i64() {
        return ApiError::Unauthorized("signed artifact URL has expired".to_owned())
            .into_problem_response(&trace_id);
    }

    let artifact_id = match ArtifactId::from_str(&raw_artifact_id) {
        Ok(id) => id,
        Err(_) => {
            return ApiError::BadRequest("invalid artifact id".to_owned())
                .into_problem_response(&trace_id);
        }
    };
    let tenant_id = match TenantId::from_str(&query.tid) {
        Ok(id) => id,
        Err(_) => {
            return ApiError::BadRequest("invalid tenant id".to_owned())
                .into_problem_response(&trace_id);
        }
    };
    let session_id = match SessionId::from_str(&query.sid) {
        Ok(id) => id,
        Err(_) => {
            return ApiError::BadRequest("invalid session id".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let artifact = match state
        .session_store
        .get_artifact_by_id(&tenant_id, &artifact_id)
        .await
    {
        Ok(Some(art)) if art.session_id == session_id => art,
        Ok(_) => {
            return ApiError::NotFound("artifact not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let tenant = match state.session_store.get_tenant(&tenant_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::NotFound("tenant not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let plaintext = match state
        .blob_store
        .get_decrypted(
            BlobContext {
                tenant_id: &tenant_id,
                session_id: &session_id,
                artifact_id: &artifact.id,
                kind: &artifact.kind,
                kek_ref: &tenant.kek_ref,
            },
            &artifact.wrapped_dek,
            &artifact.object_key,
        )
        .await
    {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!(error = %e, trace_id = %trace_id, "failed to decrypt artifact for reviewer");
            return ApiError::Unavailable("artifact storage unavailable".to_owned())
                .into_problem_response(&trace_id);
        }
    };

    let audit_hash =
        Sha256::digest(format!("{}:{}:{}", query.rev, artifact.id, session_id).as_bytes()).to_vec();
    if let Err(e) = state
        .session_store
        .append_audit(
            Some(&tenant_id),
            &query.rev,
            "review.artifact_viewed",
            &artifact.id.to_string(),
            &audit_hash,
        )
        .await
    {
        tracing::error!(error = %e, trace_id = %trace_id, "failed to record artifact view audit log");
        return ApiError::Internal.into_problem_response(&trace_id);
    }

    let content_type = match sniff_magic(&plaintext) {
        Ok(ImageFormat::Jpeg) => "image/jpeg",
        Ok(ImageFormat::Png) => "image/png",
        Ok(ImageFormat::Webp) => "image/webp",
        Err(_) => "application/octet-stream",
    };

    let mut resp = Response::new(Body::from(plaintext));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Submit a manual review decision (`POST /internal/reviews/{id}/decision`).
#[utoipa::path(
    post,
    path = "/internal/reviews/{id}/decision",
    params(("id" = String, Path, description = "Review ID (rev_...)")),
    request_body = ReviewerDecisionRequest,
    responses(
        (status = 200, description = "Review decision recorded", body = ReviewActionResponse),
        (status = 400, description = "Invalid review ID or JSON", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 404, description = "Review not found", body = crate::error::ProblemDetails),
        (status = 409, description = "Review not claimed by caller or already completed", body = crate::error::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::error::ProblemDetails)
    ),
    security(("reviewer_bearer" = []))
)]
pub async fn submit_review_decision(
    State(state): State<AppState>,
    reviewer: AuthenticatedReviewer,
    extensions: axum::http::Extensions,
    Path(raw_id): Path<String>,
    Json(req): Json<ReviewerDecisionRequest>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let review_id = match parse_review_id(&raw_id) {
        Ok(id) => id,
        Err(e) => return e.into_problem_response(&trace_id),
    };

    let mut field_errors = Vec::new();
    let outcome = req.outcome.trim();
    if !matches!(outcome, "approved" | "rejected") {
        field_errors.push(FieldError {
            field: "outcome".to_owned(),
            code: "enum".to_owned(),
        });
    }

    let note = req.note.trim();
    if note.is_empty() {
        field_errors.push(FieldError {
            field: "note".to_owned(),
            code: "required".to_owned(),
        });
    } else if note.len() > MAX_NOTE_LEN {
        field_errors.push(FieldError {
            field: "note".to_owned(),
            code: "length".to_owned(),
        });
    }

    let mut clean_reasons = Vec::with_capacity(req.reason_codes.len());
    for code in &req.reason_codes {
        let trimmed = code.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            field_errors.push(FieldError {
                field: "reason_codes".to_owned(),
                code: "invalid".to_owned(),
            });
            break;
        }
        if !clean_reasons.iter().any(|c| c == trimmed) {
            clean_reasons.push(trimmed.to_owned());
        }
    }

    if !field_errors.is_empty() {
        return ApiError::Validation(field_errors).into_problem_response(&trace_id);
    }

    let existing = match state.session_store.get_review_by_id(&review_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return ApiError::NotFound("review not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    if existing.status != ReviewStatus::Claimed
        || existing.claimed_by.as_deref() != Some(reviewer.reviewer_id.as_str())
    {
        return ApiError::Conflict {
            slug: "invalid-state",
            detail: "review must be actively claimed by the submitting reviewer".to_owned(),
        }
        .into_problem_response(&trace_id);
    }

    let session = match state
        .session_store
        .get_session(&existing.tenant_id, &existing.session_id)
        .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let tenant = match state.session_store.get_tenant(&existing.tenant_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return ApiError::NotFound("tenant not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let webhook_target = session
        .webhook_url
        .as_deref()
        .or(tenant.webhook_url.as_deref())
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(ToOwned::to_owned);

    let webhook_owned = if let Some(target_url) = webhook_target {
        let delivery_id = DeliveryId::new();
        let occurred_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        let payload = serde_json::json!({
            "event": "session.reviewed",
            "delivery_id": delivery_id.to_string(),
            "session_id": session.id.to_string(),
            "reference_id": session.reference_id,
            "status": outcome,
            "occurred_at": occurred_at,
        });
        Some((
            target_url,
            "session.reviewed".to_owned(),
            payload.to_string(),
        ))
    } else {
        None
    };

    let webhook_ref = webhook_owned
        .as_ref()
        .map(|(url, ev, payload)| (url.as_str(), ev.as_str(), payload.as_str()));

    let audit_hash = Sha256::digest(
        format!(
            "{}:{}:{}:{}",
            review_id,
            outcome,
            clean_reasons.join(","),
            reviewer.reviewer_id
        )
        .as_bytes(),
    )
    .to_vec();

    let updated = match state
        .session_store
        .record_reviewer_decision(
            &review_id,
            &reviewer.reviewer_id,
            outcome,
            &clean_reasons,
            note,
            webhook_ref,
            &audit_hash,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let decision = state
        .session_store
        .get_decision(&updated.tenant_id, &updated.session_id)
        .await
        .ok()
        .flatten();

    (
        StatusCode::OK,
        Json(ReviewActionResponse {
            review: review_to_dto(&updated, decision.as_ref()),
        }),
    )
        .into_response()
}

/// Blocklist a session's face and/or document biometrics (`POST /internal/blocklist`).
#[utoipa::path(
    post,
    path = "/internal/blocklist",
    request_body = BlocklistRequest,
    responses(
        (status = 200, description = "Biometrics blocklisted", body = BlocklistResponse),
        (status = 400, description = "Malformed JSON", body = crate::error::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::error::ProblemDetails),
        (status = 404, description = "Session not found", body = crate::error::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::error::ProblemDetails)
    ),
    security(("reviewer_bearer" = []))
)]
pub async fn blocklist_session(
    State(state): State<AppState>,
    reviewer: AuthenticatedReviewer,
    extensions: axum::http::Extensions,
    Json(req): Json<BlocklistRequest>,
) -> Response {
    let trace_id = trace_id_from_extensions(&extensions);
    let mut field_errors = Vec::new();

    let session_id = match SessionId::from_str(req.session_id.trim()) {
        Ok(id) => Some(id),
        Err(_) => {
            field_errors.push(FieldError {
                field: "session_id".to_owned(),
                code: "invalid".to_owned(),
            });
            None
        }
    };

    let target = req.target.trim();
    if !matches!(target, "face" | "document" | "both") {
        field_errors.push(FieldError {
            field: "target".to_owned(),
            code: "enum".to_owned(),
        });
    }

    let reason = req.reason.trim();
    if reason.is_empty() {
        field_errors.push(FieldError {
            field: "reason".to_owned(),
            code: "required".to_owned(),
        });
    } else if reason.len() > MAX_REASON_LEN {
        field_errors.push(FieldError {
            field: "reason".to_owned(),
            code: "length".to_owned(),
        });
    }

    if !field_errors.is_empty() {
        return ApiError::Validation(field_errors).into_problem_response(&trace_id);
    }

    let Some(session_id) = session_id else {
        return ApiError::Internal.into_problem_response(&trace_id);
    };

    let session = match state.session_store.get_session_by_id(&session_id).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return ApiError::NotFound("session not found".to_owned())
                .into_problem_response(&trace_id);
        }
        Err(e) => return map_storage_err(&trace_id, e).into_problem_response(&trace_id),
    };

    let audit_hash = Sha256::digest(
        format!(
            "{}:{}:{}:{}",
            session_id, target, reason, reviewer.reviewer_id
        )
        .as_bytes(),
    )
    .to_vec();

    if let Err(e) = state
        .session_store
        .blocklist_session_biometrics(
            &session.tenant_id,
            &session_id,
            &reviewer.reviewer_id,
            target,
            &audit_hash,
        )
        .await
    {
        return map_storage_err(&trace_id, e).into_problem_response(&trace_id);
    }

    (
        StatusCode::OK,
        Json(BlocklistResponse {
            session_id: session_id.to_string(),
            target: target.to_owned(),
            status: "blocked".to_owned(),
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_totp_match_rfc6238_vector() {
        // RFC 6238 Appendix B test vector (SHA-1, secret = "12345678901234567890", T = 59s -> 94287082, 6-digit = 287082)
        let secret = b"12345678901234567890";
        let code = compute_totp_for_counter(secret, 59 / 30);
        assert_eq!(&code, b"287082");
        assert!(verify_totp("12345678901234567890", "287082", 59));
        // ±1 step tolerance
        assert!(verify_totp("12345678901234567890", "287082", 89));
        assert!(!verify_totp("12345678901234567890", "287082", 150));
    }

    #[test]
    fn base32_totp_secret_decodes() {
        // "JBSWY3DPEHPK3PXP" -> b"Hello!\xDE\xAD\xBE\xEF"
        let decoded = decode_totp_secret("JBSWY3DPEHPK3PXP").unwrap_or_default();
        assert_eq!(decoded, b"Hello!\xDE\xAD\xBE\xEF");
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector_1() {
        let key = [0x0b_u8; 20];
        let data = b"Hi There";
        let mac = hmac_sha256(&key, data);
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
