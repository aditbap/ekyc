//! Tenant-scoped verification session repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{SessionId, SessionStatus, TenantId, Workflow, transition};
use sqlx::PgConnection;
use std::str::FromStr;
use time::OffsetDateTime;

/// Persisted verification session record.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// Session ID (`ses_...`).
    pub id: SessionId,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Client-supplied user reference ID.
    pub reference_id: Option<String>,
    /// Requested verification workflow.
    pub workflow: Workflow,
    /// Current lifecycle state.
    pub status: SessionStatus,
    /// Allowed document types.
    pub document_types: Vec<String>,
    /// Policy version identifier used for decisioning.
    pub policy_version: Option<String>,
    /// Redirect URL for hosted flow.
    pub redirect_url: Option<String>,
    /// Override webhook URL for this session.
    pub webhook_url: Option<String>,
    /// UI locale (`id-ID` or `en-US`).
    pub locale: String,
    /// Previous session ID reference for `selfie_only`.
    pub subject_ref: Option<String>,
    /// Opaque non-PII client metadata.
    pub metadata: Option<serde_json::Value>,
    /// Active liveness challenge nonce.
    pub challenge_nonce: Option<Vec<u8>>,
    /// KMS-wrapped capture key for `X-Capture-Mac`.
    pub capture_key_wrapped: Option<Vec<u8>>,
    /// Active liveness challenge steps.
    pub challenge_steps: Option<Vec<String>>,
    /// Challenge expiration timestamp.
    pub challenge_expires_at: Option<OffsetDateTime>,
    /// Capture channel reported by SDK.
    pub capture_channel: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Session TTL expiration timestamp.
    pub expires_at: OffsetDateTime,
    /// Completion timestamp once terminal.
    pub completed_at: Option<OffsetDateTime>,
}

/// Parameters for creating a new session.
#[derive(Debug, Clone)]
pub struct NewSession<'a> {
    /// Session ID.
    pub id: &'a SessionId,
    /// Client reference ID.
    pub reference_id: Option<&'a str>,
    /// Workflow type.
    pub workflow: Workflow,
    /// Document types (e.g. `["ktp_el"]`).
    pub document_types: &'a [String],
    /// Policy version.
    pub policy_version: Option<&'a str>,
    /// Hosted redirect URL.
    pub redirect_url: Option<&'a str>,
    /// Session-specific webhook URL.
    pub webhook_url: Option<&'a str>,
    /// UI locale.
    pub locale: &'a str,
    /// Subject reference session ID.
    pub subject_ref: Option<&'a str>,
    /// Opaque metadata JSON.
    pub metadata: Option<&'a serde_json::Value>,
    /// Expiration timestamp.
    pub expires_at: OffsetDateTime,
}

struct SessionRow {
    id: String,
    tenant_id: String,
    reference_id: Option<String>,
    workflow: String,
    status: String,
    document_types: Vec<String>,
    policy_version: Option<String>,
    redirect_url: Option<String>,
    webhook_url: Option<String>,
    locale: String,
    subject_ref: Option<String>,
    metadata: Option<serde_json::Value>,
    challenge_nonce: Option<Vec<u8>>,
    capture_key_wrapped: Option<Vec<u8>>,
    challenge_steps: Option<Vec<String>>,
    challenge_expires_at: Option<OffsetDateTime>,
    capture_channel: Option<String>,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    completed_at: Option<OffsetDateTime>,
}

impl TryFrom<SessionRow> for SessionRecord {
    type Error = StorageError;

    fn try_from(row: SessionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: SessionId::from_str(&row.id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            reference_id: row.reference_id,
            workflow: Workflow::from_str(&row.workflow).map_err(StorageError::InvalidEnum)?,
            status: SessionStatus::from_str(&row.status).map_err(StorageError::InvalidEnum)?,
            document_types: row.document_types,
            policy_version: row.policy_version,
            redirect_url: row.redirect_url,
            webhook_url: row.webhook_url,
            locale: row.locale,
            subject_ref: row.subject_ref,
            metadata: row.metadata,
            challenge_nonce: row.challenge_nonce,
            capture_key_wrapped: row.capture_key_wrapped,
            challenge_steps: row.challenge_steps,
            challenge_expires_at: row.challenge_expires_at,
            capture_channel: row.capture_channel,
            created_at: row.created_at,
            expires_at: row.expires_at,
            completed_at: row.completed_at,
        })
    }
}

/// Insert a new session in `created` status.
pub async fn create(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewSession<'_>,
) -> Result<SessionRecord, StorageError> {
    let id_str = input.id.to_string();
    let tid_str = tenant_id.to_string();
    let workflow_str = input.workflow.as_str();
    let status_str = SessionStatus::Created.as_str();

    let row = sqlx::query_as!(
        SessionRow,
        r#"
        INSERT INTO sessions (
            id, tenant_id, reference_id, workflow, status, document_types,
            policy_version, redirect_url, webhook_url, locale, subject_ref,
            metadata, expires_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        RETURNING
            id, tenant_id, reference_id, workflow, status, document_types,
            policy_version, redirect_url, webhook_url, locale, subject_ref,
            metadata, challenge_nonce, capture_key_wrapped, challenge_steps,
            challenge_expires_at, capture_channel, created_at, expires_at, completed_at
        "#,
        id_str,
        tid_str,
        input.reference_id,
        workflow_str,
        status_str,
        input.document_types,
        input.policy_version,
        input.redirect_url,
        input.webhook_url,
        input.locale,
        input.subject_ref,
        input.metadata,
        input.expires_at,
    )
    .fetch_one(db.pool())
    .await?;

    row.try_into()
}

/// Fetch a session owned by `tenant_id`.
pub async fn get(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Option<SessionRecord>, StorageError> {
    let id_str = session_id.to_string();
    let tid_str = tenant_id.to_string();
    let row = sqlx::query_as!(
        SessionRow,
        r#"
        SELECT
            id, tenant_id, reference_id, workflow, status, document_types,
            policy_version, redirect_url, webhook_url, locale, subject_ref,
            metadata, challenge_nonce, capture_key_wrapped, challenge_steps,
            challenge_expires_at, capture_channel, created_at, expires_at, completed_at
        FROM sessions
        WHERE id = $1 AND tenant_id = $2
        "#,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Validate transition via `ekyc_core::transition` and atomically update status using an open connection/transaction.
pub async fn update_status_in_tx(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    session_id: &SessionId,
    from: SessionStatus,
    to: SessionStatus,
) -> Result<SessionRecord, StorageError> {
    let next = transition(from, to)?;
    let id_str = session_id.to_string();
    let tid_str = tenant_id.to_string();
    let from_str = from.as_str();
    let to_str = next.as_str();

    let row = sqlx::query_as!(
        SessionRow,
        r#"
        UPDATE sessions
        SET status = $1,
            completed_at = CASE WHEN $1 IN ('approved', 'rejected', 'expired', 'cancelled') THEN now() ELSE completed_at END
        WHERE id = $2 AND tenant_id = $3 AND status = $4
        RETURNING
            id, tenant_id, reference_id, workflow, status, document_types,
            policy_version, redirect_url, webhook_url, locale, subject_ref,
            metadata, challenge_nonce, capture_key_wrapped, challenge_steps,
            challenge_expires_at, capture_channel, created_at, expires_at, completed_at
        "#,
        to_str,
        id_str,
        tid_str,
        from_str,
    )
    .fetch_optional(conn)
    .await?
    .ok_or(StorageError::NotFound)?;

    row.try_into()
}

/// Validate transition via `ekyc_core::transition` and atomically update status in PostgreSQL.
pub async fn update_status(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
    from: SessionStatus,
    to: SessionStatus,
) -> Result<SessionRecord, StorageError> {
    let mut conn = db.pool().acquire().await?;
    update_status_in_tx(&mut conn, tenant_id, session_id, from, to).await
}

/// Store a new challenge nonce, wrapped capture key, and challenge steps on a session.
pub async fn set_challenge(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
    nonce: &[u8],
    capture_key_wrapped: &[u8],
    steps: &[String],
    challenge_expires_at: OffsetDateTime,
) -> Result<SessionRecord, StorageError> {
    let id_str = session_id.to_string();
    let tid_str = tenant_id.to_string();
    let capturing_str = SessionStatus::Capturing.as_str();

    let row = sqlx::query_as!(
        SessionRow,
        r#"
        UPDATE sessions
        SET challenge_nonce = $1,
            capture_key_wrapped = $2,
            challenge_steps = $3,
            challenge_expires_at = $4,
            status = CASE WHEN status = 'created' THEN $5 ELSE status END
        WHERE id = $6 AND tenant_id = $7 AND status IN ('created', 'capturing')
        RETURNING
            id, tenant_id, reference_id, workflow, status, document_types,
            policy_version, redirect_url, webhook_url, locale, subject_ref,
            metadata, challenge_nonce, capture_key_wrapped, challenge_steps,
            challenge_expires_at, capture_channel, created_at, expires_at, completed_at
        "#,
        nonce,
        capture_key_wrapped,
        steps,
        challenge_expires_at,
        capturing_str,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?
    .ok_or(StorageError::NotFound)?;

    row.try_into()
}

/// Update `capture_channel` on a session owned by `tenant_id`.
pub async fn update_capture_channel(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
    channel: &str,
) -> Result<SessionRecord, StorageError> {
    let id_str = session_id.to_string();
    let tid_str = tenant_id.to_string();

    let row = sqlx::query_as!(
        SessionRow,
        r#"
        UPDATE sessions
        SET capture_channel = $1
        WHERE id = $2 AND tenant_id = $3
        RETURNING
            id, tenant_id, reference_id, workflow, status, document_types,
            policy_version, redirect_url, webhook_url, locale, subject_ref,
            metadata, challenge_nonce, capture_key_wrapped, challenge_steps,
            challenge_expires_at, capture_channel, created_at, expires_at, completed_at
        "#,
        channel,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?
    .ok_or(StorageError::NotFound)?;

    row.try_into()
}
