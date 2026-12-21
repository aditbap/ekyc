//! Tenant-scoped pipeline check results and final decision repository.

use crate::audit;
use crate::db::DbPool;
use crate::error::StorageError;
use crate::sessions::{self, SessionRecord};
use crate::webhooks::{self, NewWebhookDelivery, WebhookDeliveryRecord};
use ekyc_core::{CheckResultId, SessionId, SessionStatus, TenantId};
use sqlx::PgConnection;
use std::str::FromStr;
use time::OffsetDateTime;

/// Persisted pipeline check node result.
#[derive(Debug, Clone)]
pub struct CheckResultRecord {
    /// Result row ID (`chk_...`).
    pub id: CheckResultId,
    /// Owning tenant ID.
    pub tenant_id: TenantId,
    /// Session ID.
    pub session_id: SessionId,
    /// Module/node identifier (e.g. `face_match`).
    pub module: String,
    /// Check outcome status (`pass`, `fail`, `inconclusive`, `error`).
    pub status: String,
    /// Model name (or `"none"` for rule checks).
    pub model_name: String,
    /// Model version tag.
    pub model_version: String,
    /// Model SHA-256 bytes.
    pub model_sha256: Vec<u8>,
    /// Optional numeric score.
    pub score: Option<f32>,
    /// Optional boolean pass indicator.
    pub passed: Option<bool>,
    /// Reason codes emitted by this check.
    pub reason_codes: Vec<String>,
    /// Structured JSON details.
    pub details: serde_json::Value,
    /// Execution latency in milliseconds.
    pub latency_ms: i32,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Parameters for upserting a check result.
#[derive(Debug, Clone)]
pub struct NewCheckResult<'a> {
    /// Result row ID.
    pub id: &'a CheckResultId,
    /// Session ID.
    pub session_id: &'a SessionId,
    /// Check module name.
    pub module: &'a str,
    /// Check status string.
    pub status: &'a str,
    /// Model name.
    pub model_name: &'a str,
    /// Model version.
    pub model_version: &'a str,
    /// Model SHA-256 bytes.
    pub model_sha256: &'a [u8],
    /// Optional score.
    pub score: Option<f32>,
    /// Optional passed flag.
    pub passed: Option<bool>,
    /// Reason codes.
    pub reason_codes: &'a [String],
    /// Structured JSON details.
    pub details: &'a serde_json::Value,
    /// Execution latency in ms.
    pub latency_ms: i32,
}

/// Persisted final verification decision.
#[derive(Debug, Clone)]
pub struct DecisionRecord {
    /// Session ID (`ses_...`).
    pub session_id: SessionId,
    /// Owning tenant ID.
    pub tenant_id: TenantId,
    /// Final outcome (`approved`, `rejected`, `manual_review`).
    pub outcome: String,
    /// Aggregate risk score (0–100).
    pub risk_score: i32,
    /// Emitted reason codes.
    pub reason_codes: Vec<String>,
    /// Policy identifier and version (`default-financial@1`).
    pub policy: String,
    /// Decision actor (`engine` or reviewer ID).
    pub decided_by: String,
    /// Decision timestamp.
    pub decided_at: OffsetDateTime,
}

/// Parameters for persisting a session decision idempotently.
#[derive(Debug, Clone)]
pub struct NewDecision<'a> {
    /// Session ID.
    pub session_id: &'a SessionId,
    /// Outcome string.
    pub outcome: &'a str,
    /// Risk score (0–100).
    pub risk_score: i32,
    /// Reason codes.
    pub reason_codes: &'a [String],
    /// Policy string.
    pub policy: &'a str,
    /// Actor (`engine` or reviewer ID).
    pub decided_by: &'a str,
}

struct CheckResultRow {
    id: String,
    tenant_id: String,
    session_id: String,
    module: String,
    status: String,
    model_name: String,
    model_version: String,
    model_sha256: Vec<u8>,
    score: Option<f32>,
    passed: Option<bool>,
    reason_codes: Vec<String>,
    details: serde_json::Value,
    latency_ms: i32,
    created_at: OffsetDateTime,
}

impl TryFrom<CheckResultRow> for CheckResultRecord {
    type Error = StorageError;

    fn try_from(row: CheckResultRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: CheckResultId::from_str(&row.id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            session_id: SessionId::from_str(&row.session_id)?,
            module: row.module,
            status: row.status,
            model_name: row.model_name,
            model_version: row.model_version,
            model_sha256: row.model_sha256,
            score: row.score,
            passed: row.passed,
            reason_codes: row.reason_codes,
            details: row.details,
            latency_ms: row.latency_ms,
            created_at: row.created_at,
        })
    }
}

struct DecisionRow {
    session_id: String,
    tenant_id: String,
    outcome: String,
    risk_score: i32,
    reason_codes: Vec<String>,
    policy: String,
    decided_by: String,
    decided_at: OffsetDateTime,
}

impl TryFrom<DecisionRow> for DecisionRecord {
    type Error = StorageError;

    fn try_from(row: DecisionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            session_id: SessionId::from_str(&row.session_id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            outcome: row.outcome,
            risk_score: row.risk_score,
            reason_codes: row.reason_codes,
            policy: row.policy,
            decided_by: row.decided_by,
            decided_at: row.decided_at,
        })
    }
}

/// Upsert a check result idempotently on `(session_id, module)` for `tenant_id` inside a transaction.
pub async fn save_check_result_in_tx(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    input: &NewCheckResult<'_>,
) -> Result<CheckResultRecord, StorageError> {
    let id_str = input.id.to_string();
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();

    let row = sqlx::query_as!(
        CheckResultRow,
        r#"
        INSERT INTO check_results (
            id, tenant_id, session_id, module, status, model_name, model_version,
            model_sha256, score, passed, reason_codes, details, latency_ms
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (session_id, module) DO UPDATE
        SET status = EXCLUDED.status,
            model_name = EXCLUDED.model_name,
            model_version = EXCLUDED.model_version,
            model_sha256 = EXCLUDED.model_sha256,
            score = EXCLUDED.score,
            passed = EXCLUDED.passed,
            reason_codes = EXCLUDED.reason_codes,
            details = EXCLUDED.details,
            latency_ms = EXCLUDED.latency_ms
        WHERE check_results.tenant_id = $2
        RETURNING
            id, tenant_id, session_id, module, status, model_name, model_version,
            model_sha256, score, passed, reason_codes, details, latency_ms, created_at
        "#,
        id_str,
        tid_str,
        sid_str,
        input.module,
        input.status,
        input.model_name,
        input.model_version,
        input.model_sha256,
        input.score,
        input.passed,
        input.reason_codes,
        input.details,
        input.latency_ms,
    )
    .fetch_one(conn)
    .await?;

    row.try_into()
}

/// Upsert a check result idempotently on `(session_id, module)` for `tenant_id`.
pub async fn save_check_result(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewCheckResult<'_>,
) -> Result<CheckResultRecord, StorageError> {
    let mut conn = db.pool().acquire().await?;
    save_check_result_in_tx(&mut conn, tenant_id, input).await
}

/// List all check results for a session owned by `tenant_id`.
pub async fn list_check_results(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Vec<CheckResultRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let rows = sqlx::query_as!(
        CheckResultRow,
        r#"
        SELECT
            id, tenant_id, session_id, module, status, model_name, model_version,
            model_sha256, score, passed, reason_codes, details, latency_ms, created_at
        FROM check_results
        WHERE tenant_id = $1 AND session_id = $2
        ORDER BY created_at ASC
        "#,
        tid_str,
        sid_str,
    )
    .fetch_all(db.pool())
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}

/// Save a session decision idempotently (`ON CONFLICT (session_id) DO UPDATE`) for `tenant_id` inside a transaction.
pub async fn save_decision_in_tx(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    input: &NewDecision<'_>,
) -> Result<DecisionRecord, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();

    let row = sqlx::query_as!(
        DecisionRow,
        r#"
        INSERT INTO decisions (session_id, tenant_id, outcome, risk_score, reason_codes, policy, decided_by)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (session_id) DO UPDATE
        SET outcome = decisions.outcome
        WHERE decisions.tenant_id = $2
        RETURNING session_id, tenant_id, outcome, risk_score, reason_codes, policy, decided_by, decided_at
        "#,
        sid_str,
        tid_str,
        input.outcome,
        input.risk_score,
        input.reason_codes,
        input.policy,
        input.decided_by,
    )
    .fetch_one(conn)
    .await?;

    row.try_into()
}

/// Save a session decision idempotently (`ON CONFLICT DO NOTHING`) for `tenant_id`.
pub async fn save_decision(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewDecision<'_>,
) -> Result<DecisionRecord, StorageError> {
    let mut conn = db.pool().acquire().await?;
    save_decision_in_tx(&mut conn, tenant_id, input).await
}

/// Insert or overwrite a session's decision when a human reviewer overrides an automated
/// `manual_review` outcome.
pub async fn override_decision_by_reviewer(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewDecision<'_>,
) -> Result<DecisionRecord, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();

    let row = sqlx::query_as!(
        DecisionRow,
        r#"
        INSERT INTO decisions (session_id, tenant_id, outcome, risk_score, reason_codes, policy, decided_by)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (session_id) DO UPDATE
        SET outcome = EXCLUDED.outcome,
            risk_score = EXCLUDED.risk_score,
            reason_codes = EXCLUDED.reason_codes,
            policy = EXCLUDED.policy,
            decided_by = EXCLUDED.decided_by,
            decided_at = now()
        WHERE decisions.tenant_id = $2
        RETURNING session_id, tenant_id, outcome, risk_score, reason_codes, policy, decided_by, decided_at
        "#,
        sid_str,
        tid_str,
        input.outcome,
        input.risk_score,
        input.reason_codes,
        input.policy,
        input.decided_by,
    )
    .fetch_one(db.pool())
    .await?;

    row.try_into()
}

/// Fetch the decision for a session owned by `tenant_id`.
pub async fn get_decision(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Option<DecisionRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let row = sqlx::query_as!(
        DecisionRow,
        r#"
        SELECT session_id, tenant_id, outcome, risk_score, reason_codes, policy, decided_by, decided_at
        FROM decisions
        WHERE tenant_id = $1 AND session_id = $2
        "#,
        tid_str,
        sid_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Parameters for atomically persisting pipeline check outcomes, decision, session status,
/// optional webhook delivery, and tamper-evident audit entry in a single transaction.
#[derive(Debug, Clone)]
pub struct PipelineOutcomeWrite<'a> {
    /// Session ID (`ses_...`).
    pub session_id: &'a SessionId,
    /// Current session status expected before updating (`Submitted` or `Processing`).
    pub expected_status: SessionStatus,
    /// Target outcome session status (`Approved`, `Rejected`, or `ManualReview`).
    pub target_status: SessionStatus,
    /// Individual check node outcomes to upsert.
    pub check_results: &'a [NewCheckResult<'a>],
    /// Final decision row.
    pub decision: &'a NewDecision<'a>,
    /// Optional webhook delivery to enqueue atomically.
    pub webhook: Option<&'a NewWebhookDelivery<'a>>,
    /// Audit actor identifier.
    pub audit_actor: &'a str,
    /// Audit action identifier.
    pub audit_action: &'a str,
    /// SHA-256 digest of the canonical non-PII audit payload.
    pub audit_payload_hash: &'a [u8],
}

/// Output returned by [`persist_pipeline_outcome`].
#[derive(Debug, Clone)]
pub struct PersistedPipelineOutcome {
    /// Updated session record.
    pub session: SessionRecord,
    /// Persisted decision record.
    pub decision: DecisionRecord,
    /// Created webhook delivery record, if a webhook URL was configured.
    pub webhook: Option<WebhookDeliveryRecord>,
}

/// Atomically persist check results, final decision, session transition, optional webhook
/// delivery, and append-only audit entry in a single PostgreSQL transaction.
pub async fn persist_pipeline_outcome(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &PipelineOutcomeWrite<'_>,
) -> Result<PersistedPipelineOutcome, StorageError> {
    let mut tx = db.pool().begin().await?;

    let session = if input.expected_status == SessionStatus::Submitted {
        sessions::update_status_in_tx(
            &mut tx,
            tenant_id,
            input.session_id,
            SessionStatus::Submitted,
            SessionStatus::Processing,
        )
        .await?;
        sessions::update_status_in_tx(
            &mut tx,
            tenant_id,
            input.session_id,
            SessionStatus::Processing,
            input.target_status,
        )
        .await?
    } else {
        sessions::update_status_in_tx(
            &mut tx,
            tenant_id,
            input.session_id,
            input.expected_status,
            input.target_status,
        )
        .await?
    };

    for check in input.check_results {
        save_check_result_in_tx(&mut tx, tenant_id, check).await?;
    }

    let decision = save_decision_in_tx(&mut tx, tenant_id, input.decision).await?;

    let webhook = match input.webhook {
        Some(wh) => Some(webhooks::create_in_tx(&mut tx, tenant_id, wh).await?),
        None => None,
    };

    let target_str = input.session_id.to_string();
    audit::append_in_tx(
        &mut tx,
        Some(tenant_id),
        input.audit_actor,
        input.audit_action,
        &target_str,
        input.audit_payload_hash,
    )
    .await?;

    tx.commit().await?;

    Ok(PersistedPipelineOutcome {
        session,
        decision,
        webhook,
    })
}
