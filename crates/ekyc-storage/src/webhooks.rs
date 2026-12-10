//! Tenant-scoped webhook delivery queue and retry tracking repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{DeliveryId, SessionId, TenantId};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::fmt;
use std::str::FromStr;
use time::OffsetDateTime;

/// Delivery lifecycle state of a [`WebhookDeliveryRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookStatus {
    /// Queued for initial delivery or waiting for next retry window.
    Pending,
    /// Claimed by a dispatcher worker for active HTTP delivery.
    Delivering,
    /// Delivered and acknowledged with an HTTP 2xx status.
    Succeeded,
    /// Exhausted retries or permanently blocked (DLQ).
    Failed,
}

impl WebhookStatus {
    /// Canonical lowercase snake_case status string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivering => "delivering",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for WebhookStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "delivering" => Ok(Self::Delivering),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            _ => Err(format!("unknown webhook status '{s}'")),
        }
    }
}

/// Persisted webhook delivery record.
#[derive(Debug, Clone)]
pub struct WebhookDeliveryRecord {
    /// Delivery ID (`whd_...`).
    pub id: DeliveryId,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Associated session ID (`ses_...`).
    pub session_id: SessionId,
    /// Event name (e.g. `session.completed`, `session.manual_review`).
    pub event: String,
    /// Destination webhook URL.
    pub target_url: String,
    /// JSON body sent to the webhook endpoint.
    pub payload: serde_json::Value,
    /// Current delivery state.
    pub status: WebhookStatus,
    /// Number of delivery attempts performed so far.
    pub attempt: i32,
    /// Earliest timestamp for the next delivery attempt.
    pub next_attempt_at: OffsetDateTime,
    /// HTTP status code from the most recent attempt, if any.
    pub last_status: Option<i32>,
    /// Error summary from the most recent attempt, if any.
    pub last_error: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

/// Parameters for creating a new webhook delivery entry.
#[derive(Debug, Clone)]
pub struct NewWebhookDelivery<'a> {
    /// Delivery ID (`whd_...`).
    pub id: &'a DeliveryId,
    /// Associated session ID.
    pub session_id: &'a SessionId,
    /// Event name.
    pub event: &'a str,
    /// Target URL.
    pub target_url: &'a str,
    /// JSON payload.
    pub payload: &'a serde_json::Value,
    /// Optional initial `next_attempt_at` (defaults to `now()`).
    pub next_attempt_at: Option<OffsetDateTime>,
}

struct WebhookDeliveryRow {
    id: String,
    tenant_id: String,
    session_id: String,
    event: String,
    target_url: String,
    payload: serde_json::Value,
    status: String,
    attempt: i32,
    next_attempt_at: OffsetDateTime,
    last_status: Option<i32>,
    last_error: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl TryFrom<WebhookDeliveryRow> for WebhookDeliveryRecord {
    type Error = StorageError;

    fn try_from(row: WebhookDeliveryRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: DeliveryId::from_str(&row.id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            session_id: SessionId::from_str(&row.session_id)?,
            event: row.event,
            target_url: row.target_url,
            payload: row.payload,
            status: WebhookStatus::from_str(&row.status).map_err(StorageError::InvalidEnum)?,
            attempt: row.attempt,
            next_attempt_at: row.next_attempt_at,
            last_status: row.last_status,
            last_error: row.last_error,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Insert a new webhook delivery row inside an existing PostgreSQL transaction/connection.
pub async fn create_in_tx(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    input: &NewWebhookDelivery<'_>,
) -> Result<WebhookDeliveryRecord, StorageError> {
    let id_str = input.id.to_string();
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();
    let status_str = WebhookStatus::Pending.as_str();

    let row = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        INSERT INTO webhook_deliveries (
            id, tenant_id, session_id, event, target_url, payload, status, attempt, next_attempt_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, 0, COALESCE($8, clock_timestamp()))
        RETURNING
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        "#,
        id_str,
        tid_str,
        sid_str,
        input.event,
        input.target_url,
        input.payload,
        status_str,
        input.next_attempt_at,
    )
    .fetch_one(conn)
    .await?;

    row.try_into()
}

/// Insert a new webhook delivery row scoped to `tenant_id`.
pub async fn create(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewWebhookDelivery<'_>,
) -> Result<WebhookDeliveryRecord, StorageError> {
    let mut conn = db.pool().acquire().await?;
    create_in_tx(&mut conn, tenant_id, input).await
}

/// Fetch a webhook delivery owned by `tenant_id`.
pub async fn get(
    db: &DbPool,
    tenant_id: &TenantId,
    delivery_id: &DeliveryId,
) -> Result<Option<WebhookDeliveryRecord>, StorageError> {
    let id_str = delivery_id.to_string();
    let tid_str = tenant_id.to_string();
    let row = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        SELECT
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        FROM webhook_deliveries
        WHERE id = $1 AND tenant_id = $2
        "#,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// List all webhook deliveries for a session owned by `tenant_id`.
pub async fn list_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Vec<WebhookDeliveryRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let rows = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        SELECT
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        FROM webhook_deliveries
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

/// Atomically claim a due `pending` webhook delivery (or reclaim a stale `delivering` row > 60s)
/// by transitioning its status to `delivering`.
pub async fn claim_pending_or_due(
    db: &DbPool,
    tenant_id: &TenantId,
    delivery_id: &DeliveryId,
) -> Result<Option<WebhookDeliveryRecord>, StorageError> {
    let id_str = delivery_id.to_string();
    let tid_str = tenant_id.to_string();
    let delivering_str = WebhookStatus::Delivering.as_str();

    let row = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        UPDATE webhook_deliveries
        SET status = $1,
            updated_at = clock_timestamp()
        WHERE id = $2
          AND tenant_id = $3
          AND (
            (status = 'pending' AND next_attempt_at <= clock_timestamp())
            OR (status = 'delivering' AND updated_at <= clock_timestamp() - interval '60 seconds')
          )
        RETURNING
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        "#,
        delivering_str,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// List pending webhook deliveries whose `next_attempt_at` has elapsed (or stale `delivering` rows).
pub async fn list_due_retries(
    db: &DbPool,
    limit: i64,
) -> Result<Vec<WebhookDeliveryRecord>, StorageError> {
    let rows = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        SELECT
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        FROM webhook_deliveries
        WHERE (status = 'pending' AND next_attempt_at <= clock_timestamp())
           OR (status = 'delivering' AND updated_at <= clock_timestamp() - interval '60 seconds')
        ORDER BY next_attempt_at ASC
        LIMIT $1
        "#,
        limit,
    )
    .fetch_all(db.pool())
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}

/// Mark a webhook delivery as permanently succeeded after an HTTP 2xx response.
pub async fn mark_succeeded(
    db: &DbPool,
    tenant_id: &TenantId,
    delivery_id: &DeliveryId,
    attempt: i32,
    http_status: i32,
) -> Result<WebhookDeliveryRecord, StorageError> {
    let id_str = delivery_id.to_string();
    let tid_str = tenant_id.to_string();
    let succeeded_str = WebhookStatus::Succeeded.as_str();

    let row = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        UPDATE webhook_deliveries
        SET status = $1,
            attempt = $2,
            last_status = $3,
            last_error = NULL,
            updated_at = clock_timestamp()
        WHERE id = $4 AND tenant_id = $5
        RETURNING
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        "#,
        succeeded_str,
        attempt,
        http_status,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?
    .ok_or(StorageError::NotFound)?;

    row.try_into()
}

/// Schedule a future retry for a webhook delivery after a transient failure.
pub async fn schedule_retry(
    db: &DbPool,
    tenant_id: &TenantId,
    delivery_id: &DeliveryId,
    attempt: i32,
    next_attempt_at: OffsetDateTime,
    last_status: Option<i32>,
    last_error: Option<&str>,
) -> Result<WebhookDeliveryRecord, StorageError> {
    let id_str = delivery_id.to_string();
    let tid_str = tenant_id.to_string();
    let pending_str = WebhookStatus::Pending.as_str();

    let row = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        UPDATE webhook_deliveries
        SET status = $1,
            attempt = $2,
            next_attempt_at = $3,
            last_status = $4,
            last_error = $5,
            updated_at = clock_timestamp()
        WHERE id = $6 AND tenant_id = $7 AND status IN ('pending', 'delivering')
        RETURNING
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        "#,
        pending_str,
        attempt,
        next_attempt_at,
        last_status,
        last_error,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?
    .ok_or(StorageError::NotFound)?;

    row.try_into()
}

/// Move a webhook delivery to the failed (DLQ) state after exhausting retries or hitting a permanent error.
pub async fn mark_failed(
    db: &DbPool,
    tenant_id: &TenantId,
    delivery_id: &DeliveryId,
    attempt: i32,
    last_status: Option<i32>,
    last_error: Option<&str>,
) -> Result<WebhookDeliveryRecord, StorageError> {
    let id_str = delivery_id.to_string();
    let tid_str = tenant_id.to_string();
    let failed_str = WebhookStatus::Failed.as_str();

    let row = sqlx::query_as!(
        WebhookDeliveryRow,
        r#"
        UPDATE webhook_deliveries
        SET status = $1,
            attempt = $2,
            last_status = $3,
            last_error = $4,
            updated_at = clock_timestamp()
        WHERE id = $5 AND tenant_id = $6
        RETURNING
            id, tenant_id, session_id, event, target_url, payload, status, attempt,
            next_attempt_at, last_status, last_error, created_at, updated_at
        "#,
        failed_str,
        attempt,
        last_status,
        last_error,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?
    .ok_or(StorageError::NotFound)?;

    row.try_into()
}
