//! Tenant-scoped HTTP idempotency key repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::TenantId;
use time::OffsetDateTime;

/// Stored idempotent HTTP response for a `(tenant_id, key)` pair.
#[derive(Debug, Clone)]
pub struct IdempotencyRecord {
    /// Request canonical SHA-256 hash.
    pub request_hash: Vec<u8>,
    /// Stored HTTP status code.
    pub status_code: i16,
    /// Stored JSON response body.
    pub response_body: serde_json::Value,
    /// Expiration timestamp.
    pub expires_at: OffsetDateTime,
}

/// Look up a non-expired idempotency entry for `(tenant_id, key)`.
pub async fn get(
    db: &DbPool,
    tenant_id: &TenantId,
    key: &str,
) -> Result<Option<IdempotencyRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let row = sqlx::query_as!(
        IdempotencyRecord,
        r#"
        SELECT request_hash, status_code, response_body, expires_at
        FROM idempotency_keys
        WHERE tenant_id = $1 AND key = $2 AND expires_at > now()
        "#,
        tid_str,
        key,
    )
    .fetch_optional(db.pool())
    .await?;

    Ok(row)
}

/// Store (or refresh if expired) an idempotency record for `(tenant_id, key)`.
pub async fn put(
    db: &DbPool,
    tenant_id: &TenantId,
    key: &str,
    request_hash: &[u8],
    status_code: i16,
    response_body: &serde_json::Value,
    expires_at: OffsetDateTime,
) -> Result<(), StorageError> {
    let tid_str = tenant_id.to_string();
    sqlx::query!(
        r#"
        INSERT INTO idempotency_keys (tenant_id, key, request_hash, status_code, response_body, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (tenant_id, key) DO UPDATE
        SET request_hash = EXCLUDED.request_hash,
            status_code = EXCLUDED.status_code,
            response_body = EXCLUDED.response_body,
            expires_at = EXCLUDED.expires_at
        WHERE idempotency_keys.expires_at <= now()
        "#,
        tid_str,
        key,
        request_hash,
        status_code,
        response_body,
        expires_at,
    )
    .execute(db.pool())
    .await?;

    Ok(())
}
