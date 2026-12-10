//! Append-only tamper-evident audit log repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::TenantId;
use ekyc_security::AuditVerifyError;
use ekyc_security::audit::{
    AuditEntryInput, AuditRecord, GENESIS_PREV_HASH, compute_entry_hash, verify_chain,
};
use sqlx::PgConnection;

const AUDIT_LOCK_KEY: i64 = 728_391_042;

/// Append a new tamper-evident audit log entry inside an existing PostgreSQL transaction.
///
/// Acquires a transaction-scoped advisory lock so the hash chain remains strictly serialized.
pub async fn append_in_tx(
    conn: &mut PgConnection,
    tenant_id: Option<&TenantId>,
    actor: &str,
    action: &str,
    target: &str,
    payload_hash: &[u8],
) -> Result<AuditRecord, StorageError> {
    sqlx::query!("SELECT pg_advisory_xact_lock($1) AS locked", AUDIT_LOCK_KEY)
        .fetch_one(&mut *conn)
        .await?;

    let last = sqlx::query!(
        r#"
        SELECT seq, entry_hash
        FROM audit_log
        ORDER BY seq DESC
        LIMIT 1
        "#
    )
    .fetch_optional(&mut *conn)
    .await?;

    let (next_seq, prev_hash): (i64, Vec<u8>) = match last {
        Some(row) => (row.seq + 1, row.entry_hash),
        None => (1, GENESIS_PREV_HASH.to_vec()),
    };

    let tid_str = tenant_id.map(ToString::to_string);
    let entry_hash = compute_entry_hash(&AuditEntryInput {
        seq: next_seq,
        tenant_id: tid_str.as_deref(),
        actor,
        action,
        target,
        payload_hash,
        prev_hash: &prev_hash,
    })
    .to_vec();

    let row = sqlx::query_as!(
        AuditRecord,
        r#"
        INSERT INTO audit_log (seq, tenant_id, actor, action, target, payload_hash, prev_hash, entry_hash)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING seq, tenant_id, actor, action, target, payload_hash, prev_hash, entry_hash
        "#,
        next_seq,
        tid_str,
        actor,
        action,
        target,
        payload_hash,
        prev_hash,
        entry_hash,
    )
    .fetch_one(&mut *conn)
    .await?;

    // Ensure the BIGSERIAL sequence stays ahead of explicit seq inserts
    sqlx::query!(
        "SELECT setval(pg_get_serial_sequence('audit_log', 'seq'), $1, true) AS v",
        next_seq
    )
    .fetch_one(&mut *conn)
    .await?;

    Ok(row)
}

/// Append a new tamper-evident audit log entry inside a serialized transaction.
pub async fn append(
    db: &DbPool,
    tenant_id: Option<&TenantId>,
    actor: &str,
    action: &str,
    target: &str,
    payload_hash: &[u8],
) -> Result<AuditRecord, StorageError> {
    let mut tx = db.pool().begin().await?;
    let row = append_in_tx(&mut tx, tenant_id, actor, action, target, payload_hash).await?;
    tx.commit().await?;
    Ok(row)
}

/// Fetch all audit log entries ordered by `seq ASC`.
pub async fn list_all(db: &DbPool) -> Result<Vec<AuditRecord>, StorageError> {
    let rows = sqlx::query_as!(
        AuditRecord,
        r#"
        SELECT seq, tenant_id, actor, action, target, payload_hash, prev_hash, entry_hash
        FROM audit_log
        ORDER BY seq ASC
        "#
    )
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

/// Verify the entire `audit_log` hash chain from `seq = 1`.
pub async fn verify_all(db: &DbPool) -> Result<Result<usize, AuditVerifyError>, StorageError> {
    let records = list_all(db).await?;
    let count = records.len();
    Ok(verify_chain(&records).map(|()| count))
}
