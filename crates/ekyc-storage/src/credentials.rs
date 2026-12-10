//! Tenant-scoped API credential repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{CredentialId, TenantId};
use std::str::FromStr;
use time::OffsetDateTime;

/// Persisted API credential record.
#[derive(Debug, Clone)]
pub struct CredentialRecord {
    /// Credential ID (`crd_...`).
    pub id: CredentialId,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Unique 8-char prefix used for lookup.
    pub key_prefix: String,
    /// Argon2id PHC hash of the secret.
    pub secret_hash: String,
    /// Granted authorization scopes.
    pub scopes: Vec<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Revocation timestamp, if revoked.
    pub revoked_at: Option<OffsetDateTime>,
}

/// Parameters for creating an API credential.
#[derive(Debug, Clone)]
pub struct NewCredential<'a> {
    /// Credential ID.
    pub id: &'a CredentialId,
    /// 8-char key prefix.
    pub key_prefix: &'a str,
    /// Argon2id PHC hash.
    pub secret_hash: &'a str,
    /// Granted scopes.
    pub scopes: &'a [String],
}

struct CredentialRow {
    id: String,
    tenant_id: String,
    key_prefix: String,
    secret_hash: String,
    scopes: Vec<String>,
    created_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
}

impl TryFrom<CredentialRow> for CredentialRecord {
    type Error = StorageError;

    fn try_from(row: CredentialRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: CredentialId::from_str(&row.id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            key_prefix: row.key_prefix,
            secret_hash: row.secret_hash,
            scopes: row.scopes,
            created_at: row.created_at,
            revoked_at: row.revoked_at,
        })
    }
}

/// Create a tenant-scoped API credential.
pub async fn create(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewCredential<'_>,
) -> Result<CredentialRecord, StorageError> {
    let id_str = input.id.to_string();
    let tid_str = tenant_id.to_string();
    let row = sqlx::query_as!(
        CredentialRow,
        r#"
        INSERT INTO api_credentials (id, tenant_id, key_prefix, secret_hash, scopes)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, tenant_id, key_prefix, secret_hash, scopes, created_at, revoked_at
        "#,
        id_str,
        tid_str,
        input.key_prefix,
        input.secret_hash,
        input.scopes,
    )
    .fetch_one(db.pool())
    .await?;

    row.try_into()
}

/// Look up an active (non-revoked) credential by its unique `key_prefix`.
pub async fn find_active_by_prefix(
    db: &DbPool,
    key_prefix: &str,
) -> Result<Option<CredentialRecord>, StorageError> {
    let row = sqlx::query_as!(
        CredentialRow,
        r#"
        SELECT id, tenant_id, key_prefix, secret_hash, scopes, created_at, revoked_at
        FROM api_credentials
        WHERE key_prefix = $1 AND revoked_at IS NULL
        "#,
        key_prefix,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Revoke an API credential owned by `tenant_id`.
pub async fn revoke(
    db: &DbPool,
    tenant_id: &TenantId,
    credential_id: &CredentialId,
) -> Result<bool, StorageError> {
    let tid_str = tenant_id.to_string();
    let cid_str = credential_id.to_string();
    let result = sqlx::query!(
        r#"
        UPDATE api_credentials
        SET revoked_at = now()
        WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL
        "#,
        cid_str,
        tid_str,
    )
    .execute(db.pool())
    .await?;

    Ok(result.rows_affected() > 0)
}

/// List all API credentials owned by `tenant_id`.
pub async fn list_by_tenant(
    db: &DbPool,
    tenant_id: &TenantId,
) -> Result<Vec<CredentialRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let rows = sqlx::query_as!(
        CredentialRow,
        r#"
        SELECT id, tenant_id, key_prefix, secret_hash, scopes, created_at, revoked_at
        FROM api_credentials
        WHERE tenant_id = $1
        ORDER BY created_at DESC
        "#,
        tid_str,
    )
    .fetch_all(db.pool())
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}
