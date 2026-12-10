//! Tenant repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::TenantId;
use std::str::FromStr;
use time::OffsetDateTime;

/// Persisted tenant configuration record.
#[derive(Debug, Clone)]
pub struct TenantRecord {
    /// Unique tenant ID (`ten_...`).
    pub id: TenantId,
    /// Human-readable tenant name.
    pub name: String,
    /// KMS key reference used to wrap artifact DEKs.
    pub kek_ref: String,
    /// Raw artifact retention window in days.
    pub retention_days: i32,
    /// Default decision policy identifier.
    pub default_policy: String,
    /// Optional default webhook URL.
    pub webhook_url: Option<String>,
    /// Optional webhook HMAC signing secret.
    pub webhook_secret: Option<String>,
    /// Whether `?unmask=nik` is enabled for this tenant.
    pub allow_unmask_nik: bool,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Parameters for creating a new tenant.
#[derive(Debug, Clone)]
pub struct NewTenant<'a> {
    /// Tenant ID.
    pub id: &'a TenantId,
    /// Tenant name.
    pub name: &'a str,
    /// KMS key reference.
    pub kek_ref: &'a str,
    /// Retention days.
    pub retention_days: i32,
    /// Default policy ID.
    pub default_policy: &'a str,
    /// Optional webhook URL.
    pub webhook_url: Option<&'a str>,
    /// Optional webhook secret.
    pub webhook_secret: Option<&'a str>,
    /// Allow NIK unmasking.
    pub allow_unmask_nik: bool,
}

struct TenantRow {
    id: String,
    name: String,
    kek_ref: String,
    retention_days: i32,
    default_policy: String,
    webhook_url: Option<String>,
    webhook_secret: Option<String>,
    allow_unmask_nik: bool,
    created_at: OffsetDateTime,
}

impl TryFrom<TenantRow> for TenantRecord {
    type Error = StorageError;

    fn try_from(row: TenantRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: TenantId::from_str(&row.id)?,
            name: row.name,
            kek_ref: row.kek_ref,
            retention_days: row.retention_days,
            default_policy: row.default_policy,
            webhook_url: row.webhook_url,
            webhook_secret: row.webhook_secret,
            allow_unmask_nik: row.allow_unmask_nik,
            created_at: row.created_at,
        })
    }
}

/// Insert a new tenant row and return the stored record.
pub async fn create(db: &DbPool, input: &NewTenant<'_>) -> Result<TenantRecord, StorageError> {
    let id_str = input.id.to_string();
    let row = sqlx::query_as!(
        TenantRow,
        r#"
        INSERT INTO tenants (id, name, kek_ref, retention_days, default_policy, webhook_url, webhook_secret, allow_unmask_nik)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id, name, kek_ref, retention_days, default_policy, webhook_url, webhook_secret, allow_unmask_nik, created_at
        "#,
        id_str,
        input.name,
        input.kek_ref,
        input.retention_days,
        input.default_policy,
        input.webhook_url,
        input.webhook_secret,
        input.allow_unmask_nik,
    )
    .fetch_one(db.pool())
    .await?;

    row.try_into()
}

/// Fetch a tenant by ID.
pub async fn get(db: &DbPool, tenant_id: &TenantId) -> Result<Option<TenantRecord>, StorageError> {
    let id_str = tenant_id.to_string();
    let row = sqlx::query_as!(
        TenantRow,
        r#"
        SELECT id, name, kek_ref, retention_days, default_policy, webhook_url, webhook_secret, allow_unmask_nik, created_at
        FROM tenants
        WHERE id = $1
        "#,
        id_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}
