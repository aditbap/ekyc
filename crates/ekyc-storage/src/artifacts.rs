//! Tenant-scoped artifact metadata repository.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{ArtifactId, SessionId, TenantId};
use std::str::FromStr;
use time::OffsetDateTime;

/// Persisted metadata record for an encrypted uploaded artifact.
#[derive(Debug, Clone)]
pub struct ArtifactRecord {
    /// Artifact ID (`art_...`).
    pub id: ArtifactId,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Owning session ID (`ses_...`).
    pub session_id: SessionId,
    /// Artifact kind (e.g. `doc_front`, `selfie_frame`).
    pub kind: String,
    /// Object storage key (`{tenant_id}/{session_id}/{artifact_id}.bin`).
    pub object_key: String,
    /// SHA-256 of the plaintext artifact bytes.
    pub sha256: Vec<u8>,
    /// Optional 64-bit perceptual hash.
    pub phash: Option<i64>,
    /// KMS-wrapped 32-byte DEK.
    pub wrapped_dek: Vec<u8>,
    /// Optional structured capture metadata.
    pub meta: Option<serde_json::Value>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Retention deletion deadline.
    pub delete_after: OffsetDateTime,
    /// Soft-deletion timestamp when erased.
    pub deleted_at: Option<OffsetDateTime>,
}

/// Parameters for inserting a new artifact metadata row.
#[derive(Debug, Clone)]
pub struct NewArtifact<'a> {
    /// Artifact ID.
    pub id: &'a ArtifactId,
    /// Session ID.
    pub session_id: &'a SessionId,
    /// Kind string.
    pub kind: &'a str,
    /// S3 object key.
    pub object_key: &'a str,
    /// Plaintext SHA-256 digest.
    pub sha256: &'a [u8],
    /// Optional perceptual hash.
    pub phash: Option<i64>,
    /// KMS-wrapped DEK.
    pub wrapped_dek: &'a [u8],
    /// Optional JSON metadata.
    pub meta: Option<&'a serde_json::Value>,
    /// Retention deletion timestamp.
    pub delete_after: OffsetDateTime,
}

struct ArtifactRow {
    id: String,
    tenant_id: String,
    session_id: String,
    kind: String,
    object_key: String,
    sha256: Vec<u8>,
    phash: Option<i64>,
    wrapped_dek: Vec<u8>,
    meta: Option<serde_json::Value>,
    created_at: OffsetDateTime,
    delete_after: OffsetDateTime,
    deleted_at: Option<OffsetDateTime>,
}

impl TryFrom<ArtifactRow> for ArtifactRecord {
    type Error = StorageError;

    fn try_from(row: ArtifactRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: ArtifactId::from_str(&row.id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            session_id: SessionId::from_str(&row.session_id)?,
            kind: row.kind,
            object_key: row.object_key,
            sha256: row.sha256,
            phash: row.phash,
            wrapped_dek: row.wrapped_dek,
            meta: row.meta,
            created_at: row.created_at,
            delete_after: row.delete_after,
            deleted_at: row.deleted_at,
        })
    }
}

/// Insert a new artifact metadata row scoped to `tenant_id`.
pub async fn create(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewArtifact<'_>,
) -> Result<ArtifactRecord, StorageError> {
    let id_str = input.id.to_string();
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();

    let row = sqlx::query_as!(
        ArtifactRow,
        r#"
        INSERT INTO artifacts (
            id, tenant_id, session_id, kind, object_key, sha256, phash, wrapped_dek, meta, delete_after
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING
            id, tenant_id, session_id, kind, object_key, sha256, phash, wrapped_dek, meta,
            created_at, delete_after, deleted_at
        "#,
        id_str,
        tid_str,
        sid_str,
        input.kind,
        input.object_key,
        input.sha256,
        input.phash,
        input.wrapped_dek,
        input.meta,
        input.delete_after,
    )
    .fetch_one(db.pool())
    .await?;

    row.try_into()
}

/// Fetch an active (non-deleted) artifact owned by `tenant_id`.
pub async fn get(
    db: &DbPool,
    tenant_id: &TenantId,
    artifact_id: &ArtifactId,
) -> Result<Option<ArtifactRecord>, StorageError> {
    let id_str = artifact_id.to_string();
    let tid_str = tenant_id.to_string();
    let row = sqlx::query_as!(
        ArtifactRow,
        r#"
        SELECT
            id, tenant_id, session_id, kind, object_key, sha256, phash, wrapped_dek, meta,
            created_at, delete_after, deleted_at
        FROM artifacts
        WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL
        "#,
        id_str,
        tid_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// List all non-deleted artifacts for a session owned by `tenant_id`.
pub async fn list_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Vec<ArtifactRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let rows = sqlx::query_as!(
        ArtifactRow,
        r#"
        SELECT
            id, tenant_id, session_id, kind, object_key, sha256, phash, wrapped_dek, meta,
            created_at, delete_after, deleted_at
        FROM artifacts
        WHERE tenant_id = $1 AND session_id = $2 AND deleted_at IS NULL
        ORDER BY created_at ASC
        "#,
        tid_str,
        sid_str,
    )
    .fetch_all(db.pool())
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}

/// Mark all artifacts for `session_id` as soft-deleted and return their object keys.
pub async fn soft_delete_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Vec<String>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let keys = sqlx::query_scalar!(
        r#"
        UPDATE artifacts
        SET deleted_at = now()
        WHERE tenant_id = $1 AND session_id = $2 AND deleted_at IS NULL
        RETURNING object_key
        "#,
        tid_str,
        sid_str,
    )
    .fetch_all(db.pool())
    .await?;

    Ok(keys)
}

/// Mark active artifacts of a specific `kind` for `session_id` as soft-deleted and return their object keys.
pub async fn soft_delete_for_session_kind(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
    kind: &str,
) -> Result<Vec<String>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let keys = sqlx::query_scalar!(
        r#"
        UPDATE artifacts
        SET deleted_at = now()
        WHERE tenant_id = $1 AND session_id = $2 AND kind = $3 AND deleted_at IS NULL
        RETURNING object_key
        "#,
        tid_str,
        sid_str,
        kind,
    )
    .fetch_all(db.pool())
    .await?;

    Ok(keys)
}

/// Delete persisted face embeddings and document fingerprints for `session_id` owned by `tenant_id`.
pub async fn delete_biometrics_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<(), StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    sqlx::query!(
        "DELETE FROM face_embeddings WHERE tenant_id = $1 AND session_id = $2",
        tid_str,
        sid_str,
    )
    .execute(db.pool())
    .await?;
    sqlx::query!(
        "DELETE FROM document_fingerprints WHERE tenant_id = $1 AND session_id = $2",
        tid_str,
        sid_str,
    )
    .execute(db.pool())
    .await?;
    Ok(())
}
