//! Tenant-scoped document fingerprint repository for SHA-256 and 64-bit pHash deduplication.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{ArtifactId, SessionId, TenantId};
use std::str::FromStr;
use time::OffsetDateTime;

/// Persisted document fingerprint record.
#[derive(Debug, Clone)]
pub struct DocumentFingerprintRecord {
    /// Fingerprint row ID (`dfp_...`).
    pub id: String,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Owning session ID (`ses_...`).
    pub session_id: SessionId,
    /// Plaintext document SHA-256 digest bytes.
    pub sha256: Vec<u8>,
    /// Optional 64-bit perceptual hash stored as signed `BIGINT`.
    pub phash: Option<i64>,
    /// Optional tenant-scoped hashed NIK.
    pub nik_hash: Option<Vec<u8>>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Parameters for persisting a document fingerprint row.
#[derive(Debug, Clone)]
pub struct NewDocumentFingerprint<'a> {
    /// Fingerprint row ID (`dfp_...`).
    pub id: &'a str,
    /// Owning session ID (`ses_...`).
    pub session_id: &'a SessionId,
    /// Plaintext document SHA-256 digest bytes.
    pub sha256: &'a [u8],
    /// Optional 64-bit perceptual hash stored as signed `BIGINT`.
    pub phash: Option<i64>,
    /// Optional tenant-scoped hashed NIK.
    pub nik_hash: Option<&'a [u8]>,
}

/// Match found against an existing document fingerprint within the same tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintMatch {
    /// Matching earlier session ID.
    pub session_id: SessionId,
    /// Whether the SHA-256 digest matched byte-for-byte.
    pub exact_sha256: bool,
    /// Hamming distance between 64-bit perceptual hashes when both are present.
    pub hamming_distance: Option<u32>,
}

struct FingerprintRow {
    id: String,
    tenant_id: String,
    session_id: String,
    sha256: Vec<u8>,
    phash: Option<i64>,
    nik_hash: Option<Vec<u8>>,
    created_at: OffsetDateTime,
}

impl TryFrom<FingerprintRow> for DocumentFingerprintRecord {
    type Error = StorageError;

    fn try_from(row: FingerprintRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            session_id: SessionId::from_str(&row.session_id)?,
            sha256: row.sha256,
            phash: row.phash,
            nik_hash: row.nik_hash,
            created_at: row.created_at,
        })
    }
}

struct MatchCandidateRow {
    session_id: String,
    sha256: Vec<u8>,
    phash: Option<i64>,
}

/// Generate a fresh ULID-backed document fingerprint ID (`dfp_<ULID>`).
#[must_use]
pub fn new_fingerprint_id() -> String {
    format!("dfp_{}", ArtifactId::new().as_ulid())
}

/// Convert an unsigned 64-bit pHash into the bit-exact PostgreSQL `BIGINT` representation.
#[must_use]
pub const fn phash_to_i64(phash: u64) -> i64 {
    i64::from_ne_bytes(phash.to_ne_bytes())
}

/// Convert a PostgreSQL `BIGINT` pHash back into an unsigned 64-bit integer.
#[must_use]
pub const fn i64_to_phash(phash: i64) -> u64 {
    u64::from_ne_bytes(phash.to_ne_bytes())
}

/// Persist a document fingerprint idempotently for `(tenant_id, session_id)`.
///
/// Because `document_fingerprints` does not have a `UNIQUE (session_id)` constraint in `0001_init.sql`,
/// this locks the owning `sessions` row `FOR UPDATE` inside a transaction and returns the existing
/// row if one already exists for `(tenant_id, session_id)`, preventing duplicates on retries.
pub async fn upsert_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewDocumentFingerprint<'_>,
) -> Result<DocumentFingerprintRecord, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();

    let mut tx = db.pool().begin().await?;

    // Serialize concurrent retries on the same session row without requiring a unique constraint.
    sqlx::query_scalar!(
        "SELECT id FROM sessions WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        tid_str,
        sid_str,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound)?;

    if let Some(existing) = sqlx::query_as!(
        FingerprintRow,
        r#"
        SELECT id, tenant_id, session_id, sha256, phash, nik_hash, created_at
        FROM document_fingerprints
        WHERE tenant_id = $1 AND session_id = $2
        ORDER BY created_at ASC
        LIMIT 1
        "#,
        tid_str,
        sid_str,
    )
    .fetch_optional(&mut *tx)
    .await?
    {
        tx.commit().await?;
        return existing.try_into();
    }

    let inserted = sqlx::query_as!(
        FingerprintRow,
        r#"
        INSERT INTO document_fingerprints (id, tenant_id, session_id, sha256, phash, nik_hash)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, tenant_id, session_id, sha256, phash, nik_hash, created_at
        "#,
        input.id,
        tid_str,
        sid_str,
        input.sha256,
        input.phash,
        input.nik_hash,
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    inserted.try_into()
}

/// Find prior document fingerprints in `tenant_id` (excluding `exclude_session_id`) matching
/// `sha256` exactly or within `max_hamming` bits of `phash`.
pub async fn find_matches(
    db: &DbPool,
    tenant_id: &TenantId,
    exclude_session_id: &SessionId,
    sha256: &[u8],
    phash: Option<u64>,
    max_hamming: u32,
) -> Result<Vec<FingerprintMatch>, StorageError> {
    let tid_str = tenant_id.to_string();
    let exclude_str = exclude_session_id.to_string();

    let rows = sqlx::query_as!(
        MatchCandidateRow,
        r#"
        SELECT session_id, sha256, phash
        FROM document_fingerprints
        WHERE tenant_id = $1 AND session_id <> $2
        "#,
        tid_str,
        exclude_str,
    )
    .fetch_all(db.pool())
    .await?;

    let mut matches = Vec::new();
    for row in rows {
        let exact_sha256 = row.sha256.as_slice() == sha256;
        let hamming_distance = match (phash, row.phash) {
            (Some(a), Some(b)) => Some((a ^ i64_to_phash(b)).count_ones()),
            _ => None,
        };
        let phash_match = hamming_distance.is_some_and(|d| d <= max_hamming);

        if exact_sha256 || phash_match {
            matches.push(FingerprintMatch {
                session_id: SessionId::from_str(&row.session_id)?,
                exact_sha256,
                hamming_distance,
            });
        }
    }

    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phash_i64_roundtrip_preserves_high_bit() {
        let values = [
            0_u64,
            1,
            u64::MAX,
            0x8000_0000_0000_0001,
            0xDEAD_BEEF_CAFE_BABE,
        ];
        for v in values {
            assert_eq!(i64_to_phash(phash_to_i64(v)), v);
        }
    }

    #[test]
    fn new_fingerprint_id_uses_dfp_prefix() {
        let id = new_fingerprint_id();
        assert!(id.starts_with("dfp_"));
        assert_eq!(id.len(), 30);
    }
}
