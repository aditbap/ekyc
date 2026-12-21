//! Tenant-scoped pgvector face embedding repository for 1:N deduplication.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{SessionId, TenantId};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::str::FromStr;
use time::OffsetDateTime;

/// Expected dimensionality of stored `vector(128)` face embeddings.
pub const EMBEDDING_DIM: usize = 128;

/// Verification disposition attached to a persisted face embedding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddingStatus {
    /// Embedding belongs to a verified/clean identity session.
    Verified,
    /// Embedding belongs to a blocked/fraud-flagged identity session.
    Blocked,
}

impl EmbeddingStatus {
    /// Canonical lowercase snake_case status string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for EmbeddingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EmbeddingStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "verified" => Ok(Self::Verified),
            "blocked" => Ok(Self::Blocked),
            _ => Err(format!("unknown embedding status '{s}'")),
        }
    }
}

/// Parameters for persisting or updating a session's face embedding.
#[derive(Debug, Clone)]
pub struct NewFaceEmbedding<'a> {
    /// Embedding row ID (e.g. `emb_...`).
    pub id: &'a str,
    /// Owning session ID (`ses_...`).
    pub session_id: &'a SessionId,
    /// Face recognition model identifier (e.g. `sface_2021dec`).
    pub model_id: &'a str,
    /// 128-dimensional L2-normalized embedding slice.
    pub embedding: &'a [f32],
    /// Optional tenant-scoped HMAC-SHA256 hashed NIK.
    pub nik_hash: Option<&'a [u8]>,
    /// Embedding status (`verified` or `blocked`).
    pub status: EmbeddingStatus,
}

/// Persisted face embedding metadata record.
#[derive(Debug, Clone)]
pub struct FaceEmbeddingRecord {
    /// Embedding row ID.
    pub id: String,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Owning session ID (`ses_...`).
    pub session_id: SessionId,
    /// Face recognition model identifier.
    pub model_id: String,
    /// Optional tenant-scoped HMAC-SHA256 hashed NIK.
    pub nik_hash: Option<Vec<u8>>,
    /// Embedding status (`verified` or `blocked`).
    pub status: EmbeddingStatus,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
}

/// Nearest-neighbor match returned by pgvector cosine kNN search.
#[derive(Debug, Clone, PartialEq)]
pub struct FaceEmbeddingMatch {
    /// Matching embedding row ID.
    pub id: String,
    /// Matching session ID.
    pub session_id: SessionId,
    /// Cosine similarity (`1.0 - cosine_distance`), typically in `[-1.0, 1.0]`.
    pub similarity: f32,
    /// Embedding status (`verified` or `blocked`).
    pub status: EmbeddingStatus,
    /// Optional tenant-scoped HMAC-SHA256 hashed NIK.
    pub nik_hash: Option<Vec<u8>>,
}

struct FaceEmbeddingRow {
    id: String,
    tenant_id: String,
    session_id: String,
    model_id: String,
    nik_hash: Option<Vec<u8>>,
    status: String,
    created_at: OffsetDateTime,
}

impl TryFrom<FaceEmbeddingRow> for FaceEmbeddingRecord {
    type Error = StorageError;

    fn try_from(row: FaceEmbeddingRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            session_id: SessionId::from_str(&row.session_id)?,
            model_id: row.model_id,
            nik_hash: row.nik_hash,
            status: EmbeddingStatus::from_str(&row.status).map_err(StorageError::InvalidEnum)?,
            created_at: row.created_at,
        })
    }
}

struct FaceEmbeddingMatchRow {
    id: String,
    session_id: String,
    similarity: f64,
    status: String,
    nik_hash: Option<Vec<u8>>,
}

impl TryFrom<FaceEmbeddingMatchRow> for FaceEmbeddingMatch {
    type Error = StorageError;

    fn try_from(row: FaceEmbeddingMatchRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            session_id: SessionId::from_str(&row.session_id)?,
            similarity: row.similarity as f32,
            status: EmbeddingStatus::from_str(&row.status).map_err(StorageError::InvalidEnum)?,
            nik_hash: row.nik_hash,
        })
    }
}

/// Validate a 128-dimensional finite embedding vector and format it as pgvector text (`[v0,v1,...]`).
pub fn format_pgvector(embedding: &[f32]) -> Result<String, StorageError> {
    if embedding.len() != EMBEDDING_DIM {
        return Err(StorageError::Database(sqlx::Error::Protocol(format!(
            "expected {EMBEDDING_DIM}-dimensional embedding, got {}",
            embedding.len()
        ))));
    }

    let mut out = String::with_capacity(EMBEDDING_DIM * 12 + 2);
    out.push('[');
    for (idx, val) in embedding.iter().enumerate() {
        if !val.is_finite() {
            return Err(StorageError::Database(sqlx::Error::Protocol(format!(
                "embedding value at index {idx} is not finite"
            ))));
        }
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{val}");
    }
    out.push(']');
    Ok(out)
}

/// Upsert the face embedding for `(tenant_id, session_id)` inside a transaction.
///
/// Locks the owning `sessions` row `FOR UPDATE` so concurrent retries for the same session
/// serialize cleanly without requiring a `UNIQUE (session_id)` constraint on `face_embeddings`.
pub async fn upsert_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    input: &NewFaceEmbedding<'_>,
) -> Result<FaceEmbeddingRecord, StorageError> {
    let vec_text = format_pgvector(input.embedding)?;
    let tid_str = tenant_id.to_string();
    let sid_str = input.session_id.to_string();
    let status_str = input.status.as_str();

    let mut tx = db.pool().begin().await?;

    sqlx::query_scalar!(
        "SELECT id FROM sessions WHERE id = $1 AND tenant_id = $2 FOR UPDATE",
        sid_str,
        tid_str,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound)?;

    let existing_id = sqlx::query_scalar!(
        r#"
        SELECT id
        FROM face_embeddings
        WHERE tenant_id = $1 AND session_id = $2
        ORDER BY created_at ASC
        LIMIT 1
        "#,
        tid_str,
        sid_str,
    )
    .fetch_optional(&mut *tx)
    .await?;

    let row = if let Some(existing_id) = existing_id {
        sqlx::query_as!(
            FaceEmbeddingRow,
            r#"
            UPDATE face_embeddings
            SET model_id = $3,
                embedding = $4::text::vector,
                nik_hash = $5,
                status = $6
            WHERE id = $1 AND tenant_id = $2
            RETURNING id, tenant_id, session_id, model_id, nik_hash, status, created_at
            "#,
            existing_id,
            tid_str,
            input.model_id,
            vec_text,
            input.nik_hash,
            status_str,
        )
        .fetch_one(&mut *tx)
        .await?
    } else {
        sqlx::query_as!(
            FaceEmbeddingRow,
            r#"
            INSERT INTO face_embeddings (id, tenant_id, session_id, model_id, embedding, nik_hash, status)
            VALUES ($1, $2, $3, $4, $5::text::vector, $6, $7)
            RETURNING id, tenant_id, session_id, model_id, nik_hash, status, created_at
            "#,
            input.id,
            tid_str,
            sid_str,
            input.model_id,
            vec_text,
            input.nik_hash,
            status_str,
        )
        .fetch_one(&mut *tx)
        .await?
    };

    tx.commit().await?;
    row.try_into()
}

/// Find the top-`k` nearest embeddings in `tenant_id` (excluding `exclude_session_id`) for `model_id`
/// ordered by cosine distance ascending using the HNSW `vector_cosine_ops` index.
pub async fn find_nearest(
    db: &DbPool,
    tenant_id: &TenantId,
    exclude_session_id: &SessionId,
    model_id: &str,
    embedding: &[f32],
    top_k: i64,
) -> Result<Vec<FaceEmbeddingMatch>, StorageError> {
    let vec_text = format_pgvector(embedding)?;
    if top_k <= 0 {
        return Ok(Vec::new());
    }

    let tid_str = tenant_id.to_string();
    let exclude_str = exclude_session_id.to_string();

    let rows = sqlx::query_as!(
        FaceEmbeddingMatchRow,
        r#"
        SELECT
            id,
            session_id,
            (1.0 - (embedding <=> $4::text::vector))::float8 AS "similarity!",
            status,
            nik_hash
        FROM face_embeddings
        WHERE tenant_id = $1
          AND session_id <> $2
          AND model_id = $3
        ORDER BY (embedding <=> $4::text::vector) ASC
        LIMIT $5
        "#,
        tid_str,
        exclude_str,
        model_id,
        vec_text,
        top_k,
    )
    .fetch_all(db.pool())
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}

/// Delete all face embeddings associated with `(tenant_id, session_id)`.
pub async fn delete_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<u64, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();

    let res = sqlx::query!(
        r#"
        DELETE FROM face_embeddings
        WHERE tenant_id = $1 AND session_id = $2
        "#,
        tid_str,
        sid_str,
    )
    .execute(db.pool())
    .await?;

    Ok(res.rows_affected())
}

/// Mark all stored face embeddings for `(tenant_id, session_id)` as `blocked` for fraud dedup.
pub async fn mark_blocked_for_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<u64, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();

    let res = sqlx::query!(
        r#"
        UPDATE face_embeddings
        SET status = 'blocked'
        WHERE tenant_id = $1 AND session_id = $2
        "#,
        tid_str,
        sid_str,
    )
    .execute(db.pool())
    .await?;

    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedding_status_roundtrip() {
        for status in [EmbeddingStatus::Verified, EmbeddingStatus::Blocked] {
            let s = status.to_string();
            assert_eq!(EmbeddingStatus::from_str(&s), Ok(status));
        }
        assert!(EmbeddingStatus::from_str("unknown").is_err());
    }

    #[test]
    fn format_pgvector_validates_len_and_finiteness() {
        assert!(format_pgvector(&[0.0; 127]).is_err());
        assert!(format_pgvector(&[0.0; 129]).is_err());

        let mut bad = [0.0_f32; 128];
        bad[42] = f32::NAN;
        assert!(format_pgvector(&bad).is_err());
        bad[42] = f32::INFINITY;
        assert!(format_pgvector(&bad).is_err());

        let mut good = [0.0_f32; 128];
        good[0] = 1.0;
        good[127] = -0.5;
        let formatted = format_pgvector(&good).expect("valid 128-dim vector");
        assert!(formatted.starts_with("[1,0,"));
        assert!(formatted.ends_with(",-0.5]"));
    }
}

#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    use super::*;
    use crate::sessions::{self, NewSession};
    use crate::tenants::{self, NewTenant};
    use ekyc_core::{ArtifactId, Workflow};
    use time::Duration;

    fn db_url() -> String {
        std::env::var("EKYC_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://ekyc:ekyc@127.0.0.1:5432/ekyc".to_owned())
    }

    async fn create_tenant_and_session(db: &DbPool, name: &str) -> (TenantId, SessionId) {
        let tid = TenantId::new();
        tenants::create(
            db,
            &NewTenant {
                id: &tid,
                name,
                kek_ref: "local:test-kek",
                retention_days: 30,
                default_policy: "default-financial",
                webhook_url: None,
                webhook_secret: None,
                allow_unmask_nik: false,
            },
        )
        .await
        .expect("create tenant");

        let sid = SessionId::new();
        let doc_types = vec!["ktp_el".to_owned()];
        sessions::create(
            db,
            &tid,
            &NewSession {
                id: &sid,
                reference_id: None,
                workflow: Workflow::KtpSelfie,
                document_types: &doc_types,
                policy_version: Some("default-financial@1"),
                redirect_url: None,
                webhook_url: None,
                locale: "id-ID",
                subject_ref: None,
                metadata: None,
                expires_at: OffsetDateTime::now_utc() + Duration::minutes(15),
            },
        )
        .await
        .expect("create session");

        (tid, sid)
    }

    async fn create_session_for_tenant(db: &DbPool, tid: &TenantId) -> SessionId {
        let sid = SessionId::new();
        let doc_types = vec!["ktp_el".to_owned()];
        sessions::create(
            db,
            tid,
            &NewSession {
                id: &sid,
                reference_id: None,
                workflow: Workflow::KtpSelfie,
                document_types: &doc_types,
                policy_version: Some("default-financial@1"),
                redirect_url: None,
                webhook_url: None,
                locale: "id-ID",
                subject_ref: None,
                metadata: None,
                expires_at: OffsetDateTime::now_utc() + Duration::minutes(15),
            },
        )
        .await
        .expect("create session");
        sid
    }

    fn unit_vec(dim_a: usize, weight_a: f32, dim_b: usize, weight_b: f32) -> [f32; 128] {
        let mut v = [0.0_f32; 128];
        v[dim_a] = weight_a;
        v[dim_b] = weight_b;
        let norm = (v.iter().map(|x| x * x).sum::<f32>()).sqrt();
        for x in &mut v {
            *x /= norm;
        }
        v
    }

    #[tokio::test]
    async fn upsert_knn_ordering_and_tenant_isolation() {
        let db = DbPool::connect(&db_url()).await.expect("connect");
        db.migrate().await.expect("migrate");

        let (tenant_a, ses_query) = create_tenant_and_session(&db, "emb-tenant-a").await;
        let ses_close = create_session_for_tenant(&db, &tenant_a).await;
        let ses_far = create_session_for_tenant(&db, &tenant_a).await;
        let (tenant_b, ses_other_tenant) = create_tenant_and_session(&db, "emb-tenant-b").await;

        let emb_query = unit_vec(0, 1.0, 1, 0.0);
        let emb_close = unit_vec(0, 0.9, 1, 0.435_889_9);
        let emb_far = unit_vec(0, 0.1, 1, 0.994_987_4);

        let id_close = format!("emb_{}", ArtifactId::new().as_ulid());
        let id_far = format!("emb_{}", ArtifactId::new().as_ulid());
        let id_query = format!("emb_{}", ArtifactId::new().as_ulid());
        let id_other = format!("emb_{}", ArtifactId::new().as_ulid());

        upsert_for_session(
            &db,
            &tenant_a,
            &NewFaceEmbedding {
                id: &id_close,
                session_id: &ses_close,
                model_id: "sface_2021dec",
                embedding: &emb_close,
                nik_hash: Some(b"hash-close"),
                status: EmbeddingStatus::Verified,
            },
        )
        .await
        .expect("upsert close");

        // Upserting the same session again updates in place rather than inserting a duplicate.
        let updated_far = upsert_for_session(
            &db,
            &tenant_a,
            &NewFaceEmbedding {
                id: &id_far,
                session_id: &ses_far,
                model_id: "sface_2021dec",
                embedding: &emb_close,
                nik_hash: None,
                status: EmbeddingStatus::Verified,
            },
        )
        .await
        .expect("insert far");

        let updated_far_2 = upsert_for_session(
            &db,
            &tenant_a,
            &NewFaceEmbedding {
                id: &format!("emb_{}", ArtifactId::new().as_ulid()),
                session_id: &ses_far,
                model_id: "sface_2021dec",
                embedding: &emb_far,
                nik_hash: Some(b"hash-far"),
                status: EmbeddingStatus::Blocked,
            },
        )
        .await
        .expect("update far");
        assert_eq!(updated_far_2.id, updated_far.id);
        assert_eq!(updated_far_2.status, EmbeddingStatus::Blocked);

        upsert_for_session(
            &db,
            &tenant_a,
            &NewFaceEmbedding {
                id: &id_query,
                session_id: &ses_query,
                model_id: "sface_2021dec",
                embedding: &emb_query,
                nik_hash: None,
                status: EmbeddingStatus::Verified,
            },
        )
        .await
        .expect("upsert query");

        // Identical vector in another tenant must remain invisible to tenant_a.
        upsert_for_session(
            &db,
            &tenant_b,
            &NewFaceEmbedding {
                id: &id_other,
                session_id: &ses_other_tenant,
                model_id: "sface_2021dec",
                embedding: &emb_query,
                nik_hash: None,
                status: EmbeddingStatus::Verified,
            },
        )
        .await
        .expect("upsert other tenant");

        let matches = find_nearest(&db, &tenant_a, &ses_query, "sface_2021dec", &emb_query, 5)
            .await
            .expect("find nearest");

        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].session_id, ses_close);
        assert_eq!(matches[0].status, EmbeddingStatus::Verified);
        assert_eq!(matches[1].session_id, ses_far);
        assert_eq!(matches[1].status, EmbeddingStatus::Blocked);
        assert!(matches[0].similarity > matches[1].similarity);
        assert!((matches[0].similarity - 0.9).abs() < 0.01);

        let deleted = delete_for_session(&db, &tenant_a, &ses_far)
            .await
            .expect("delete far");
        assert_eq!(deleted, 1);

        let after_delete = find_nearest(&db, &tenant_a, &ses_query, "sface_2021dec", &emb_query, 5)
            .await
            .expect("find nearest after delete");
        assert_eq!(after_delete.len(), 1);
        assert_eq!(after_delete[0].session_id, ses_close);
    }
}
