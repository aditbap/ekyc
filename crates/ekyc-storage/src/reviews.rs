//! Manual review queue repository with atomic claim locking, release, and completion.

use crate::db::DbPool;
use crate::error::StorageError;
use ekyc_core::{ReviewId, SessionId, TenantId};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::fmt;
use std::str::FromStr;
use time::OffsetDateTime;

/// Lifecycle state of a [`ReviewRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    /// Queued and available to be claimed by any reviewer.
    Open,
    /// Currently claimed by a reviewer with a time-bounded lock.
    Claimed,
    /// Review completed with a final decision note.
    Done,
}

impl ReviewStatus {
    /// Canonical lowercase snake_case status string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::Done => "done",
        }
    }
}

impl fmt::Display for ReviewStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReviewStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "claimed" => Ok(Self::Claimed),
            "done" => Ok(Self::Done),
            _ => Err(format!("unknown review status '{s}'")),
        }
    }
}

/// Persisted manual review queue item.
#[derive(Debug, Clone)]
pub struct ReviewRecord {
    /// Review ID (`rev_...`).
    pub id: ReviewId,
    /// Owning tenant ID (`ten_...`).
    pub tenant_id: TenantId,
    /// Associated session ID (`ses_...`).
    pub session_id: SessionId,
    /// Current review lifecycle state.
    pub status: ReviewStatus,
    /// Reviewer identifier holding or having held the lock.
    pub claimed_by: Option<String>,
    /// Timestamp when the active lock was acquired.
    pub claimed_at: Option<OffsetDateTime>,
    /// Reviewer note recorded upon completion.
    pub note: Option<String>,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

struct ReviewRow {
    id: String,
    tenant_id: String,
    session_id: String,
    status: String,
    claimed_by: Option<String>,
    claimed_at: Option<OffsetDateTime>,
    note: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl TryFrom<ReviewRow> for ReviewRecord {
    type Error = StorageError;

    fn try_from(row: ReviewRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: ReviewId::from_str(&row.id)?,
            tenant_id: TenantId::from_str(&row.tenant_id)?,
            session_id: SessionId::from_str(&row.session_id)?,
            status: ReviewStatus::from_str(&row.status).map_err(StorageError::InvalidEnum)?,
            claimed_by: row.claimed_by,
            claimed_at: row.claimed_at,
            note: row.note,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Insert an `open` review row for `(tenant_id, session_id)` if one does not already exist,
/// executing on an existing PostgreSQL connection/transaction.
pub async fn create_open_if_missing_in_tx(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Option<ReviewRecord>, StorageError> {
    let id_str = ReviewId::new().to_string();
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();

    let row = sqlx::query_as!(
        ReviewRow,
        r#"
        INSERT INTO reviews (id, tenant_id, session_id, status)
        VALUES ($1, $2, $3, 'open')
        ON CONFLICT (session_id) DO NOTHING
        RETURNING id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        "#,
        id_str,
        tid_str,
        sid_str,
    )
    .fetch_optional(conn)
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Insert an `open` review row for `(tenant_id, session_id)` if one does not already exist.
///
/// Returns `Ok(None)` when a review row already exists for `session_id`.
pub async fn create_open_if_missing(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Option<ReviewRecord>, StorageError> {
    let mut conn = db.pool().acquire().await?;
    create_open_if_missing_in_tx(&mut conn, tenant_id, session_id).await
}

/// List manual reviews optionally filtered by `tenant_id` and `status`, ordered oldest-first.
pub async fn list(
    db: &DbPool,
    tenant_id: Option<&TenantId>,
    status: Option<ReviewStatus>,
    limit: i64,
) -> Result<Vec<ReviewRecord>, StorageError> {
    if limit <= 0 {
        return Ok(Vec::new());
    }

    let tid_opt = tenant_id.map(ToString::to_string);
    let status_opt = status.map(|s| s.as_str());

    let rows = sqlx::query_as!(
        ReviewRow,
        r#"
        SELECT id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        FROM reviews
        WHERE ($1::text IS NULL OR tenant_id = $1)
          AND ($2::text IS NULL OR status = $2)
        ORDER BY created_at ASC
        LIMIT $3
        "#,
        tid_opt.as_deref(),
        status_opt,
        limit,
    )
    .fetch_all(db.pool())
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}

/// Fetch a review by its primary key `review_id`.
pub async fn get_by_id(
    db: &DbPool,
    review_id: &ReviewId,
) -> Result<Option<ReviewRecord>, StorageError> {
    let id_str = review_id.to_string();
    let row = sqlx::query_as!(
        ReviewRow,
        r#"
        SELECT id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        FROM reviews
        WHERE id = $1
        "#,
        id_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Fetch a review by `(tenant_id, session_id)`.
pub async fn get_by_session(
    db: &DbPool,
    tenant_id: &TenantId,
    session_id: &SessionId,
) -> Result<Option<ReviewRecord>, StorageError> {
    let tid_str = tenant_id.to_string();
    let sid_str = session_id.to_string();
    let row = sqlx::query_as!(
        ReviewRow,
        r#"
        SELECT id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        FROM reviews
        WHERE tenant_id = $1 AND session_id = $2
        "#,
        tid_str,
        sid_str,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Atomically claim a review for `reviewer_id` with a lock TTL of `lock_ttl_secs`.
///
/// Succeeds if the review is `open`, or if it is `claimed` by the same `reviewer_id`,
/// or if the existing claim has expired (`claimed_at < now() - make_interval(secs => $3)`).
/// Returns `Ok(None)` when the review does not exist, is already `done`, or is actively
/// claimed by another reviewer.
pub async fn claim(
    db: &DbPool,
    review_id: &ReviewId,
    reviewer_id: &str,
    lock_ttl_secs: i64,
) -> Result<Option<ReviewRecord>, StorageError> {
    let id_str = review_id.to_string();
    let ttl_secs = lock_ttl_secs.max(0) as f64;

    let row = sqlx::query_as!(
        ReviewRow,
        r#"
        UPDATE reviews
        SET status = 'claimed',
            claimed_by = $2,
            claimed_at = now(),
            updated_at = now()
        WHERE id = $1
          AND (
              status = 'open'
              OR (
                  status = 'claimed'
                  AND (
                      claimed_by = $2
                      OR claimed_at < now() - make_interval(secs => $3::float8)
                  )
              )
          )
        RETURNING id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        "#,
        id_str,
        reviewer_id,
        ttl_secs,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Release a claimed review back to `open` if `reviewer_id` currently holds the claim.
///
/// Returns `Ok(None)` when the review does not exist, is not `claimed`, or is claimed by someone else.
pub async fn release(
    db: &DbPool,
    review_id: &ReviewId,
    reviewer_id: &str,
) -> Result<Option<ReviewRecord>, StorageError> {
    let id_str = review_id.to_string();

    let row = sqlx::query_as!(
        ReviewRow,
        r#"
        UPDATE reviews
        SET status = 'open',
            claimed_by = NULL,
            claimed_at = NULL,
            updated_at = now()
        WHERE id = $1
          AND status = 'claimed'
          AND claimed_by = $2
        RETURNING id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        "#,
        id_str,
        reviewer_id,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

/// Mark a claimed review as `done` with `note` if `reviewer_id` currently holds the active claim.
///
/// Returns `Ok(None)` when the review does not exist, is not `claimed`, or is claimed by someone else.
pub async fn complete(
    db: &DbPool,
    review_id: &ReviewId,
    reviewer_id: &str,
    note: &str,
) -> Result<Option<ReviewRecord>, StorageError> {
    let id_str = review_id.to_string();

    let row = sqlx::query_as!(
        ReviewRow,
        r#"
        UPDATE reviews
        SET status = 'done',
            note = $3,
            updated_at = now()
        WHERE id = $1
          AND status = 'claimed'
          AND claimed_by = $2
        RETURNING id, tenant_id, session_id, status, claimed_by, claimed_at, note, created_at, updated_at
        "#,
        id_str,
        reviewer_id,
        note,
    )
    .fetch_optional(db.pool())
    .await?;

    row.map(TryInto::try_into).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_status_roundtrip() {
        for status in [
            ReviewStatus::Open,
            ReviewStatus::Claimed,
            ReviewStatus::Done,
        ] {
            let s = status.to_string();
            assert_eq!(ReviewStatus::from_str(&s), Ok(status));
        }
        assert!(ReviewStatus::from_str("pending").is_err());
    }
}

#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    use super::*;
    use crate::sessions::{self, NewSession};
    use crate::tenants::{self, NewTenant};
    use ekyc_core::Workflow;
    use time::Duration;

    fn db_url() -> String {
        std::env::var("EKYC_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://ekyc:ekyc@127.0.0.1:5432/ekyc".to_owned())
    }

    async fn setup_session(db: &DbPool, name: &str) -> (TenantId, SessionId) {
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

    #[tokio::test]
    async fn review_claim_mutual_exclusion_release_and_complete() {
        let db = DbPool::connect(&db_url()).await.expect("connect");
        db.migrate().await.expect("migrate");

        let (tenant_id, session_id) = setup_session(&db, "review-tenant").await;

        let created = create_open_if_missing(&db, &tenant_id, &session_id)
            .await
            .expect("create open")
            .expect("new review created");
        assert_eq!(created.status, ReviewStatus::Open);

        // Idempotent duplicate creation returns None.
        assert!(
            create_open_if_missing(&db, &tenant_id, &session_id)
                .await
                .expect("idempotent create")
                .is_none()
        );

        let fetched = get_by_session(&db, &tenant_id, &session_id)
            .await
            .expect("get_by_session")
            .expect("review exists");
        assert_eq!(fetched.id, created.id);

        let listed = list(&db, Some(&tenant_id), Some(ReviewStatus::Open), 10)
            .await
            .expect("list open");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        // Reviewer A acquires lock.
        let claimed_a = claim(&db, &created.id, "reviewer-a", 300)
            .await
            .expect("claim a")
            .expect("reviewer-a claimed");
        assert_eq!(claimed_a.status, ReviewStatus::Claimed);
        assert_eq!(claimed_a.claimed_by.as_deref(), Some("reviewer-a"));

        // Reviewer B cannot claim while reviewer A holds an active lock.
        assert!(
            claim(&db, &created.id, "reviewer-b", 300)
                .await
                .expect("claim b while locked")
                .is_none()
        );

        // Reviewer B cannot release reviewer A's lock.
        assert!(
            release(&db, &created.id, "reviewer-b")
                .await
                .expect("release b")
                .is_none()
        );

        // Reviewer A releases lock back to open.
        let released = release(&db, &created.id, "reviewer-a")
            .await
            .expect("release a")
            .expect("released");
        assert_eq!(released.status, ReviewStatus::Open);
        assert!(released.claimed_by.is_none());

        // Reviewer B can now claim and complete.
        let claimed_b = claim(&db, &created.id, "reviewer-b", 300)
            .await
            .expect("claim b")
            .expect("reviewer-b claimed");
        assert_eq!(claimed_b.status, ReviewStatus::Claimed);

        let done = complete(&db, &created.id, "reviewer-b", "verified identity manually")
            .await
            .expect("complete b")
            .expect("completed");
        assert_eq!(done.status, ReviewStatus::Done);
        assert_eq!(done.note.as_deref(), Some("verified identity manually"));

        // Once done, no reviewer can claim it.
        assert!(
            claim(&db, &created.id, "reviewer-a", 0)
                .await
                .expect("claim after done")
                .is_none()
        );

        let by_id = get_by_id(&db, &created.id)
            .await
            .expect("get_by_id")
            .expect("exists");
        assert_eq!(by_id.status, ReviewStatus::Done);
    }
}
