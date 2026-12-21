//! Shared application state and storage/readiness abstractions.

use crate::middleware::rate_limit::RateLimiter;
use crate::queue::JobQueue;
use crate::settings::Settings;
use async_trait::async_trait;
use ekyc_core::{
    ArtifactId, DeliveryId, ReviewId, SessionId, SessionStatus, TenantId, TransitionError,
    transition,
};
use ekyc_security::envelope::{artifact_aad, decrypt_artifact, encrypt_artifact};
use ekyc_security::kms::Kms;
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::artifacts::{ArtifactRecord, NewArtifact};
use ekyc_storage::credentials::CredentialRecord;
use ekyc_storage::idempotency::IdempotencyRecord;
use ekyc_storage::results::{CheckResultRecord, DecisionRecord, NewDecision};
use ekyc_storage::reviews::{ReviewRecord, ReviewStatus};
use ekyc_storage::sessions::{NewSession, SessionRecord};
use ekyc_storage::tenants::TenantRecord;
use ekyc_storage::webhooks::{NewWebhookDelivery, WebhookDeliveryRecord, WebhookStatus};
use ekyc_storage::{
    BlobContext, BlobStore, DbPool, StorageError, StoredBlob, artifacts, audit,
    canonical_object_key, credentials, embeddings, idempotency, results, reviews, sessions,
    tenants, webhooks,
};
use metrics_exporter_prometheus::PrometheusHandle;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

/// Lookup abstraction for active tenant API credentials.
#[async_trait]
pub trait AuthStore: Send + Sync {
    /// Fetch an active (non-revoked) credential by its 8-character `key_prefix`.
    async fn find_active_credential_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<CredentialRecord>, StorageError>;
}

#[async_trait]
impl AuthStore for DbPool {
    async fn find_active_credential_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<CredentialRecord>, StorageError> {
        credentials::find_active_by_prefix(self, prefix).await
    }
}

/// Storage abstraction for HTTP POST idempotency keys.
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// Look up an active idempotency entry for `(tenant_id, key)`.
    async fn get(
        &self,
        tenant_id: &TenantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StorageError>;

    /// Persist an idempotency record until `expires_at`.
    async fn put(
        &self,
        tenant_id: &TenantId,
        key: &str,
        request_hash: &[u8],
        status_code: i16,
        response_body: &serde_json::Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError>;
}

#[async_trait]
impl IdempotencyStore for DbPool {
    async fn get(
        &self,
        tenant_id: &TenantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        idempotency::get(self, tenant_id, key).await
    }

    async fn put(
        &self,
        tenant_id: &TenantId,
        key: &str,
        request_hash: &[u8],
        status_code: i16,
        response_body: &serde_json::Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        idempotency::put(
            self,
            tenant_id,
            key,
            request_hash,
            status_code,
            response_body,
            expires_at,
        )
        .await
    }
}

/// Tenant-scoped persistence abstraction for verification sessions, artifacts, results, and audit logs.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Fetch a tenant record by ID.
    async fn get_tenant(&self, tenant_id: &TenantId) -> Result<Option<TenantRecord>, StorageError>;

    /// Create a new verification session in `created` status.
    async fn create_session(
        &self,
        tenant_id: &TenantId,
        input: &NewSession<'_>,
    ) -> Result<SessionRecord, StorageError>;

    /// Fetch a session owned by `tenant_id`.
    async fn get_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, StorageError>;

    /// Validate and apply a status transition on `(tenant_id, session_id)`.
    async fn update_session_status(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        from: SessionStatus,
        to: SessionStatus,
    ) -> Result<SessionRecord, StorageError>;

    /// Persist a liveness challenge nonce, wrapped capture key, and challenge steps.
    async fn set_challenge(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        nonce: &[u8],
        capture_key_wrapped: &[u8],
        steps: &[String],
        challenge_expires_at: OffsetDateTime,
    ) -> Result<SessionRecord, StorageError>;

    /// Persist SDK-reported `capture_channel` on a session.
    async fn update_capture_channel(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        channel: &str,
    ) -> Result<SessionRecord, StorageError>;

    /// Persist an artifact metadata row.
    async fn create_artifact(
        &self,
        tenant_id: &TenantId,
        input: &NewArtifact<'_>,
    ) -> Result<ArtifactRecord, StorageError>;

    /// List active (non-deleted) artifacts for a session.
    async fn list_artifacts(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<ArtifactRecord>, StorageError>;

    /// Soft-delete all active artifacts for a session and return their object keys.
    async fn soft_delete_artifacts_for_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<String>, StorageError>;

    /// Soft-delete active artifacts of a specific `kind` for a session and return their object keys.
    async fn soft_delete_artifacts_for_session_kind(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        kind: &str,
    ) -> Result<Vec<String>, StorageError>;

    /// Delete persisted face embeddings and document fingerprints for a session.
    async fn delete_biometrics_for_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<(), StorageError>;

    /// List check results for a session.
    async fn list_check_results(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<CheckResultRecord>, StorageError>;

    /// Fetch final decision for a session, if decided.
    async fn get_decision(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Option<DecisionRecord>, StorageError>;

    /// Append a tamper-evident audit log entry.
    async fn append_audit(
        &self,
        tenant_id: Option<&TenantId>,
        actor: &str,
        action: &str,
        target: &str,
        payload_hash: &[u8],
    ) -> Result<(), StorageError>;

    /// List manual review queue items optionally filtered by tenant and status.
    async fn list_reviews(
        &self,
        tenant_id: Option<&TenantId>,
        status: Option<ReviewStatus>,
        limit: i64,
    ) -> Result<Vec<ReviewRecord>, StorageError>;

    /// Fetch a manual review item by its ID.
    async fn get_review_by_id(
        &self,
        review_id: &ReviewId,
    ) -> Result<Option<ReviewRecord>, StorageError>;

    /// Atomically claim a manual review lock for `reviewer_id` with `lock_ttl_secs`.
    async fn claim_review(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
        lock_ttl_secs: i64,
    ) -> Result<Option<ReviewRecord>, StorageError>;

    /// Release an active manual review lock held by `reviewer_id`.
    async fn release_review(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
    ) -> Result<Option<ReviewRecord>, StorageError>;

    /// Fetch an active (non-deleted) artifact by `(tenant_id, artifact_id)`.
    async fn get_artifact_by_id(
        &self,
        tenant_id: &TenantId,
        artifact_id: &ArtifactId,
    ) -> Result<Option<ArtifactRecord>, StorageError>;

    /// Fetch a session by `session_id` across tenants (for internal reviewer tools).
    async fn get_session_by_id(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, StorageError>;

    /// Record a manual reviewer decision, transitioning session `manual_review -> approved|rejected`,
    /// updating the decision, completing the review, optionally creating a webhook delivery,
    /// and appending an audit log entry (`review.decided`).
    #[allow(clippy::too_many_arguments)]
    async fn record_reviewer_decision(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
        outcome: &str,
        reason_codes: &[String],
        note: &str,
        webhook_payload: Option<(&str, &str, &str)>,
        audit_payload_hash: &[u8],
    ) -> Result<ReviewRecord, StorageError>;

    /// Mark session biometrics (`face`, `document`, or `both`) as blocked and append an audit entry (`review.blocklist`).
    async fn blocklist_session_biometrics(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        reviewer_id: &str,
        target: &str,
        audit_payload_hash: &[u8],
    ) -> Result<(), StorageError>;
}

#[async_trait]
impl SessionStore for DbPool {
    async fn get_tenant(&self, tenant_id: &TenantId) -> Result<Option<TenantRecord>, StorageError> {
        tenants::get(self, tenant_id).await
    }

    async fn create_session(
        &self,
        tenant_id: &TenantId,
        input: &NewSession<'_>,
    ) -> Result<SessionRecord, StorageError> {
        sessions::create(self, tenant_id, input).await
    }

    async fn get_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, StorageError> {
        sessions::get(self, tenant_id, session_id).await
    }

    async fn update_session_status(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        from: SessionStatus,
        to: SessionStatus,
    ) -> Result<SessionRecord, StorageError> {
        sessions::update_status(self, tenant_id, session_id, from, to).await
    }

    async fn set_challenge(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        nonce: &[u8],
        capture_key_wrapped: &[u8],
        steps: &[String],
        challenge_expires_at: OffsetDateTime,
    ) -> Result<SessionRecord, StorageError> {
        sessions::set_challenge(
            self,
            tenant_id,
            session_id,
            nonce,
            capture_key_wrapped,
            steps,
            challenge_expires_at,
        )
        .await
    }

    async fn update_capture_channel(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        channel: &str,
    ) -> Result<SessionRecord, StorageError> {
        sessions::update_capture_channel(self, tenant_id, session_id, channel).await
    }

    async fn create_artifact(
        &self,
        tenant_id: &TenantId,
        input: &NewArtifact<'_>,
    ) -> Result<ArtifactRecord, StorageError> {
        artifacts::create(self, tenant_id, input).await
    }

    async fn list_artifacts(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<ArtifactRecord>, StorageError> {
        artifacts::list_for_session(self, tenant_id, session_id).await
    }

    async fn soft_delete_artifacts_for_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<String>, StorageError> {
        artifacts::soft_delete_for_session(self, tenant_id, session_id).await
    }

    async fn soft_delete_artifacts_for_session_kind(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        kind: &str,
    ) -> Result<Vec<String>, StorageError> {
        artifacts::soft_delete_for_session_kind(self, tenant_id, session_id, kind).await
    }

    async fn delete_biometrics_for_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<(), StorageError> {
        artifacts::delete_biometrics_for_session(self, tenant_id, session_id).await
    }

    async fn list_check_results(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<CheckResultRecord>, StorageError> {
        results::list_check_results(self, tenant_id, session_id).await
    }

    async fn get_decision(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Option<DecisionRecord>, StorageError> {
        results::get_decision(self, tenant_id, session_id).await
    }

    async fn append_audit(
        &self,
        tenant_id: Option<&TenantId>,
        actor: &str,
        action: &str,
        target: &str,
        payload_hash: &[u8],
    ) -> Result<(), StorageError> {
        audit::append(self, tenant_id, actor, action, target, payload_hash).await?;
        Ok(())
    }

    async fn list_reviews(
        &self,
        tenant_id: Option<&TenantId>,
        status: Option<ReviewStatus>,
        limit: i64,
    ) -> Result<Vec<ReviewRecord>, StorageError> {
        reviews::list(self, tenant_id, status, limit).await
    }

    async fn get_review_by_id(
        &self,
        review_id: &ReviewId,
    ) -> Result<Option<ReviewRecord>, StorageError> {
        reviews::get_by_id(self, review_id).await
    }

    async fn claim_review(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
        lock_ttl_secs: i64,
    ) -> Result<Option<ReviewRecord>, StorageError> {
        reviews::claim(self, review_id, reviewer_id, lock_ttl_secs).await
    }

    async fn release_review(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
    ) -> Result<Option<ReviewRecord>, StorageError> {
        reviews::release(self, review_id, reviewer_id).await
    }

    async fn get_artifact_by_id(
        &self,
        tenant_id: &TenantId,
        artifact_id: &ArtifactId,
    ) -> Result<Option<ArtifactRecord>, StorageError> {
        artifacts::get(self, tenant_id, artifact_id).await
    }

    async fn get_session_by_id(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, StorageError> {
        let items = reviews::list(self, None, None, 10_000).await?;
        let Some(rev) = items.into_iter().find(|r| r.session_id == *session_id) else {
            return Ok(None);
        };
        sessions::get(self, &rev.tenant_id, session_id).await
    }

    async fn record_reviewer_decision(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
        outcome: &str,
        reason_codes: &[String],
        note: &str,
        webhook_payload: Option<(&str, &str, &str)>,
        audit_payload_hash: &[u8],
    ) -> Result<ReviewRecord, StorageError> {
        let target_status = match outcome {
            "approved" => SessionStatus::Approved,
            "rejected" => SessionStatus::Rejected,
            other => {
                return Err(StorageError::InvalidEnum(format!(
                    "invalid reviewer decision outcome '{other}'"
                )));
            }
        };

        let review = reviews::get_by_id(self, review_id)
            .await?
            .ok_or(StorageError::NotFound)?;

        if review.status != ReviewStatus::Claimed
            || review.claimed_by.as_deref() != Some(reviewer_id)
        {
            return Err(StorageError::Transition(TransitionError {
                from: SessionStatus::ManualReview,
                to: target_status,
            }));
        }

        let session = sessions::get(self, &review.tenant_id, &review.session_id)
            .await?
            .ok_or(StorageError::NotFound)?;
        let _ = transition(session.status, target_status)?;

        let completed = reviews::complete(self, review_id, reviewer_id, note)
            .await?
            .ok_or(StorageError::Transition(TransitionError {
                from: SessionStatus::ManualReview,
                to: target_status,
            }))?;

        sessions::update_status(
            self,
            &review.tenant_id,
            &review.session_id,
            SessionStatus::ManualReview,
            target_status,
        )
        .await?;

        let policy = session
            .policy_version
            .as_deref()
            .unwrap_or("default-financial@1");
        let existing_risk = results::get_decision(self, &review.tenant_id, &review.session_id)
            .await?
            .map_or(0, |d| d.risk_score);
        let _ = results::override_decision_by_reviewer(
            self,
            &review.tenant_id,
            &NewDecision {
                session_id: &review.session_id,
                outcome,
                risk_score: existing_risk,
                reason_codes,
                policy,
                decided_by: reviewer_id,
            },
        )
        .await?;

        if let Some((target_url, event, payload_str)) = webhook_payload {
            let payload_val: serde_json::Value = serde_json::from_str(payload_str)
                .unwrap_or_else(|_| serde_json::json!({ "event": event }));
            let delivery_id = payload_val
                .get("delivery_id")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<DeliveryId>().ok())
                .unwrap_or_default();
            webhooks::create(
                self,
                &review.tenant_id,
                &NewWebhookDelivery {
                    id: &delivery_id,
                    session_id: &review.session_id,
                    event,
                    target_url,
                    payload: &payload_val,
                    next_attempt_at: None,
                },
            )
            .await?;
        }

        audit::append(
            self,
            Some(&review.tenant_id),
            reviewer_id,
            "review.decided",
            &review_id.to_string(),
            audit_payload_hash,
        )
        .await?;

        Ok(completed)
    }

    async fn blocklist_session_biometrics(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        reviewer_id: &str,
        target: &str,
        audit_payload_hash: &[u8],
    ) -> Result<(), StorageError> {
        let _ = sessions::get(self, tenant_id, session_id)
            .await?
            .ok_or(StorageError::NotFound)?;

        if matches!(target, "face" | "both") {
            let _ = embeddings::mark_blocked_for_session(self, tenant_id, session_id).await?;
        }

        audit::append(
            self,
            Some(tenant_id),
            reviewer_id,
            "review.blocklist",
            &session_id.to_string(),
            audit_payload_hash,
        )
        .await?;

        Ok(())
    }
}

/// Readiness probe checking backing dependencies (`Postgres`, `Redis`, `S3`).
#[async_trait]
pub trait ReadinessProbe: Send + Sync {
    /// Verify all backing services are reachable.
    async fn check(&self) -> Result<(), String>;
}

/// Live readiness probe checking PostgreSQL, Redis, and S3/MinIO.
pub struct LiveReadinessProbe {
    /// PostgreSQL connection pool.
    pub db: DbPool,
    /// Redis client.
    pub redis: redis::Client,
    /// S3 encrypted blob store.
    pub blob: Arc<dyn BlobStore>,
}

#[async_trait]
impl ReadinessProbe for LiveReadinessProbe {
    async fn check(&self) -> Result<(), String> {
        self.db
            .health_check()
            .await
            .map_err(|e| format!("postgres: {e}"))?;

        let mut conn = self
            .redis
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| format!("redis ping: {e}"))?;
        if pong != "PONG" {
            return Err(format!("redis unexpected ping response: {pong}"));
        }

        self.blob
            .health_check()
            .await
            .map_err(|e| format!("s3: {e}"))?;

        Ok(())
    }
}

/// Shared state injected into Axum handlers and middleware.
#[derive(Clone)]
pub struct AppState {
    /// Credential store.
    pub auth_store: Arc<dyn AuthStore>,
    /// Idempotency store.
    pub idempotency_store: Arc<dyn IdempotencyStore>,
    /// Session, artifact, result, and audit persistence store.
    pub session_store: Arc<dyn SessionStore>,
    /// Encrypted artifact object store.
    pub blob_store: Arc<dyn BlobStore>,
    /// Key management service for wrapping/unwrapping capture keys and DEKs.
    pub kms: Arc<dyn Kms>,
    /// Pipeline job queue.
    pub job_queue: Arc<dyn JobQueue>,
    /// Rate limiter.
    pub rate_limiter: Arc<dyn RateLimiter>,
    /// Readiness probe.
    pub readiness: Arc<dyn ReadinessProbe>,
    /// PASETO v4.public token issuer.
    pub token_issuer: SessionTokenIssuer,
    /// PASETO v4.public token verifier.
    pub token_verifier: SessionTokenVerifier,
    /// Optional Prometheus metrics handle.
    pub prometheus: Option<PrometheusHandle>,
    /// Service settings.
    pub settings: Settings,
}

/// In-memory [`AuthStore`] for offline unit tests.
#[derive(Default)]
pub struct InMemoryAuthStore {
    creds: Mutex<HashMap<String, CredentialRecord>>,
}

impl InMemoryAuthStore {
    /// Register an active credential in memory.
    pub fn insert(&self, record: CredentialRecord) {
        if let Ok(mut guard) = self.creds.lock() {
            guard.insert(record.key_prefix.clone(), record);
        }
    }
}

#[async_trait]
impl AuthStore for InMemoryAuthStore {
    async fn find_active_credential_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<CredentialRecord>, StorageError> {
        let guard = self
            .creds
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard
            .get(prefix)
            .filter(|c| c.revoked_at.is_none())
            .cloned())
    }
}

/// In-memory [`IdempotencyStore`] for offline unit tests.
#[derive(Default)]
pub struct InMemoryIdempotencyStore {
    entries: Mutex<HashMap<(TenantId, String), IdempotencyRecord>>,
}

#[async_trait]
impl IdempotencyStore for InMemoryIdempotencyStore {
    async fn get(
        &self,
        tenant_id: &TenantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let now = OffsetDateTime::now_utc();
        Ok(guard
            .get(&(*tenant_id, key.to_owned()))
            .filter(|r| r.expires_at > now)
            .cloned())
    }

    async fn put(
        &self,
        tenant_id: &TenantId,
        key: &str,
        request_hash: &[u8],
        status_code: i16,
        response_body: &serde_json::Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        guard.insert(
            (*tenant_id, key.to_owned()),
            IdempotencyRecord {
                request_hash: request_hash.to_vec(),
                status_code,
                response_body: response_body.clone(),
                expires_at,
            },
        );
        Ok(())
    }
}

/// Recorded audit log entry in [`InMemorySessionStore`].
#[derive(Debug, Clone)]
pub struct InMemoryAuditEntry {
    /// Optional owning tenant ID.
    pub tenant_id: Option<TenantId>,
    /// Actor identifier.
    pub actor: String,
    /// Action name.
    pub action: String,
    /// Target identifier.
    pub target: String,
    /// SHA-256 hash of audited payload.
    pub payload_hash: Vec<u8>,
}

/// In-memory [`SessionStore`] for offline unit tests.
#[derive(Default)]
pub struct InMemorySessionStore {
    tenants: Mutex<HashMap<TenantId, TenantRecord>>,
    sessions: Mutex<HashMap<(TenantId, SessionId), SessionRecord>>,
    artifacts: Mutex<HashMap<(TenantId, SessionId), Vec<ArtifactRecord>>>,
    check_results: Mutex<HashMap<(TenantId, SessionId), Vec<CheckResultRecord>>>,
    decisions: Mutex<HashMap<(TenantId, SessionId), DecisionRecord>>,
    reviews: Mutex<HashMap<ReviewId, ReviewRecord>>,
    blocked_biometrics: Mutex<HashMap<(TenantId, SessionId), Vec<String>>>,
    webhook_deliveries: Mutex<Vec<WebhookDeliveryRecord>>,
    audits: Mutex<Vec<InMemoryAuditEntry>>,
}

impl InMemorySessionStore {
    /// Register a tenant configuration in memory.
    pub fn insert_tenant(&self, tenant: TenantRecord) {
        if let Ok(mut guard) = self.tenants.lock() {
            guard.insert(tenant.id, tenant);
        }
    }

    /// Insert or update a check result record for unit tests.
    pub fn insert_check_result(&self, record: CheckResultRecord) {
        if let Ok(mut guard) = self.check_results.lock() {
            let entry = guard
                .entry((record.tenant_id, record.session_id))
                .or_default();
            if let Some(existing) = entry.iter_mut().find(|r| r.module == record.module) {
                *existing = record;
            } else {
                entry.push(record);
            }
        }
    }

    /// Insert a final decision record for unit tests.
    pub fn insert_decision(&self, record: DecisionRecord) {
        if let Ok(mut guard) = self.decisions.lock() {
            guard.insert((record.tenant_id, record.session_id), record);
        }
    }

    /// Insert a manual review queue record for unit tests.
    pub fn insert_review(&self, record: ReviewRecord) {
        if let Ok(mut guard) = self.reviews.lock() {
            guard.insert(record.id, record);
        }
    }

    /// Fetch a manual review record by ID for unit test assertions.
    #[must_use]
    pub fn get_review(&self, review_id: &ReviewId) -> Option<ReviewRecord> {
        self.reviews
            .lock()
            .ok()
            .and_then(|g| g.get(review_id).cloned())
    }

    /// Override `claimed_at` on a stored review for lock expiration tests.
    pub fn set_review_claimed_at(&self, review_id: &ReviewId, claimed_at: OffsetDateTime) {
        if let Ok(mut guard) = self.reviews.lock()
            && let Some(rec) = guard.get_mut(review_id)
        {
            rec.claimed_at = Some(claimed_at);
        }
    }

    /// Return blocklisted biometric targets recorded for `(tenant_id, session_id)`.
    #[must_use]
    pub fn blocked_biometrics(&self, tenant_id: &TenantId, session_id: &SessionId) -> Vec<String> {
        self.blocked_biometrics
            .lock()
            .ok()
            .and_then(|g| g.get(&(*tenant_id, *session_id)).cloned())
            .unwrap_or_default()
    }

    /// Snapshot all recorded webhook deliveries.
    #[must_use]
    pub fn webhook_deliveries(&self) -> Vec<WebhookDeliveryRecord> {
        self.webhook_deliveries
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Override `expires_at` on a stored session for expiration tests.
    pub fn set_session_expires_at(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        expires_at: OffsetDateTime,
    ) {
        if let Ok(mut guard) = self.sessions.lock()
            && let Some(rec) = guard.get_mut(&(*tenant_id, *session_id))
        {
            rec.expires_at = expires_at;
        }
    }

    /// Snapshot all recorded audit entries.
    #[must_use]
    pub fn audit_entries(&self) -> Vec<InMemoryAuditEntry> {
        self.audits.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl SessionStore for InMemorySessionStore {
    async fn get_tenant(&self, tenant_id: &TenantId) -> Result<Option<TenantRecord>, StorageError> {
        let guard = self
            .tenants
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard.get(tenant_id).cloned())
    }

    async fn create_session(
        &self,
        tenant_id: &TenantId,
        input: &NewSession<'_>,
    ) -> Result<SessionRecord, StorageError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let record = SessionRecord {
            id: *input.id,
            tenant_id: *tenant_id,
            reference_id: input.reference_id.map(ToOwned::to_owned),
            workflow: input.workflow,
            status: SessionStatus::Created,
            document_types: input.document_types.to_vec(),
            policy_version: input.policy_version.map(ToOwned::to_owned),
            redirect_url: input.redirect_url.map(ToOwned::to_owned),
            webhook_url: input.webhook_url.map(ToOwned::to_owned),
            locale: input.locale.to_owned(),
            subject_ref: input.subject_ref.map(ToOwned::to_owned),
            metadata: input.metadata.cloned(),
            challenge_nonce: None,
            capture_key_wrapped: None,
            challenge_steps: None,
            challenge_expires_at: None,
            capture_channel: None,
            created_at: OffsetDateTime::now_utc(),
            expires_at: input.expires_at,
            completed_at: None,
        };
        guard.insert((*tenant_id, *input.id), record.clone());
        Ok(record)
    }

    async fn get_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, StorageError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard.get(&(*tenant_id, *session_id)).cloned())
    }

    async fn update_session_status(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        from: SessionStatus,
        to: SessionStatus,
    ) -> Result<SessionRecord, StorageError> {
        let next = transition(from, to)?;
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let rec = guard
            .get_mut(&(*tenant_id, *session_id))
            .filter(|r| r.status == from)
            .ok_or(StorageError::NotFound)?;
        rec.status = next;
        if next.is_terminal() {
            rec.completed_at = Some(OffsetDateTime::now_utc());
        }
        Ok(rec.clone())
    }

    async fn set_challenge(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        nonce: &[u8],
        capture_key_wrapped: &[u8],
        steps: &[String],
        challenge_expires_at: OffsetDateTime,
    ) -> Result<SessionRecord, StorageError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let rec = guard
            .get_mut(&(*tenant_id, *session_id))
            .filter(|r| matches!(r.status, SessionStatus::Created | SessionStatus::Capturing))
            .ok_or(StorageError::NotFound)?;
        rec.challenge_nonce = Some(nonce.to_vec());
        rec.capture_key_wrapped = Some(capture_key_wrapped.to_vec());
        rec.challenge_steps = Some(steps.to_vec());
        rec.challenge_expires_at = Some(challenge_expires_at);
        if rec.status == SessionStatus::Created {
            rec.status = SessionStatus::Capturing;
        }
        Ok(rec.clone())
    }

    async fn update_capture_channel(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        channel: &str,
    ) -> Result<SessionRecord, StorageError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let rec = guard
            .get_mut(&(*tenant_id, *session_id))
            .ok_or(StorageError::NotFound)?;
        rec.capture_channel = Some(channel.to_owned());
        Ok(rec.clone())
    }

    async fn create_artifact(
        &self,
        tenant_id: &TenantId,
        input: &NewArtifact<'_>,
    ) -> Result<ArtifactRecord, StorageError> {
        let mut guard = self
            .artifacts
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let record = ArtifactRecord {
            id: *input.id,
            tenant_id: *tenant_id,
            session_id: *input.session_id,
            kind: input.kind.to_owned(),
            object_key: input.object_key.to_owned(),
            sha256: input.sha256.to_vec(),
            phash: input.phash,
            wrapped_dek: input.wrapped_dek.to_vec(),
            meta: input.meta.cloned(),
            created_at: OffsetDateTime::now_utc(),
            delete_after: input.delete_after,
            deleted_at: None,
        };
        guard
            .entry((*tenant_id, *input.session_id))
            .or_default()
            .push(record.clone());
        Ok(record)
    }

    async fn list_artifacts(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<ArtifactRecord>, StorageError> {
        let guard = self
            .artifacts
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard
            .get(&(*tenant_id, *session_id))
            .map(|list| {
                list.iter()
                    .filter(|a| a.deleted_at.is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn soft_delete_artifacts_for_session(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<String>, StorageError> {
        let mut guard = self
            .artifacts
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let now = OffsetDateTime::now_utc();
        let mut keys = Vec::new();
        if let Some(list) = guard.get_mut(&(*tenant_id, *session_id)) {
            for art in list.iter_mut() {
                if art.deleted_at.is_none() {
                    art.deleted_at = Some(now);
                    keys.push(art.object_key.clone());
                }
            }
        }
        Ok(keys)
    }

    async fn soft_delete_artifacts_for_session_kind(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        kind: &str,
    ) -> Result<Vec<String>, StorageError> {
        let mut guard = self
            .artifacts
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let now = OffsetDateTime::now_utc();
        let mut keys = Vec::new();
        if let Some(list) = guard.get_mut(&(*tenant_id, *session_id)) {
            for art in list.iter_mut() {
                if art.deleted_at.is_none() && art.kind == kind {
                    art.deleted_at = Some(now);
                    keys.push(art.object_key.clone());
                }
            }
        }
        Ok(keys)
    }

    async fn delete_biometrics_for_session(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn list_check_results(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Vec<CheckResultRecord>, StorageError> {
        let guard = self
            .check_results
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard
            .get(&(*tenant_id, *session_id))
            .cloned()
            .unwrap_or_default())
    }

    async fn get_decision(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Result<Option<DecisionRecord>, StorageError> {
        let guard = self
            .decisions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard.get(&(*tenant_id, *session_id)).cloned())
    }

    async fn append_audit(
        &self,
        tenant_id: Option<&TenantId>,
        actor: &str,
        action: &str,
        target: &str,
        payload_hash: &[u8],
    ) -> Result<(), StorageError> {
        let mut guard = self
            .audits
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        guard.push(InMemoryAuditEntry {
            tenant_id: tenant_id.copied(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            target: target.to_owned(),
            payload_hash: payload_hash.to_vec(),
        });
        Ok(())
    }

    async fn list_reviews(
        &self,
        tenant_id: Option<&TenantId>,
        status: Option<ReviewStatus>,
        limit: i64,
    ) -> Result<Vec<ReviewRecord>, StorageError> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let guard = self
            .reviews
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let mut items: Vec<ReviewRecord> = guard
            .values()
            .filter(|r| tenant_id.is_none_or(|t| r.tenant_id == *t))
            .filter(|r| status.is_none_or(|s| r.status == s))
            .cloned()
            .collect();
        items.sort_by_key(|r| r.created_at);
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(items)
    }

    async fn get_review_by_id(
        &self,
        review_id: &ReviewId,
    ) -> Result<Option<ReviewRecord>, StorageError> {
        let guard = self
            .reviews
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard.get(review_id).cloned())
    }

    async fn claim_review(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
        lock_ttl_secs: i64,
    ) -> Result<Option<ReviewRecord>, StorageError> {
        let mut guard = self
            .reviews
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let Some(rec) = guard.get_mut(review_id) else {
            return Ok(None);
        };
        let now = OffsetDateTime::now_utc();
        let ttl = time::Duration::seconds(lock_ttl_secs.max(0));
        let can_claim = match rec.status {
            ReviewStatus::Open => true,
            ReviewStatus::Claimed => {
                rec.claimed_by.as_deref() == Some(reviewer_id)
                    || rec.claimed_at.is_some_and(|ca| ca < now - ttl)
            }
            ReviewStatus::Done => false,
        };
        if !can_claim {
            return Ok(None);
        }
        rec.status = ReviewStatus::Claimed;
        rec.claimed_by = Some(reviewer_id.to_owned());
        rec.claimed_at = Some(now);
        rec.updated_at = now;
        Ok(Some(rec.clone()))
    }

    async fn release_review(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
    ) -> Result<Option<ReviewRecord>, StorageError> {
        let mut guard = self
            .reviews
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let Some(rec) = guard.get_mut(review_id) else {
            return Ok(None);
        };
        if rec.status != ReviewStatus::Claimed || rec.claimed_by.as_deref() != Some(reviewer_id) {
            return Ok(None);
        }
        rec.status = ReviewStatus::Open;
        rec.claimed_by = None;
        rec.claimed_at = None;
        rec.updated_at = OffsetDateTime::now_utc();
        Ok(Some(rec.clone()))
    }

    async fn get_artifact_by_id(
        &self,
        tenant_id: &TenantId,
        artifact_id: &ArtifactId,
    ) -> Result<Option<ArtifactRecord>, StorageError> {
        let guard = self
            .artifacts
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard
            .iter()
            .filter(|((tid, _), _)| tid == tenant_id)
            .flat_map(|(_, list)| list.iter())
            .find(|a| a.id == *artifact_id && a.deleted_at.is_none())
            .cloned())
    }

    async fn get_session_by_id(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, StorageError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard.values().find(|s| s.id == *session_id).cloned())
    }

    async fn record_reviewer_decision(
        &self,
        review_id: &ReviewId,
        reviewer_id: &str,
        outcome: &str,
        reason_codes: &[String],
        note: &str,
        webhook_payload: Option<(&str, &str, &str)>,
        audit_payload_hash: &[u8],
    ) -> Result<ReviewRecord, StorageError> {
        let target_status = match outcome {
            "approved" => SessionStatus::Approved,
            "rejected" => SessionStatus::Rejected,
            other => {
                return Err(StorageError::InvalidEnum(format!(
                    "invalid reviewer decision outcome '{other}'"
                )));
            }
        };

        let mut sessions_guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let mut reviews_guard = self
            .reviews
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let mut decisions_guard = self
            .decisions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let mut webhooks_guard = self
            .webhook_deliveries
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let mut audits_guard = self
            .audits
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;

        let rev = reviews_guard
            .get_mut(review_id)
            .ok_or(StorageError::NotFound)?;

        if rev.status != ReviewStatus::Claimed || rev.claimed_by.as_deref() != Some(reviewer_id) {
            return Err(StorageError::Transition(TransitionError {
                from: SessionStatus::ManualReview,
                to: target_status,
            }));
        }

        let session = sessions_guard
            .get_mut(&(rev.tenant_id, rev.session_id))
            .ok_or(StorageError::NotFound)?;
        let next = transition(session.status, target_status)?;
        let now = OffsetDateTime::now_utc();
        session.status = next;
        session.completed_at = Some(now);

        let default_policy = session
            .policy_version
            .clone()
            .unwrap_or_else(|| "default-financial@1".to_owned());
        decisions_guard
            .entry((rev.tenant_id, rev.session_id))
            .and_modify(|d| {
                d.outcome = outcome.to_owned();
                d.reason_codes = reason_codes.to_vec();
                d.decided_by = reviewer_id.to_owned();
                d.decided_at = now;
            })
            .or_insert_with(|| DecisionRecord {
                session_id: rev.session_id,
                tenant_id: rev.tenant_id,
                outcome: outcome.to_owned(),
                risk_score: 0,
                reason_codes: reason_codes.to_vec(),
                policy: default_policy,
                decided_by: reviewer_id.to_owned(),
                decided_at: now,
            });

        rev.status = ReviewStatus::Done;
        rev.note = Some(note.to_owned());
        rev.updated_at = now;
        let updated_review = rev.clone();

        if let Some((target_url, event, payload_str)) = webhook_payload {
            let payload_val: serde_json::Value = serde_json::from_str(payload_str)
                .unwrap_or_else(|_| serde_json::json!({ "event": event }));
            let delivery_id = payload_val
                .get("delivery_id")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<DeliveryId>().ok())
                .unwrap_or_default();
            webhooks_guard.push(WebhookDeliveryRecord {
                id: delivery_id,
                tenant_id: updated_review.tenant_id,
                session_id: updated_review.session_id,
                event: event.to_owned(),
                target_url: target_url.to_owned(),
                payload: payload_val,
                status: WebhookStatus::Pending,
                attempt: 0,
                next_attempt_at: now,
                last_status: None,
                last_error: None,
                created_at: now,
                updated_at: now,
            });
        }

        audits_guard.push(InMemoryAuditEntry {
            tenant_id: Some(updated_review.tenant_id),
            actor: reviewer_id.to_owned(),
            action: "review.decided".to_owned(),
            target: review_id.to_string(),
            payload_hash: audit_payload_hash.to_vec(),
        });

        Ok(updated_review)
    }

    async fn blocklist_session_biometrics(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        reviewer_id: &str,
        target: &str,
        audit_payload_hash: &[u8],
    ) -> Result<(), StorageError> {
        let sessions_guard = self
            .sessions
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        if !sessions_guard.contains_key(&(*tenant_id, *session_id)) {
            return Err(StorageError::NotFound);
        }
        drop(sessions_guard);

        let mut blocked_guard = self
            .blocked_biometrics
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let entry = blocked_guard.entry((*tenant_id, *session_id)).or_default();
        match target {
            "face" => {
                if !entry.iter().any(|t| t == "face") {
                    entry.push("face".to_owned());
                }
            }
            "document" => {
                if !entry.iter().any(|t| t == "document") {
                    entry.push("document".to_owned());
                }
            }
            "both" => {
                for t in ["face", "document"] {
                    if !entry.iter().any(|existing| existing == t) {
                        entry.push(t.to_owned());
                    }
                }
            }
            other => {
                return Err(StorageError::InvalidEnum(format!(
                    "invalid blocklist target '{other}'"
                )));
            }
        }
        drop(blocked_guard);

        let mut audits_guard = self
            .audits
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        audits_guard.push(InMemoryAuditEntry {
            tenant_id: Some(*tenant_id),
            actor: reviewer_id.to_owned(),
            action: "review.blocklist".to_owned(),
            target: session_id.to_string(),
            payload_hash: audit_payload_hash.to_vec(),
        });
        Ok(())
    }
}

/// Envelope-encrypted in-memory [`BlobStore`] for offline unit tests.
pub struct InMemoryBlobStore {
    kms: Arc<dyn Kms>,
    objects: Mutex<HashMap<String, Vec<u8>>>,
}

impl InMemoryBlobStore {
    /// Construct an [`InMemoryBlobStore`] backed by `kms`.
    #[must_use]
    pub fn new(kms: Arc<dyn Kms>) -> Self {
        Self {
            kms,
            objects: Mutex::new(HashMap::new()),
        }
    }

    /// Return raw stored ciphertext bytes (for encryption-at-rest and deletion assertions).
    #[must_use]
    pub fn get_raw_bytes(&self, object_key: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .ok()
            .and_then(|g| g.get(object_key).cloned())
    }
}

#[async_trait]
impl BlobStore for InMemoryBlobStore {
    async fn put_encrypted(
        &self,
        ctx: BlobContext<'_>,
        plaintext: &[u8],
    ) -> Result<StoredBlob, StorageError> {
        let object_key = canonical_object_key(ctx.tenant_id, ctx.session_id, ctx.artifact_id);
        let aad = artifact_aad(ctx.tenant_id, ctx.session_id, ctx.artifact_id, ctx.kind);
        let sha256 = Sha256::digest(plaintext).to_vec();
        let encrypted = encrypt_artifact(&*self.kms, ctx.kek_ref, &aad, plaintext).await?;
        let mut guard = self
            .objects
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        guard.insert(object_key.clone(), encrypted.ciphertext);
        Ok(StoredBlob {
            object_key,
            sha256,
            wrapped_dek: encrypted.wrapped_dek,
        })
    }

    async fn get_decrypted(
        &self,
        ctx: BlobContext<'_>,
        wrapped_dek: &[u8],
        object_key: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let ciphertext = {
            let guard = self
                .objects
                .lock()
                .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
            guard
                .get(object_key)
                .cloned()
                .ok_or_else(|| StorageError::Blob(format!("missing object {object_key}")))?
        };
        let aad = artifact_aad(ctx.tenant_id, ctx.session_id, ctx.artifact_id, ctx.kind);
        let plaintext =
            decrypt_artifact(&*self.kms, ctx.kek_ref, &aad, wrapped_dek, &ciphertext).await?;
        Ok(plaintext)
    }

    async fn delete(&self, object_key: &str) -> Result<(), StorageError> {
        let mut guard = self
            .objects
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        guard.remove(object_key);
        Ok(())
    }

    async fn health_check(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Always-ready probe for unit tests.
pub struct AlwaysReadyProbe;

#[async_trait]
impl ReadinessProbe for AlwaysReadyProbe {
    async fn check(&self) -> Result<(), String> {
        Ok(())
    }
}
