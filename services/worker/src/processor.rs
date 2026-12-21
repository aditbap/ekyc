//! Idempotent verification pipeline job processor.

use crate::settings::WorkerSettings;
use ekyc_core::{
    ArtifactId, ChallengeStep, CheckId, CheckOutcome, CheckResultId, CheckStatus, DeliveryId,
    Gender, IdError, ReasonCode, SelfieFrameMeta, SessionId, SessionStatus, TenantId,
};
use ekyc_decision::{Decision, Outcome, Policy, PolicyError};
use ekyc_pipeline::checks::dedup::compute_nik_hash;
use ekyc_pipeline::context::{
    DocumentFingerprintHit, DocumentFingerprintStore, FaceEmbeddingHit, FaceEmbeddingStore,
};
use ekyc_pipeline::{
    CheckContext, DagConfig, DagRunner, KtpFields, PipelineConfig, PipelineEngines, PipelineError,
};
use ekyc_storage::embeddings::{self, EmbeddingStatus, NewFaceEmbedding};
use ekyc_storage::fingerprints::{self, NewDocumentFingerprint};
use ekyc_storage::results::{
    NewCheckResult, NewDecision, PipelineOutcomeWrite, get_decision, persist_pipeline_outcome,
};
use ekyc_storage::reviews;
use ekyc_storage::sessions::{self, SessionRecord};
use ekyc_storage::tenants::{self, TenantRecord};
use ekyc_storage::webhooks::NewWebhookDelivery;
use ekyc_storage::{BlobContext, BlobStore, DbPool, StorageError, artifacts};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const DEFAULT_FINANCIAL_POLICY_YAML: &str =
    include_str!("../../../policies/default-financial.yaml");
const DEFAULT_FINANCIAL_V1_POLICY_YAML: &str =
    include_str!("../../../policies/default-financial.v1.yaml");

/// Errors returned during worker job processing, reaping, or Redis stream operations.
#[derive(Debug, Error)]
pub enum WorkerError {
    /// PostgreSQL or S3 storage failure.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Redis stream or connection failure.
    #[error("redis error: {0}")]
    Redis(#[from] redis::RedisError),

    /// Pipeline DAG construction or execution failure.
    #[error("pipeline error: {0}")]
    Pipeline(#[from] PipelineError),

    /// Policy YAML parse or validation error.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    /// Filesystem I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Prefixed ULID parse error.
    #[error("id error: {0}")]
    Id(#[from] IdError),

    /// RFC 3339 timestamp formatting error.
    #[error("time format error: {0}")]
    TimeFormat(#[from] time::error::Format),

    /// Malformed Redis stream job payload.
    #[error("invalid pipeline job payload: {0}")]
    InvalidJob(String),

    /// Invalid configuration or missing policy.
    #[error("worker configuration error: {0}")]
    Config(String),

    /// Worker settings validation error.
    #[error("settings error: {0}")]
    Settings(#[from] crate::settings::SettingsError),

    /// ML inference manifest, checksum, license, or ORT error.
    #[error("inference error: {0}")]
    Inference(#[from] ekyc_inference::InferenceError),

    /// Face detection, quality, embedding, or liveness error.
    #[error("face error: {0}")]
    Face(#[from] ekyc_face::FaceError),

    /// Document processing or OCR error.
    #[error("document error: {0}")]
    Document(#[from] ekyc_document::DocumentError),
}

/// Parsed job message from Redis stream `jobs:pipeline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineJob {
    /// Redis stream entry ID (`<ms>-<seq>`).
    pub stream_id: String,
    /// Owning tenant ID.
    pub tenant_id: TenantId,
    /// Target verification session ID.
    pub session_id: SessionId,
    /// Delivery attempt counter (1-indexed).
    pub attempt: u32,
}

/// Parse a Redis stream entry map into a [`PipelineJob`].
pub fn parse_pipeline_job(
    stream_id: String,
    fields: &HashMap<String, redis::Value>,
) -> Result<PipelineJob, WorkerError> {
    let session_raw = get_string_field(fields, "session_id")?;
    let tenant_raw = get_string_field(fields, "tenant_id")?;
    let session_id = session_raw.parse::<SessionId>()?;
    let tenant_id = tenant_raw.parse::<TenantId>()?;

    let attempt = match fields.get("attempt") {
        None => 1,
        Some(val) => {
            let s: String = redis::from_redis_value(val)
                .map_err(|e| WorkerError::InvalidJob(format!("invalid attempt field: {e}")))?;
            s.parse::<u32>()
                .map_err(|e| WorkerError::InvalidJob(format!("attempt '{s}' not u32: {e}")))?
                .max(1)
        }
    };

    Ok(PipelineJob {
        stream_id,
        tenant_id,
        session_id,
        attempt,
    })
}

fn get_string_field(
    fields: &HashMap<String, redis::Value>,
    key: &str,
) -> Result<String, WorkerError> {
    let val = fields
        .get(key)
        .ok_or_else(|| WorkerError::InvalidJob(format!("missing '{key}' field")))?;
    redis::from_redis_value::<String>(val)
        .map_err(|e| WorkerError::InvalidJob(format!("invalid '{key}' field: {e}")))
}

struct PgDocumentFingerprintStore {
    db: DbPool,
}

#[async_trait::async_trait]
impl DocumentFingerprintStore for PgDocumentFingerprintStore {
    async fn find_matches(
        &self,
        tenant_id: &TenantId,
        exclude_session_id: &SessionId,
        sha256: &[u8],
        phash: Option<u64>,
        max_hamming: u32,
    ) -> Result<Vec<DocumentFingerprintHit>, String> {
        let matches = fingerprints::find_matches(
            &self.db,
            tenant_id,
            exclude_session_id,
            sha256,
            phash,
            max_hamming,
        )
        .await
        .map_err(|e| e.to_string())?;

        Ok(matches
            .into_iter()
            .map(|m| DocumentFingerprintHit {
                session_id: m.session_id,
                exact_sha256: m.exact_sha256,
                hamming_distance: m.hamming_distance,
            })
            .collect())
    }
}

struct PgFaceEmbeddingStore {
    db: DbPool,
}

#[async_trait::async_trait]
impl FaceEmbeddingStore for PgFaceEmbeddingStore {
    async fn find_nearest(
        &self,
        tenant_id: &TenantId,
        exclude_session_id: &SessionId,
        model_id: &str,
        embedding: &[f32],
        top_k: usize,
    ) -> Result<Vec<FaceEmbeddingHit>, String> {
        let k = i64::try_from(top_k).unwrap_or(i64::MAX);
        let matches = embeddings::find_nearest(
            &self.db,
            tenant_id,
            exclude_session_id,
            model_id,
            embedding,
            k,
        )
        .await
        .map_err(|e| e.to_string())?;

        Ok(matches
            .into_iter()
            .map(|m| FaceEmbeddingHit {
                session_id: m.session_id,
                similarity: m.similarity,
                is_blocked: m.status == EmbeddingStatus::Blocked,
                nik_hash: m.nik_hash,
            })
            .collect())
    }
}

/// Dependency bundle and processor for executing verification pipeline jobs.
#[derive(Clone)]
pub struct JobProcessor {
    /// PostgreSQL connection pool.
    pub db: DbPool,
    /// Redis client.
    pub redis: redis::Client,
    /// Encrypted S3/MinIO blob store.
    pub blob: Arc<dyn BlobStore>,
    /// Configured ML engines and region table.
    pub engines: PipelineEngines,
    /// Pipeline check thresholds and decode limits.
    pub pipeline_config: PipelineConfig,
    /// Worker runtime settings.
    pub settings: WorkerSettings,
}

impl JobProcessor {
    /// Process a single [`PipelineJob`] idempotently and `XACK` on completion or terminal skip.
    pub async fn process_job(&self, job: &PipelineJob) -> Result<(), WorkerError> {
        let start = Instant::now();

        let Some(session) = sessions::get(&self.db, &job.tenant_id, &job.session_id).await? else {
            tracing::warn!(
                tenant_id = %job.tenant_id,
                session_id = %job.session_id,
                stream_id = %job.stream_id,
                "session not found for pipeline job; acknowledging and skipping"
            );
            xack_message(
                &self.redis,
                &self.settings.pipeline_stream,
                &self.settings.pipeline_group,
                &job.stream_id,
            )
            .await?;
            return Ok(());
        };

        if is_worker_terminal(session.status)
            || get_decision(&self.db, &job.tenant_id, &job.session_id)
                .await?
                .is_some()
        {
            tracing::info!(
                tenant_id = %job.tenant_id,
                session_id = %job.session_id,
                status = %session.status,
                "session already decided or terminal; skipping pipeline"
            );
            xack_message(
                &self.redis,
                &self.settings.pipeline_stream,
                &self.settings.pipeline_group,
                &job.stream_id,
            )
            .await?;
            return Ok(());
        }

        let current_status = match session.status {
            SessionStatus::Submitted => {
                match sessions::update_status(
                    &self.db,
                    &job.tenant_id,
                    &job.session_id,
                    SessionStatus::Submitted,
                    SessionStatus::Processing,
                )
                .await
                {
                    Ok(updated) => updated.status,
                    Err(StorageError::NotFound) => {
                        // Re-check if another worker transitioned it concurrently.
                        match sessions::get(&self.db, &job.tenant_id, &job.session_id).await? {
                            Some(refetched) if refetched.status == SessionStatus::Processing => {
                                SessionStatus::Processing
                            }
                            Some(refetched) if is_worker_terminal(refetched.status) => {
                                xack_message(
                                    &self.redis,
                                    &self.settings.pipeline_stream,
                                    &self.settings.pipeline_group,
                                    &job.stream_id,
                                )
                                .await?;
                                return Ok(());
                            }
                            _ => return Err(WorkerError::Storage(StorageError::NotFound)),
                        }
                    }
                    Err(err) => return Err(WorkerError::Storage(err)),
                }
            }
            SessionStatus::Processing => SessionStatus::Processing,
            other => {
                tracing::warn!(
                    tenant_id = %job.tenant_id,
                    session_id = %job.session_id,
                    status = %other,
                    "unexpected session status in pipeline queue; acknowledging and skipping"
                );
                xack_message(
                    &self.redis,
                    &self.settings.pipeline_stream,
                    &self.settings.pipeline_group,
                    &job.stream_id,
                )
                .await?;
                return Ok(());
            }
        };

        let Some(tenant) = tenants::get(&self.db, &job.tenant_id).await? else {
            return Err(WorkerError::Config(format!(
                "tenant {} missing for session {}",
                job.tenant_id, job.session_id
            )));
        };

        let policy = load_policy(
            &self.settings.policies_dir,
            session.policy_version.as_deref(),
            &tenant.default_policy,
        )?;

        let loaded =
            load_and_decrypt_artifacts(&self.db, &*self.blob, &tenant, &session.id).await?;

        let mut engines = self.engines.clone();
        if policy.version >= 2 && engines.active_liveness.is_none() {
            engines.active_liveness = Some(Arc::new(ekyc_face::ActiveLivenessVerifier::default()));
        }
        if engines.document_fingerprints.is_none() {
            engines.document_fingerprints = Some(Arc::new(PgDocumentFingerprintStore {
                db: self.db.clone(),
            }));
        }
        if engines.face_embeddings.is_none() {
            engines.face_embeddings = Some(Arc::new(PgFaceEmbeddingStore {
                db: self.db.clone(),
            }));
        }

        let challenge_steps: Vec<ChallengeStep> = session
            .challenge_steps
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter_map(|s| s.parse::<ChallengeStep>().ok())
            .collect();

        let mut pipeline_config = self.pipeline_config.clone();
        pipeline_config.enforce_injection =
            pipeline_config.enforce_injection || policy.version >= 2;

        let nik_hmac_key = derive_nik_hmac_key(&tenant);

        let mut ctx = CheckContext::new(session.id, tenant.id, session.workflow, policy)
            .with_config(pipeline_config)
            .with_engines(engines)
            .with_nik_hmac_key(nik_hmac_key.clone());
        if let Some(bytes) = loaded.doc_bytes {
            ctx = ctx.with_document_bytes(bytes);
        }
        if !loaded.selfie_frames.is_empty() {
            ctx = ctx.with_selfie_frames(loaded.selfie_frames);
        }
        if !challenge_steps.is_empty() {
            ctx = ctx.with_challenge_steps(challenge_steps);
        }
        if !loaded.selfie_frame_meta.is_empty() {
            ctx = ctx.with_selfie_frame_meta(loaded.selfie_frame_meta);
        }
        if let Some(capture_signals) = loaded.capture_signals {
            ctx = ctx.with_capture_signals(capture_signals);
        }
        let ctx = Arc::new(ctx);

        let dag_cfg = DagConfig {
            per_node_timeout: Duration::from_millis(self.settings.per_node_timeout_ms),
            session_timeout: Duration::from_millis(self.settings.session_timeout_ms),
            short_circuit_on_low_quality: true,
        };
        let runner = DagRunner::default_v1(dag_cfg)?;
        let mut pipeline_result = runner.run(&ctx).await;

        if let Some(dedup_out) = pipeline_result.outcomes.get(&CheckId::Dedup)
            && dedup_out.status == CheckStatus::Inconclusive
            && dedup_out.reason_codes.contains(&ReasonCode::DuplicateFace)
        {
            if pipeline_result.decision.outcome == Outcome::Approved {
                pipeline_result.decision.outcome = Outcome::ManualReview;
            }
            if !pipeline_result
                .decision
                .reason_codes
                .contains(&ReasonCode::DuplicateFace)
            {
                pipeline_result
                    .decision
                    .reason_codes
                    .push(ReasonCode::DuplicateFace);
            }
        }

        let (ocr_fields, doc_fingerprint_inputs, selfie_embedding) = {
            let artifacts_guard = ctx.artifacts.read().await;
            let ocr_fields = artifacts_guard
                .ocr_output
                .as_ref()
                .map(|o| o.fields.clone());
            let fp_inputs = artifacts_guard
                .document_decoded
                .as_ref()
                .zip(artifacts_guard.document_phash)
                .map(|(decoded, phash)| (decoded.sha256.clone(), phash));
            let selfie_emb = artifacts_guard.selfie_embedding.clone();
            (ocr_fields, fp_inputs, selfie_emb)
        };

        let nik_hash: Option<Vec<u8>> = ocr_fields
            .as_ref()
            .and_then(|f| f.nik.as_ref())
            .map(|n| n.expose().trim())
            .filter(|n| !n.is_empty())
            .map(|n| compute_nik_hash(&nik_hmac_key, n));

        if let Some((sha_hex, phash_u64)) = doc_fingerprint_inputs
            && let Ok(sha_bytes) = hex::decode(&sha_hex)
            && sha_bytes.len() == 32
        {
            let fp_id = fingerprints::new_fingerprint_id();
            fingerprints::upsert_for_session(
                &self.db,
                &tenant.id,
                &NewDocumentFingerprint {
                    id: &fp_id,
                    session_id: &session.id,
                    sha256: &sha_bytes,
                    phash: Some(fingerprints::phash_to_i64(phash_u64)),
                    nik_hash: nik_hash.as_deref(),
                },
            )
            .await?;
        }

        let target_status = outcome_to_session_status(pipeline_result.decision.outcome);

        let is_fraud_reject = target_status == SessionStatus::Rejected
            && pipeline_result.decision.reason_codes.iter().any(|r| {
                matches!(
                    r,
                    ReasonCode::LivenessFailed
                        | ReasonCode::InjectionDetected
                        | ReasonCode::DocumentForged
                        | ReasonCode::DocumentRecaptured
                        | ReasonCode::DuplicateFace
                        | ReasonCode::DuplicateDocument
                )
            });
        let embedding_status = if target_status == SessionStatus::Approved {
            Some(EmbeddingStatus::Verified)
        } else if is_fraud_reject {
            Some(EmbeddingStatus::Blocked)
        } else {
            None
        };
        if let (Some((model_id, emb)), Some(status)) = (selfie_embedding, embedding_status)
            && emb.0.len() == embeddings::EMBEDDING_DIM
        {
            let emb_id = format!("emb_{}", ArtifactId::new().as_ulid());
            let model_key = format!("{}@{}", model_id.name, model_id.version);
            embeddings::upsert_for_session(
                &self.db,
                &tenant.id,
                &NewFaceEmbedding {
                    id: &emb_id,
                    session_id: &session.id,
                    model_id: &model_key,
                    embedding: &emb.0,
                    nik_hash: nik_hash.as_deref(),
                    status,
                },
            )
            .await?;
        }

        let outcome_str = pipeline_result.decision.outcome.as_str();
        let reason_strs: Vec<String> = pipeline_result
            .decision
            .reason_codes
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect();

        let prepared_checks = prepare_check_rows(&pipeline_result.outcomes, ocr_fields.as_ref());
        let check_refs: Vec<NewCheckResult<'_>> = prepared_checks
            .iter()
            .map(|p| p.as_new_check_result(&session.id))
            .collect();

        let new_decision = NewDecision {
            session_id: &session.id,
            outcome: outcome_str,
            risk_score: i32::from(pipeline_result.decision.risk_score),
            reason_codes: &reason_strs,
            policy: &pipeline_result.decision.policy,
            decided_by: "engine",
        };

        let webhook_spec = build_decision_webhook(&session, &tenant, target_status)?;
        let new_webhook = webhook_spec.as_ref().map(|w| NewWebhookDelivery {
            id: &w.delivery_id,
            session_id: &session.id,
            event: &w.event,
            target_url: &w.target_url,
            payload: &w.payload,
            next_attempt_at: None,
        });

        let audit_hash = build_audit_hash(&session.id, &pipeline_result.decision, "engine")?;

        let persisted = persist_pipeline_outcome(
            &self.db,
            &tenant.id,
            &PipelineOutcomeWrite {
                session_id: &session.id,
                expected_status: current_status,
                target_status,
                check_results: &check_refs,
                decision: &new_decision,
                webhook: new_webhook.as_ref(),
                audit_actor: "worker",
                audit_action: "session.decided",
                audit_payload_hash: &audit_hash,
            },
        )
        .await?;

        if target_status == SessionStatus::ManualReview {
            reviews::create_open_if_missing(&self.db, &tenant.id, &session.id).await?;
        }

        if let Some(wh) = persisted.webhook
            && let Err(err) = xadd_webhook_job(
                &self.redis,
                &self.settings.webhook_stream,
                &wh.id,
                &tenant.id,
            )
            .await
        {
            // Postgres already stores the pending delivery; webhook service retry poller will pick it up.
            tracing::warn!(
                delivery_id = %wh.id,
                tenant_id = %tenant.id,
                error = %err,
                "failed to push webhook notification to Redis; DB poller will deliver"
            );
        }

        xack_message(
            &self.redis,
            &self.settings.pipeline_stream,
            &self.settings.pipeline_group,
            &job.stream_id,
        )
        .await?;

        metrics::counter!("worker_jobs_total", "outcome" => outcome_str).increment(1);
        metrics::histogram!("worker_job_duration_seconds").record(start.elapsed().as_secs_f64());

        tracing::info!(
            tenant_id = %tenant.id,
            session_id = %session.id,
            outcome = %outcome_str,
            risk_score = pipeline_result.decision.risk_score,
            short_circuited = pipeline_result.short_circuited,
            elapsed_ms = start.elapsed().as_millis() as u64,
            "pipeline job completed"
        );

        Ok(())
    }
}

/// Return `true` when the session no longer needs automated worker execution.
#[must_use]
pub const fn is_worker_terminal(status: SessionStatus) -> bool {
    matches!(
        status,
        SessionStatus::Approved
            | SessionStatus::Rejected
            | SessionStatus::ManualReview
            | SessionStatus::Cancelled
            | SessionStatus::Expired
    )
}

/// Map a decision [`Outcome`] to the corresponding [`SessionStatus`].
#[must_use]
pub const fn outcome_to_session_status(outcome: Outcome) -> SessionStatus {
    match outcome {
        Outcome::Approved => SessionStatus::Approved,
        Outcome::Rejected => SessionStatus::Rejected,
        Outcome::ManualReview => SessionStatus::ManualReview,
    }
}

/// Prepared webhook delivery parameters ready for database insertion and Redis stream push.
#[derive(Debug, Clone)]
pub struct PreparedWebhook {
    /// Generated delivery ID (`whd_...`).
    pub delivery_id: DeliveryId,
    /// Event name (`session.completed` or `session.manual_review`).
    pub event: String,
    /// Destination URL.
    pub target_url: String,
    /// JSON body matching `API_SPEC.md §5`.
    pub payload: serde_json::Value,
}

/// Build an outbound webhook delivery specification when a session or tenant configures a `webhook_url`.
pub fn build_decision_webhook(
    session: &SessionRecord,
    tenant: &TenantRecord,
    target_status: SessionStatus,
) -> Result<Option<PreparedWebhook>, WorkerError> {
    let Some(target_url) = session
        .webhook_url
        .as_deref()
        .or(tenant.webhook_url.as_deref())
        .map(str::trim)
        .filter(|u| !u.is_empty())
    else {
        return Ok(None);
    };

    let event = match target_status {
        SessionStatus::ManualReview => "session.manual_review",
        SessionStatus::Approved | SessionStatus::Rejected => "session.completed",
        _ => "session.completed",
    };

    let delivery_id = DeliveryId::new();
    let occurred_at = OffsetDateTime::now_utc().format(&Rfc3339)?;
    let payload = json!({
        "event": event,
        "delivery_id": delivery_id.to_string(),
        "session_id": session.id.to_string(),
        "reference_id": session.reference_id,
        "status": target_status.as_str(),
        "occurred_at": occurred_at,
    });

    Ok(Some(PreparedWebhook {
        delivery_id,
        event: event.to_owned(),
        target_url: target_url.to_owned(),
        payload,
    }))
}

/// Compute a canonical non-PII SHA-256 hash for `audit_log.payload_hash`.
pub fn build_audit_hash(
    session_id: &SessionId,
    decision: &Decision,
    decided_by: &str,
) -> Result<Vec<u8>, WorkerError> {
    let reason_codes: Vec<&str> = decision
        .reason_codes
        .iter()
        .map(ReasonCode::as_str)
        .collect();
    let canonical = serde_json::to_vec(&json!({
        "session_id": session_id.to_string(),
        "outcome": decision.outcome.as_str(),
        "risk_score": decision.risk_score,
        "reason_codes": reason_codes,
        "policy": decision.policy,
        "decided_by": decided_by,
    }))?;
    Ok(Sha256::digest(&canonical).to_vec())
}

/// Push a webhook delivery notification onto the Redis `jobs:webhook` stream.
pub async fn xadd_webhook_job(
    redis: &redis::Client,
    webhook_stream: &str,
    delivery_id: &DeliveryId,
    tenant_id: &TenantId,
) -> Result<String, WorkerError> {
    let mut conn = redis.get_multiplexed_async_connection().await?;
    let id: String = redis::cmd("XADD")
        .arg(webhook_stream)
        .arg("MAXLEN")
        .arg("~")
        .arg(100_000_usize)
        .arg("*")
        .arg("delivery_id")
        .arg(delivery_id.to_string())
        .arg("tenant_id")
        .arg(tenant_id.to_string())
        .query_async(&mut conn)
        .await?;
    Ok(id)
}

/// Acknowledge a processed or skipped stream entry via `XACK`.
pub async fn xack_message(
    redis: &redis::Client,
    stream: &str,
    group: &str,
    msg_id: &str,
) -> Result<(), WorkerError> {
    let mut conn = redis.get_multiplexed_async_connection().await?;
    let _: i64 = redis::cmd("XACK")
        .arg(stream)
        .arg(group)
        .arg(msg_id)
        .query_async(&mut conn)
        .await?;
    Ok(())
}

/// Load a policy YAML definition from `policies_dir`, honoring an optional `@<version>` suffix
/// and falling back to the embedded `default-financial` v1/v2 definitions.
pub fn load_policy(
    policies_dir: &str,
    requested: Option<&str>,
    tenant_default: &str,
) -> Result<Arc<Policy>, WorkerError> {
    let raw_name = requested.unwrap_or(tenant_default).trim();
    let mut parts = raw_name.splitn(2, '@');
    let base_name = parts.next().unwrap_or("").trim();
    let requested_version: Option<u32> = match parts.next() {
        Some(ver_raw) => {
            let ver_trimmed = ver_raw.trim();
            if ver_trimmed.is_empty() {
                return Err(WorkerError::Config(format!(
                    "invalid policy version in '{raw_name}'"
                )));
            }
            let ver = ver_trimmed.parse::<u32>().map_err(|_| {
                WorkerError::Config(format!("invalid policy version in '{raw_name}'"))
            })?;
            Some(ver)
        }
        None => None,
    };

    if base_name.is_empty()
        || !base_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(WorkerError::Config(format!(
            "invalid policy identifier '{raw_name}'"
        )));
    }

    if let Some(ver) = requested_version {
        let versioned_path = Path::new(policies_dir).join(format!("{base_name}.v{ver}.yaml"));
        if versioned_path.exists() {
            let yaml = std::fs::read_to_string(&versioned_path)?;
            let policy = Policy::from_yaml_str(&yaml)?;
            if policy.version != ver {
                return Err(WorkerError::Config(format!(
                    "policy file '{}' has version {}, expected {ver}",
                    versioned_path.display(),
                    policy.version
                )));
            }
            return Ok(Arc::new(policy));
        }

        let unversioned_path = Path::new(policies_dir).join(format!("{base_name}.yaml"));
        if unversioned_path.exists() {
            let yaml = std::fs::read_to_string(&unversioned_path)?;
            let policy = Policy::from_yaml_str(&yaml)?;
            if policy.version == ver {
                return Ok(Arc::new(policy));
            }
        }

        if base_name == "default-financial" {
            let embedded = match ver {
                1 => Some(DEFAULT_FINANCIAL_V1_POLICY_YAML),
                2 => Some(DEFAULT_FINANCIAL_POLICY_YAML),
                _ => None,
            };
            if let Some(yaml) = embedded {
                return Ok(Arc::new(Policy::from_yaml_str(yaml)?));
            }
        }

        return Err(WorkerError::Config(format!(
            "policy '{raw_name}' not found in '{policies_dir}'"
        )));
    }

    let path = Path::new(policies_dir).join(format!("{base_name}.yaml"));
    if path.exists() {
        let yaml = std::fs::read_to_string(&path)?;
        return Ok(Arc::new(Policy::from_yaml_str(&yaml)?));
    }

    if base_name == "default-financial" {
        return Ok(Arc::new(Policy::from_yaml_str(
            DEFAULT_FINANCIAL_POLICY_YAML,
        )?));
    }

    Err(WorkerError::Config(format!(
        "policy '{base_name}' not found in '{policies_dir}'"
    )))
}

struct LoadedArtifacts {
    doc_bytes: Option<Vec<u8>>,
    selfie_frames: Vec<Vec<u8>>,
    selfie_frame_meta: Vec<SelfieFrameMeta>,
    capture_signals: Option<serde_json::Value>,
}

fn derive_nik_hmac_key(tenant: &TenantRecord) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"ekyc-nik-hash:");
    hasher.update(tenant.id.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(tenant.kek_ref.as_bytes());
    hasher.finalize().to_vec()
}

fn extract_capture_signals(meta: Option<&serde_json::Value>) -> Option<serde_json::Value> {
    meta?
        .get("capture_signals")
        .filter(|v| !v.is_null())
        .cloned()
}

fn extract_frame_index(meta: Option<&serde_json::Value>) -> Option<usize> {
    let m = meta?;
    let raw = m
        .get("frame_meta")
        .and_then(|fm| fm.get("index"))
        .or_else(|| m.get("index"))
        .and_then(serde_json::Value::as_u64)?;
    usize::try_from(raw).ok()
}

fn extract_selfie_frame_meta(
    meta: Option<&serde_json::Value>,
    fallback_index: usize,
) -> Option<SelfieFrameMeta> {
    let m = meta?;
    let fm = m.get("frame_meta").unwrap_or(m);
    let ts_ms = fm.get("ts_ms").and_then(serde_json::Value::as_u64)?;
    let index = fm
        .get("index")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(fallback_index);
    let step = fm
        .get("step")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    Some(SelfieFrameMeta { index, ts_ms, step })
}

async fn load_and_decrypt_artifacts(
    db: &DbPool,
    blob: &dyn BlobStore,
    tenant: &TenantRecord,
    session_id: &SessionId,
) -> Result<LoadedArtifacts, WorkerError> {
    let records = artifacts::list_for_session(db, &tenant.id, session_id).await?;

    let mut latest_doc = None;
    let mut selfie_records = Vec::new();

    for rec in records {
        match rec.kind.as_str() {
            "doc_front" => latest_doc = Some(rec),
            "selfie_frame" => selfie_records.push(rec),
            _ => {}
        }
    }

    selfie_records.sort_by_key(|rec| extract_frame_index(rec.meta.as_ref()).unwrap_or(usize::MAX));

    let mut doc_capture_signals = None;
    let doc_bytes = if let Some(doc) = latest_doc {
        doc_capture_signals = extract_capture_signals(doc.meta.as_ref());
        let ctx = BlobContext {
            tenant_id: &tenant.id,
            session_id,
            artifact_id: &doc.id,
            kind: &doc.kind,
            kek_ref: &tenant.kek_ref,
        };
        Some(
            blob.get_decrypted(ctx, &doc.wrapped_dek, &doc.object_key)
                .await?,
        )
    } else {
        None
    };

    let mut selfie_frames = Vec::with_capacity(selfie_records.len());
    let mut selfie_frame_meta = Vec::with_capacity(selfie_records.len());
    let mut selfie_capture_signals = None;
    for (pos, frame) in selfie_records.into_iter().enumerate() {
        if let Some(sig) = extract_capture_signals(frame.meta.as_ref()) {
            selfie_capture_signals = Some(sig);
        }
        let ctx = BlobContext {
            tenant_id: &tenant.id,
            session_id,
            artifact_id: &frame.id,
            kind: &frame.kind,
            kek_ref: &tenant.kek_ref,
        };
        let bytes = blob
            .get_decrypted(ctx, &frame.wrapped_dek, &frame.object_key)
            .await?;
        if let Some(mut fm) = extract_selfie_frame_meta(frame.meta.as_ref(), pos) {
            fm.index = pos;
            selfie_frame_meta.push(fm);
        }
        selfie_frames.push(bytes);
    }

    Ok(LoadedArtifacts {
        doc_bytes,
        selfie_frames,
        selfie_frame_meta,
        capture_signals: selfie_capture_signals.or(doc_capture_signals),
    })
}

struct PreparedCheckRow {
    id: CheckResultId,
    module: &'static str,
    status: &'static str,
    model_name: String,
    model_version: String,
    model_sha256: Vec<u8>,
    score: Option<f32>,
    passed: Option<bool>,
    reason_codes: Vec<String>,
    details: serde_json::Value,
    latency_ms: i32,
}

impl PreparedCheckRow {
    fn as_new_check_result<'a>(&'a self, session_id: &'a SessionId) -> NewCheckResult<'a> {
        NewCheckResult {
            id: &self.id,
            session_id,
            module: self.module,
            status: self.status,
            model_name: &self.model_name,
            model_version: &self.model_version,
            model_sha256: &self.model_sha256,
            score: self.score,
            passed: self.passed,
            reason_codes: &self.reason_codes,
            details: &self.details,
            latency_ms: self.latency_ms,
        }
    }
}

fn prepare_check_rows(
    outcomes: &HashMap<CheckId, CheckOutcome>,
    ocr_fields: Option<&KtpFields>,
) -> Vec<PreparedCheckRow> {
    outcomes
        .values()
        .map(|o| {
            let (model_name, model_version, model_sha256) = match &o.model {
                Some(m) => (
                    m.name.clone(),
                    m.version.clone(),
                    hex::decode(&m.sha256).unwrap_or_default(),
                ),
                None => ("none".to_owned(), "none".to_owned(), Vec::new()),
            };
            let passed = match o.status {
                CheckStatus::Pass => Some(true),
                CheckStatus::Fail => Some(false),
                CheckStatus::Inconclusive | CheckStatus::Error => None,
            };
            let reason_codes = o
                .reason_codes
                .iter()
                .map(|r| r.as_str().to_owned())
                .collect();
            let latency_ms = i32::try_from(o.latency_ms).unwrap_or(i32::MAX);

            let mut details = o.details.clone();
            if o.check_id == CheckId::OcrExtract
                && let Some(fields) = ocr_fields
                && let Some(obj) = details.as_object_mut()
            {
                obj.insert("fields".to_owned(), build_ocr_fields_json(fields));
            }

            PreparedCheckRow {
                id: CheckResultId::new(),
                module: o.check_id.as_str(),
                status: o.status.as_str(),
                model_name,
                model_version,
                model_sha256,
                score: o.score,
                passed,
                reason_codes,
                details,
                latency_ms,
            }
        })
        .collect()
}

fn build_ocr_fields_json(fields: &KtpFields) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    let conf_for = |key: &str| {
        fields
            .field_confidences
            .get(key)
            .copied()
            .unwrap_or(fields.consistency)
    };
    let insert_field = |map: &mut serde_json::Map<String, serde_json::Value>,
                        out_key: &str,
                        val: String,
                        conf: f32| {
        map.insert(
            out_key.to_owned(),
            json!({
                "value": val,
                "confidence": conf,
            }),
        );
    };

    if let Some(ref nik) = fields.nik {
        insert_field(&mut map, "nik", nik.expose().clone(), conf_for("nik"));
    }
    if let Some(ref nama) = fields.nama {
        insert_field(&mut map, "name", nama.expose().clone(), conf_for("nama"));
    }
    if let Some(ref birth_place) = fields.tempat_lahir {
        insert_field(
            &mut map,
            "birth_place",
            birth_place.expose().clone(),
            conf_for("tempat_lahir"),
        );
    }
    if let Some(ref dob) = fields.dob {
        let d = dob.expose();
        let iso = format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day());
        insert_field(&mut map, "birth_date", iso, conf_for("tanggal_lahir"));
    } else if let Some(ref raw_dob) = fields.tanggal_lahir {
        insert_field(
            &mut map,
            "birth_date",
            raw_dob.expose().clone(),
            conf_for("tanggal_lahir"),
        );
    }
    if let Some(gender) = fields.jenis_kelamin {
        let label = match gender {
            Gender::Male => "LAKI-LAKI",
            Gender::Female => "PEREMPUAN",
        };
        insert_field(
            &mut map,
            "gender",
            label.to_owned(),
            conf_for("jenis_kelamin"),
        );
    }
    if let Some(ref province) = fields.provinsi {
        insert_field(&mut map, "province", province.clone(), conf_for("provinsi"));
    }
    if let Some(ref city) = fields.kabupaten_kota {
        insert_field(&mut map, "city", city.clone(), conf_for("kabupaten_kota"));
    }

    serde_json::Value::Object(map)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_policies_dir() -> String {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("policies")
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn load_policy_respects_versioned_identifiers_and_embedded_fallback() {
        let dir = repo_policies_dir();

        let p1 = load_policy(&dir, Some("default-financial@1"), "default-financial@2").unwrap();
        assert_eq!(p1.version, 1);
        assert_eq!(p1.versioned_id(), "default-financial@1");

        let p2 = load_policy(&dir, Some("default-financial@2"), "default-financial@1").unwrap();
        assert_eq!(p2.version, 2);
        assert_eq!(p2.versioned_id(), "default-financial@2");

        let p_default = load_policy(&dir, None, "default-financial").unwrap();
        assert_eq!(p_default.version, 2);

        let fallback_dir = "/tmp/nonexistent-ekyc-policies-dir-for-test";
        let fb1 = load_policy(
            fallback_dir,
            Some("default-financial@1"),
            "default-financial",
        )
        .unwrap();
        assert_eq!(fb1.version, 1);
        let fb2 = load_policy(
            fallback_dir,
            Some("default-financial@2"),
            "default-financial",
        )
        .unwrap();
        assert_eq!(fb2.version, 2);

        assert!(load_policy(&dir, Some("default-financial@99"), "default-financial").is_err());
        assert!(load_policy(&dir, Some("default-financial@abc"), "default-financial").is_err());
        assert!(load_policy(&dir, Some("default-financial@"), "default-financial").is_err());
    }
}
