//! Stale pending message reaper (`XAUTOCLAIM`) with fail-closed max-attempt enforcement.

use crate::processor::{
    PipelineJob, WorkerError, build_audit_hash, build_decision_webhook, is_worker_terminal,
    parse_pipeline_job, xack_message, xadd_webhook_job,
};
use crate::settings::WorkerSettings;
use ekyc_core::{ReasonCode, SessionStatus};
use ekyc_decision::{Decision, Outcome};
use ekyc_storage::results::{
    NewDecision, PipelineOutcomeWrite, get_decision, persist_pipeline_outcome,
};
use ekyc_storage::webhooks::NewWebhookDelivery;
use ekyc_storage::{DbPool, sessions, tenants};
use redis::streams::{StreamAutoClaimOptions, StreamAutoClaimReply};

/// Result summary from a single [`reap_once`] sweep.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReapReport {
    /// Messages reclaimed and re-enqueued with `attempt + 1`.
    pub requeued: usize,
    /// Messages that exceeded `max_attempts` and failed closed to `manual_review`.
    pub failed_closed: usize,
    /// Messages acknowledged and skipped (already decided, missing, or malformed).
    pub skipped: usize,
}

/// Reclaim idle pending messages from `jobs:pipeline` using `XAUTOCLAIM`.
///
/// Messages with `attempt >= settings.max_attempts` fail closed to `manual_review` with
/// `MODULE_ERROR`, persist the decision + optional `session.manual_review` webhook, and `XACK`.
/// Messages below `max_attempts` are re-enqueued with `attempt + 1` and the old ID is `XACK`ed.
pub async fn reap_once(
    db: &DbPool,
    redis_client: &redis::Client,
    settings: &WorkerSettings,
) -> Result<ReapReport, WorkerError> {
    let mut conn = redis_client.get_multiplexed_async_connection().await?;
    let mut report = ReapReport::default();
    let mut cursor = "0-0".to_owned();

    loop {
        let opts = StreamAutoClaimOptions::default().count(10);
        let reply: StreamAutoClaimReply = redis::cmd("XAUTOCLAIM")
            .arg(&settings.pipeline_stream)
            .arg(&settings.pipeline_group)
            .arg(&settings.consumer_name)
            .arg(settings.claim_idle_ms)
            .arg(&cursor)
            .arg("COUNT")
            .arg(10_usize)
            .query_async(&mut conn)
            .await
            .map_err(WorkerError::Redis)?;

        let _ = opts;
        let next_cursor = reply.next_stream_id;

        if reply.claimed.is_empty() {
            break;
        }

        for entry in reply.claimed {
            let stream_id = entry.id;
            let job = match parse_pipeline_job(stream_id.clone(), &entry.map) {
                Ok(job) => job,
                Err(err) => {
                    tracing::error!(
                        stream_id = %stream_id,
                        error = %err,
                        "reaper encountered malformed stream entry; acknowledging"
                    );
                    xack_message(
                        redis_client,
                        &settings.pipeline_stream,
                        &settings.pipeline_group,
                        &stream_id,
                    )
                    .await?;
                    report.skipped += 1;
                    continue;
                }
            };

            if job.attempt >= settings.max_attempts {
                let transitioned = fail_closed_job(db, redis_client, settings, &job).await?;
                if transitioned {
                    report.failed_closed += 1;
                } else {
                    report.skipped += 1;
                }
            } else {
                requeue_job(redis_client, settings, &job).await?;
                report.requeued += 1;
            }
        }

        if next_cursor == "0-0" || next_cursor == cursor {
            break;
        }
        cursor = next_cursor;
    }

    Ok(report)
}

async fn fail_closed_job(
    db: &DbPool,
    redis_client: &redis::Client,
    settings: &WorkerSettings,
    job: &PipelineJob,
) -> Result<bool, WorkerError> {
    let Some(session) = sessions::get(db, &job.tenant_id, &job.session_id).await? else {
        tracing::warn!(
            tenant_id = %job.tenant_id,
            session_id = %job.session_id,
            stream_id = %job.stream_id,
            "session missing during fail-closed reap; acknowledging"
        );
        xack_message(
            redis_client,
            &settings.pipeline_stream,
            &settings.pipeline_group,
            &job.stream_id,
        )
        .await?;
        return Ok(false);
    };

    if is_worker_terminal(session.status)
        || get_decision(db, &job.tenant_id, &job.session_id)
            .await?
            .is_some()
    {
        xack_message(
            redis_client,
            &settings.pipeline_stream,
            &settings.pipeline_group,
            &job.stream_id,
        )
        .await?;
        return Ok(false);
    }

    if !matches!(
        session.status,
        SessionStatus::Submitted | SessionStatus::Processing
    ) {
        tracing::warn!(
            tenant_id = %job.tenant_id,
            session_id = %job.session_id,
            status = %session.status,
            "unexpected status during fail-closed reap; acknowledging"
        );
        xack_message(
            redis_client,
            &settings.pipeline_stream,
            &settings.pipeline_group,
            &job.stream_id,
        )
        .await?;
        return Ok(false);
    }

    let Some(tenant) = tenants::get(db, &job.tenant_id).await? else {
        return Err(WorkerError::Config(format!(
            "tenant {} missing during fail-closed reap",
            job.tenant_id
        )));
    };

    let policy_label = session
        .policy_version
        .clone()
        .unwrap_or_else(|| tenant.default_policy.clone());

    let decision = Decision {
        outcome: Outcome::ManualReview,
        risk_score: 100,
        reason_codes: vec![ReasonCode::ModuleError],
        policy: policy_label,
    };

    let reason_strs = vec![ReasonCode::ModuleError.as_str().to_owned()];
    let new_decision = NewDecision {
        session_id: &session.id,
        outcome: Outcome::ManualReview.as_str(),
        risk_score: 100,
        reason_codes: &reason_strs,
        policy: &decision.policy,
        decided_by: "engine",
    };

    let webhook_spec = build_decision_webhook(&session, &tenant, SessionStatus::ManualReview)?;
    let new_webhook = webhook_spec.as_ref().map(|w| NewWebhookDelivery {
        id: &w.delivery_id,
        session_id: &session.id,
        event: &w.event,
        target_url: &w.target_url,
        payload: &w.payload,
        next_attempt_at: None,
    });

    let audit_hash = build_audit_hash(&session.id, &decision, "worker_reaper")?;

    let persisted = persist_pipeline_outcome(
        db,
        &tenant.id,
        &PipelineOutcomeWrite {
            session_id: &session.id,
            expected_status: session.status,
            target_status: SessionStatus::ManualReview,
            check_results: &[],
            decision: &new_decision,
            webhook: new_webhook.as_ref(),
            audit_actor: "worker_reaper",
            audit_action: "session.fail_closed",
            audit_payload_hash: &audit_hash,
        },
    )
    .await?;

    if let Some(wh) = persisted.webhook
        && let Err(err) =
            xadd_webhook_job(redis_client, &settings.webhook_stream, &wh.id, &tenant.id).await
    {
        tracing::warn!(
            delivery_id = %wh.id,
            error = %err,
            "failed to push fail-closed webhook notification to Redis"
        );
    }

    xack_message(
        redis_client,
        &settings.pipeline_stream,
        &settings.pipeline_group,
        &job.stream_id,
    )
    .await?;

    metrics::counter!("worker_reaper_fail_closed_total").increment(1);
    tracing::warn!(
        tenant_id = %tenant.id,
        session_id = %session.id,
        attempt = job.attempt,
        "pipeline job exceeded max attempts; failed closed to manual_review with MODULE_ERROR"
    );

    Ok(true)
}

async fn requeue_job(
    redis_client: &redis::Client,
    settings: &WorkerSettings,
    job: &PipelineJob,
) -> Result<(), WorkerError> {
    let next_attempt = job.attempt.saturating_add(1);
    let mut conn = redis_client.get_multiplexed_async_connection().await?;
    let new_id: String = redis::cmd("XADD")
        .arg(&settings.pipeline_stream)
        .arg("MAXLEN")
        .arg("~")
        .arg(100_000_usize)
        .arg("*")
        .arg("session_id")
        .arg(job.session_id.to_string())
        .arg("tenant_id")
        .arg(job.tenant_id.to_string())
        .arg("attempt")
        .arg(next_attempt.to_string())
        .query_async(&mut conn)
        .await?;

    xack_message(
        redis_client,
        &settings.pipeline_stream,
        &settings.pipeline_group,
        &job.stream_id,
    )
    .await?;

    metrics::counter!("worker_reaper_reclaimed_total").increment(1);
    tracing::info!(
        tenant_id = %job.tenant_id,
        session_id = %job.session_id,
        old_stream_id = %job.stream_id,
        new_stream_id = %new_id,
        next_attempt,
        "reclaimed stale pipeline job and re-enqueued"
    );

    Ok(())
}
