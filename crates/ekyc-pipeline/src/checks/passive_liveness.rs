//! Passive presentation attack detection (liveness) check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, PassiveLivenessOutput};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use serde_json::json;
use std::time::Instant;

/// Runs [`ekyc_core::PassiveLiveness`] across detected selfie frames and aggregates by median.
pub struct PassiveLivenessCheck;

const DEPS: &[CheckId] = &[CheckId::SelfieDetect];

fn median_f32(values: &[f32]) -> Option<f32> {
    let mut finite: Vec<f32> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if finite.is_empty() {
        return None;
    }
    finite.sort_by(f32::total_cmp);
    let mid = finite.len() / 2;
    if finite.len() % 2 == 1 {
        Some(finite[mid])
    } else {
        Some(0.5 * (finite[mid - 1] + finite[mid]))
    }
}

#[async_trait]
impl Check for PassiveLivenessCheck {
    fn id(&self) -> CheckId {
        CheckId::PassiveLiveness
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::PassiveLiveness,
                None,
                Vec::new(),
                json!({ "skipped": "ktp_only_workflow" }),
                start,
            );
        }

        let Some(liveness_engine) = ctx.engines.passive_liveness.clone() else {
            return outcome_error(
                CheckId::PassiveLiveness,
                "passive_liveness not configured",
                start,
            );
        };

        let work_items = {
            let artifacts = ctx.artifacts.read().await;
            let mut items = Vec::with_capacity(artifacts.selfie_faces.len());
            for sf in &artifacts.selfie_faces {
                if let Some(decoded) = artifacts.selfie_decoded.get(sf.frame_index) {
                    items.push((decoded.image.clone(), sf.face.clone()));
                }
            }
            items
        };

        if work_items.is_empty() {
            return outcome_inconclusive(
                CheckId::PassiveLiveness,
                None,
                Vec::new(),
                json!({ "skipped": "no detected selfie faces" }),
                start,
            );
        }

        let scored = tokio::task::spawn_blocking(move || {
            let mut scores = Vec::with_capacity(work_items.len());
            for (img, face) in work_items {
                scores.push(liveness_engine.score(&img, &face)?);
            }
            Ok::<_, ekyc_core::ModuleError>(scores)
        })
        .await;

        let frame_scores = match scored {
            Ok(Ok(s)) => s,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::PassiveLiveness, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::PassiveLiveness,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let Some(median) = median_f32(&frame_scores) else {
            return outcome_error(
                CheckId::PassiveLiveness,
                "passive liveness produced no finite frame scores",
                start,
            );
        };

        let threshold = ctx.config.passive_liveness_threshold;
        let passed = median >= threshold;
        let frame_count = frame_scores.len();

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.passive_liveness = Some(PassiveLivenessOutput {
                passed,
                score: median,
                frame_scores,
            });
        }

        let details = json!({
            "median_score": median,
            "threshold": threshold,
            "frame_count": frame_count,
            "passed": passed,
        });

        if passed {
            outcome_pass(CheckId::PassiveLiveness, Some(median), details, None, start)
        } else {
            outcome_fail(
                CheckId::PassiveLiveness,
                Some(median),
                vec![ReasonCode::LivenessFailed],
                details,
                None,
                start,
            )
        }
    }
}
