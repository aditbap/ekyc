//! Document portrait face quality assessment check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use serde_json::json;
use std::time::Instant;

/// Scores the aligned `112x112` document portrait crop via [`ekyc_core::FaceQuality`].
pub struct DocFaceQualityCheck;

const DEPS: &[CheckId] = &[CheckId::DocFaceCrop];

#[async_trait]
impl Check for DocFaceQualityCheck {
    fn id(&self) -> CheckId {
        CheckId::DocFaceQuality
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly | Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::DocFaceQuality,
                None,
                Vec::new(),
                json!({ "skipped": ctx.workflow.as_str() }),
                start,
            );
        }

        let Some(quality_engine) = ctx.engines.face_quality.clone() else {
            return outcome_error(
                CheckId::DocFaceQuality,
                "face_quality not configured",
                start,
            );
        };

        let crop = {
            let artifacts = ctx.artifacts.read().await;
            artifacts.doc_face_crop.clone()
        };

        let Some(aligned) = crop else {
            return outcome_inconclusive(
                CheckId::DocFaceQuality,
                None,
                Vec::new(),
                json!({ "skipped": "doc face crop missing" }),
                start,
            );
        };

        let score = match tokio::task::spawn_blocking(move || quality_engine.score(&aligned)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::DocFaceQuality, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::DocFaceQuality,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.doc_face_quality = Some(score);
        }

        let min_q = ctx.config.min_doc_face_quality;
        let details = json!({
            "quality_score": score,
            "min_threshold": min_q,
        });

        if score.is_finite() && score >= min_q {
            outcome_pass(CheckId::DocFaceQuality, Some(score), details, None, start)
        } else {
            outcome_fail(
                CheckId::DocFaceQuality,
                Some(score),
                vec![ReasonCode::LowQuality],
                details,
                None,
                start,
            )
        }
    }
}
