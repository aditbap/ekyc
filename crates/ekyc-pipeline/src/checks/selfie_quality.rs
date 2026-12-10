//! Selfie alignment and face image quality assessment check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_imaging::align_face;
use serde_json::json;
use std::time::Instant;

/// Aligns detected selfie faces to `112x112`, scores each with [`ekyc_core::FaceQuality`],
/// and selects the highest-quality frame for matching.
pub struct SelfieQualityCheck;

const DEPS: &[CheckId] = &[CheckId::SelfieDetect];

#[async_trait]
impl Check for SelfieQualityCheck {
    fn id(&self) -> CheckId {
        CheckId::SelfieQuality
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::SelfieQuality,
                None,
                Vec::new(),
                json!({ "skipped": "ktp_only_workflow" }),
                start,
            );
        }

        let Some(quality_engine) = ctx.engines.face_quality.clone() else {
            return outcome_error(CheckId::SelfieQuality, "face_quality not configured", start);
        };

        let work_items = {
            let artifacts = ctx.artifacts.read().await;
            let mut items = Vec::with_capacity(artifacts.selfie_faces.len());
            for (pos, sf) in artifacts.selfie_faces.iter().enumerate() {
                if let Some(decoded) = artifacts.selfie_decoded.get(sf.frame_index) {
                    items.push((pos, decoded.image.clone(), sf.face.landmarks));
                }
            }
            items
        };

        if work_items.is_empty() {
            return outcome_inconclusive(
                CheckId::SelfieQuality,
                None,
                Vec::new(),
                json!({ "skipped": "no detected selfie faces" }),
                start,
            );
        }

        let scored = tokio::task::spawn_blocking(move || {
            let mut results = Vec::with_capacity(work_items.len());
            for (pos, img, landmarks) in work_items {
                let aligned = align_face(&img, &landmarks)
                    .map_err(|e| ekyc_core::ModuleError::InvalidInput(e.to_string()))?;
                let score = quality_engine.score(&aligned)?;
                results.push((pos, aligned, score));
            }
            Ok::<_, ekyc_core::ModuleError>(results)
        })
        .await;

        let results = match scored {
            Ok(Ok(r)) => r,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::SelfieQuality, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::SelfieQuality,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let mut best_pos: Option<usize> = None;
        let mut best_score = f32::NEG_INFINITY;

        {
            let mut artifacts = ctx.artifacts.write().await;
            for (pos, aligned, score) in results {
                if let Some(entry) = artifacts.selfie_faces.get_mut(pos) {
                    entry.aligned = Some(aligned);
                    entry.quality = Some(score);
                }
                if score.is_finite() && score > best_score {
                    best_score = score;
                    best_pos = Some(pos);
                }
            }
            if let Some(bp) = best_pos {
                artifacts.best_selfie_index = Some(bp);
                artifacts.selfie_quality = Some(best_score);
            }
        }

        let Some(bp) = best_pos else {
            return outcome_fail(
                CheckId::SelfieQuality,
                Some(0.0),
                vec![ReasonCode::LowQuality],
                json!({ "reason": "no_finite_quality_score" }),
                None,
                start,
            );
        };

        let min_q = ctx.config.min_selfie_quality;
        let details = json!({
            "best_selfie_index": bp,
            "quality_score": best_score,
            "min_threshold": min_q,
        });

        if best_score >= min_q {
            outcome_pass(
                CheckId::SelfieQuality,
                Some(best_score),
                details,
                None,
                start,
            )
        } else {
            outcome_fail(
                CheckId::SelfieQuality,
                Some(best_score),
                vec![ReasonCode::LowQuality],
                details,
                None,
                start,
            )
        }
    }
}
