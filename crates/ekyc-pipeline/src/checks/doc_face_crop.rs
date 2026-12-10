//! Document portrait face detection and 112x112 similarity alignment check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_imaging::align_face;
use serde_json::json;
use std::time::Instant;

/// Detects the portrait photo on the normalized document and aligns it to `112x112`.
pub struct DocFaceCropCheck;

const DEPS: &[CheckId] = &[CheckId::DocClassify];

#[async_trait]
impl Check for DocFaceCropCheck {
    fn id(&self) -> CheckId {
        CheckId::DocFaceCrop
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly | Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::DocFaceCrop,
                None,
                Vec::new(),
                json!({ "skipped": ctx.workflow.as_str() }),
                start,
            );
        }

        let Some(detector) = ctx.engines.face_detector.clone() else {
            return outcome_error(CheckId::DocFaceCrop, "face_detector not configured", start);
        };

        let doc_img = {
            let artifacts = ctx.artifacts.read().await;
            artifacts
                .normalized_document
                .as_ref()
                .map(|d| d.image.clone())
        };

        let Some(img) = doc_img else {
            return outcome_inconclusive(
                CheckId::DocFaceCrop,
                None,
                Vec::new(),
                json!({ "skipped": "normalized document missing" }),
                start,
            );
        };

        let min_score = ctx.config.min_doc_face_score;
        let blocking = tokio::task::spawn_blocking(move || {
            let faces = detector.detect(&img)?;
            let best = faces
                .into_iter()
                .filter(|f| f.score.is_finite() && f.score >= min_score)
                .max_by(|a, b| a.score.total_cmp(&b.score));
            match best {
                Some(face) => {
                    let aligned = align_face(&img, &face.landmarks)
                        .map_err(|e| ekyc_core::ModuleError::InvalidInput(e.to_string()))?;
                    Ok::<_, ekyc_core::ModuleError>(Some((face, aligned)))
                }
                None => Ok(None),
            }
        })
        .await;

        let (face, aligned) = match blocking {
            Ok(Ok(Some(pair))) => pair,
            Ok(Ok(None)) => {
                return outcome_fail(
                    CheckId::DocFaceCrop,
                    Some(0.0),
                    vec![ReasonCode::LowQuality],
                    json!({ "reason": "no_face_on_document" }),
                    None,
                    start,
                );
            }
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::DocFaceCrop, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::DocFaceCrop,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let score = face.score;
        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.doc_face_detected = Some(face);
            artifacts.doc_face_crop = Some(aligned);
        }

        outcome_pass(
            CheckId::DocFaceCrop,
            Some(score),
            json!({ "detection_score": score }),
            None,
            start,
        )
    }
}
