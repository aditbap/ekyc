//! Selfie face detection check node (can trigger short-circuit retake on no/low-quality face).

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, SelfieFrameFace};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use serde_json::json;
use std::time::Instant;

/// Detects faces and 5-point landmarks across all decoded selfie frames.
pub struct SelfieDetectCheck;

const DEPS: &[CheckId] = &[CheckId::Integrity];

#[async_trait]
impl Check for SelfieDetectCheck {
    fn id(&self) -> CheckId {
        CheckId::SelfieDetect
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::SelfieDetect,
                None,
                Vec::new(),
                json!({ "skipped": "ktp_only_workflow" }),
                start,
            );
        }

        let Some(detector) = ctx.engines.face_detector.clone() else {
            return outcome_error(CheckId::SelfieDetect, "face_detector not configured", start);
        };

        let frames = {
            let artifacts = ctx.artifacts.read().await;
            artifacts
                .selfie_decoded
                .iter()
                .map(|d| d.image.clone())
                .collect::<Vec<_>>()
        };

        if frames.is_empty() {
            return outcome_fail(
                CheckId::SelfieDetect,
                Some(0.0),
                vec![ReasonCode::LowQuality],
                json!({ "reason": "no_selfie_frames" }),
                None,
                start,
            );
        }

        let min_score = ctx.config.min_selfie_face_score;
        let detected = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for (idx, img) in frames.iter().enumerate() {
                let faces = detector.detect(img)?;
                if let Some(best) = faces
                    .into_iter()
                    .filter(|f| f.score.is_finite() && f.score >= min_score)
                    .max_by(|a, b| a.score.total_cmp(&b.score))
                {
                    out.push(SelfieFrameFace {
                        frame_index: idx,
                        face: best,
                        aligned: None,
                        quality: None,
                    });
                }
            }
            Ok::<_, ekyc_core::ModuleError>(out)
        })
        .await;

        let faces = match detected {
            Ok(Ok(f)) => f,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::SelfieDetect, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::SelfieDetect,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        if faces.is_empty() {
            return outcome_fail(
                CheckId::SelfieDetect,
                Some(0.0),
                vec![ReasonCode::LowQuality],
                json!({ "reason": "no_face_detected_in_selfie" }),
                None,
                start,
            );
        }

        let max_score = faces
            .iter()
            .map(|f| f.face.score)
            .max_by(f32::total_cmp)
            .unwrap_or(0.0);
        let detected_count = faces.len();

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.selfie_faces = faces;
        }

        outcome_pass(
            CheckId::SelfieDetect,
            Some(max_score),
            json!({
                "detected_frames": detected_count,
                "max_detection_score": max_score,
            }),
            None,
            start,
        )
    }
}
