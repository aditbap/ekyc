//! Active challenge-response liveness verification check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{
    ActiveLivenessFrame, CheckId, CheckOutcome, DetectedFace, ReasonCode, RgbImage, Workflow,
};
use serde_json::json;
use std::collections::HashMap;
use std::time::Instant;

/// Runs [`ekyc_core::ActiveLiveness`] across detected selfie frames when configured.
pub struct ActiveLivenessCheck;

const DEPS: &[CheckId] = &[CheckId::SelfieDetect];

#[async_trait]
impl Check for ActiveLivenessCheck {
    fn id(&self) -> CheckId {
        CheckId::ActiveLiveness
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::ActiveLiveness,
                None,
                Vec::new(),
                json!({ "skipped": "ktp_only_workflow" }),
                start,
            );
        }

        let Some(engine) = ctx.engines.active_liveness.clone() else {
            return outcome_inconclusive(
                CheckId::ActiveLiveness,
                None,
                Vec::new(),
                json!({ "skipped": "active_liveness not configured" }),
                start,
            );
        };

        if ctx.challenge_steps.is_empty() {
            return outcome_inconclusive(
                CheckId::ActiveLiveness,
                None,
                Vec::new(),
                json!({ "skipped": "no challenge_steps configured" }),
                start,
            );
        }

        let ts_by_index: HashMap<usize, u64> = ctx
            .selfie_frame_meta
            .iter()
            .map(|m| (m.index, m.ts_ms))
            .collect();
        let has_explicit_meta = !ctx.selfie_frame_meta.is_empty();

        let mut work_items: Vec<(usize, u64, RgbImage, DetectedFace)> = Vec::new();
        {
            let artifacts = ctx.artifacts.read().await;
            for sf in &artifacts.selfie_faces {
                let Some(decoded) = artifacts.selfie_decoded.get(sf.frame_index) else {
                    continue;
                };
                let ts_ms = if has_explicit_meta {
                    let Some(&ts) = ts_by_index.get(&sf.frame_index) else {
                        return outcome_fail(
                            CheckId::ActiveLiveness,
                            Some(0.0),
                            vec![ReasonCode::LivenessFailed],
                            json!({
                                "failure_reason": "missing_frame_meta",
                                "frame_index": sf.frame_index,
                            }),
                            None,
                            start,
                        );
                    };
                    ts
                } else {
                    (sf.frame_index as u64) * 150
                };
                work_items.push((
                    sf.frame_index,
                    ts_ms,
                    decoded.image.clone(),
                    sf.face.clone(),
                ));
            }
        }

        if work_items.is_empty() {
            return outcome_inconclusive(
                CheckId::ActiveLiveness,
                None,
                Vec::new(),
                json!({ "skipped": "no detected selfie faces" }),
                start,
            );
        }

        let steps = ctx.challenge_steps.clone();
        let verified = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<ActiveLivenessFrame<'_>> = work_items
                .iter()
                .map(|(idx, ts_ms, image, face)| ActiveLivenessFrame {
                    frame_index: *idx,
                    ts_ms: *ts_ms,
                    image,
                    face,
                })
                .collect();
            engine.verify(&steps, &borrowed)
        })
        .await;

        let outcome = match verified {
            Ok(Ok(res)) => res,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::ActiveLiveness, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::ActiveLiveness,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        if outcome.passed {
            outcome_pass(
                CheckId::ActiveLiveness,
                Some(outcome.score),
                outcome.details,
                None,
                start,
            )
        } else {
            outcome_fail(
                CheckId::ActiveLiveness,
                Some(outcome.score),
                vec![ReasonCode::LivenessFailed],
                outcome.details,
                None,
                start,
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::checks::evaluate_decision_from_state;
    use crate::context::{PipelineEngines, SelfieFrameFace};
    use ekyc_core::{
        ActiveLiveness, ActiveLivenessOutcome, BBox, ChallengeStep, CheckStatus, Landmarks5,
        ModuleError, SelfieFrameMeta, SessionId, TenantId,
    };
    use ekyc_decision::{Outcome, Policy};
    use ekyc_imaging::{DecodedImage, ExifMetadata, ImageFormat};
    use std::collections::HashMap;
    use std::sync::Arc;

    struct StubActiveLiveness {
        passed: bool,
    }

    impl ActiveLiveness for StubActiveLiveness {
        fn verify(
            &self,
            expected_steps: &[ChallengeStep],
            frames: &[ActiveLivenessFrame<'_>],
        ) -> Result<ActiveLivenessOutcome, ModuleError> {
            Ok(ActiveLivenessOutcome {
                passed: self.passed,
                score: if self.passed { 1.0 } else { 0.0 },
                matched_steps: if self.passed { expected_steps.len() } else { 0 },
                total_steps: expected_steps.len(),
                failure_reason: (!self.passed).then(|| "wrong_step_order".to_owned()),
                details: json!({
                    "frame_count": frames.len(),
                    "passed": self.passed,
                }),
            })
        }
    }

    fn test_policy() -> Arc<Policy> {
        let yaml = r#"
policy_id: test-active
version: 2
hard_rules:
  - if: liveness.passed == false
    then: reject
    reason: LIVENESS_FAILED
  - if: module.error == true
    then: review
    reason: MODULE_ERROR
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
        Arc::new(Policy::from_yaml_str(yaml).unwrap())
    }

    fn dummy_decoded() -> DecodedImage {
        DecodedImage {
            image: RgbImage {
                width: 64,
                height: 64,
                data: vec![128_u8; 64 * 64 * 3],
            },
            format: ImageFormat::Jpeg,
            exif: ExifMetadata::default(),
            sha256: String::new(),
        }
    }

    fn dummy_face() -> DetectedFace {
        DetectedFace {
            bbox: BBox {
                x: 10.0,
                y: 10.0,
                w: 40.0,
                h: 40.0,
            },
            landmarks: Landmarks5([
                (22.0, 24.0),
                (40.0, 24.0),
                (31.0, 32.0),
                (24.0, 42.0),
                (38.0, 42.0),
            ]),
            score: 0.99,
        }
    }

    async fn build_ctx(engine: Option<Arc<dyn ActiveLiveness>>) -> CheckContext {
        let engines = PipelineEngines {
            active_liveness: engine,
            ..PipelineEngines::default()
        };
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            test_policy(),
        )
        .with_engines(engines)
        .with_challenge_steps(vec![
            ChallengeStep::TurnLeft,
            ChallengeStep::Blink,
            ChallengeStep::TurnRight,
        ])
        .with_selfie_frame_meta(vec![
            SelfieFrameMeta {
                index: 0,
                ts_ms: 0,
                step: Some("neutral".to_owned()),
            },
            SelfieFrameMeta {
                index: 1,
                ts_ms: 200,
                step: Some("turn_left".to_owned()),
            },
            SelfieFrameMeta {
                index: 2,
                ts_ms: 400,
                step: Some("blink".to_owned()),
            },
        ]);

        {
            let mut artifacts = ctx.artifacts.write().await;
            for idx in 0..3 {
                artifacts.selfie_decoded.push(dummy_decoded());
                artifacts.selfie_faces.push(SelfieFrameFace {
                    frame_index: idx,
                    face: dummy_face(),
                    aligned: None,
                    quality: None,
                });
            }
        }
        ctx
    }

    #[tokio::test]
    async fn active_liveness_check_passes_and_fails_with_decision_reject() {
        let check = ActiveLivenessCheck;

        let unconfigured = build_ctx(None).await;
        let out_unconf = check.run(&unconfigured).await;
        assert_eq!(out_unconf.status, CheckStatus::Inconclusive);

        let passing = build_ctx(Some(Arc::new(StubActiveLiveness { passed: true }))).await;
        let out_pass = check.run(&passing).await;
        assert_eq!(out_pass.status, CheckStatus::Pass);
        assert!(out_pass.reason_codes.is_empty());

        let failing = build_ctx(Some(Arc::new(StubActiveLiveness { passed: false }))).await;
        let out_fail = check.run(&failing).await;
        assert_eq!(out_fail.status, CheckStatus::Fail);
        assert_eq!(out_fail.reason_codes, vec![ReasonCode::LivenessFailed]);

        let artifacts = failing.artifacts.read().await;
        let mut outcomes = HashMap::new();
        outcomes.insert(CheckId::ActiveLiveness, out_fail);
        let (_signals, decision) =
            evaluate_decision_from_state(&failing.policy, &artifacts, &outcomes, false);
        assert_eq!(decision.outcome, Outcome::Rejected);
        assert!(decision.reason_codes.contains(&ReasonCode::LivenessFailed));
    }
}
