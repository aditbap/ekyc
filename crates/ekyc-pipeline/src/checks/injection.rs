//! Stream replay, timing, and virtual camera injection detection check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_face::{CaptureSignalsInput, InjectionDetector, InjectionInput};
use serde_json::json;
use std::time::Instant;

/// Runs [`InjectionDetector`] against decoded selfie frame perceptual hashes, capture timestamps,
/// and optional untrusted client telemetry (`capture_signals`).
pub struct InjectionCheck;

const DEPS: &[CheckId] = &[CheckId::Integrity];

#[async_trait]
impl Check for InjectionCheck {
    fn id(&self) -> CheckId {
        CheckId::Injection
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::Injection,
                None,
                Vec::new(),
                json!({ "skipped": "ktp_only_workflow" }),
                start,
            );
        }

        let signals: Option<CaptureSignalsInput> = match &ctx.capture_signals {
            Some(raw) => match serde_json::from_value(raw.clone()) {
                Ok(parsed) => Some(parsed),
                Err(err) => {
                    return outcome_error(
                        CheckId::Injection,
                        &format!("invalid capture_signals payload: {err}"),
                        start,
                    );
                }
            },
            None => None,
        };

        let mut meta_sorted = ctx.selfie_frame_meta.clone();
        meta_sorted.sort_by_key(|m| m.index);
        let timestamps_ms: Vec<u64> = meta_sorted.iter().map(|m| m.ts_ms).collect();

        let phashes = {
            let artifacts = ctx.artifacts.read().await;
            artifacts.selfie_phashes.clone()
        };

        let report = InjectionDetector::default().analyze(&InjectionInput {
            phashes: &phashes,
            timestamps_ms: &timestamps_ms,
            signals: signals.as_ref(),
            attested: ctx.capture_attested,
        });

        let enforce = ctx.config.enforce_injection || ctx.policy.version >= 2;
        if enforce {
            {
                let mut artifacts = ctx.artifacts.write().await;
                artifacts.injection_detected = Some(report.detected);
            }
            if report.detected {
                outcome_fail(
                    CheckId::Injection,
                    Some(report.score),
                    vec![ReasonCode::InjectionDetected],
                    report.details,
                    None,
                    start,
                )
            } else {
                outcome_pass(
                    CheckId::Injection,
                    Some(report.score),
                    report.details,
                    None,
                    start,
                )
            }
        } else {
            outcome_inconclusive(
                CheckId::Injection,
                Some(report.score),
                Vec::new(),
                report.details,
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
    use ekyc_core::{CheckStatus, SelfieFrameMeta, SessionId, TenantId};
    use ekyc_decision::{Outcome, Policy};
    use std::collections::HashMap;
    use std::sync::Arc;

    const V1_YAML: &str = include_str!("../../../../policies/default-financial.v1.yaml");
    const V2_YAML: &str = include_str!("../../../../policies/default-financial.yaml");

    fn v2_policy() -> Arc<Policy> {
        Arc::new(Policy::from_yaml_str(V2_YAML).unwrap())
    }

    fn v1_policy() -> Arc<Policy> {
        Arc::new(Policy::from_yaml_str(V1_YAML).unwrap())
    }

    #[tokio::test]
    async fn v1_policy_identical_3_frames_stays_inconclusive_without_reason_codes() {
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            v1_policy(),
        )
        .with_selfie_frame_meta(vec![
            SelfieFrameMeta {
                index: 0,
                ts_ms: 0,
                step: None,
            },
            SelfieFrameMeta {
                index: 1,
                ts_ms: 150,
                step: None,
            },
            SelfieFrameMeta {
                index: 2,
                ts_ms: 300,
                step: None,
            },
        ]);
        ctx.artifacts.write().await.selfie_phashes = vec![0xAAAA, 0xAAAA, 0xAAAA];

        let outcome = InjectionCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Inconclusive);
        assert!(outcome.reason_codes.is_empty());
        assert_eq!(ctx.artifacts.read().await.injection_detected, None);

        let artifacts = ctx.artifacts.read().await;
        let mut outcomes = HashMap::new();
        outcomes.insert(CheckId::Injection, outcome);
        let (_signals, decision) =
            evaluate_decision_from_state(&ctx.policy, &artifacts, &outcomes, false);
        assert_eq!(decision.outcome, Outcome::Approved);
    }

    #[tokio::test]
    async fn v2_policy_enforces_replay_and_virtual_camera_rejection() {
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            v2_policy(),
        )
        .with_selfie_frame_meta(vec![
            SelfieFrameMeta {
                index: 0,
                ts_ms: 0,
                step: None,
            },
            SelfieFrameMeta {
                index: 1,
                ts_ms: 105,
                step: None,
            },
            SelfieFrameMeta {
                index: 2,
                ts_ms: 215,
                step: None,
            },
            SelfieFrameMeta {
                index: 3,
                ts_ms: 318,
                step: None,
            },
        ])
        .with_capture_signals(json!({
            "channel": "web",
            "camera": { "label": "OBS Virtual Camera" },
            "attestation": { "type": "none", "token": "secret-tok-123" }
        }));
        ctx.artifacts.write().await.selfie_phashes = vec![
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
            0xAAAA_5555_0000_FFFF,
        ];

        let outcome = InjectionCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Fail);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::InjectionDetected]);
        assert_eq!(ctx.artifacts.read().await.injection_detected, Some(true));
        assert!(!outcome.details.to_string().contains("secret-tok-123"));

        let artifacts = ctx.artifacts.read().await;
        let mut outcomes = HashMap::new();
        outcomes.insert(CheckId::Injection, outcome);
        let (_signals, decision) =
            evaluate_decision_from_state(&ctx.policy, &artifacts, &outcomes, false);
        assert_eq!(decision.outcome, Outcome::Rejected);
        assert!(
            decision
                .reason_codes
                .contains(&ReasonCode::InjectionDetected)
        );
    }

    #[tokio::test]
    async fn v2_clean_capture_passes_and_respects_attested_flag() {
        let mut ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::SelfieOnly,
            v2_policy(),
        )
        .with_capture_attested(true)
        .with_selfie_frame_meta(vec![
            SelfieFrameMeta {
                index: 0,
                ts_ms: 0,
                step: None,
            },
            SelfieFrameMeta {
                index: 1,
                ts_ms: 102,
                step: None,
            },
            SelfieFrameMeta {
                index: 2,
                ts_ms: 215,
                step: None,
            },
            SelfieFrameMeta {
                index: 3,
                ts_ms: 309,
                step: None,
            },
        ])
        .with_capture_signals(json!({
            "channel": "ios_native",
            "camera": { "label": "Back Dual Wide Camera" }
        }));
        ctx.config.enforce_injection = true;
        ctx.artifacts.write().await.selfie_phashes = vec![
            0x0123_4567_89AB_CDEF,
            0xF123_4567_89AB_CDE0,
            0x0F0F_F0F0_1122_3344,
            0xAAAA_5555_0000_FFFF,
        ];

        let outcome = InjectionCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Pass);
        assert!(outcome.reason_codes.is_empty());
        assert_eq!(outcome.details["attested"], json!(true));
        assert_eq!(ctx.artifacts.read().await.injection_detected, Some(false));
    }

    #[tokio::test]
    async fn ktp_only_skips_with_inconclusive() {
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpOnly,
            v2_policy(),
        );
        let outcome = InjectionCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Inconclusive);
        assert!(outcome.reason_codes.is_empty());
    }
}
