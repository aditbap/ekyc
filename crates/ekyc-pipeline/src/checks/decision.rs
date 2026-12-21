//! Final policy and risk-score evaluation check node.

use crate::checks::{outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, PipelineArtifacts};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, CheckStatus, ReasonCode};
use ekyc_decision::{Decision, EvaluationSignals, FaceBand, Outcome, Policy};
use serde_json::json;
use std::collections::HashMap;
use std::time::Instant;

/// Aggregates upstream check outcomes and artifacts into [`EvaluationSignals`] and evaluates
/// [`CheckContext::policy`] via [`ekyc_decision::evaluate`].
pub struct DecisionCheck;

const DEPS: &[CheckId] = &[
    CheckId::NikValidate,
    CheckId::DocForgery,
    CheckId::PassiveLiveness,
    CheckId::ActiveLiveness,
    CheckId::Injection,
    CheckId::FaceMatch,
    CheckId::Dedup,
];

/// Build [`EvaluationSignals`] from completed check outcomes and artifacts, then evaluate `policy`.
///
/// Any [`CheckStatus::Error`] or `session_timed_out` sets `signals.module_error = true`
/// so policies fail closed to `manual_review` (`MODULE_ERROR`).
#[must_use]
pub fn evaluate_decision_from_state(
    policy: &Policy,
    artifacts: &PipelineArtifacts,
    outcomes: &HashMap<CheckId, CheckOutcome>,
    session_timed_out: bool,
) -> (EvaluationSignals, Decision) {
    let mut signals = EvaluationSignals::clean_pass();

    let any_module_error =
        session_timed_out || outcomes.values().any(|o| o.status == CheckStatus::Error);
    signals.module_error = any_module_error;

    if let Some(pl) = &artifacts.passive_liveness {
        signals.liveness_passed = pl.passed;
        signals.liveness_score = pl.score;
    } else if let Some(outcome) = outcomes.get(&CheckId::PassiveLiveness) {
        match outcome.status {
            CheckStatus::Pass => {
                signals.liveness_passed = true;
                if let Some(s) = outcome.score {
                    signals.liveness_score = s;
                }
            }
            CheckStatus::Fail => {
                signals.liveness_passed = false;
                signals.liveness_score = outcome.score.unwrap_or(0.0);
            }
            CheckStatus::Inconclusive => {
                if let Some(s) = outcome.score {
                    signals.liveness_score = s;
                }
            }
            CheckStatus::Error => {
                // Fail closed via module_error -> manual_review instead of LIVENESS_FAILED reject.
                signals.liveness_passed = true;
            }
        }
    }

    if let Some(outcome) = outcomes.get(&CheckId::ActiveLiveness)
        && outcome.status == CheckStatus::Fail
    {
        signals.liveness_passed = false;
    }

    if let Some(detected) = artifacts.injection_detected {
        signals.injection_detected = detected;
    } else if let Some(outcome) = outcomes.get(&CheckId::Injection)
        && outcome.status == CheckStatus::Fail
    {
        signals.injection_detected = true;
    }

    if let Some(score) = artifacts.doc_forgery_score {
        signals.doc_forgery_score = score;
    }
    if let Some(recap) = artifacts.doc_recapture {
        signals.doc_recapture = recap;
    } else if let Some(outcome) = outcomes.get(&CheckId::DocForgery)
        && outcome.status == CheckStatus::Fail
    {
        if outcome
            .reason_codes
            .contains(&ReasonCode::DocumentRecaptured)
        {
            signals.doc_recapture = true;
        }
        if outcome.reason_codes.contains(&ReasonCode::DocumentForged) {
            signals.doc_forgery_score = outcome.score.unwrap_or(1.0);
        }
    }

    if let Some(ocr) = &artifacts.ocr_output {
        signals.ocr_consistency = ocr.consistency;
    } else if let Some(outcome) = outcomes.get(&CheckId::OcrExtract)
        && outcome.status != CheckStatus::Error
    {
        if outcome.status == CheckStatus::Fail {
            signals.ocr_consistency = outcome.score.unwrap_or(0.0);
        } else if let Some(s) = outcome.score {
            signals.ocr_consistency = s;
        }
    }

    if let Some(nv) = &artifacts.nik_validation {
        signals.nik_valid = nv.valid;
        signals.nik_dob_match = nv.dob_match;
        signals.nik_gender_match = nv.gender_match;
        signals.nik_address_match = nv.address_match;
    } else if let Some(outcome) = outcomes.get(&CheckId::NikValidate)
        && outcome.status == CheckStatus::Fail
    {
        if outcome.reason_codes.contains(&ReasonCode::MrzInvalid) {
            signals.doc_mrz_valid = false;
        } else {
            signals.nik_valid = false;
        }
        if outcome.reason_codes.contains(&ReasonCode::NikDobMismatch) {
            signals.nik_dob_match = false;
        }
        if outcome
            .reason_codes
            .contains(&ReasonCode::NikGenderMismatch)
        {
            signals.nik_gender_match = false;
        }
        if outcome
            .reason_codes
            .contains(&ReasonCode::NikAddressMismatch)
        {
            signals.nik_address_match = false;
        }
    }

    if let Some(mrz_valid) = artifacts.mrz_valid {
        signals.doc_mrz_valid = mrz_valid;
    }

    if let Some(fm) = &artifacts.face_match {
        signals.face_match_band = fm.band;
        signals.face_match_similarity = fm.similarity;
    } else if let Some(outcome) = outcomes.get(&CheckId::FaceMatch)
        && outcome.status != CheckStatus::Error
    {
        if outcome.status == CheckStatus::Fail {
            signals.face_match_band = FaceBand::Mismatch;
            signals.face_match_similarity = outcome.score.unwrap_or(0.0);
        } else if outcome.reason_codes.contains(&ReasonCode::FaceBorderline) {
            signals.face_match_band = FaceBand::Borderline;
            signals.face_match_similarity = outcome.score.unwrap_or(0.3);
        } else if let Some(s) = outcome.score {
            signals.face_match_similarity = s;
        }
    }

    if let Some(hits) = artifacts.dedup_hits_other_identity {
        signals.dedup_hits_other_identity = hits;
    }
    if let Some(reuse) = artifacts.dedup_document_reuse {
        signals.dedup_document_reuse = reuse;
    } else if let Some(outcome) = outcomes.get(&CheckId::Dedup)
        && outcome.status == CheckStatus::Fail
    {
        if outcome.reason_codes.contains(&ReasonCode::DuplicateFace) {
            signals.dedup_hits_other_identity = 1;
        }
        if outcome
            .reason_codes
            .contains(&ReasonCode::DuplicateDocument)
        {
            signals.dedup_document_reuse = true;
        }
    }

    let mut decision = ekyc_decision::evaluate(policy, &signals);

    // Non-short-circuited LowQuality failures (e.g. from DocLocate, DocFaceCrop, or Quality nodes)
    // must still reject rather than approving, unless a module error forces fail-closed review.
    let any_low_quality = outcomes
        .values()
        .any(|o| o.status == CheckStatus::Fail && o.reason_codes.contains(&ReasonCode::LowQuality));
    if !any_module_error && any_low_quality && decision.outcome == Outcome::Approved {
        decision.outcome = Outcome::Rejected;
        decision.risk_score = 100;
        if !decision.reason_codes.contains(&ReasonCode::LowQuality) {
            decision.reason_codes.push(ReasonCode::LowQuality);
        }
    }

    (signals, decision)
}

#[async_trait]
impl Check for DecisionCheck {
    fn id(&self) -> CheckId {
        CheckId::Decision
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        let decision = {
            let mut artifacts = ctx.artifacts.write().await;
            let (_signals, decision) =
                evaluate_decision_from_state(&ctx.policy, &artifacts, &artifacts.outcomes, false);
            artifacts.decision = Some(decision.clone());
            decision
        };

        let normalized_risk = f32::from(decision.risk_score) / 100.0;
        let details = json!({
            "outcome": decision.outcome,
            "risk_score": decision.risk_score,
            "policy": decision.policy,
        });

        match decision.outcome {
            Outcome::Approved => outcome_pass(
                CheckId::Decision,
                Some(normalized_risk),
                details,
                None,
                start,
            ),
            Outcome::Rejected => outcome_fail(
                CheckId::Decision,
                Some(normalized_risk),
                decision.reason_codes,
                details,
                None,
                start,
            ),
            Outcome::ManualReview => outcome_inconclusive(
                CheckId::Decision,
                Some(normalized_risk),
                decision.reason_codes,
                details,
                start,
            ),
        }
    }
}
