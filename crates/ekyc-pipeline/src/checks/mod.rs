//! Modular verification DAG check nodes for v1 and Phase 2 checks.

pub mod active_liveness;
pub mod decision;
pub mod dedup;
pub mod doc_face_crop;
pub mod doc_face_quality;
pub mod doc_forgery;
pub mod doc_locate;
pub mod doc_quality;
pub mod face_match;
pub mod injection;
pub mod integrity;
pub mod nik_validate;
pub mod ocr_extract;
pub mod passive_liveness;
pub mod selfie_detect;
pub mod selfie_quality;
pub mod stubs;

pub use active_liveness::ActiveLivenessCheck;
pub use decision::{DecisionCheck, evaluate_decision_from_state};
pub use dedup::DedupCheck;
pub use doc_face_crop::DocFaceCropCheck;
pub use doc_face_quality::DocFaceQualityCheck;
pub use doc_forgery::DocForgeryCheck;
pub use doc_locate::DocLocateCheck;
pub use doc_quality::DocQualityCheck;
pub use face_match::FaceMatchCheck;
pub use injection::InjectionCheck;
pub use integrity::IntegrityCheck;
pub use nik_validate::NikValidateCheck;
pub use ocr_extract::OcrExtractCheck;
pub use passive_liveness::PassiveLivenessCheck;
pub use selfie_detect::SelfieDetectCheck;
pub use selfie_quality::SelfieQualityCheck;
pub use stubs::DocClassifyCheck;

use crate::dag::Check;
use ekyc_core::{CheckId, CheckOutcome, CheckStatus, ModelRef, ReasonCode};
use serde_json::Value;
use std::sync::Arc;
use std::time::Instant;

/// Construct the full 17-node v1 verification DAG (12 active v1 checks + 5 Phase 2 stubs).
#[must_use]
pub fn default_v1_checks() -> Vec<Arc<dyn Check>> {
    vec![
        Arc::new(IntegrityCheck),
        Arc::new(DocQualityCheck),
        Arc::new(DocLocateCheck),
        Arc::new(DocClassifyCheck),
        Arc::new(OcrExtractCheck),
        Arc::new(NikValidateCheck),
        Arc::new(DocForgeryCheck),
        Arc::new(DocFaceCropCheck),
        Arc::new(DocFaceQualityCheck),
        Arc::new(SelfieDetectCheck),
        Arc::new(SelfieQualityCheck),
        Arc::new(PassiveLivenessCheck),
        Arc::new(ActiveLivenessCheck),
        Arc::new(InjectionCheck),
        Arc::new(FaceMatchCheck),
        Arc::new(DedupCheck),
        Arc::new(DecisionCheck),
    ]
}

pub(crate) fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn outcome_pass(
    check_id: CheckId,
    score: Option<f32>,
    details: Value,
    model: Option<ModelRef>,
    start: Instant,
) -> CheckOutcome {
    CheckOutcome {
        check_id,
        status: CheckStatus::Pass,
        score,
        reason_codes: Vec::new(),
        details,
        model,
        latency_ms: elapsed_ms(start),
    }
}

pub(crate) fn outcome_fail(
    check_id: CheckId,
    score: Option<f32>,
    reason_codes: Vec<ReasonCode>,
    details: Value,
    model: Option<ModelRef>,
    start: Instant,
) -> CheckOutcome {
    CheckOutcome {
        check_id,
        status: CheckStatus::Fail,
        score,
        reason_codes,
        details,
        model,
        latency_ms: elapsed_ms(start),
    }
}

pub(crate) fn outcome_inconclusive(
    check_id: CheckId,
    score: Option<f32>,
    reason_codes: Vec<ReasonCode>,
    details: Value,
    start: Instant,
) -> CheckOutcome {
    CheckOutcome {
        check_id,
        status: CheckStatus::Inconclusive,
        score,
        reason_codes,
        details,
        model: None,
        latency_ms: elapsed_ms(start),
    }
}

pub(crate) fn outcome_error(check_id: CheckId, error: &str, start: Instant) -> CheckOutcome {
    CheckOutcome {
        check_id,
        status: CheckStatus::Error,
        score: None,
        reason_codes: vec![ReasonCode::ModuleError],
        details: serde_json::json!({ "error": error }),
        model: None,
        latency_ms: elapsed_ms(start),
    }
}
