//! Verification evaluation signals and weighted risk score computation.

use crate::policy::{Policy, SignalField};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Similarity band classification from 1:1 face comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaceBand {
    /// Similarity is above the accept threshold.
    Match,
    /// Similarity falls in the borderline manual-review zone.
    Borderline,
    /// Similarity is below the reject threshold.
    Mismatch,
}

impl FaceBand {
    /// Canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Borderline => "borderline",
            Self::Mismatch => "mismatch",
        }
    }

    /// Parse a face match band from its canonical lowercase name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "match" => Some(Self::Match),
            "borderline" => Some(Self::Borderline),
            "mismatch" => Some(Self::Mismatch),
            _ => None,
        }
    }
}

impl fmt::Display for FaceBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Aggregated pipeline check signals supplied to the decision engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationSignals {
    /// Whether liveness verification passed (`liveness.passed`).
    pub liveness_passed: bool,
    /// Liveness confidence score in `[0.0, 1.0]`, higher = safer (`liveness.score`).
    pub liveness_score: f32,
    /// Whether camera/stream injection was detected (`injection.detected`).
    pub injection_detected: bool,
    /// Document forgery anomaly score in `[0.0, 1.0]`, higher = riskier (`doc.forgery_score`).
    pub doc_forgery_score: f32,
    /// Whether document recapture (screen/print) was detected (`doc.recapture`).
    pub doc_recapture: bool,
    /// Whether passport TD3 MRZ parsing and check digits passed (`doc.mrz_valid`).
    pub doc_mrz_valid: bool,
    /// 1:1 face similarity band (`face_match.band`).
    pub face_match_band: FaceBand,
    /// 1:1 face similarity score in `[0.0, 1.0]`, higher = safer (`face_match.similarity`).
    pub face_match_similarity: f32,
    /// Whether NIK structure and region validation passed (`nik.valid`).
    pub nik_valid: bool,
    /// Whether NIK birth date matched printed birth date (`nik.dob_match`).
    pub nik_dob_match: bool,
    /// Whether NIK gender matched printed gender (`nik.gender_match`).
    pub nik_gender_match: bool,
    /// Whether NIK region code matched printed address (`nik.address_match`).
    pub nik_address_match: bool,
    /// Count of 1:N face dedup hits against other identities (`dedup.hits_other_identity`).
    pub dedup_hits_other_identity: u32,
    /// Whether document image hash matched another identity/session (`dedup.document_reuse`).
    pub dedup_document_reuse: bool,
    /// OCR field consistency score in `[0.0, 1.0]`, higher = safer (`ocr.consistency`).
    pub ocr_consistency: f32,
    /// Whether any check module errored or timed out (`module.error`).
    pub module_error: bool,
}

impl EvaluationSignals {
    /// Construct a clean, low-risk baseline signal set where every check passed.
    #[must_use]
    pub const fn clean_pass() -> Self {
        Self {
            liveness_passed: true,
            liveness_score: 0.98,
            injection_detected: false,
            doc_forgery_score: 0.02,
            doc_recapture: false,
            doc_mrz_valid: true,
            face_match_band: FaceBand::Match,
            face_match_similarity: 0.95,
            nik_valid: true,
            nik_dob_match: true,
            nik_gender_match: true,
            nik_address_match: true,
            dedup_hits_other_identity: 0,
            dedup_document_reuse: false,
            ocr_consistency: 0.98,
            module_error: false,
        }
    }

    pub(crate) fn get_bool(&self, field: SignalField) -> Option<bool> {
        match field {
            SignalField::LivenessPassed => Some(self.liveness_passed),
            SignalField::InjectionDetected => Some(self.injection_detected),
            SignalField::DocRecapture => Some(self.doc_recapture),
            SignalField::DocMrzValid => Some(self.doc_mrz_valid),
            SignalField::NikValid => Some(self.nik_valid),
            SignalField::NikDobMatch => Some(self.nik_dob_match),
            SignalField::NikGenderMatch => Some(self.nik_gender_match),
            SignalField::NikAddressMatch => Some(self.nik_address_match),
            SignalField::DedupDocumentReuse => Some(self.dedup_document_reuse),
            SignalField::ModuleError => Some(self.module_error),
            SignalField::LivenessScore
            | SignalField::DocForgeryScore
            | SignalField::FaceMatchBand
            | SignalField::FaceMatchSimilarity
            | SignalField::DedupHitsOtherIdentity
            | SignalField::OcrConsistency => None,
        }
    }

    pub(crate) fn get_f32(&self, field: SignalField) -> Option<f32> {
        match field {
            SignalField::LivenessScore => Some(self.liveness_score),
            SignalField::DocForgeryScore => Some(self.doc_forgery_score),
            SignalField::FaceMatchSimilarity => Some(self.face_match_similarity),
            SignalField::OcrConsistency => Some(self.ocr_consistency),
            SignalField::LivenessPassed
            | SignalField::InjectionDetected
            | SignalField::DocRecapture
            | SignalField::DocMrzValid
            | SignalField::FaceMatchBand
            | SignalField::NikValid
            | SignalField::NikDobMatch
            | SignalField::NikGenderMatch
            | SignalField::NikAddressMatch
            | SignalField::DedupHitsOtherIdentity
            | SignalField::DedupDocumentReuse
            | SignalField::ModuleError => None,
        }
    }

    pub(crate) fn get_u32(&self, field: SignalField) -> Option<u32> {
        match field {
            SignalField::DedupHitsOtherIdentity => Some(self.dedup_hits_other_identity),
            SignalField::LivenessPassed
            | SignalField::LivenessScore
            | SignalField::InjectionDetected
            | SignalField::DocForgeryScore
            | SignalField::DocRecapture
            | SignalField::DocMrzValid
            | SignalField::FaceMatchBand
            | SignalField::FaceMatchSimilarity
            | SignalField::NikValid
            | SignalField::NikDobMatch
            | SignalField::NikGenderMatch
            | SignalField::NikAddressMatch
            | SignalField::DedupDocumentReuse
            | SignalField::OcrConsistency
            | SignalField::ModuleError => None,
        }
    }

    pub(crate) fn get_face_band(&self, field: SignalField) -> Option<FaceBand> {
        match field {
            SignalField::FaceMatchBand => Some(self.face_match_band),
            SignalField::LivenessPassed
            | SignalField::LivenessScore
            | SignalField::InjectionDetected
            | SignalField::DocForgeryScore
            | SignalField::DocRecapture
            | SignalField::DocMrzValid
            | SignalField::FaceMatchSimilarity
            | SignalField::NikValid
            | SignalField::NikDobMatch
            | SignalField::NikGenderMatch
            | SignalField::NikAddressMatch
            | SignalField::DedupHitsOtherIdentity
            | SignalField::DedupDocumentReuse
            | SignalField::OcrConsistency
            | SignalField::ModuleError => None,
        }
    }
}

/// Compute a single signal's risk contribution in `[0.0, 1.0]`.
///
/// Non-finite `NaN` values fail closed to maximum risk (`1.0`).
#[must_use]
fn signal_risk_contribution(raw_value: f32, invert: bool) -> f32 {
    if raw_value.is_nan() {
        return 1.0;
    }
    let clamped = raw_value.clamp(0.0, 1.0);
    if invert { clamped } else { 1.0 - clamped }
}

/// Compute the weighted aggregate risk score (`0..=100`) for `signals` under `policy`.
///
/// For `invert = false` (higher = safer), risk contribution is `1.0 - val.clamp(0.0, 1.0)`.
/// For `invert = true` (higher = riskier), risk contribution is `val.clamp(0.0, 1.0)`.
#[must_use]
pub fn compute_risk_score(policy: &Policy, signals: &EvaluationSignals) -> u8 {
    let mut weighted_sum = 0.0_f64;
    let mut total_weight = 0.0_f64;

    for rule in &policy.soft_signals {
        // Validated policies only allow f32-valued soft signal fields.
        let contrib = match signals.get_f32(rule.field) {
            Some(val) => signal_risk_contribution(val, rule.invert),
            None => 1.0,
        };
        let w = f64::from(rule.weight);
        weighted_sum += w * f64::from(contrib);
        total_weight += w;
    }

    if total_weight <= 0.0 || !total_weight.is_finite() {
        return 100;
    }

    let scaled = (weighted_sum / total_weight) * 100.0;
    if !scaled.is_finite() {
        return 100;
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let rounded = scaled.round().clamp(0.0, 100.0) as u8;
    rounded
}
