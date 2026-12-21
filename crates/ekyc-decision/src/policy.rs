//! Versioned YAML policy parser and AST validator.

use crate::error::PolicyError;
use crate::eval::{Decision, evaluate};
use crate::score::{EvaluationSignals, FaceBand};
use ekyc_core::ReasonCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;

/// Whitelisted signal field paths addressable in policy rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SignalField {
    /// `liveness.passed` (`bool`)
    LivenessPassed,
    /// `liveness.score` (`f32`)
    LivenessScore,
    /// `injection.detected` (`bool`)
    InjectionDetected,
    /// `doc.forgery_score` (`f32`)
    DocForgeryScore,
    /// `doc.recapture` (`bool`)
    DocRecapture,
    /// `doc.mrz_valid` (`bool`)
    DocMrzValid,
    /// `face_match.band` (`"match" | "borderline" | "mismatch"`)
    FaceMatchBand,
    /// `face_match.similarity` (`f32`)
    FaceMatchSimilarity,
    /// `nik.valid` (`bool`)
    NikValid,
    /// `nik.dob_match` (`bool`)
    NikDobMatch,
    /// `nik.gender_match` (`bool`)
    NikGenderMatch,
    /// `nik.address_match` (`bool`)
    NikAddressMatch,
    /// `dedup.hits_other_identity` (`u32`)
    DedupHitsOtherIdentity,
    /// `dedup.document_reuse` (`bool`)
    DedupDocumentReuse,
    /// `ocr.consistency` (`f32`)
    OcrConsistency,
    /// `module.error` (`bool`)
    ModuleError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalType {
    Bool,
    F32,
    U32,
    FaceBand,
}

impl SignalField {
    /// Parse a dot-separated field path against the whitelisted signal schema.
    pub fn parse_path(path: &str) -> Result<Self, PolicyError> {
        match path {
            "liveness.passed" => Ok(Self::LivenessPassed),
            "liveness.score" => Ok(Self::LivenessScore),
            "injection.detected" => Ok(Self::InjectionDetected),
            "doc.forgery_score" => Ok(Self::DocForgeryScore),
            "doc.recapture" => Ok(Self::DocRecapture),
            "doc.mrz_valid" => Ok(Self::DocMrzValid),
            "face_match.band" => Ok(Self::FaceMatchBand),
            "face_match.similarity" => Ok(Self::FaceMatchSimilarity),
            "nik.valid" => Ok(Self::NikValid),
            "nik.dob_match" => Ok(Self::NikDobMatch),
            "nik.gender_match" => Ok(Self::NikGenderMatch),
            "nik.address_match" => Ok(Self::NikAddressMatch),
            "dedup.hits_other_identity" => Ok(Self::DedupHitsOtherIdentity),
            "dedup.document_reuse" => Ok(Self::DedupDocumentReuse),
            "ocr.consistency" => Ok(Self::OcrConsistency),
            "module.error" => Ok(Self::ModuleError),
            _ => Err(PolicyError::UnknownField(path.to_string())),
        }
    }

    /// Canonical dot-separated field path.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LivenessPassed => "liveness.passed",
            Self::LivenessScore => "liveness.score",
            Self::InjectionDetected => "injection.detected",
            Self::DocForgeryScore => "doc.forgery_score",
            Self::DocRecapture => "doc.recapture",
            Self::DocMrzValid => "doc.mrz_valid",
            Self::FaceMatchBand => "face_match.band",
            Self::FaceMatchSimilarity => "face_match.similarity",
            Self::NikValid => "nik.valid",
            Self::NikDobMatch => "nik.dob_match",
            Self::NikGenderMatch => "nik.gender_match",
            Self::NikAddressMatch => "nik.address_match",
            Self::DedupHitsOtherIdentity => "dedup.hits_other_identity",
            Self::DedupDocumentReuse => "dedup.document_reuse",
            Self::OcrConsistency => "ocr.consistency",
            Self::ModuleError => "module.error",
        }
    }

    const fn signal_type(self) -> SignalType {
        match self {
            Self::LivenessPassed
            | Self::InjectionDetected
            | Self::DocRecapture
            | Self::DocMrzValid
            | Self::NikValid
            | Self::NikDobMatch
            | Self::NikGenderMatch
            | Self::NikAddressMatch
            | Self::DedupDocumentReuse
            | Self::ModuleError => SignalType::Bool,
            Self::LivenessScore
            | Self::DocForgeryScore
            | Self::FaceMatchSimilarity
            | Self::OcrConsistency => SignalType::F32,
            Self::DedupHitsOtherIdentity => SignalType::U32,
            Self::FaceMatchBand => SignalType::FaceBand,
        }
    }
}

/// Supported comparison operators for hard-rule conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComparisonOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
}

impl ComparisonOp {
    /// Parse a comparison operator token.
    pub fn parse(op: &str) -> Result<Self, PolicyError> {
        match op {
            "==" => Ok(Self::Eq),
            "!=" => Ok(Self::Ne),
            "<" => Ok(Self::Lt),
            "<=" => Ok(Self::Le),
            ">" => Ok(Self::Gt),
            ">=" => Ok(Self::Ge),
            _ => Err(PolicyError::InvalidOperator(op.to_string())),
        }
    }

    /// Canonical symbol representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    const fn is_ordering(self) -> bool {
        matches!(self, Self::Lt | Self::Le | Self::Gt | Self::Ge)
    }
}

/// Typed literal operand in a validated hard-rule condition.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum SignalValue {
    /// Boolean literal.
    Bool(bool),
    /// Finite floating-point literal.
    F32(f32),
    /// Unsigned integer literal.
    U32(u32),
    /// Face match band enum literal.
    FaceBand(FaceBand),
}

/// Validated AST for a single `<field> <op> <value>` hard-rule predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    /// Target signal field path.
    pub field: SignalField,
    /// Comparison operator.
    pub op: ComparisonOp,
    /// Typed literal operand.
    pub value: SignalValue,
}

impl Condition {
    /// Parse and type-check a restricted comparison expression.
    pub fn parse(expr: &str) -> Result<Self, PolicyError> {
        let (field_str, op_str, val_str) = split_expression(expr)?;
        let field = SignalField::parse_path(field_str)?;
        let op = ComparisonOp::parse(op_str)?;

        let ty = field.signal_type();
        if matches!(ty, SignalType::Bool | SignalType::FaceBand) && op.is_ordering() {
            return Err(PolicyError::InvalidOperator(format!(
                "operator '{}' is not valid for field '{}'",
                op.as_str(),
                field.as_str()
            )));
        }

        let value = parse_typed_value(ty, val_str)?;
        Ok(Self { field, op, value })
    }

    /// Evaluate the condition against a concrete set of verification signals.
    #[must_use]
    pub fn matches(&self, signals: &EvaluationSignals) -> bool {
        match self.value {
            SignalValue::Bool(rhs) => {
                let Some(lhs) = signals.get_bool(self.field) else {
                    return false;
                };
                match self.op {
                    ComparisonOp::Eq => lhs == rhs,
                    ComparisonOp::Ne => lhs != rhs,
                    ComparisonOp::Lt | ComparisonOp::Le | ComparisonOp::Gt | ComparisonOp::Ge => {
                        false
                    }
                }
            }
            SignalValue::FaceBand(rhs) => {
                let Some(lhs) = signals.get_face_band(self.field) else {
                    return false;
                };
                match self.op {
                    ComparisonOp::Eq => lhs == rhs,
                    ComparisonOp::Ne => lhs != rhs,
                    ComparisonOp::Lt | ComparisonOp::Le | ComparisonOp::Gt | ComparisonOp::Ge => {
                        false
                    }
                }
            }
            SignalValue::U32(rhs) => {
                let Some(lhs) = signals.get_u32(self.field) else {
                    return false;
                };
                match self.op {
                    ComparisonOp::Eq => lhs == rhs,
                    ComparisonOp::Ne => lhs != rhs,
                    ComparisonOp::Lt => lhs < rhs,
                    ComparisonOp::Le => lhs <= rhs,
                    ComparisonOp::Gt => lhs > rhs,
                    ComparisonOp::Ge => lhs >= rhs,
                }
            }
            SignalValue::F32(rhs) => {
                let Some(lhs) = signals.get_f32(self.field) else {
                    return false;
                };
                match self.op {
                    ComparisonOp::Eq => !lhs.is_nan() && (lhs - rhs).abs() <= f32::EPSILON,
                    ComparisonOp::Ne => lhs.is_nan() || (lhs - rhs).abs() > f32::EPSILON,
                    ComparisonOp::Lt => lhs < rhs,
                    ComparisonOp::Le => lhs <= rhs,
                    ComparisonOp::Gt => lhs > rhs,
                    ComparisonOp::Ge => lhs >= rhs,
                }
            }
        }
    }
}

fn split_expression(expr: &str) -> Result<(&str, &str, &str), PolicyError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::InvalidCondition(
            "condition cannot be empty".to_string(),
        ));
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 3 {
        return Ok((parts[0], parts[1], parts[2]));
    }

    if parts.len() == 1 {
        for op in ["==", "!=", "<=", ">=", "<", ">"] {
            if let Some((lhs, rhs)) = trimmed.split_once(op)
                && !lhs.is_empty()
                && !rhs.is_empty()
            {
                return Ok((lhs, op, rhs));
            }
        }
    }

    Err(PolicyError::InvalidCondition(format!(
        "expected '<field> <op> <value>', got '{trimmed}'"
    )))
}

fn parse_typed_value(ty: SignalType, raw: &str) -> Result<SignalValue, PolicyError> {
    match ty {
        SignalType::Bool => match raw {
            "true" => Ok(SignalValue::Bool(true)),
            "false" => Ok(SignalValue::Bool(false)),
            _ => Err(PolicyError::InvalidValueType),
        },
        SignalType::U32 => raw
            .parse::<u32>()
            .map(SignalValue::U32)
            .map_err(|_| PolicyError::InvalidValueType),
        SignalType::F32 => {
            let val = raw
                .parse::<f32>()
                .map_err(|_| PolicyError::InvalidValueType)?;
            if val.is_finite() {
                Ok(SignalValue::F32(val))
            } else {
                Err(PolicyError::InvalidValueType)
            }
        }
        SignalType::FaceBand => {
            let inner = strip_matching_quotes(raw).ok_or(PolicyError::InvalidValueType)?;
            FaceBand::parse(inner)
                .map(SignalValue::FaceBand)
                .ok_or(PolicyError::InvalidValueType)
        }
    }
}

fn strip_matching_quotes(s: &str) -> Option<&str> {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

/// Outcome triggered when a hard rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOutcome {
    /// Reject verification immediately.
    Reject,
    /// Route verification to manual review (unless a reject rule also matches).
    Review,
}

impl RuleOutcome {
    /// Parse a hard-rule `then` outcome (`reject` or `review`).
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        match s {
            "reject" => Ok(Self::Reject),
            "review" => Ok(Self::Review),
            _ => Err(PolicyError::InvalidOutcome(s.to_string())),
        }
    }
}

/// Validated hard rule in a decision policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardRule {
    /// Predicate expression AST.
    pub condition: Condition,
    /// Outcome when the condition evaluates to `true`.
    pub then: RuleOutcome,
    /// Standardized reason code emitted on match.
    pub reason: ReasonCode,
}

/// Validated soft signal weight entry used in risk score aggregation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftSignalRule {
    /// Normalized `[0.0, 1.0]` signal field.
    pub field: SignalField,
    /// Non-negative weight.
    pub weight: f32,
    /// When `false`, higher values mean lower risk; when `true`, higher values mean higher risk.
    pub invert: bool,
}

/// Risk score thresholds (`0..=100`) governing auto-approve and auto-reject boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    /// Auto-approve when `risk_score < approve_if_risk_below` and no hard rule fired.
    pub approve_if_risk_below: u8,
    /// Auto-reject when `risk_score > reject_if_risk_above` and no hard rule fired.
    pub reject_if_risk_above: u8,
}

/// Validated, versioned decision policy loaded from YAML.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    /// Stable tenant or template policy identifier (e.g., `default-financial`).
    pub policy_id: String,
    /// Monotonic policy revision number.
    pub version: u32,
    /// Ordered hard rules evaluated before soft scoring.
    pub hard_rules: Vec<HardRule>,
    /// Weighted soft signals contributing to the `0..=100` risk score.
    pub soft_signals: Vec<SoftSignalRule>,
    /// Score thresholds for final classification when no hard rule matches.
    pub thresholds: Thresholds,
}

impl Policy {
    /// Parse and validate a YAML policy from a string slice.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyError> {
        let raw: RawPolicy = serde_yaml_ng::from_str(yaml)?;
        Self::from_raw(raw)
    }

    /// Parse and validate a YAML policy from an I/O reader.
    pub fn from_yaml_reader<R: Read>(reader: R) -> Result<Self, PolicyError> {
        let raw: RawPolicy = serde_yaml_ng::from_reader(reader)?;
        Self::from_raw(raw)
    }

    /// Canonical versioned policy string (`<policy_id>@<version>`).
    #[must_use]
    pub fn versioned_id(&self) -> String {
        format!("{}@{}", self.policy_id, self.version)
    }

    /// Evaluate verification signals against this policy.
    #[must_use]
    pub fn evaluate(&self, signals: &EvaluationSignals) -> Decision {
        evaluate(self, signals)
    }

    fn from_raw(raw: RawPolicy) -> Result<Self, PolicyError> {
        let policy_id = raw.policy_id.trim().to_string();
        if policy_id.is_empty() {
            return Err(PolicyError::InvalidMetadata(
                "policy_id cannot be empty".to_string(),
            ));
        }
        if raw.version == 0 {
            return Err(PolicyError::InvalidMetadata(
                "version must be >= 1".to_string(),
            ));
        }

        let mut hard_rules = Vec::with_capacity(raw.hard_rules.len());
        for raw_rule in raw.hard_rules {
            let condition = Condition::parse(&raw_rule.condition)?;
            let then = RuleOutcome::parse(raw_rule.then.trim())?;
            hard_rules.push(HardRule {
                condition,
                then,
                reason: raw_rule.reason,
            });
        }

        let mut soft_signals = Vec::with_capacity(raw.soft_signals.len());
        let mut total_weight = 0.0_f64;
        for (path, cfg) in raw.soft_signals {
            let field = SignalField::parse_path(&path)?;
            if field.signal_type() != SignalType::F32 {
                return Err(PolicyError::InvalidValueType);
            }
            if !cfg.weight.is_finite() || cfg.weight < 0.0 {
                return Err(PolicyError::InvalidWeight(format!(
                    "weight for '{}' must be finite and >= 0.0, got {}",
                    path, cfg.weight
                )));
            }
            total_weight += f64::from(cfg.weight);
            soft_signals.push(SoftSignalRule {
                field,
                weight: cfg.weight,
                invert: cfg.invert,
            });
        }

        if soft_signals.is_empty() || !total_weight.is_finite() || total_weight <= 0.0 {
            return Err(PolicyError::InvalidWeight(
                "soft_signals must have non-negative weights summing > 0".to_string(),
            ));
        }

        let thresholds = validate_thresholds(raw.thresholds)?;

        Ok(Self {
            policy_id,
            version: raw.version,
            hard_rules,
            soft_signals,
            thresholds,
        })
    }
}

fn validate_thresholds(raw: RawThresholds) -> Result<Thresholds, PolicyError> {
    if !(0..=100).contains(&raw.approve_if_risk_below) {
        return Err(PolicyError::InvalidThreshold(format!(
            "approve_if_risk_below must be in 0..=100, got {}",
            raw.approve_if_risk_below
        )));
    }
    if !(0..=100).contains(&raw.reject_if_risk_above) {
        return Err(PolicyError::InvalidThreshold(format!(
            "reject_if_risk_above must be in 0..=100, got {}",
            raw.reject_if_risk_above
        )));
    }
    if raw.approve_if_risk_below > raw.reject_if_risk_above {
        return Err(PolicyError::InvalidThreshold(format!(
            "approve_if_risk_below ({}) must be <= reject_if_risk_above ({})",
            raw.approve_if_risk_below, raw.reject_if_risk_above
        )));
    }

    let approve = u8::try_from(raw.approve_if_risk_below)
        .map_err(|_| PolicyError::InvalidThreshold("approve_if_risk_below out of range".into()))?;
    let reject = u8::try_from(raw.reject_if_risk_above)
        .map_err(|_| PolicyError::InvalidThreshold("reject_if_risk_above out of range".into()))?;

    Ok(Thresholds {
        approve_if_risk_below: approve,
        reject_if_risk_above: reject,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    policy_id: String,
    version: u32,
    #[serde(default)]
    hard_rules: Vec<RawHardRule>,
    soft_signals: BTreeMap<String, RawSoftSignal>,
    thresholds: RawThresholds,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHardRule {
    #[serde(rename = "if")]
    condition: String,
    then: String,
    reason: ReasonCode,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSoftSignal {
    weight: f32,
    #[serde(default)]
    invert: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawThresholds {
    approve_if_risk_below: i64,
    reject_if_risk_above: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::Outcome;

    #[test]
    fn parses_and_evaluates_default_passport_policy() {
        let yaml = include_str!("../../../policies/default-passport.yaml");
        let policy = Policy::from_yaml_str(yaml).expect("default-passport.yaml must parse");
        assert_eq!(policy.policy_id, "default-passport");
        assert_eq!(policy.version, 2);

        let pass = policy.evaluate(&EvaluationSignals::clean_pass());
        assert_eq!(pass.outcome, Outcome::Approved);

        let invalid_mrz = EvaluationSignals {
            doc_mrz_valid: false,
            ..EvaluationSignals::clean_pass()
        };
        let rejected = policy.evaluate(&invalid_mrz);
        assert_eq!(rejected.outcome, Outcome::Rejected);
        assert_eq!(rejected.reason_codes, vec![ReasonCode::MrzInvalid]);
    }
}
