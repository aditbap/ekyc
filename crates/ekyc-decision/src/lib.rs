//! Versioned YAML policy engine and risk scoring for verification decisions.

pub mod error;
pub mod eval;
pub mod policy;
pub mod score;

pub use error::PolicyError;
pub use eval::{Decision, Outcome, evaluate};
pub use policy::{
    ComparisonOp, Condition, HardRule, Policy, RuleOutcome, SignalField, SignalValue,
    SoftSignalRule, Thresholds,
};
pub use score::{EvaluationSignals, FaceBand, compute_risk_score};
