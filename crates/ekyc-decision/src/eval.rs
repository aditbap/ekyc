//! Hard-rule and threshold evaluation engine.

use crate::policy::{Policy, RuleOutcome};
use crate::score::{EvaluationSignals, compute_risk_score};
use ekyc_core::ReasonCode;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Final verification decision outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Verification passed automatically.
    Approved,
    /// Verification rejected automatically.
    Rejected,
    /// Verification requires human review (fail-closed or borderline risk).
    ManualReview,
}

impl Outcome {
    /// Canonical lowercase snake_case representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::ManualReview => "manual_review",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete decision output emitted by evaluating a [`Policy`] against [`EvaluationSignals`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Final outcome (`approved`, `rejected`, or `manual_review`).
    pub outcome: Outcome,
    /// Aggregate weighted risk score in `0..=100`.
    pub risk_score: u8,
    /// Deduplicated reason codes in rule-evaluation order.
    pub reason_codes: Vec<ReasonCode>,
    /// Policy identifier and version (`<policy_id>@<version>`).
    pub policy: String,
}

/// Evaluate `signals` against `policy`.
///
/// Hard rules are evaluated in order and cannot be overridden by soft risk scores.
/// If any `reject` rule matches, the outcome is [`Outcome::Rejected`]; otherwise,
/// if any `review` rule matches, the outcome is [`Outcome::ManualReview`].
/// When no hard rules fire, `risk_score` is classified against `policy.thresholds`.
#[must_use]
pub fn evaluate(policy: &Policy, signals: &EvaluationSignals) -> Decision {
    let risk_score = compute_risk_score(policy, signals);

    let mut reason_codes = Vec::new();
    let mut has_reject = false;
    let mut has_review = false;

    for rule in &policy.hard_rules {
        if rule.condition.matches(signals) {
            if !reason_codes.contains(&rule.reason) {
                reason_codes.push(rule.reason);
            }
            match rule.then {
                RuleOutcome::Reject => has_reject = true,
                RuleOutcome::Review => has_review = true,
            }
        }
    }

    let outcome = if has_reject {
        Outcome::Rejected
    } else if has_review {
        Outcome::ManualReview
    } else if risk_score < policy.thresholds.approve_if_risk_below {
        Outcome::Approved
    } else if risk_score > policy.thresholds.reject_if_risk_above {
        Outcome::Rejected
    } else {
        Outcome::ManualReview
    };

    Decision {
        outcome,
        risk_score,
        reason_codes,
        policy: policy.versioned_id(),
    }
}
