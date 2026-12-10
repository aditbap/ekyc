//! Verification session workflow types and forward-only state machine.

use crate::error::TransitionError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Verification workflow type requested when creating a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Workflow {
    /// Front KTP-el document + selfie + passive/active liveness.
    KtpSelfie,
    /// Front KTP-el document only (OCR + NIK validation + forgery).
    KtpOnly,
    /// Selfie + liveness re-authentication against a previously approved session.
    SelfieOnly,
    /// Passport (MRZ) + selfie (Phase 5).
    PassportSelfie,
}

impl Workflow {
    /// Canonical lowercase snake_case name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::KtpSelfie => "ktp_selfie",
            Self::KtpOnly => "ktp_only",
            Self::SelfieOnly => "selfie_only",
            Self::PassportSelfie => "passport_selfie",
        }
    }
}

impl fmt::Display for Workflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Workflow {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ktp_selfie" => Ok(Self::KtpSelfie),
            "ktp_only" => Ok(Self::KtpOnly),
            "selfie_only" => Ok(Self::SelfieOnly),
            "passport_selfie" => Ok(Self::PassportSelfie),
            _ => Err(format!("unknown workflow '{s}'")),
        }
    }
}

/// Lifecycle state of an eKYC verification session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// Session created; waiting for challenge or upload.
    Created,
    /// Capture in progress (challenge issued or media uploaded).
    Capturing,
    /// Client submitted capture; queued for pipeline processing.
    Submitted,
    /// Worker is actively running the verification DAG.
    Processing,
    /// Session passed verification.
    Approved,
    /// Session failed verification.
    Rejected,
    /// Session requires human reviewer decision.
    ManualReview,
    /// Session TTL elapsed before submission.
    Expired,
    /// Session was explicitly cancelled by the client.
    Cancelled,
}

impl SessionStatus {
    /// All nine session status variants.
    pub const ALL: [Self; 9] = [
        Self::Created,
        Self::Capturing,
        Self::Submitted,
        Self::Processing,
        Self::Approved,
        Self::Rejected,
        Self::ManualReview,
        Self::Expired,
        Self::Cancelled,
    ];

    /// Canonical lowercase snake_case status string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Capturing => "capturing",
            Self::Submitted => "submitted",
            Self::Processing => "processing",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::ManualReview => "manual_review",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// Whether the session has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Approved | Self::Rejected | Self::Expired | Self::Cancelled
        )
    }
}

impl fmt::Display for SessionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "created" => Ok(Self::Created),
            "capturing" => Ok(Self::Capturing),
            "submitted" => Ok(Self::Submitted),
            "processing" => Ok(Self::Processing),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "manual_review" => Ok(Self::ManualReview),
            "expired" => Ok(Self::Expired),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(format!("unknown session status '{s}'")),
        }
    }
}

/// Validate and perform a forward-only session status transition.
///
/// Allowed transitions:
/// - `Created` -> `Capturing | Cancelled | Expired`
/// - `Capturing` -> `Submitted | Expired | Cancelled`
/// - `Submitted` -> `Processing`
/// - `Processing` -> `Approved | Rejected | ManualReview`
/// - `ManualReview` -> `Approved | Rejected`
pub const fn transition(
    from: SessionStatus,
    to: SessionStatus,
) -> Result<SessionStatus, TransitionError> {
    let allowed = matches!(
        (from, to),
        (
            SessionStatus::Created,
            SessionStatus::Capturing | SessionStatus::Cancelled | SessionStatus::Expired
        ) | (
            SessionStatus::Capturing,
            SessionStatus::Submitted | SessionStatus::Expired | SessionStatus::Cancelled
        ) | (SessionStatus::Submitted, SessionStatus::Processing)
            | (
                SessionStatus::Processing,
                SessionStatus::Approved | SessionStatus::Rejected | SessionStatus::ManualReview
            )
            | (
                SessionStatus::ManualReview,
                SessionStatus::Approved | SessionStatus::Rejected
            )
    );

    if allowed {
        Ok(to)
    } else {
        Err(TransitionError { from, to })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_transition_matrix() {
        let expected_valid = [
            (SessionStatus::Created, SessionStatus::Capturing),
            (SessionStatus::Created, SessionStatus::Cancelled),
            (SessionStatus::Created, SessionStatus::Expired),
            (SessionStatus::Capturing, SessionStatus::Submitted),
            (SessionStatus::Capturing, SessionStatus::Expired),
            (SessionStatus::Capturing, SessionStatus::Cancelled),
            (SessionStatus::Submitted, SessionStatus::Processing),
            (SessionStatus::Processing, SessionStatus::Approved),
            (SessionStatus::Processing, SessionStatus::Rejected),
            (SessionStatus::Processing, SessionStatus::ManualReview),
            (SessionStatus::ManualReview, SessionStatus::Approved),
            (SessionStatus::ManualReview, SessionStatus::Rejected),
        ];

        for from in SessionStatus::ALL {
            for to in SessionStatus::ALL {
                let res = transition(from, to);
                if expected_valid.contains(&(from, to)) {
                    assert_eq!(res, Ok(to), "expected {from:?} -> {to:?} to succeed");
                } else {
                    assert_eq!(
                        res,
                        Err(TransitionError { from, to }),
                        "expected {from:?} -> {to:?} to fail"
                    );
                }
            }
        }
    }
}
