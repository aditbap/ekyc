//! Error types shared across eKYC domain and verification modules.

use crate::session::SessionStatus;
use thiserror::Error;

/// Errors returned by verification modules (document, face, liveness, inference).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModuleError {
    /// Input image or metadata failed validation.
    #[error("input invalid: {0}")]
    InvalidInput(String),

    /// Inference model failed or produced invalid output.
    #[error("model failure: {0}")]
    Model(String),

    /// Verification step exceeded its execution timeout.
    #[error("timeout")]
    Timeout,
}

/// Errors returned when parsing prefixed ULID identifiers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdError {
    /// Identifier did not start with the expected prefix.
    #[error("invalid id prefix: expected '{expected}_', got '{actual}'")]
    InvalidPrefix {
        /// Expected prefix without underscore.
        expected: &'static str,
        /// Actual string provided.
        actual: String,
    },

    /// ULID suffix failed decoding.
    #[error("invalid ULID in id: {0}")]
    InvalidUlid(String),
}

/// Errors returned when attempting an illegal session status transition.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("invalid session status transition from {from:?} to {to:?}")]
pub struct TransitionError {
    /// Current session status.
    pub from: SessionStatus,
    /// Requested target status.
    pub to: SessionStatus,
}
