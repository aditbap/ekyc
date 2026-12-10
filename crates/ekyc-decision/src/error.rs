//! Policy parsing and validation error types.

use thiserror::Error;

/// Errors returned when loading, parsing, or validating a YAML decision policy.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to deserialize policy YAML.
    #[error("invalid policy YAML: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    /// Condition or soft-signal references an unrecognized signal field path.
    #[error("unknown signal field path: {0}")]
    UnknownField(String),

    /// Rule condition uses an unsupported or type-incompatible comparison operator.
    #[error("invalid operator: {0}")]
    InvalidOperator(String),

    /// Condition literal does not match the referenced field's expected type.
    #[error("invalid value type for field or soft signal")]
    InvalidValueType,

    /// Hard rule `then` outcome is not one of `reject` or `review`.
    #[error("invalid hard-rule outcome: {0}")]
    InvalidOutcome(String),

    /// Soft-signal weight configuration is invalid (negative, non-finite, or total <= 0).
    #[error("invalid soft-signal weight: {0}")]
    InvalidWeight(String),

    /// Risk threshold configuration violates `0 <= approve <= reject <= 100`.
    #[error("invalid threshold configuration: {0}")]
    InvalidThreshold(String),

    /// Hard-rule `if` expression could not be parsed as `<field> <op> <value>`.
    #[error("invalid condition syntax: {0}")]
    InvalidCondition(String),

    /// Policy metadata (`policy_id` or `version`) is invalid.
    #[error("invalid policy metadata: {0}")]
    InvalidMetadata(String),
}
