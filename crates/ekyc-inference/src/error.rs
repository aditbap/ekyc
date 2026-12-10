//! Error types for ONNX model loading, license gating, tensor conversion, and inference.

use thiserror::Error;

/// Errors returned by [`crate`] during manifest parsing, license verification,
/// session management, tensor construction, or ONNX Runtime execution.
#[derive(Debug, Error)]
pub enum InferenceError {
    /// Filesystem I/O failure while reading a manifest or model file.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse `models/manifest.toml`.
    #[error("manifest parse error: {0}")]
    ManifestParse(#[from] toml::de::Error),

    /// Requested model name was not found in the manifest.
    #[error("model '{name}' not found in manifest")]
    ModelNotFound {
        /// Logical model name that was requested.
        name: String,
    },

    /// Model weights SHA-256 digest did not match the manifest entry.
    #[error("checksum mismatch for model '{name}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// Logical model name.
        name: String,
        /// Expected lowercase hex SHA-256 from manifest.
        expected: String,
        /// Actual lowercase hex SHA-256 computed from model bytes.
        actual: String,
    },

    /// Model is not approved for commercial use under the active license policy.
    #[error(
        "model '{name}' (weights license '{weights_license}') blocked by license policy in env '{env}'"
    )]
    NonCommercialBlocked {
        /// Logical model name.
        name: String,
        /// Weights license recorded in manifest.
        weights_license: String,
        /// Active environment name (`prod`, `dev`, etc.).
        env: String,
    },

    /// Error returned by ONNX Runtime (`ort`).
    #[error("onnx runtime error: {0}")]
    Ort(#[from] ort::Error),

    /// No session could be acquired from the session pool.
    #[error("session pool exhausted or poisoned for model '{model}'")]
    PoolExhausted {
        /// Logical model name.
        model: String,
    },

    /// Input image or tensor shape/parameters were invalid.
    #[error("invalid tensor input: {0}")]
    InvalidTensor(String),
}

impl From<ort::Error<ort::session::builder::SessionBuilder>> for InferenceError {
    fn from(err: ort::Error<ort::session::builder::SessionBuilder>) -> Self {
        Self::Ort(err.into())
    }
}
