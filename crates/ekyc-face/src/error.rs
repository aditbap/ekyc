//! Error types for face detection, quality assessment, embedding, liveness, and matching.

use ekyc_core::ModuleError;
use ekyc_imaging::ImagingError;
use ekyc_inference::InferenceError;
use thiserror::Error;

/// Errors returned by [`crate`] modules.
#[derive(Debug, Error)]
pub enum FaceError {
    /// Underlying ONNX inference, manifest, checksum, or license-gate error.
    #[error("inference error: {0}")]
    Inference(#[from] InferenceError),

    /// Image preprocessing, resizing, or alignment error.
    #[error("imaging error: {0}")]
    Imaging(#[from] ImagingError),

    /// Direct ONNX Runtime (`ort`) error.
    #[error("onnx runtime error: {0}")]
    Ort(#[from] ort::Error),

    /// Input image, bounding box, or configuration failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Model output tensor was missing, had unexpected shape, or held non-finite values.
    #[error("unexpected model output: {0}")]
    ModelOutput(String),

    /// Embeddings compared by [`crate::FaceMatcher`] came from incompatible models.
    #[error("model mismatch: expected {expected}, got {actual}")]
    ModelMismatch {
        /// Expected model identifier.
        expected: String,
        /// Actual model identifier encountered.
        actual: String,
    },
}

impl From<FaceError> for ModuleError {
    fn from(err: FaceError) -> Self {
        match err {
            FaceError::InvalidInput(msg) => Self::InvalidInput(msg),
            FaceError::ModelMismatch { expected, actual } => {
                Self::InvalidInput(format!("model mismatch: expected {expected}, got {actual}"))
            }
            FaceError::Imaging(imaging_err) => match imaging_err {
                ImagingError::Core(core_err) => core_err,
                other => Self::InvalidInput(other.to_string()),
            },
            FaceError::Inference(inf_err) => match inf_err {
                InferenceError::InvalidTensor(msg) => Self::InvalidInput(msg),
                other => Self::Model(other.to_string()),
            },
            FaceError::Ort(ort_err) => Self::Model(ort_err.to_string()),
            FaceError::ModelOutput(msg) => Self::Model(msg),
        }
    }
}
