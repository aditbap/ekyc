//! Error types for document quality assessment, localization, normalization, and OCR.

use ekyc_core::ModuleError;
use ekyc_imaging::ImagingError;
use ekyc_inference::InferenceError;
use thiserror::Error;

/// Errors returned by `ekyc-document` operations.
#[derive(Debug, Error)]
pub enum DocumentError {
    /// Document failed quality checks or card boundary could not be localized reliably.
    #[error("document low quality: {0}")]
    LowQuality(String),

    /// Underlying image decoding or geometric transform error.
    #[error("imaging error: {0}")]
    Imaging(#[from] ImagingError),

    /// Core domain validation error.
    #[error("core error: {0}")]
    Core(#[from] ModuleError),

    /// Underlying ML inference or manifest/session error.
    #[error("inference error: {0}")]
    Inference(#[from] InferenceError),

    /// Direct ONNX Runtime error.
    #[error("onnx runtime error: {0}")]
    Ort(#[from] ort::Error),

    /// OCR preprocessing, decoding, or dictionary error.
    #[error("ocr error: {0}")]
    Ocr(String),
}

impl From<DocumentError> for ModuleError {
    fn from(err: DocumentError) -> Self {
        match err {
            DocumentError::LowQuality(msg) => Self::InvalidInput(msg),
            DocumentError::Imaging(err) => Self::InvalidInput(err.to_string()),
            DocumentError::Core(err) => err,
            DocumentError::Inference(err) => Self::Model(err.to_string()),
            DocumentError::Ort(err) => Self::Model(err.to_string()),
            DocumentError::Ocr(msg) => Self::Model(msg),
        }
    }
}
