//! Error types for document quality assessment, localization, and normalization.

use ekyc_core::ModuleError;
use ekyc_imaging::ImagingError;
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
}
