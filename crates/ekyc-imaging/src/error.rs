//! Error types for safe image decoding and geometric operations.

use ekyc_core::ModuleError;
use thiserror::Error;

/// Errors returned by `ekyc-imaging` operations.
#[derive(Debug, Error)]
pub enum ImagingError {
    /// Input byte slice was empty.
    #[error("empty image input")]
    EmptyInput,

    /// Input byte length exceeded the configured maximum payload size.
    #[error("image payload size {size} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge {
        /// Actual input length in bytes.
        size: usize,
        /// Configured maximum length in bytes.
        max: usize,
    },

    /// Magic bytes did not match a supported format (JPEG, PNG, WebP).
    #[error("unsupported or unrecognized image format")]
    UnsupportedFormat,

    /// Image dimensions were zero or invalid.
    #[error("invalid image dimensions: {width}x{height}")]
    InvalidDimensions {
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
    },

    /// Image dimensions or pixel count exceeded decode limits (decompression bomb protection).
    #[error(
        "image dimensions {width}x{height} exceed limits (max {max_width}x{max_height}, max {max_pixels} px)"
    )]
    DimensionsExceeded {
        /// Header width in pixels.
        width: u32,
        /// Header height in pixels.
        height: u32,
        /// Configured maximum width.
        max_width: u32,
        /// Configured maximum height.
        max_height: u32,
        /// Configured maximum total pixel count.
        max_pixels: u64,
    },

    /// Underlying image decoder failed.
    #[error("image decode error: {0}")]
    Decode(String),

    /// Image resize failed.
    #[error("image resize error: {0}")]
    Resize(String),

    /// Perspective warp or similarity alignment failed (e.g., degenerate points).
    #[error("geometric transform error: {0}")]
    Transform(String),

    /// Core domain validation error.
    #[error("core error: {0}")]
    Core(#[from] ModuleError),
}
