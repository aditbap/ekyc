//! Safe image decoding, resizing, perspective warping, landmark alignment, quality metrics, and perceptual hashing.

pub mod align;
pub mod decode;
pub mod error;
pub mod hash;
pub mod quality;
pub mod resize;
pub mod warp;

pub use align::{
    ARCFACE_TEMPLATE_112, SimilarityTransform, align_face, estimate_similarity_transform,
};
pub use decode::{DecodeLimits, DecodedImage, ExifMetadata, ImageFormat, decode_safe, sniff_magic};
pub use error::ImagingError;
pub use hash::{hamming_distance, phash_64, sha256_bytes};
pub use quality::{QualityMetrics, compute_quality_metrics};
pub use resize::resize_rgb;
pub use warp::perspective_warp;
