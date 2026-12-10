//! Document image quality checks (resolution, blur, glare, luminance).

use crate::error::DocumentError;
use ekyc_core::RgbImage;
use ekyc_imaging::compute_quality_metrics;
use serde::{Deserialize, Serialize};

/// Configurable quality thresholds for document verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocQualityConfig {
    /// Minimum acceptable Laplacian variance (sharpness).
    pub min_blur_laplacian_var: f32,
    /// Maximum acceptable fraction of glare-saturated pixels in `[0.0, 1.0]`.
    pub max_glare_ratio: f32,
    /// Minimum acceptable mean luminance in `[0.0, 255.0]`.
    pub min_mean_luminance: f32,
    /// Maximum acceptable mean luminance in `[0.0, 255.0]`.
    pub max_mean_luminance: f32,
    /// Minimum acceptable image width in pixels.
    pub min_width: u32,
    /// Minimum acceptable image height in pixels.
    pub min_height: u32,
}

impl Default for DocQualityConfig {
    fn default() -> Self {
        Self {
            min_blur_laplacian_var: 25.0,
            max_glare_ratio: 0.15,
            min_mean_luminance: 20.0,
            max_mean_luminance: 245.0,
            min_width: 320,
            min_height: 200,
        }
    }
}

/// Diagnostic report produced by [`check_quality`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocQualityReport {
    /// Whether all quality thresholds were satisfied.
    pub passed: bool,
    /// Variance of the 3x3 Laplacian on grayscale luminance.
    pub blur_laplacian_var: f32,
    /// Fraction of glare-saturated pixels.
    pub glare_ratio: f32,
    /// Mean Rec. 601 luminance.
    pub mean_luminance: f32,
    /// Source image width.
    pub width: u32,
    /// Source image height.
    pub height: u32,
    /// Human-readable failure reasons (empty when `passed` is `true`).
    pub reasons: Vec<String>,
}

/// Evaluate document image quality against `cfg`.
pub fn check_quality(
    img: &RgbImage,
    cfg: &DocQualityConfig,
) -> Result<DocQualityReport, DocumentError> {
    let metrics = compute_quality_metrics(img)?;
    let mut reasons = Vec::new();

    if img.width < cfg.min_width || img.height < cfg.min_height {
        reasons.push(format!(
            "resolution {}x{} below minimum {}x{}",
            img.width, img.height, cfg.min_width, cfg.min_height
        ));
    }

    if metrics.blur_laplacian_var < cfg.min_blur_laplacian_var {
        reasons.push(format!(
            "blur laplacian variance {:.2} below minimum {:.2}",
            metrics.blur_laplacian_var, cfg.min_blur_laplacian_var
        ));
    }

    if metrics.glare_ratio > cfg.max_glare_ratio {
        reasons.push(format!(
            "glare ratio {:.4} exceeds maximum {:.4}",
            metrics.glare_ratio, cfg.max_glare_ratio
        ));
    }

    if metrics.mean_luminance < cfg.min_mean_luminance {
        reasons.push(format!(
            "mean luminance {:.2} below minimum {:.2}",
            metrics.mean_luminance, cfg.min_mean_luminance
        ));
    }

    if metrics.mean_luminance > cfg.max_mean_luminance {
        reasons.push(format!(
            "mean luminance {:.2} exceeds maximum {:.2}",
            metrics.mean_luminance, cfg.max_mean_luminance
        ));
    }

    Ok(DocQualityReport {
        passed: reasons.is_empty(),
        blur_laplacian_var: metrics.blur_laplacian_var,
        glare_ratio: metrics.glare_ratio,
        mean_luminance: metrics.mean_luminance,
        width: img.width,
        height: img.height,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_rejects_tiny_flat_and_glare_images() {
        let cfg = DocQualityConfig::default();

        let tiny = RgbImage::new(100, 80, vec![120; 100 * 80 * 3]).unwrap();
        let r_tiny = check_quality(&tiny, &cfg).unwrap();
        assert!(!r_tiny.passed);
        assert!(r_tiny.reasons.iter().any(|r| r.contains("resolution")));

        let flat = RgbImage::new(400, 300, vec![128; 400 * 300 * 3]).unwrap();
        let r_flat = check_quality(&flat, &cfg).unwrap();
        assert!(!r_flat.passed);
        assert!(r_flat.reasons.iter().any(|r| r.contains("blur")));

        let blown = RgbImage::new(400, 300, vec![255; 400 * 300 * 3]).unwrap();
        let r_blown = check_quality(&blown, &cfg).unwrap();
        assert!(!r_blown.passed);
        assert!(r_blown.reasons.iter().any(|r| r.contains("glare")));
    }
}
