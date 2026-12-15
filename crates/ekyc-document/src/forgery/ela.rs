//! Error Level Analysis (ELA) forgery signal for normalized ID-1 KTP cards.

use ekyc_core::{ForgerySignal, ModuleError, NormalizedDocument, ReasonCode, SignalResult};
use image::ImageFormat;
use image::codecs::jpeg::JpegEncoder;
use serde::{Deserialize, Serialize};

use super::{median_f32, portrait_bounds, validate_image_dimensions};

/// Configuration for [`ElaSignal`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElaConfig {
    /// JPEG re-encoding quality in `[1, 100]` (default: `90`).
    pub jpeg_quality: u8,
    /// Anomaly score threshold at or above which the signal is flagged (default: `0.55`).
    pub flag_threshold: f32,
    /// Grid block size in pixels for background ELA statistics (default: `16`).
    pub block_size: usize,
    /// Floor for background standard deviation to avoid division by zero on flat regions.
    pub bg_std_floor: f32,
    /// Additive smoothing constant for ELA ratio calculation.
    pub ratio_epsilon: f32,
}

impl Default for ElaConfig {
    fn default() -> Self {
        Self {
            jpeg_quality: 90,
            flag_threshold: 0.55,
            block_size: 16,
            bg_std_floor: 0.4,
            ratio_epsilon: 0.35,
        }
    }
}

/// Error Level Analysis detector comparing portrait-zone recompression error against background card zones.
#[derive(Debug, Clone, Default)]
pub struct ElaSignal {
    config: ElaConfig,
}

impl ElaSignal {
    /// Create a new [`ElaSignal`] with the given configuration.
    #[must_use]
    pub fn new(config: ElaConfig) -> Self {
        Self { config }
    }

    /// Return the active configuration.
    #[must_use]
    pub fn config(&self) -> &ElaConfig {
        &self.config
    }
}

impl ForgerySignal for ElaSignal {
    fn name(&self) -> &'static str {
        "ela"
    }

    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError> {
        let (w, h) = validate_image_dimensions(&doc.image, 32, 32)?;
        let quality = self.config.jpeg_quality.clamp(1, 100);

        let mut encoded = Vec::with_capacity(w * h);
        {
            let mut encoder = JpegEncoder::new_with_quality(&mut encoded, quality);
            encoder
                .encode(
                    &doc.image.data,
                    doc.image.width,
                    doc.image.height,
                    image::ExtendedColorType::Rgb8,
                )
                .map_err(|e| ModuleError::InvalidInput(format!("ela jpeg encode failed: {e}")))?;
        }

        let decoded = image::load_from_memory_with_format(&encoded, ImageFormat::Jpeg)
            .map_err(|e| ModuleError::InvalidInput(format!("ela jpeg decode failed: {e}")))?
            .to_rgb8();

        if decoded.width() != doc.image.width || decoded.height() != doc.image.height {
            return Err(ModuleError::InvalidInput(
                "ela re-encoded dimensions mismatch".to_owned(),
            ));
        }

        let reencoded = decoded.as_raw();
        let orig = &doc.image.data;
        let mut pixel_ela = Vec::with_capacity(w * h);
        for (a, b) in orig
            .as_chunks::<3>()
            .0
            .iter()
            .zip(reencoded.as_chunks::<3>().0.iter())
        {
            let dr = (i16::from(a[0]) - i16::from(b[0])).abs() as f32;
            let dg = (i16::from(a[1]) - i16::from(b[1])).abs() as f32;
            let db = (i16::from(a[2]) - i16::from(b[2])).abs() as f32;
            pixel_ela.push((dr + dg + db) / 3.0);
        }

        let (px0, px1, py0, py1) = portrait_bounds(w, h);
        let mut photo_sum = 0.0_f64;
        let mut photo_count = 0_usize;
        for y in py0..py1 {
            let row = y * w;
            for x in px0..px1 {
                photo_sum += f64::from(pixel_ela[row + x]);
                photo_count += 1;
            }
        }
        let photo_mean_ela = if photo_count > 0 {
            (photo_sum / photo_count as f64) as f32
        } else {
            0.0
        };

        // Compute block-level ELA means across non-portrait interior card zones.
        let margin_x = (w / 40).min(8);
        let margin_y = (h / 40).min(8);
        let bs = self.config.block_size.max(4);
        let mut bg_blocks = Vec::new();

        let mut y = margin_y;
        while y + bs <= h.saturating_sub(margin_y) {
            let mut x = margin_x;
            while x + bs <= w.saturating_sub(margin_x) {
                let cx = x + bs / 2;
                let cy = y + bs / 2;
                let in_portrait = cx >= px0.saturating_sub(4)
                    && cx < (px1 + 4).min(w)
                    && cy >= py0.saturating_sub(4)
                    && cy < (py1 + 4).min(h);
                if !in_portrait {
                    let mut sum = 0.0_f64;
                    for by in y..(y + bs) {
                        let row = by * w;
                        for bx in x..(x + bs) {
                            sum += f64::from(pixel_ela[row + bx]);
                        }
                    }
                    bg_blocks.push((sum / (bs * bs) as f64) as f32);
                }
                x += bs;
            }
            y += bs;
        }

        let (bg_mean_ela, bg_std_ela) = if bg_blocks.is_empty() {
            (photo_mean_ela, self.config.bg_std_floor)
        } else {
            let mut sorted = bg_blocks.clone();
            let med = median_f32(&mut sorted);
            // Compute robust MAD-based spread over the lower 80% of blocks to ignore text-stroke spikes.
            let keep = ((sorted.len() as f32 * 0.80).ceil() as usize).max(1);
            let mut abs_devs: Vec<f32> = sorted[..keep].iter().map(|v| (*v - med).abs()).collect();
            let mad = median_f32(&mut abs_devs);
            let robust_std = (1.4826 * mad).max(self.config.bg_std_floor);
            (med, robust_std)
        };

        let eps = self.config.ratio_epsilon.max(0.05);
        let raw_ratio = (photo_mean_ela + eps) / (bg_mean_ela + eps);
        let signed_z = (photo_mean_ela - bg_mean_ela) / bg_std_ela;

        let (excess_diff, directional_ratio) = if photo_mean_ela >= bg_mean_ela {
            (photo_mean_ela - bg_mean_ela, raw_ratio)
        } else if bg_mean_ela > 1.0 {
            (
                bg_mean_ela - photo_mean_ela,
                (bg_mean_ela + eps) / (photo_mean_ela + eps),
            )
        } else {
            (0.0, 1.0)
        };

        let abs_z = excess_diff / bg_std_ela;
        let ratio_term = ((directional_ratio - 1.5) / 2.0).clamp(0.0, 1.0);
        let z_term = ((abs_z - 1.5) / 3.0).clamp(0.0, 1.0);
        let diff_term = ((excess_diff - 0.6) / 3.0).clamp(0.0, 1.0);

        let score = (0.40 * z_term + 0.35 * ratio_term + 0.25 * diff_term).clamp(0.0, 1.0);
        let flagged = score >= self.config.flag_threshold;
        let reason = if flagged {
            Some(ReasonCode::DocumentForged)
        } else {
            None
        };

        Ok(SignalResult {
            score,
            flagged,
            reason,
            details: serde_json::json!({
                "photo_mean_ela": photo_mean_ela,
                "bg_mean_ela": bg_mean_ela,
                "bg_std_ela": bg_std_ela,
                "ratio": raw_ratio,
                "z_score": signed_z,
                "jpeg_quality": quality,
            }),
        })
    }
}
