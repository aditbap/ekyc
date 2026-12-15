//! SRM-style high-pass noise residual forgery signal for normalized ID-1 KTP cards.

use ekyc_core::{ForgerySignal, ModuleError, NormalizedDocument, ReasonCode, SignalResult};
use serde::{Deserialize, Serialize};

use super::{median_f32, portrait_bounds, rgb_to_luma, validate_image_dimensions};

/// Configuration for [`NoiseResidualSignal`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoiseConfig {
    /// Number of horizontal blocks in the local noise grid (default: `8`).
    pub grid_cols: usize,
    /// Number of vertical blocks in the local noise grid (default: `6`).
    pub grid_rows: usize,
    /// Anomaly score threshold at or above which the signal is flagged (default: `0.55`).
    pub flag_threshold: f32,
    /// Additive variance floor to stabilize ratios on noiseless synthetic images (default: `0.25`).
    pub variance_epsilon: f32,
    /// Lower fraction of per-pixel residual energies retained per block to suppress text edges (default: `0.70`).
    pub trim_fraction: f32,
}

impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            grid_cols: 8,
            grid_rows: 6,
            flag_threshold: 0.55,
            variance_epsilon: 0.25,
            trim_fraction: 0.70,
        }
    }
}

/// Spatial Rich Model (SRM)-inspired high-pass residual noise inconsistency detector.
#[derive(Debug, Clone, Default)]
pub struct NoiseResidualSignal {
    config: NoiseConfig,
}

impl NoiseResidualSignal {
    /// Create a new [`NoiseResidualSignal`] with the given configuration.
    #[must_use]
    pub fn new(config: NoiseConfig) -> Self {
        Self { config }
    }

    /// Return the active configuration.
    #[must_use]
    pub fn config(&self) -> &NoiseConfig {
        &self.config
    }
}

impl ForgerySignal for NoiseResidualSignal {
    fn name(&self) -> &'static str {
        "noise_residual"
    }

    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError> {
        let (w, h) = validate_image_dimensions(&doc.image, 32, 32)?;
        let luma = rgb_to_luma(&doc.image);

        // Compute normalized SRM-style 3x3 cardinal + diagonal high-pass residual energy,
        // along with a local gradient magnitude to mask out sharp printed text edges.
        let mut energy = vec![0.0_f32; w * h];
        let mut is_smooth = vec![false; w * h];
        for y in 1..(h - 1) {
            let row_m1 = (y - 1) * w;
            let row = y * w;
            let row_p1 = (y + 1) * w;
            for x in 1..(w - 1) {
                let c = luma[row + x];
                let dx = (luma[row + x + 1] - luma[row + x - 1]).abs();
                let dy = (luma[row_p1 + x] - luma[row_m1 + x]).abs();
                is_smooth[row + x] = (dx + dy) < 40.0;

                let r_cardinal =
                    luma[row + x - 1] + luma[row + x + 1] + luma[row_m1 + x] + luma[row_p1 + x]
                        - 4.0 * c;
                let r_diag = luma[row_m1 + x - 1]
                    + luma[row_m1 + x + 1]
                    + luma[row_p1 + x - 1]
                    + luma[row_p1 + x + 1]
                    - 4.0 * c;
                // Under i.i.d. Gaussian noise N(0, sigma^2), Var(r_cardinal) = Var(r_diag) = 20 * sigma^2.
                energy[row + x] = (r_cardinal * r_cardinal + r_diag * r_diag) / 40.0;
            }
        }

        let cols = self.config.grid_cols.max(2);
        let rows = self.config.grid_rows.max(2);
        let trim_frac = self.config.trim_fraction.clamp(0.25, 1.0);
        let (px0, px1, py0, py1) = portrait_bounds(w, h);

        let mut all_vars = Vec::with_capacity(cols * rows);
        let mut portrait_vars = Vec::new();
        let mut bg_vars = Vec::new();
        let mut scratch = Vec::new();
        let mut fallback_scratch = Vec::new();

        for gy in 0..rows {
            let y_start = (gy * h / rows).max(1);
            let y_end = (((gy + 1) * h) / rows).min(h - 1);
            for gx in 0..cols {
                let x_start = (gx * w / cols).max(1);
                let x_end = (((gx + 1) * w) / cols).min(w - 1);
                if x_end <= x_start || y_end <= y_start {
                    continue;
                }

                scratch.clear();
                fallback_scratch.clear();
                for y in y_start..y_end {
                    let row = y * w;
                    for x in x_start..x_end {
                        let e = energy[row + x];
                        fallback_scratch.push(e);
                        if is_smooth[row + x] {
                            scratch.push(e);
                        }
                    }
                }
                let samples = if scratch.len() >= 32 {
                    &mut scratch
                } else {
                    &mut fallback_scratch
                };
                samples.sort_unstable_by(f32::total_cmp);
                let keep =
                    ((samples.len() as f32 * trim_frac).ceil() as usize).clamp(1, samples.len());
                let block_var = (samples[..keep].iter().map(|&v| f64::from(v)).sum::<f64>()
                    / keep as f64) as f32;

                all_vars.push(block_var);
                let cx = (x_start + x_end) / 2;
                let cy = (y_start + y_end) / 2;
                if cx >= px0 && cx < px1 && cy >= py0 && cy < py1 {
                    portrait_vars.push(block_var);
                } else {
                    bg_vars.push(block_var);
                }
            }
        }

        let eps = self.config.variance_epsilon.max(0.05);
        let mut all_sorted = all_vars.clone();
        let overall_median = median_f32(&mut all_sorted);

        let portrait_noise_var = if portrait_vars.is_empty() {
            overall_median
        } else {
            portrait_vars.iter().copied().sum::<f32>() / portrait_vars.len() as f32
        };
        let bg_noise_var = if bg_vars.is_empty() {
            overall_median
        } else {
            let mut sorted_bg = bg_vars;
            median_f32(&mut sorted_bg)
        };

        let noise_ratio = (portrait_noise_var + eps) / (bg_noise_var + eps);
        let sym_ratio = noise_ratio.max(1.0 / noise_ratio);

        let mean_var = all_vars.iter().copied().sum::<f32>() / all_vars.len().max(1) as f32;
        let var_of_vars = all_vars
            .iter()
            .map(|&v| {
                let d = v - mean_var;
                d * d
            })
            .sum::<f32>()
            / all_vars.len().max(1) as f32;
        let block_cv = var_of_vars.sqrt() / (mean_var + eps);

        let mut max_block_deviation = 1.0_f32;
        for &v in &all_vars {
            let r_up = (v + eps) / (overall_median + eps);
            let r_dn = (overall_median + eps) / (v + eps);
            max_block_deviation = max_block_deviation.max(r_up).max(r_dn);
        }

        let ratio_term = ((sym_ratio - 1.6) / 2.6).clamp(0.0, 1.0);
        let cv_term = ((block_cv - 0.35) / 0.85).clamp(0.0, 1.0);
        let ext_term = ((max_block_deviation - 2.2) / 3.8).clamp(0.0, 1.0);

        let score = (0.35 * ratio_term + 0.35 * cv_term + 0.30 * ext_term).clamp(0.0, 1.0);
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
                "portrait_noise_var": portrait_noise_var,
                "bg_noise_var": bg_noise_var,
                "noise_ratio": noise_ratio,
                "block_cv": block_cv,
                "max_block_deviation": max_block_deviation,
                "grid_blocks": all_vars.len(),
            }),
        })
    }
}
