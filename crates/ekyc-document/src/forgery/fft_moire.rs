//! 2D FFT spectral moiré detector for recaptured ID-1 KTP card images.

use std::f32::consts::PI;

use ekyc_core::{ForgerySignal, ModuleError, NormalizedDocument, ReasonCode, SignalResult};
use rustfft::FftPlanner;
use rustfft::num_complex::Complex;
use serde::{Deserialize, Serialize};

use super::{median_f32, rgb_to_luma, validate_image_dimensions};

/// Configuration for [`FftMoireSignal`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FftMoireConfig {
    /// Square crop / FFT size `N` in pixels (default: `256`).
    pub crop_size: usize,
    /// Lower normalized radial frequency bound as a fraction of `N` (default: `0.12`).
    pub min_radial_frac: f32,
    /// Upper normalized radial frequency bound as a fraction of `N` (default: `0.45`).
    pub max_radial_frac: f32,
    /// Half-width in frequency bins around `kx = 0` and `ky = 0` axes to exclude (default: `2`).
    pub axis_exclusion_bins: isize,
    /// Anomaly score threshold at or above which recapture is flagged (default: `0.55`).
    pub flag_threshold: f32,
}

impl Default for FftMoireConfig {
    fn default() -> Self {
        Self {
            crop_size: 256,
            min_radial_frac: 0.12,
            max_radial_frac: 0.45,
            axis_exclusion_bins: 2,
            flag_threshold: 0.55,
        }
    }
}

/// 2D Fast Fourier Transform periodic moiré detector for screen recapture detection.
#[derive(Debug, Clone, Default)]
pub struct FftMoireSignal {
    config: FftMoireConfig,
}

impl FftMoireSignal {
    /// Create a new [`FftMoireSignal`] with the given configuration.
    #[must_use]
    pub fn new(config: FftMoireConfig) -> Self {
        Self { config }
    }

    /// Return the active configuration.
    #[must_use]
    pub fn config(&self) -> &FftMoireConfig {
        &self.config
    }
}

impl ForgerySignal for FftMoireSignal {
    fn name(&self) -> &'static str {
        "fft_moire"
    }

    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError> {
        let (w, h) = validate_image_dimensions(&doc.image, 16, 16)?;
        let n = self.config.crop_size.max(32);
        let luma = rgb_to_luma(&doc.image);

        // Extract central NxN grayscale crop, or bilinearly resize if smaller than NxN.
        let mut patch = extract_or_resize_center_patch(&luma, w, h, n);

        // Subtract patch mean to suppress DC energy before windowing.
        let mean = (patch.iter().map(|&v| f64::from(v)).sum::<f64>() / (n * n) as f64) as f32;
        let hann: Vec<f32> = (0..n)
            .map(|i| 0.5 * (1.0 - (2.0 * PI * i as f32 / (n - 1) as f32).cos()))
            .collect();

        let mut buf = vec![Complex::new(0.0_f32, 0.0_f32); n * n];
        for y in 0..n {
            let wy = hann[y];
            let row = y * n;
            for x in 0..n {
                let centered = patch[row + x] - mean;
                patch[row + x] = centered * wy * hann[x];
                buf[row + x] = Complex::new(patch[row + x], 0.0);
            }
        }

        // Separable 2D FFT: rows, transpose, columns.
        let mut planner = FftPlanner::<f32>::new();
        let fft = planner.plan_fft_forward(n);
        let mut scratch = vec![Complex::new(0.0_f32, 0.0_f32); fft.get_inplace_scratch_len()];

        for row in buf.chunks_exact_mut(n) {
            fft.process_with_scratch(row, &mut scratch);
        }

        let mut transposed = vec![Complex::new(0.0_f32, 0.0_f32); n * n];
        for y in 0..n {
            for x in 0..n {
                transposed[x * n + y] = buf[y * n + x];
            }
        }

        for col in transposed.chunks_exact_mut(n) {
            fft.process_with_scratch(col, &mut scratch);
        }

        // Collect log-magnitude spectrum in the mid-to-high radial frequency band.
        let r_min = self.config.min_radial_frac * n as f32;
        let r_max = self.config.max_radial_frac * n as f32;
        let axis_excl = self.config.axis_exclusion_bins.max(0);
        let half_n = (n / 2) as isize;
        let n_isize = n as isize;

        let mut band_logs = Vec::with_capacity((n * n) / 2);
        let mut peak_log_mag = 0.0_f32;
        let mut peak_freq = (0_isize, 0_isize);

        for ky_u in 0..n {
            let ky = if ky_u as isize <= half_n {
                ky_u as isize
            } else {
                ky_u as isize - n_isize
            };
            if ky.abs() <= axis_excl {
                continue;
            }
            for kx_u in 0..n {
                let kx = if kx_u as isize <= half_n {
                    kx_u as isize
                } else {
                    kx_u as isize - n_isize
                };
                if kx.abs() <= axis_excl {
                    continue;
                }
                let r = ((kx * kx + ky * ky) as f32).sqrt();
                if r < r_min || r > r_max {
                    continue;
                }
                // `transposed` is indexed as [kx_u * n + ky_u].
                let mag = transposed[kx_u * n + ky_u].norm();
                let log_mag = (1.0 + mag).ln();
                if log_mag > peak_log_mag {
                    peak_log_mag = log_mag;
                    peak_freq = (kx, ky);
                }
                band_logs.push(log_mag);
            }
        }

        if band_logs.is_empty() || peak_log_mag <= 1e-6 {
            return Ok(SignalResult {
                score: 0.0,
                flagged: false,
                reason: None,
                details: serde_json::json!({
                    "peak_log_mag": 0.0,
                    "median_log_mag": 0.0,
                    "p99_log_mag": 0.0,
                    "peak_to_median_ratio": 1.0,
                    "band_bins": band_logs.len(),
                }),
            });
        }

        let mut sorted = band_logs;
        let median_log_mag = median_f32(&mut sorted);
        let p99_idx = ((sorted.len() as f32 * 0.99).floor() as usize).min(sorted.len() - 1);
        let p99_log_mag = sorted[p99_idx];

        let baseline = median_log_mag.max(2.0);
        let peak_to_median_ratio = peak_log_mag / baseline;
        let log_excess = (peak_log_mag - baseline).max(0.0);
        let spike_excess = (peak_log_mag - p99_log_mag).max(0.0);

        let excess_term = ((log_excess - 4.0) / 1.8).clamp(0.0, 1.0);
        let spike_term = ((spike_excess - 1.1) / 1.4).clamp(0.0, 1.0);
        let score = (0.60 * excess_term + 0.40 * spike_term).clamp(0.0, 1.0);

        let flagged = score >= self.config.flag_threshold;
        let reason = if flagged {
            Some(ReasonCode::DocumentRecaptured)
        } else {
            None
        };

        Ok(SignalResult {
            score,
            flagged,
            reason,
            details: serde_json::json!({
                "peak_log_mag": peak_log_mag,
                "median_log_mag": median_log_mag,
                "p99_log_mag": p99_log_mag,
                "peak_to_median_ratio": peak_to_median_ratio,
                "log_excess": log_excess,
                "spike_excess": spike_excess,
                "peak_kx": peak_freq.0,
                "peak_ky": peak_freq.1,
                "band_bins": sorted.len(),
            }),
        })
    }
}

fn extract_or_resize_center_patch(luma: &[f32], w: usize, h: usize, n: usize) -> Vec<f32> {
    let mut patch = vec![0.0_f32; n * n];
    if w >= n && h >= n {
        let x0 = (w - n) / 2;
        let y0 = (h - n) / 2;
        for y in 0..n {
            let src_row = (y0 + y) * w + x0;
            let dst_row = y * n;
            patch[dst_row..(dst_row + n)].copy_from_slice(&luma[src_row..(src_row + n)]);
        }
        return patch;
    }

    let max_x = (w - 1) as f32;
    let max_y = (h - 1) as f32;
    for dy in 0..n {
        let sy = ((dy as f32 + 0.5) * h as f32 / n as f32 - 0.5).clamp(0.0, max_y);
        let y0 = sy.floor() as usize;
        let y1 = (y0 + 1).min(h - 1);
        let fy = sy - y0 as f32;
        for dx in 0..n {
            let sx = ((dx as f32 + 0.5) * w as f32 / n as f32 - 0.5).clamp(0.0, max_x);
            let x0 = sx.floor() as usize;
            let x1 = (x0 + 1).min(w - 1);
            let fx = sx - x0 as f32;

            let v00 = luma[y0 * w + x0];
            let v10 = luma[y0 * w + x1];
            let v01 = luma[y1 * w + x0];
            let v11 = luma[y1 * w + x1];

            let top = v00 + fx * (v10 - v00);
            let bot = v01 + fx * (v11 - v01);
            patch[dy * n + dx] = top + fy * (bot - top);
        }
    }
    patch
}
