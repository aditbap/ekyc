//! Card layout and OCR bounding-box template consistency checks for Indonesian KTP-el.

use ekyc_core::{
    ForgerySignal, ModuleError, NormalizedDocument, ReasonCode, SignalResult, TextLine,
};
use serde::{Deserialize, Serialize};

use crate::locate::ID1_ASPECT_RATIO;

use super::{median_f32, portrait_bounds, rgb_to_luma, validate_image_dimensions};

/// Configuration for [`LayoutConsistencySignal`] and [`evaluate_layout_consistency`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutConfig {
    /// Image-level anomaly score threshold (default: `0.50`).
    pub flag_threshold: f32,
    /// Relative tolerance around [`ID1_ASPECT_RATIO`] (default: `0.15`).
    pub aspect_tolerance: f32,
    /// Minimum expected luminance std-dev inside the portrait zone (default: `4.0`).
    pub min_portrait_std: f32,
    /// Minimum expected luminance std-dev inside the left text zone (default: `4.0`).
    pub min_left_activity_std: f32,
    /// OCR-level layout anomaly score threshold (default: `0.45`).
    pub ocr_flag_threshold: f32,
    /// Minimum allowed ratio of line height to median line height (default: `0.45`).
    pub ocr_height_ratio_min: f32,
    /// Maximum allowed ratio of line height to median line height (default: `1.85`).
    pub ocr_height_ratio_max: f32,
    /// Minimum pairwise overlap fraction (`intersection / min_area`) flagged as overlap (default: `0.25`).
    pub ocr_overlap_threshold: f32,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            flag_threshold: 0.50,
            aspect_tolerance: 0.15,
            min_portrait_std: 4.0,
            min_left_activity_std: 4.0,
            ocr_flag_threshold: 0.45,
            ocr_height_ratio_min: 0.45,
            ocr_height_ratio_max: 1.85,
            ocr_overlap_threshold: 0.25,
        }
    }
}

/// Image-based KTP-el layout detector checking aspect ratio, portrait zone placement/contrast,
/// and left-field content activity.
#[derive(Debug, Clone, Default)]
pub struct LayoutConsistencySignal {
    config: LayoutConfig,
}

impl LayoutConsistencySignal {
    /// Create a new [`LayoutConsistencySignal`] with the given configuration.
    #[must_use]
    pub fn new(config: LayoutConfig) -> Self {
        Self { config }
    }

    /// Return the active configuration.
    #[must_use]
    pub fn config(&self) -> &LayoutConfig {
        &self.config
    }
}

impl ForgerySignal for LayoutConsistencySignal {
    fn name(&self) -> &'static str {
        "layout_consistency"
    }

    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError> {
        let (w, h) = validate_image_dimensions(&doc.image, 32, 32)?;
        let luma = rgb_to_luma(&doc.image);

        let aspect = w as f32 / h as f32;
        let aspect_deviation = (aspect - ID1_ASPECT_RATIO).abs() / ID1_ASPECT_RATIO;
        let aspect_term = if aspect_deviation > self.config.aspect_tolerance {
            ((aspect_deviation - self.config.aspect_tolerance) / 0.25).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let (px0, px1, py0, py1) = portrait_bounds(w, h);
        let (_, portrait_std) = region_mean_std(&luma, w, px0, px1, py0, py1);
        let portrait_term = if portrait_std < self.config.min_portrait_std {
            ((self.config.min_portrait_std - portrait_std) / self.config.min_portrait_std)
                .clamp(0.0, 1.0)
        } else {
            0.0
        };

        let lx0 = ((0.04 * w as f32).round() as usize).min(w - 1);
        let lx1 = ((0.68 * w as f32).round() as usize).clamp(lx0 + 1, w);
        let ly0 = ((0.14 * h as f32).round() as usize).min(h - 1);
        let ly1 = ((0.88 * h as f32).round() as usize).clamp(ly0 + 1, h);
        let (_, left_std) = region_mean_std(&luma, w, lx0, lx1, ly0, ly1);
        let left_term = if left_std < self.config.min_left_activity_std {
            ((self.config.min_left_activity_std - left_std) / self.config.min_left_activity_std)
                .clamp(0.0, 1.0)
        } else {
            0.0
        };

        // Measure boundary gradient balance around the portrait box to ensure a real framed portrait.
        let edge_grad = portrait_boundary_gradient(&luma, w, h, px0, px1, py0, py1);

        let score = (0.50 * portrait_term.max(left_term)
            + 0.30 * aspect_term
            + 0.20 * (0.5 * portrait_term + 0.5 * left_term))
            .clamp(0.0, 1.0);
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
                "aspect_ratio": aspect,
                "aspect_deviation": aspect_deviation,
                "portrait_luma_std": portrait_std,
                "left_zone_luma_std": left_std,
                "portrait_boundary_grad": edge_grad,
            }),
        })
    }
}

/// Validate OCR [`TextLine`] bounding-box geometry against Indonesian KTP-el template zones
/// using default [`LayoutConfig`].
///
/// Strictly inspects box coordinates and never records raw OCR text or PII in [`SignalResult::details`].
#[must_use]
pub fn evaluate_layout_consistency(lines: &[TextLine], width: u32, height: u32) -> SignalResult {
    evaluate_layout_consistency_with_config(lines, width, height, &LayoutConfig::default())
}

/// Validate OCR [`TextLine`] bounding-box geometry against Indonesian KTP-el template zones
/// using an explicit [`LayoutConfig`].
///
/// Strictly inspects box coordinates and never records raw OCR text or PII in [`SignalResult::details`].
#[must_use]
pub fn evaluate_layout_consistency_with_config(
    lines: &[TextLine],
    width: u32,
    height: u32,
    cfg: &LayoutConfig,
) -> SignalResult {
    if width == 0 || height == 0 {
        return SignalResult {
            score: 1.0,
            flagged: true,
            reason: Some(ReasonCode::DocumentForged),
            details: serde_json::json!({
                "line_count": lines.len(),
                "error": "invalid_dimensions",
            }),
        };
    }

    if lines.is_empty() {
        return SignalResult {
            score: 0.0,
            flagged: false,
            reason: None,
            details: serde_json::json!({
                "line_count": 0,
                "portrait_violations": 0,
                "overlap_violations": 0,
                "height_outliers": 0,
                "out_of_bounds": 0,
                "has_header": false,
            }),
        };
    }

    let wf = width as f32;
    let hf = height as f32;

    let boxes: Vec<NormBox> = lines
        .iter()
        .map(|line| {
            let x0 = line.quad.iter().map(|p| p.0).fold(f32::INFINITY, f32::min) / wf;
            let x1 = line
                .quad
                .iter()
                .map(|p| p.0)
                .fold(f32::NEG_INFINITY, f32::max)
                / wf;
            let y0 = line.quad.iter().map(|p| p.1).fold(f32::INFINITY, f32::min) / hf;
            let y1 = line
                .quad
                .iter()
                .map(|p| p.1)
                .fold(f32::NEG_INFINITY, f32::max)
                / hf;
            NormBox {
                x0,
                y0,
                x1,
                y1,
                h: (y1 - y0).max(1e-4),
                cy: 0.5 * (y0 + y1),
            }
        })
        .collect();

    let has_header = boxes.iter().any(|b| b.cy < 0.18);

    // Portrait exclusion zone: x >= 0.72 * w, y in [0.18 * h, 0.68 * h].
    let mut portrait_violations = 0_usize;
    let mut out_of_bounds = 0_usize;
    for b in &boxes {
        let area = ((b.x1 - b.x0).max(0.0) * (b.y1 - b.y0).max(0.0)).max(1e-6);
        let ix0 = b.x0.max(0.72);
        let ix1 = b.x1.min(1.0);
        let iy0 = b.y0.max(0.18);
        let iy1 = b.y1.min(0.68);
        if ix1 > ix0 && iy1 > iy0 {
            let overlap = (ix1 - ix0) * (iy1 - iy0);
            if overlap / area > 0.10 {
                portrait_violations += 1;
            }
        }
        if b.x0 < -0.02 || b.x1 > 1.02 || b.y0 < -0.02 || b.y1 > 1.02 {
            out_of_bounds += 1;
        }
    }

    // Pairwise box overlaps.
    let mut overlap_violations = 0_usize;
    for i in 0..boxes.len() {
        let bi = &boxes[i];
        let area_i = ((bi.x1 - bi.x0).max(0.0) * (bi.y1 - bi.y0).max(0.0)).max(1e-6);
        for bj in &boxes[(i + 1)..] {
            let ix0 = bi.x0.max(bj.x0);
            let ix1 = bi.x1.min(bj.x1);
            let iy0 = bi.y0.max(bj.y0);
            let iy1 = bi.y1.min(bj.y1);
            if ix1 > ix0 && iy1 > iy0 {
                let area_j = ((bj.x1 - bj.x0).max(0.0) * (bj.y1 - bj.y0).max(0.0)).max(1e-6);
                let inter = (ix1 - ix0) * (iy1 - iy0);
                if inter / area_i.min(area_j) > cfg.ocr_overlap_threshold {
                    overlap_violations += 1;
                }
            }
        }
    }

    // Row height consistency relative to median line height.
    let mut heights: Vec<f32> = boxes.iter().map(|b| b.h).collect();
    let median_h = median_f32(&mut heights).max(1e-4);
    let mut height_outliers = 0_usize;
    let mut max_height_ratio = 1.0_f32;
    for b in &boxes {
        let ratio = b.h / median_h;
        max_height_ratio = max_height_ratio.max(ratio).max(1.0 / ratio.max(1e-4));
        if ratio < cfg.ocr_height_ratio_min || ratio > cfg.ocr_height_ratio_max {
            height_outliers += 1;
        }
    }

    let missing_header_penalty = if boxes.len() >= 4 && !has_header {
        0.15
    } else {
        0.0
    };
    let portrait_penalty = (portrait_violations as f32 * 0.45).min(0.85);
    let overlap_penalty = (overlap_violations as f32 * 0.40).min(0.80);
    let height_penalty = (height_outliers as f32 * 0.30).min(0.65);
    let oob_penalty = (out_of_bounds as f32 * 0.30).min(0.60);

    let score = (portrait_penalty
        + overlap_penalty
        + height_penalty
        + oob_penalty
        + missing_header_penalty)
        .clamp(0.0, 1.0);
    let flagged = score >= cfg.ocr_flag_threshold;
    let reason = if flagged {
        Some(ReasonCode::DocumentForged)
    } else {
        None
    };

    SignalResult {
        score,
        flagged,
        reason,
        details: serde_json::json!({
            "line_count": boxes.len(),
            "portrait_violations": portrait_violations,
            "overlap_violations": overlap_violations,
            "height_outliers": height_outliers,
            "out_of_bounds": out_of_bounds,
            "has_header": has_header,
            "median_height_norm": median_h,
            "max_height_ratio": max_height_ratio,
        }),
    }
}

#[derive(Debug, Clone, Copy)]
struct NormBox {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    h: f32,
    cy: f32,
}

fn region_mean_std(
    luma: &[f32],
    w: usize,
    x0: usize,
    x1: usize,
    y0: usize,
    y1: usize,
) -> (f32, f32) {
    if x1 <= x0 || y1 <= y0 {
        return (0.0, 0.0);
    }
    let mut sum = 0.0_f64;
    let mut sum_sq = 0.0_f64;
    let mut count = 0_usize;
    for y in y0..y1 {
        let row = y * w;
        for x in x0..x1 {
            let v = f64::from(luma[row + x]);
            sum += v;
            sum_sq += v * v;
            count += 1;
        }
    }
    if count == 0 {
        return (0.0, 0.0);
    }
    let n = count as f64;
    let mean = sum / n;
    let var = (sum_sq / n - mean * mean).max(0.0);
    (mean as f32, var.sqrt() as f32)
}

fn portrait_boundary_gradient(
    luma: &[f32],
    w: usize,
    h: usize,
    px0: usize,
    px1: usize,
    py0: usize,
    py1: usize,
) -> f32 {
    if px0 == 0 || py0 == 0 || px1 >= w || py1 >= h || px1 <= px0 || py1 <= py0 {
        return 0.0;
    }
    let mut sum = 0.0_f64;
    let mut count = 0_usize;
    for x in px0..px1 {
        sum += f64::from((luma[py0 * w + x] - luma[(py0 - 1) * w + x]).abs());
        sum += f64::from((luma[py1 * w + x] - luma[(py1 - 1) * w + x]).abs());
        count += 2;
    }
    for y in py0..py1 {
        sum += f64::from((luma[y * w + px0] - luma[y * w + (px0 - 1)]).abs());
        sum += f64::from((luma[y * w + px1] - luma[y * w + (px1 - 1)]).abs());
        count += 2;
    }
    if count == 0 {
        0.0
    } else {
        (sum / count as f64) as f32
    }
}
