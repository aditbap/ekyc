//! MiniFASNetV2-SE passive liveness detector (`minifasnet_v2se_98.20_fp32.onnx`, contract `minifas_v1`).

use std::f64::consts::PI;
use std::path::Path;
use std::sync::Arc;

use ekyc_core::{BBox, DetectedFace, ModelRef, ModuleError, PassiveLiveness, RgbImage};
use ekyc_imaging::ImagingError;
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, LicensePolicy, ModelManifest, SessionPool, rgb_to_nchw_unit,
};
use ndarray::Array4;
use ort::value::TensorRef;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::FaceError;

/// Manifest model name for MiniFASNetV2-SE passive liveness.
pub const MINIFAS_MODEL_NAME: &str = "liveness_minifasnet";
const MODEL_INPUT_SIZE: u32 = 128;

/// Configuration for [`MiniFasNetLiveness`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassiveLivenessConfig {
    /// Square bbox expansion scales averaged during inference (v1 default: `[2.7]`; multi-scale e.g. `[1.0, 2.7, 4.0]` in T2.2).
    pub scales: Vec<f32>,
}

impl Default for PassiveLivenessConfig {
    fn default() -> Self {
        Self { scales: vec![2.7] }
    }
}

impl PassiveLivenessConfig {
    /// Ensure `scales` is non-empty and contains only finite positive multipliers.
    pub fn validate(&self) -> Result<(), FaceError> {
        if self.scales.is_empty() {
            return Err(FaceError::InvalidInput(
                "PassiveLivenessConfig.scales must not be empty".to_owned(),
            ));
        }
        if self.scales.iter().any(|&s| !s.is_finite() || s <= 0.0) {
            return Err(FaceError::InvalidInput(
                "PassiveLivenessConfig.scales must all be finite and > 0.0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// MiniFASNetV2-SE ONNX passive liveness / PAD detector (`[1, 3, 128, 128]` RGB `[0, 1]`).
#[derive(Debug, Clone)]
pub struct MiniFasNetLiveness {
    pool: Arc<SessionPool>,
    config: PassiveLivenessConfig,
}

impl MiniFasNetLiveness {
    /// Wrap an existing [`SessionPool`] loaded with `liveness_minifasnet` after validating `config`.
    pub fn new(pool: Arc<SessionPool>, config: PassiveLivenessConfig) -> Result<Self, FaceError> {
        config.validate()?;
        Ok(Self { pool, config })
    }

    /// Load `liveness_minifasnet` from `manifest` + `models_dir` after validating `config`, license, and SHA-256.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
        config: PassiveLivenessConfig,
    ) -> Result<Self, FaceError> {
        config.validate()?;
        let entry = manifest.require(MINIFAS_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = Arc::new(SessionPool::load_model(
            entry,
            &model_path,
            policy,
            threads,
            ep,
        )?);
        Ok(Self { pool, config })
    }

    /// Prime ONNX Runtime buffers with a zeroed `[1, 3, 128, 128]` input tensor.
    pub fn warm_up(&self) -> Result<(), FaceError> {
        let size = MODEL_INPUT_SIZE as usize;
        self.pool.warm_up("input", &[1, 3, size, size])?;
        Ok(())
    }

    /// Active passive liveness configuration.
    #[must_use]
    pub fn config(&self) -> &PassiveLivenessConfig {
        &self.config
    }

    /// Loaded model provenance metadata.
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        self.pool.model_ref()
    }

    /// Compute averaged `P(real)` across configured crop scales for `bbox` inside `img`.
    pub fn score_face(&self, img: &RgbImage, bbox: &BBox) -> Result<f32, FaceError> {
        validate_image(img)?;
        self.config.validate()?;
        if !bbox.x.is_finite()
            || !bbox.y.is_finite()
            || !bbox.w.is_finite()
            || !bbox.h.is_finite()
            || bbox.w <= 0.0
            || bbox.h <= 0.0
        {
            return Err(FaceError::InvalidInput(format!(
                "face bbox must be finite with positive dimensions, got {bbox:?}"
            )));
        }

        let mut total_p_real = 0.0_f64;
        for &scale in &self.config.scales {
            let patch = crop_expanded_square(img, bbox, scale)?;
            let input_tensor = preprocess_crop(&patch, MODEL_INPUT_SIZE)?;
            let tensor_ref = TensorRef::from_array_view(&input_tensor)?;

            let mut session = self.pool.checkout()?;
            let outputs = session.run(ort::inputs!["input" => tensor_ref])?;
            let value = outputs.get("output").ok_or_else(|| {
                FaceError::ModelOutput("missing MiniFASNet output 'output'".to_owned())
            })?;
            let (_shape, data) = value.try_extract_tensor::<f32>()?;
            if data.len() != 2 {
                return Err(FaceError::ModelOutput(format!(
                    "MiniFASNet output expected 2 logits, got {}",
                    data.len()
                )));
            }
            let probs = softmax_2([data[0], data[1]])?;
            // Index 0 is `P(real)` for facenox MiniFASNetV2-SE (`[real_logit, spoof_logit]`).
            total_p_real += f64::from(probs[0]);
        }

        let avg = (total_p_real / self.config.scales.len() as f64) as f32;
        debug!(p_real = avg, scales = ?self.config.scales, "MiniFASNet liveness completed");
        Ok(avg)
    }
}

impl PassiveLiveness for MiniFasNetLiveness {
    fn score(&self, img: &RgbImage, face: &DetectedFace) -> Result<f32, ModuleError> {
        self.score_face(img, &face.bbox).map_err(Into::into)
    }
}

/// OpenCV `BORDER_REFLECT_101` index mapping (`gfedcb|abcdefgh|gfedcba`).
#[must_use]
pub fn reflect101(mut idx: isize, len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    let max_idx = (len - 1) as isize;
    while idx < 0 || idx > max_idx {
        if idx < 0 {
            idx = -idx;
        } else {
            idx = 2 * max_idx - idx;
        }
    }
    idx as usize
}

/// Extract an expanded square crop centered on `bbox` with `BORDER_REFLECT_101` padding.
///
/// Matches `ml/reference/minifas_ref.py:crop_expanded_square` exactly.
pub fn crop_expanded_square(
    rgb_img: &RgbImage,
    bbox: &BBox,
    scale: f32,
) -> Result<RgbImage, FaceError> {
    validate_image(rgb_img)?;
    if !scale.is_finite() || scale <= 0.0 {
        return Err(FaceError::InvalidInput(format!(
            "crop scale must be finite and positive, got {scale}"
        )));
    }
    if !bbox.x.is_finite()
        || !bbox.y.is_finite()
        || !bbox.w.is_finite()
        || !bbox.h.is_finite()
        || bbox.w <= 0.0
        || bbox.h <= 0.0
    {
        return Err(FaceError::InvalidInput(format!(
            "bbox must have finite coordinates and positive size, got {bbox:?}"
        )));
    }

    let orig_w = rgb_img.width as isize;
    let orig_h = rgb_img.height as isize;
    let bw = f64::from(bbox.w);
    let bh = f64::from(bbox.h);
    let max_dim = bw.max(bh);
    let cx = f64::from(bbox.x) + bw * 0.5;
    let cy = f64::from(bbox.y) + bh * 0.5;
    let scale_f64 = f64::from(scale);

    let x = (cx - max_dim * scale_f64 * 0.5) as isize;
    let y = (cy - max_dim * scale_f64 * 0.5) as isize;
    let crop_size = (max_dim * scale_f64) as isize;
    if crop_size <= 0 {
        return Err(FaceError::InvalidInput(
            "expanded crop size rounded to <= 0".to_owned(),
        ));
    }

    let crop_x1 = 0_isize.max(x);
    let crop_y1 = 0_isize.max(y);
    let crop_x2 = orig_w.min(x + crop_size);
    let crop_y2 = orig_h.min(y + crop_size);

    if crop_x2 <= crop_x1 || crop_y2 <= crop_y1 {
        return Err(FaceError::InvalidInput(
            "expanded face crop does not intersect source image".to_owned(),
        ));
    }

    let top_pad = 0_isize.max(-y) as usize;
    let left_pad = 0_isize.max(-x) as usize;
    let bottom_pad = 0_isize.max((y + crop_size) - orig_h) as usize;
    let right_pad = 0_isize.max((x + crop_size) - orig_w) as usize;

    let patch_w = (crop_x2 - crop_x1) as u32;
    let patch_h = (crop_y2 - crop_y1) as u32;
    let mut patch_data = vec![0_u8; (patch_w as usize) * (patch_h as usize) * 3];

    let src_stride = rgb_img.width as usize * 3;
    let dst_stride = patch_w as usize * 3;
    let x1_bytes = crop_x1 as usize * 3;

    for row in 0..patch_h as usize {
        let src_row = crop_y1 as usize + row;
        let src_start = src_row * src_stride + x1_bytes;
        let dst_start = row * dst_stride;
        patch_data[dst_start..dst_start + dst_stride]
            .copy_from_slice(&rgb_img.data[src_start..src_start + dst_stride]);
    }

    let patch = RgbImage::new(patch_w, patch_h, patch_data)
        .map_err(|e| FaceError::Imaging(ImagingError::Core(e)))?;
    copy_make_border_reflect101(&patch, top_pad, bottom_pad, left_pad, right_pad)
}

/// Letterbox-resize `crop_rgb` into `[1, 3, size, size]` `[0.0, 1.0]` RGB NCHW `f32` tensor.
///
/// Matches `ml/reference/minifas_ref.py:preprocess_crop`:
/// - `ratio <= 1.0`: area/box downscale (`FilterType::Box` matching `cv2.INTER_AREA`)
/// - `ratio > 1.0`: separable 4-lobe Lanczos upscale (matching `cv2.INTER_LANCZOS4`)
/// - Reflection letterbox padding (`BORDER_REFLECT_101`) to `size x size`
/// - Scale pixel values by `1.0 / 255.0`.
pub fn preprocess_crop(crop_rgb: &RgbImage, size: u32) -> Result<Array4<f32>, FaceError> {
    validate_image(crop_rgb)?;
    if size == 0 {
        return Err(FaceError::InvalidInput(
            "target size must be positive".to_owned(),
        ));
    }

    let old_h = crop_rgb.height;
    let old_w = crop_rgb.width;
    let ratio = f64::from(size) / f64::from(old_h.max(old_w));
    let scaled_w = ((f64::from(old_w) * ratio) as u32).clamp(1, size);
    let scaled_h = ((f64::from(old_h) * ratio) as u32).clamp(1, size);

    let resized = if scaled_w == old_w && scaled_h == old_h {
        crop_rgb.clone()
    } else if ratio > 1.0 {
        resize_lanczos4_rgb(crop_rgb, scaled_w, scaled_h)?
    } else {
        resize_area_rgb(crop_rgb, scaled_w, scaled_h)?
    };

    let dw = (size - scaled_w) as usize;
    let dh = (size - scaled_h) as usize;
    let top = dh / 2;
    let bottom = dh - top;
    let left = dw / 2;
    let right = dw - left;

    let bordered = copy_make_border_reflect101(&resized, top, bottom, left, right)?;
    Ok(rgb_to_nchw_unit(&bordered, ChannelOrder::Rgb)?)
}

/// Numerically stable 2-class softmax returning `[P(real), P(spoof)]`.
pub fn softmax_2(logits: [f32; 2]) -> Result<[f32; 2], FaceError> {
    if !logits[0].is_finite() || !logits[1].is_finite() {
        return Err(FaceError::ModelOutput(
            "non-finite logits in softmax_2".to_owned(),
        ));
    }
    let max_logit = logits[0].max(logits[1]);
    let e0 = (logits[0] - max_logit).exp();
    let e1 = (logits[1] - max_logit).exp();
    let sum = e0 + e1;
    if !sum.is_finite() || sum <= 0.0 {
        return Err(FaceError::ModelOutput(
            "invalid softmax denominator".to_owned(),
        ));
    }
    Ok([e0 / sum, e1 / sum])
}

/// Aggregate per-frame liveness `P(real)` scores using the median (fail-closed on empty/non-finite).
#[must_use]
pub fn aggregate_median(scores: &[f32]) -> Option<f32> {
    if scores.is_empty() || scores.iter().any(|s| !s.is_finite()) {
        return None;
    }
    let mut sorted = scores.to_vec();
    sorted.sort_by(f32::total_cmp);
    let n = sorted.len();
    if n % 2 == 1 {
        Some(sorted[n / 2])
    } else {
        Some((sorted[n / 2 - 1] + sorted[n / 2]) * 0.5)
    }
}

fn validate_image(img: &RgbImage) -> Result<(), FaceError> {
    if img.width == 0 || img.height == 0 {
        return Err(FaceError::InvalidInput(format!(
            "image dimensions must be non-zero, got {}x{}",
            img.width, img.height
        )));
    }
    let expected = (img.width as usize)
        .checked_mul(img.height as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| FaceError::InvalidInput("image dimensions overflow".to_owned()))?;
    if img.data.len() != expected {
        return Err(FaceError::InvalidInput(format!(
            "rgb buffer length {} does not match {}x{}x3 ({expected})",
            img.data.len(),
            img.width,
            img.height
        )));
    }
    Ok(())
}

fn copy_make_border_reflect101(
    img: &RgbImage,
    top: usize,
    bottom: usize,
    left: usize,
    right: usize,
) -> Result<RgbImage, FaceError> {
    if top == 0 && bottom == 0 && left == 0 && right == 0 {
        return Ok(img.clone());
    }
    let src_w = img.width as usize;
    let src_h = img.height as usize;
    let out_w = left + src_w + right;
    let out_h = top + src_h + bottom;
    let mut out = vec![0_u8; out_w * out_h * 3];

    let x_map: Vec<usize> = (0..out_w)
        .map(|dx| reflect101(dx as isize - left as isize, src_w))
        .collect();

    for dy in 0..out_h {
        let sy = reflect101(dy as isize - top as isize, src_h);
        let src_row = sy * src_w * 3;
        let dst_row = dy * out_w * 3;
        for (dx, &sx) in x_map.iter().enumerate() {
            let s_idx = src_row + sx * 3;
            let d_idx = dst_row + dx * 3;
            out[d_idx..d_idx + 3].copy_from_slice(&img.data[s_idx..s_idx + 3]);
        }
    }

    RgbImage::new(out_w as u32, out_h as u32, out)
        .map_err(|e| FaceError::Imaging(ImagingError::Core(e)))
}

fn compute_area_taps(src_len: usize, dst_len: usize) -> Vec<Vec<(usize, f64)>> {
    let scale = src_len as f64 / dst_len as f64;
    (0..dst_len)
        .map(|d| {
            let f0 = d as f64 * scale;
            let f1 = (d + 1) as f64 * scale;
            let i0 = (f0.floor() as usize).min(src_len - 1);
            let i1 = (f1.ceil() as usize).min(src_len);
            let mut taps = Vec::with_capacity(i1.saturating_sub(i0).max(1));
            let mut wsum = 0.0_f64;
            for s in i0..i1 {
                let overlap = f1.min((s + 1) as f64) - f0.max(s as f64);
                if overlap > 0.0 {
                    taps.push((s, overlap));
                    wsum += overlap;
                }
            }
            if wsum > 0.0 {
                for (_, w) in &mut taps {
                    *w /= wsum;
                }
            } else {
                taps.push((i0, 1.0));
            }
            taps
        })
        .collect()
}

/// Separable fractional-pixel-overlap area resampling matching OpenCV `cv2.INTER_AREA`.
fn resize_area_rgb(img: &RgbImage, dst_w: u32, dst_h: u32) -> Result<RgbImage, FaceError> {
    let src_w = img.width as usize;
    let src_h = img.height as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    if src_w == 0 || src_h == 0 || dw == 0 || dh == 0 {
        return Err(FaceError::InvalidInput(
            "area resize dimensions must be non-zero".to_owned(),
        ));
    }

    let x_taps = compute_area_taps(src_w, dw);
    let y_taps = compute_area_taps(src_h, dh);

    let mut horiz = vec![0.0_f64; src_h * dw * 3];
    for sy in 0..src_h {
        let src_row = sy * src_w * 3;
        let dst_row = sy * dw * 3;
        for (dx, taps) in x_taps.iter().enumerate() {
            let mut acc = [0.0_f64; 3];
            for &(sx, w) in taps {
                let s_idx = src_row + sx * 3;
                acc[0] += f64::from(img.data[s_idx]) * w;
                acc[1] += f64::from(img.data[s_idx + 1]) * w;
                acc[2] += f64::from(img.data[s_idx + 2]) * w;
            }
            let d_idx = dst_row + dx * 3;
            horiz[d_idx] = acc[0];
            horiz[d_idx + 1] = acc[1];
            horiz[d_idx + 2] = acc[2];
        }
    }

    let mut out = vec![0_u8; dh * dw * 3];
    for (dy, taps) in y_taps.iter().enumerate() {
        let dst_row = dy * dw * 3;
        for dx in 0..dw {
            let mut acc = [0.0_f64; 3];
            for &(sy, w) in taps {
                let s_idx = (sy * dw + dx) * 3;
                acc[0] += horiz[s_idx] * w;
                acc[1] += horiz[s_idx + 1] * w;
                acc[2] += horiz[s_idx + 2] * w;
            }
            let d_idx = dst_row + dx * 3;
            out[d_idx] = acc[0].round().clamp(0.0, 255.0) as u8;
            out[d_idx + 1] = acc[1].round().clamp(0.0, 255.0) as u8;
            out[d_idx + 2] = acc[2].round().clamp(0.0, 255.0) as u8;
        }
    }

    RgbImage::new(dst_w, dst_h, out).map_err(|e| FaceError::Imaging(ImagingError::Core(e)))
}

fn lanczos4_kernel(x: f64) -> f64 {
    let ax = x.abs();
    if ax < 1e-12 {
        return 1.0;
    }
    if ax >= 4.0 {
        return 0.0;
    }
    let pix = PI * ax;
    let sinc1 = pix.sin() / pix;
    let pix4 = pix * 0.25;
    let sinc4 = pix4.sin() / pix4;
    sinc1 * sinc4
}

fn compute_lanczos4_taps(src_len: usize, dst_len: usize) -> Vec<([usize; 8], [f64; 8])> {
    let scale = src_len as f64 / dst_len as f64;
    let max_idx = (src_len - 1) as isize;

    (0..dst_len)
        .map(|dst_i| {
            let fx = (dst_i as f64 + 0.5) * scale - 0.5;
            let sx = fx.floor() as isize;
            let mut indices = [0_usize; 8];
            let mut weights = [0.0_f64; 8];
            let mut wsum = 0.0_f64;

            for k in 0..8_usize {
                let offset = k as isize - 3;
                let src_pos = sx + offset;
                let clamped = src_pos.clamp(0, max_idx) as usize;
                let w = lanczos4_kernel(fx - src_pos as f64);
                indices[k] = clamped;
                weights[k] = w;
                wsum += w;
            }
            if wsum.abs() > 1e-12 {
                for w in &mut weights {
                    *w /= wsum;
                }
            }
            (indices, weights)
        })
        .collect()
}

/// Separable 4-lobe Lanczos resampling matching OpenCV `INTER_LANCZOS4` for upscaling.
fn resize_lanczos4_rgb(img: &RgbImage, dst_w: u32, dst_h: u32) -> Result<RgbImage, FaceError> {
    let src_w = img.width as usize;
    let src_h = img.height as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;

    let x_taps = compute_lanczos4_taps(src_w, dw);
    let y_taps = compute_lanczos4_taps(src_h, dh);

    // Horizontal pass -> f64 intermediate [src_h, dw, 3]
    let mut horiz = vec![0.0_f64; src_h * dw * 3];
    for sy in 0..src_h {
        let src_row = sy * src_w * 3;
        let dst_row = sy * dw * 3;
        for (dx, (indices, weights)) in x_taps.iter().enumerate() {
            let mut acc = [0.0_f64; 3];
            for (&sx, &w) in indices.iter().zip(weights.iter()) {
                let s_idx = src_row + sx * 3;
                acc[0] += f64::from(img.data[s_idx]) * w;
                acc[1] += f64::from(img.data[s_idx + 1]) * w;
                acc[2] += f64::from(img.data[s_idx + 2]) * w;
            }
            let d_idx = dst_row + dx * 3;
            horiz[d_idx] = acc[0];
            horiz[d_idx + 1] = acc[1];
            horiz[d_idx + 2] = acc[2];
        }
    }

    // Vertical pass -> u8 output [dh, dw, 3]
    let mut out = vec![0_u8; dh * dw * 3];
    for (dy, (indices, weights)) in y_taps.iter().enumerate() {
        let dst_row = dy * dw * 3;
        for dx in 0..dw {
            let mut acc = [0.0_f64; 3];
            for (&sy, &w) in indices.iter().zip(weights.iter()) {
                let s_idx = (sy * dw + dx) * 3;
                acc[0] += horiz[s_idx] * w;
                acc[1] += horiz[s_idx + 1] * w;
                acc[2] += horiz[s_idx + 2] * w;
            }
            let d_idx = dst_row + dx * 3;
            out[d_idx] = acc[0].round().clamp(0.0, 255.0) as u8;
            out[d_idx + 1] = acc[1].round().clamp(0.0, 255.0) as u8;
            out[d_idx + 2] = acc[2].round().clamp(0.0, 255.0) as u8;
        }
    }

    RgbImage::new(dst_w, dst_h, out).map_err(|e| FaceError::Imaging(ImagingError::Core(e)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reflect101_mirrors_without_repeating_edge_pixel() {
        // Sequence for len = 4: [0, 1, 2, 3]
        // Left of 0: -1 -> 1, -2 -> 2, -3 -> 3, -4 -> 2
        assert_eq!(reflect101(0, 4), 0);
        assert_eq!(reflect101(3, 4), 3);
        assert_eq!(reflect101(-1, 4), 1);
        assert_eq!(reflect101(-2, 4), 2);
        assert_eq!(reflect101(-3, 4), 3);
        assert_eq!(reflect101(-4, 4), 2);
        // Right of 3: 4 -> 2, 5 -> 1, 6 -> 0, 7 -> 1
        assert_eq!(reflect101(4, 4), 2);
        assert_eq!(reflect101(5, 4), 1);
        assert_eq!(reflect101(6, 4), 0);
        assert_eq!(reflect101(7, 4), 1);
        // Degenerate len = 1 always maps to 0
        assert_eq!(reflect101(-5, 1), 0);
        assert_eq!(reflect101(5, 1), 0);
    }

    #[test]
    fn crop_expanded_square_adds_reflect101_padding_near_borders() {
        // 4x4 image where each pixel R = x, G = y, B = 0
        let mut data = Vec::with_capacity(4 * 4 * 3);
        for y in 0..4_u8 {
            for x in 0..4_u8 {
                data.extend_from_slice(&[x, y, 0]);
            }
        }
        let img = RgbImage::new(4, 4, data).unwrap();
        // bbox near top-left: x=0, y=0, w=2, h=2; scale=2.0 -> cx=1, cy=1, crop_size=4, x=-1, y=-1
        let bbox = BBox {
            x: 0.0,
            y: 0.0,
            w: 2.0,
            h: 2.0,
        };
        let crop = crop_expanded_square(&img, &bbox, 2.0).unwrap();
        assert_eq!(crop.width, 4);
        assert_eq!(crop.height, 4);
        // Top-left pixel corresponds to (-1, -1) in source -> reflected to (1, 1) -> [1, 1, 0]
        assert_eq!(&crop.data[0..3], &[1, 1, 0]);
        // Pixel (1, 1) in crop corresponds to (0, 0) in source -> [0, 0, 0]
        let idx_1_1 = (4 + 1) * 3;
        assert_eq!(&crop.data[idx_1_1..idx_1_1 + 3], &[0, 0, 0]);
    }

    #[test]
    fn softmax_2_is_stable_and_sums_to_one() {
        let p = softmax_2([3.362361, -3.36316]).unwrap();
        assert!((p[0] + p[1] - 1.0).abs() < 1e-6);
        assert!((p[0] - 0.998802).abs() < 1e-5);

        let large = softmax_2([1000.0, 999.0]).unwrap();
        assert!(large[0].is_finite() && large[1].is_finite());
        assert!((large[0] + large[1] - 1.0).abs() < 1e-6);

        assert!(softmax_2([f32::NAN, 0.0]).is_err());
    }

    #[test]
    fn aggregate_median_handles_odd_even_empty_and_nan() {
        assert_eq!(aggregate_median(&[]), None);
        assert_eq!(aggregate_median(&[0.9, f32::NAN, 0.8]), None);
        assert_eq!(aggregate_median(&[0.9]), Some(0.9));
        assert_eq!(aggregate_median(&[0.9, 0.1, 0.5]), Some(0.5));
        assert!((aggregate_median(&[0.8, 0.2, 0.6, 0.4]).unwrap() - 0.5).abs() < 1e-6);
    }

    #[test]
    fn passive_liveness_config_validation() {
        assert!(PassiveLivenessConfig::default().validate().is_ok());
        assert!(
            PassiveLivenessConfig {
                scales: vec![1.0, 2.7, 4.0]
            }
            .validate()
            .is_ok()
        );
        assert!(PassiveLivenessConfig { scales: vec![] }.validate().is_err());
        assert!(
            PassiveLivenessConfig { scales: vec![0.0] }
                .validate()
                .is_err()
        );
        assert!(
            PassiveLivenessConfig { scales: vec![-1.0] }
                .validate()
                .is_err()
        );
        assert!(
            PassiveLivenessConfig {
                scales: vec![f32::NAN]
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn preprocess_crop_upscale_and_downscale_produce_128x128_unit_tensor() {
        // Upscale path (64x64 -> 128x128, ratio=2.0 > 1.0 -> Lanczos4)
        let small = RgbImage::new(64, 64, vec![128_u8; 64 * 64 * 3]).unwrap();
        let t_up = preprocess_crop(&small, MODEL_INPUT_SIZE).unwrap();
        assert_eq!(t_up.shape(), &[1, 3, 128, 128]);
        assert!((t_up[[0, 0, 64, 64]] - 128.0 / 255.0).abs() < 1e-4);

        // Downscale rectangular path (256x128 -> 128x64 + border -> 128x128)
        let large = RgbImage::new(256, 128, vec![64_u8; 256 * 128 * 3]).unwrap();
        let t_down = preprocess_crop(&large, MODEL_INPUT_SIZE).unwrap();
        assert_eq!(t_down.shape(), &[1, 3, 128, 128]);
        assert!((t_down[[0, 1, 64, 64]] - 64.0 / 255.0).abs() < 1e-4);
    }
}
