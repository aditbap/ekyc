//! PP-OCRv4 SVTR text recognizer (`en_PP-OCRv4_rec_mobile.onnx`).

use std::path::Path;
use std::sync::Arc;

use ekyc_core::{RgbImage, TextLine};
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, LicensePolicy, ModelManifest, SessionPool,
    rgb_to_nchw_normalized,
};
use ort::value::TensorRef;

use crate::error::DocumentError;
use crate::ocr::det::{DetectedTextBox, resize_rgb_bilinear};

/// Logical model name in `models/manifest.toml` for PP-OCRv4 recognition.
pub const PPOCR_REC_MODEL_NAME: &str = "ocr_ppocr_rec";
const REC_INPUT_NAME: &str = "x";
const REC_OUTPUT_NAME: &str = "softmax_2.tmp_0";
const REC_HEIGHT: u32 = 48;
const EMBEDDED_PPOCR_EN_DICT: &str = include_str!("../../../../models/ppocr_en_dict.txt");

/// Parse a PaddleOCR character dictionary string into the CTC class lookup table
/// (`["blank", ...lines, " "]`).
#[must_use]
pub fn parse_dict_str(raw: &str) -> Vec<String> {
    let mut chars = Vec::with_capacity(97);
    chars.push("blank".to_owned());
    for line in raw.lines() {
        chars.push(line.to_owned());
    }
    chars.push(" ".to_owned());
    chars
}

/// PP-OCRv4 SVTR text recognizer backed by an ONNX Runtime [`SessionPool`].
#[derive(Debug, Clone)]
pub struct PpOcrRecognizer {
    pool: Arc<SessionPool>,
    chars: Vec<String>,
}

impl PpOcrRecognizer {
    /// Create a recognizer using the embedded English PP-OCR dictionary (`97` CTC classes).
    #[must_use]
    pub fn new(pool: Arc<SessionPool>) -> Self {
        Self {
            pool,
            chars: parse_dict_str(EMBEDDED_PPOCR_EN_DICT),
        }
    }

    /// Create a recognizer with an explicit character lookup table (index `0` must be CTC blank).
    pub fn with_chars(pool: Arc<SessionPool>, chars: Vec<String>) -> Result<Self, DocumentError> {
        if chars.len() < 2 {
            return Err(DocumentError::Ocr(
                "OCR dictionary must contain at least blank and one character".to_owned(),
            ));
        }
        Ok(Self { pool, chars })
    }

    /// Create a recognizer loading the character dictionary from `dict_path`.
    pub fn from_dict_file(
        pool: Arc<SessionPool>,
        dict_path: impl AsRef<Path>,
    ) -> Result<Self, DocumentError> {
        let raw = std::fs::read_to_string(dict_path.as_ref()).map_err(|e| {
            DocumentError::Ocr(format!(
                "failed to read OCR dictionary '{}': {e}",
                dict_path.as_ref().display()
            ))
        })?;
        Self::with_chars(pool, parse_dict_str(&raw))
    }

    /// Load `ocr_ppocr_rec` from `manifest` under `models_dir` and enforce `policy`.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
    ) -> Result<Self, DocumentError> {
        let entry = manifest.require(PPOCR_REC_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = SessionPool::load_model(entry, &model_path, policy, threads, ep)?;
        Ok(Self::new(Arc::new(pool)))
    }

    /// Prime the ONNX Runtime session pool with a `[1, 3, 48, 320]` warm-up pass.
    pub fn warm_up(&self) -> Result<(), DocumentError> {
        self.pool
            .warm_up(REC_INPUT_NAME, &[1, 3, REC_HEIGHT as usize, 320])?;
        Ok(())
    }

    /// Borrow the underlying [`SessionPool`].
    #[must_use]
    pub fn pool(&self) -> &SessionPool {
        &self.pool
    }

    /// CTC dictionary entries (`["blank", ...chars, " "]`).
    #[must_use]
    pub fn chars(&self) -> &[String] {
        &self.chars
    }

    /// Crop and recognize each detected text box in `img`.
    pub fn recognize_boxes(
        &self,
        img: &RgbImage,
        boxes: &[DetectedTextBox],
    ) -> Result<Vec<TextLine>, DocumentError> {
        if img.width == 0 || img.height == 0 {
            return Err(DocumentError::Ocr(format!(
                "invalid image dimensions for OCR recognition: {}x{}",
                img.width, img.height
            )));
        }
        let mut lines = Vec::with_capacity(boxes.len());
        for text_box in boxes {
            lines.push(self.recognize_box(img, text_box)?);
        }
        Ok(lines)
    }

    /// Crop, rectify, resize, and CTC-decode a single detected text box.
    pub fn recognize_box(
        &self,
        img: &RgbImage,
        text_box: &DetectedTextBox,
    ) -> Result<TextLine, DocumentError> {
        let crop = crop_text_box(img, text_box.quad)?;
        let rw = ((f32::from(REC_HEIGHT as u16) * crop.width as f32 / crop.height as f32).ceil()
            as u32)
            .max(1);
        let resized = resize_rgb_bilinear(&crop, rw, REC_HEIGHT)?;
        let input = rgb_to_nchw_normalized(&resized, ChannelOrder::Bgr, [0.5; 3], [0.5; 3])?;
        let tensor_ref =
            TensorRef::from_array_view(&input).map_err(ekyc_inference::InferenceError::from)?;

        let mut session = self.pool.checkout()?;
        let outputs = session.run(ort::inputs![REC_INPUT_NAME => tensor_ref])?;
        let out_val = outputs.get(REC_OUTPUT_NAME).ok_or_else(|| {
            DocumentError::Ocr(format!(
                "missing recognition output tensor '{REC_OUTPUT_NAME}'"
            ))
        })?;
        let (shape, probs) = out_val.try_extract_tensor::<f32>()?;

        if shape.len() != 3 || shape[0] != 1 || shape[1] <= 0 || shape[2] <= 0 {
            return Err(DocumentError::Ocr(format!(
                "unexpected recognition output shape {shape:?}"
            )));
        }
        let timesteps = shape[1] as usize;
        let num_classes = shape[2] as usize;
        if num_classes > self.chars.len() {
            return Err(DocumentError::Ocr(format!(
                "model class count {num_classes} exceeds dictionary size {}",
                self.chars.len()
            )));
        }
        if probs.len() != timesteps * num_classes {
            return Err(DocumentError::Ocr(format!(
                "recognition tensor buffer length {} does not match {timesteps}x{num_classes}",
                probs.len()
            )));
        }

        let (text, confidence) = ctc_greedy_decode(probs, timesteps, num_classes, &self.chars);
        Ok(TextLine {
            text,
            confidence,
            quad: text_box.quad,
        })
    }
}

/// CTC greedy decoder: collapse consecutive identical indices and strip blank (`0`).
fn ctc_greedy_decode(
    probs: &[f32],
    timesteps: usize,
    num_classes: usize,
    chars: &[String],
) -> (String, f32) {
    let mut text = String::new();
    let mut prob_sum = 0.0_f64;
    let mut kept = 0_usize;
    let mut prev_idx = 0_usize;

    for t in 0..timesteps {
        let row = &probs[t * num_classes..(t + 1) * num_classes];
        let mut best_idx = 0_usize;
        let mut best_prob = f32::NEG_INFINITY;
        for (c, &p) in row.iter().enumerate() {
            if p > best_prob {
                best_prob = p;
                best_idx = c;
            }
        }

        if best_idx != 0 && (t == 0 || best_idx != prev_idx) {
            text.push_str(&chars[best_idx]);
            prob_sum += f64::from(best_prob);
            kept += 1;
        }
        prev_idx = best_idx;
    }

    let confidence = if kept > 0 {
        (prob_sum / kept as f64) as f32
    } else {
        0.0
    };
    (text, confidence)
}

/// Rectify a clockwise quad `[TL, TR, BR, BL]` into a horizontal crop (rotating 90° CCW if vertical).
fn crop_text_box(img: &RgbImage, pts: [(f32, f32); 4]) -> Result<RgbImage, DocumentError> {
    let w_top = (pts[1].0 - pts[0].0).hypot(pts[1].1 - pts[0].1);
    let w_bot = (pts[2].0 - pts[3].0).hypot(pts[2].1 - pts[3].1);
    let h_left = (pts[3].0 - pts[0].0).hypot(pts[3].1 - pts[0].1);
    let h_right = (pts[2].0 - pts[1].0).hypot(pts[2].1 - pts[1].1);

    let crop_w = (w_top.max(w_bot).floor() as u32).max(1);
    let crop_h = (h_left.max(h_right).floor() as u32).max(1);

    let warped = warp_perspective_cubic_replicate(img, pts, crop_w, crop_h)?;
    if crop_h as f32 / crop_w.max(1) as f32 >= 1.5 {
        Ok(rotate_90_ccw(&warped))
    } else {
        Ok(warped)
    }
}

/// Rotate an [`RgbImage`] 90 degrees counter-clockwise (`(x, y) -> (y, w - 1 - x)`, matching `np.rot90`).
fn rotate_90_ccw(img: &RgbImage) -> RgbImage {
    let w = img.width as usize;
    let h = img.height as usize;
    let nw = h;
    let nh = w;
    let mut data = vec![0_u8; nw * nh * 3];

    for y in 0..h {
        for x in 0..w {
            let src_idx = (y * w + x) * 3;
            let nx = y;
            let ny = w - 1 - x;
            let dst_idx = (ny * nw + nx) * 3;
            data[dst_idx..dst_idx + 3].copy_from_slice(&img.data[src_idx..src_idx + 3]);
        }
    }

    RgbImage {
        width: img.height,
        height: img.width,
        data,
    }
}

/// Perspective warp with OpenCV-compatible `INTER_CUBIC` (`a = -0.75`) and `BORDER_REPLICATE`.
fn warp_perspective_cubic_replicate(
    img: &RgbImage,
    src_quad: [(f32, f32); 4],
    dst_w: u32,
    dst_h: u32,
) -> Result<RgbImage, DocumentError> {
    let dst_quad = [
        (0.0_f64, 0.0_f64),
        (f64::from(dst_w), 0.0_f64),
        (f64::from(dst_w), f64::from(dst_h)),
        (0.0_f64, f64::from(dst_h)),
    ];

    let mut a = [[0.0_f64; 8]; 8];
    let mut b = [0.0_f64; 8];
    for i in 0..4 {
        let (x, y) = dst_quad[i];
        let u = f64::from(src_quad[i].0);
        let v = f64::from(src_quad[i].1);
        if !u.is_finite() || !v.is_finite() {
            return Err(DocumentError::Ocr(
                "non-finite corner coordinates in OCR crop quad".to_owned(),
            ));
        }

        let r0 = 2 * i;
        a[r0] = [x, y, 1.0, 0.0, 0.0, 0.0, -x * u, -y * u];
        b[r0] = u;

        let r1 = 2 * i + 1;
        a[r1] = [0.0, 0.0, 0.0, x, y, 1.0, -x * v, -y * v];
        b[r1] = v;
    }

    let h = solve_8x8(a, b)?;
    let out_len = (dst_w as usize)
        .checked_mul(dst_h as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| DocumentError::Ocr("crop dimensions overflow".to_owned()))?;
    let mut out = vec![0_u8; out_len];

    for dy in 0..dst_h {
        let y = f64::from(dy);
        for dx in 0..dst_w {
            let x = f64::from(dx);
            let denom = h[6] * x + h[7] * y + 1.0;
            let rgb = if denom.abs() < 1e-12 {
                [0_u8; 3]
            } else {
                let sx = (h[0] * x + h[1] * y + h[2]) / denom;
                let sy = (h[3] * x + h[4] * y + h[5]) / denom;
                sample_cubic_replicate_rgb(img, sx, sy)
            };
            let idx = (dy as usize * dst_w as usize + dx as usize) * 3;
            out[idx..idx + 3].copy_from_slice(&rgb);
        }
    }

    Ok(RgbImage::new(dst_w, dst_h, out)?)
}

fn cubic_weights(t: f64) -> [f64; 4] {
    const A: f64 = -0.75;
    let c0 = ((A * (t + 1.0) - 5.0 * A) * (t + 1.0) + 8.0 * A) * (t + 1.0) - 4.0 * A;
    let c1 = ((A + 2.0) * t - (A + 3.0)) * t * t + 1.0;
    let s = 1.0 - t;
    let c2 = ((A + 2.0) * s - (A + 3.0)) * s * s + 1.0;
    let c3 = 1.0 - c0 - c1 - c2;
    [c0, c1, c2, c3]
}

#[inline]
fn sample_cubic_replicate_rgb(img: &RgbImage, sx: f64, sy: f64) -> [u8; 3] {
    let w = img.width as isize;
    let h = img.height as isize;
    let x_clamped = sx.clamp(0.0, (w - 1) as f64);
    let y_clamped = sy.clamp(0.0, (h - 1) as f64);

    let ix = x_clamped.floor() as isize;
    let iy = y_clamped.floor() as isize;
    let fx = x_clamped - ix as f64;
    let fy = y_clamped - iy as f64;

    let wx = cubic_weights(fx);
    let wy = cubic_weights(fy);

    let mut acc = [0.0_f64; 3];
    let stride = w as usize * 3;
    for (ky, &weight_y) in wy.iter().enumerate() {
        let py = (iy + ky as isize - 1).clamp(0, h - 1) as usize;
        let row_base = py * stride;
        for (kx, &weight_x) in wx.iter().enumerate() {
            let px = (ix + kx as isize - 1).clamp(0, w - 1) as usize;
            let weight = weight_x * weight_y;
            let idx = row_base + px * 3;
            acc[0] += weight * f64::from(img.data[idx]);
            acc[1] += weight * f64::from(img.data[idx + 1]);
            acc[2] += weight * f64::from(img.data[idx + 2]);
        }
    }

    [
        acc[0].round().clamp(0.0, 255.0) as u8,
        acc[1].round().clamp(0.0, 255.0) as u8,
        acc[2].round().clamp(0.0, 255.0) as u8,
    ]
}

fn solve_8x8(mut a: [[f64; 8]; 8], mut b: [f64; 8]) -> Result<[f64; 8], DocumentError> {
    for col in 0..8 {
        let mut pivot_row = col;
        let mut pivot_val = a[col][col].abs();
        for (row, row_slice) in a.iter().enumerate().skip(col + 1) {
            let v = row_slice[col].abs();
            if v > pivot_val {
                pivot_val = v;
                pivot_row = row;
            }
        }

        if pivot_val < 1e-12 || !pivot_val.is_finite() {
            return Err(DocumentError::Ocr(
                "singular homography matrix during OCR box crop".to_owned(),
            ));
        }

        if pivot_row != col {
            a.swap(col, pivot_row);
            b.swap(col, pivot_row);
        }

        let diag = a[col][col];
        let pivot_tail = a[col][(col + 1)..8].to_vec();
        for row in (col + 1)..8 {
            let factor = a[row][col] / diag;
            if factor == 0.0 {
                continue;
            }
            a[row][col] = 0.0;
            for (dst, &src) in a[row][(col + 1)..8].iter_mut().zip(pivot_tail.iter()) {
                *dst -= factor * src;
            }
            b[row] -= factor * b[col];
        }
    }

    let mut x = [0.0_f64; 8];
    for row in (0..8).rev() {
        let mut sum = b[row];
        for k in (row + 1)..8 {
            sum -= a[row][k] * x[k];
        }
        x[row] = sum / a[row][row];
        if !x[row].is_finite() {
            return Err(DocumentError::Ocr(
                "non-finite homography solution during OCR box crop".to_owned(),
            ));
        }
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_dict_has_97_classes_starting_with_blank_and_ending_with_space() {
        let chars = parse_dict_str(EMBEDDED_PPOCR_EN_DICT);
        assert_eq!(chars.len(), 97);
        assert_eq!(chars[0], "blank");
        assert_eq!(chars[1], "0");
        assert_eq!(chars[95], " ");
        assert_eq!(chars[96], " ");
    }

    #[test]
    fn ctc_decode_collapses_repeats_and_blanks() {
        let chars = parse_dict_str(EMBEDDED_PPOCR_EN_DICT);
        let n = chars.len();
        let idx_n = chars.iter().position(|c| c == "N").unwrap();
        let idx_i = chars.iter().position(|c| c == "I").unwrap();
        let idx_k = chars.iter().position(|c| c == "K").unwrap();
        // Encode: blank(0), 'N', 'N', 'I', blank(0), 'K'
        let seq = [0_usize, idx_n, idx_n, idx_i, 0, idx_k];
        let mut probs = vec![0.0_f32; seq.len() * n];
        for (t, &cls) in seq.iter().enumerate() {
            probs[t * n + cls] = 0.9;
        }
        let (text, conf) = ctc_greedy_decode(&probs, seq.len(), n, &chars);
        assert_eq!(text, "NIK");
        assert!((conf - 0.9).abs() < 1e-6);
    }

    #[test]
    fn rotate_90_ccw_matches_np_rot90() {
        // 3x2 image: row 0 = [1, 2, 3], row 1 = [4, 5, 6]
        let img = RgbImage::new(
            3,
            2,
            vec![
                1, 0, 0, 2, 0, 0, 3, 0, 0, //
                4, 0, 0, 5, 0, 0, 6, 0, 0,
            ],
        )
        .unwrap();
        let rot = rotate_90_ccw(&img);
        assert_eq!(rot.width, 2);
        assert_eq!(rot.height, 3);
        // np.rot90 -> [[3, 6], [2, 5], [1, 4]]
        let reds: Vec<u8> = rot.data.as_chunks::<3>().0.iter().map(|c| c[0]).collect();
        assert_eq!(reds, vec![3, 6, 2, 5, 1, 4]);
    }
}
