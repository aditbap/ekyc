//! YuNet ONNX face detector (`face_detection_yunet_2023mar.onnx`, contract `yunet_v1`).

use std::path::Path;
use std::sync::Arc;

use ekyc_core::{BBox, DetectedFace, FaceDetector, Landmarks5, ModelRef, ModuleError, RgbImage};
use ekyc_imaging::ImagingError;
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, LicensePolicy, ModelManifest, SessionPool, rgb_to_nchw_raw,
};
use ort::session::SessionOutputs;
use ort::value::TensorRef;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::FaceError;

/// Manifest model name for YuNet face detection.
pub const YUNET_MODEL_NAME: &str = "face_detection_yunet";
const INPUT_WIDTH: u32 = 640;
const INPUT_HEIGHT: u32 = 640;
const STRIDES: [usize; 3] = [8, 16, 32];

/// Configuration for [`YuNetDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YuNetConfig {
    /// Minimum detection confidence score in `[0.0, 1.0]` (default: `0.6`).
    pub score_threshold: f32,
    /// Greedy IoU Non-Maximum Suppression threshold in `[0.0, 1.0]` (default: `0.3`).
    pub nms_threshold: f32,
    /// Maximum number of sorted candidate boxes considered before NMS (default: `5000`).
    pub top_k: usize,
}

impl Default for YuNetConfig {
    fn default() -> Self {
        Self {
            score_threshold: 0.6,
            nms_threshold: 0.3,
            top_k: 5000,
        }
    }
}

/// YuNet ONNX face detector with pooled sessions (`[1, 3, 640, 640]` BGR input).
#[derive(Debug, Clone)]
pub struct YuNetDetector {
    pool: Arc<SessionPool>,
    config: YuNetConfig,
}

impl YuNetDetector {
    /// Wrap an existing [`SessionPool`] loaded with `face_detection_yunet` and a [`YuNetConfig`].
    #[must_use]
    pub fn new(pool: Arc<SessionPool>, config: YuNetConfig) -> Self {
        Self { pool, config }
    }

    /// Load `face_detection_yunet` from `manifest` + `models_dir` after verifying license and SHA-256.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
        config: YuNetConfig,
    ) -> Result<Self, FaceError> {
        let entry = manifest.require(YUNET_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = Arc::new(SessionPool::load_model(
            entry,
            &model_path,
            policy,
            threads,
            ep,
        )?);
        Ok(Self::new(pool, config))
    }

    /// Prime ONNX Runtime buffers with a zeroed `[1, 3, 640, 640]` input tensor.
    pub fn warm_up(&self) -> Result<(), FaceError> {
        self.pool.warm_up(
            "input",
            &[1, 3, INPUT_HEIGHT as usize, INPUT_WIDTH as usize],
        )?;
        Ok(())
    }

    /// Active detector configuration.
    #[must_use]
    pub fn config(&self) -> &YuNetConfig {
        &self.config
    }

    /// Loaded model provenance metadata.
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        self.pool.model_ref()
    }

    /// Detect all faces in an RGB8 image, returning boxes and 5 landmarks in source coordinates.
    pub fn detect_faces(&self, img: &RgbImage) -> Result<Vec<DetectedFace>, FaceError> {
        validate_image(img)?;
        if !self.config.score_threshold.is_finite() || !self.config.nms_threshold.is_finite() {
            return Err(FaceError::InvalidInput(
                "YuNet thresholds must be finite".to_owned(),
            ));
        }

        let (canvas, scale) = preprocess_letterbox_640(img)?;
        let input_tensor = rgb_to_nchw_raw(&canvas, ChannelOrder::Bgr)?;
        let tensor_ref = TensorRef::from_array_view(&input_tensor)?;

        let mut session = self.pool.checkout()?;
        let outputs = session.run(ort::inputs!["input" => tensor_ref])?;

        let mut candidates = decode_all_strides(&outputs, scale, self.config.score_threshold)?;
        drop(outputs);
        drop(session);

        candidates.sort_by(|a, b| b.score.total_cmp(&a.score));
        candidates.truncate(self.config.top_k);

        let mut kept = greedy_nms(candidates, self.config.nms_threshold);
        kept.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.bbox.x.total_cmp(&b.bbox.x))
                .then_with(|| a.bbox.y.total_cmp(&b.bbox.y))
        });

        debug!(faces = kept.len(), "YuNet detection completed");
        Ok(kept)
    }
}

impl FaceDetector for YuNetDetector {
    fn detect(&self, img: &RgbImage) -> Result<Vec<DetectedFace>, ModuleError> {
        self.detect_faces(img).map_err(Into::into)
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

fn preprocess_letterbox_640(img: &RgbImage) -> Result<(RgbImage, f32), FaceError> {
    let orig_w = img.width;
    let orig_h = img.height;
    let scale_f64 = (f64::from(INPUT_WIDTH) / f64::from(orig_w))
        .min(f64::from(INPUT_HEIGHT) / f64::from(orig_h));
    let resized_w = ((f64::from(orig_w) * scale_f64).round() as u32).clamp(1, INPUT_WIDTH);
    let resized_h = ((f64::from(orig_h) * scale_f64).round() as u32).clamp(1, INPUT_HEIGHT);

    let resized_bytes = if resized_w == orig_w && resized_h == orig_h {
        img.data.clone()
    } else {
        resize_bilinear_rgb(img, resized_w, resized_h)?
    };

    let mut canvas_data = vec![0_u8; (INPUT_WIDTH as usize) * (INPUT_HEIGHT as usize) * 3];
    let src_row_bytes = resized_w as usize * 3;
    let dst_row_bytes = INPUT_WIDTH as usize * 3;
    for row in 0..resized_h as usize {
        let src_start = row * src_row_bytes;
        let dst_start = row * dst_row_bytes;
        canvas_data[dst_start..dst_start + src_row_bytes]
            .copy_from_slice(&resized_bytes[src_start..src_start + src_row_bytes]);
    }

    let canvas = RgbImage::new(INPUT_WIDTH, INPUT_HEIGHT, canvas_data)
        .map_err(|e| FaceError::Imaging(ImagingError::Core(e)))?;
    Ok((canvas, scale_f64 as f32))
}

/// Separable bilinear resampling matching OpenCV `cv2.INTER_LINEAR`.
fn resize_bilinear_rgb(img: &RgbImage, dst_w: u32, dst_h: u32) -> Result<Vec<u8>, FaceError> {
    let src_w = img.width as usize;
    let src_h = img.height as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    if src_w == 0 || src_h == 0 || dw == 0 || dh == 0 {
        return Err(FaceError::InvalidInput(
            "resize dimensions must be non-zero".to_owned(),
        ));
    }

    let scale_x = src_w as f64 / dw as f64;
    let scale_y = src_h as f64 / dh as f64;
    let max_x = (src_w - 1) as isize;
    let max_y = (src_h - 1) as isize;

    let x_taps: Vec<(usize, usize, f64)> = (0..dw)
        .map(|dx| {
            let fx = (dx as f64 + 0.5) * scale_x - 0.5;
            let sx = fx.floor() as isize;
            let alpha = fx - sx as f64;
            let x0 = sx.clamp(0, max_x) as usize;
            let x1 = (sx + 1).clamp(0, max_x) as usize;
            (x0, x1, alpha)
        })
        .collect();

    let mut horiz = vec![0.0_f64; src_h * dw * 3];
    for sy in 0..src_h {
        let src_row = sy * src_w * 3;
        let dst_row = sy * dw * 3;
        for (dx, &(x0, x1, alpha)) in x_taps.iter().enumerate() {
            let i0 = src_row + x0 * 3;
            let i1 = src_row + x1 * 3;
            let d_idx = dst_row + dx * 3;
            let w0 = 1.0 - alpha;
            horiz[d_idx] = f64::from(img.data[i0]) * w0 + f64::from(img.data[i1]) * alpha;
            horiz[d_idx + 1] =
                f64::from(img.data[i0 + 1]) * w0 + f64::from(img.data[i1 + 1]) * alpha;
            horiz[d_idx + 2] =
                f64::from(img.data[i0 + 2]) * w0 + f64::from(img.data[i1 + 2]) * alpha;
        }
    }

    let mut out = vec![0_u8; dh * dw * 3];
    for dy in 0..dh {
        let fy = (dy as f64 + 0.5) * scale_y - 0.5;
        let sy = fy.floor() as isize;
        let beta = fy - sy as f64;
        let y0 = sy.clamp(0, max_y) as usize;
        let y1 = (sy + 1).clamp(0, max_y) as usize;
        let w0 = 1.0 - beta;
        let row0 = y0 * dw * 3;
        let row1 = y1 * dw * 3;
        let dst_row = dy * dw * 3;
        for dx in 0..dw {
            let i0 = row0 + dx * 3;
            let i1 = row1 + dx * 3;
            let d_idx = dst_row + dx * 3;
            for c in 0..3 {
                let val = horiz[i0 + c] * w0 + horiz[i1 + c] * beta;
                out[d_idx + c] = val.round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    Ok(out)
}

fn extract_f32_output<'a, 'r>(
    outputs: &'a SessionOutputs<'r>,
    name: &str,
    expected_len: usize,
) -> Result<&'a [f32], FaceError> {
    let value = outputs
        .get(name)
        .ok_or_else(|| FaceError::ModelOutput(format!("missing YuNet output '{name}'")))?;
    let (_shape, data) = value.try_extract_tensor::<f32>()?;
    if data.len() != expected_len {
        return Err(FaceError::ModelOutput(format!(
            "YuNet output '{name}' expected {expected_len} elements, got {}",
            data.len()
        )));
    }
    Ok(data)
}

fn decode_all_strides(
    outputs: &SessionOutputs<'_>,
    scale: f32,
    score_threshold: f32,
) -> Result<Vec<DetectedFace>, FaceError> {
    let mut candidates = Vec::new();
    for stride in STRIDES {
        let cols = INPUT_WIDTH as usize / stride;
        let anchors = cols * (INPUT_HEIGHT as usize / stride);

        let cls = extract_f32_output(outputs, &format!("cls_{stride}"), anchors)?;
        let obj = extract_f32_output(outputs, &format!("obj_{stride}"), anchors)?;
        let bbox_arr = extract_f32_output(outputs, &format!("bbox_{stride}"), anchors * 4)?;
        let kps_arr = extract_f32_output(outputs, &format!("kps_{stride}"), anchors * 10)?;

        let stride_f = stride as f32;
        for idx in 0..anchors {
            let score = (cls[idx].clamp(0.0, 1.0) * obj[idx].clamp(0.0, 1.0)).sqrt();
            if !score.is_finite() || score < score_threshold {
                continue;
            }

            let r = (idx / cols) as f32;
            let c = (idx % cols) as f32;

            let b = &bbox_arr[idx * 4..idx * 4 + 4];
            let cx = (c + b[0]) * stride_f;
            let cy = (r + b[1]) * stride_f;
            let bw = b[2].exp() * stride_f;
            let bh = b[3].exp() * stride_f;
            let x1 = cx - bw * 0.5;
            let y1 = cy - bh * 0.5;

            let bbox = BBox {
                x: x1 / scale,
                y: y1 / scale,
                w: bw / scale,
                h: bh / scale,
            };

            let kps = &kps_arr[idx * 10..idx * 10 + 10];
            let mut pts = [(0.0_f32, 0.0_f32); 5];
            for (k, pt) in pts.iter_mut().enumerate() {
                let kx = (c + kps[2 * k]) * stride_f / scale;
                let ky = (r + kps[2 * k + 1]) * stride_f / scale;
                *pt = (kx, ky);
            }

            if !bbox.x.is_finite()
                || !bbox.y.is_finite()
                || !bbox.w.is_finite()
                || !bbox.h.is_finite()
                || pts.iter().any(|(x, y)| !x.is_finite() || !y.is_finite())
            {
                continue;
            }

            candidates.push(DetectedFace {
                bbox,
                landmarks: Landmarks5(pts),
                score,
            });
        }
    }
    Ok(candidates)
}

fn greedy_nms(candidates: Vec<DetectedFace>, nms_threshold: f32) -> Vec<DetectedFace> {
    let mut kept: Vec<DetectedFace> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let suppressed = kept
            .iter()
            .any(|existing| candidate.bbox.iou(&existing.bbox) > nms_threshold);
        if !suppressed {
            kept.push(candidate);
        }
    }
    kept
}
