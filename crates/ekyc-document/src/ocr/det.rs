//! PP-OCRv4 DBNet text detector (`ch_PP-OCRv4_det_mobile.onnx`).

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;

use ekyc_core::RgbImage;
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, LicensePolicy, ModelManifest, SessionPool,
    rgb_to_nchw_normalized,
};
use fast_image_resize::images::{Image, ImageRef};
use fast_image_resize::{FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer};
use ort::value::TensorRef;

use crate::error::DocumentError;

/// Logical model name in `models/manifest.toml` for PP-OCRv4 detection.
pub const PPOCR_DET_MODEL_NAME: &str = "ocr_ppocr_det";
const DET_INPUT_NAME: &str = "x";
const DET_OUTPUT_NAME: &str = "sigmoid_0.tmp_0";
const BOX_SORT_Y_THRESHOLD: f32 = 10.0;

/// Configuration for [`PpOcrDetector`] (DBNet pre- and post-processing).
#[derive(Debug, Clone, PartialEq)]
pub struct PpOcrDetConfig {
    /// Minimum side threshold (`limit_type = min`): images with `min(H, W) < limit_side_len` are upscaled.
    pub limit_side_len: u32,
    /// Probability map binarization threshold (`prob > thresh`).
    pub thresh: f32,
    /// Minimum mean probability score inside a candidate polygon.
    pub box_thresh: f32,
    /// DBNet unclip expansion ratio (`distance = area * unclip_ratio / perimeter`).
    pub unclip_ratio: f32,
    /// Maximum number of connected components evaluated per image.
    pub max_candidates: usize,
    /// Minimum shorter side (in resized image pixels) before unclipping.
    pub min_size: f32,
    /// Whether to apply `2x2` binary mask dilation before contour extraction.
    pub use_dilation: bool,
}

impl Default for PpOcrDetConfig {
    fn default() -> Self {
        Self {
            limit_side_len: 736,
            thresh: 0.3,
            box_thresh: 0.5,
            unclip_ratio: 1.6,
            max_candidates: 1000,
            min_size: 3.0,
            use_dilation: true,
        }
    }
}

/// Detected text quadrilateral in source image pixel coordinates (`[TL, TR, BR, BL]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DetectedTextBox {
    /// Four corner coordinates ordered clockwise starting from top-left.
    pub quad: [(f32, f32); 4],
    /// DBNet mean probability score inside the detected box.
    pub score: f32,
}

/// PP-OCRv4 DBNet text detector backed by an ONNX Runtime [`SessionPool`].
#[derive(Debug, Clone)]
pub struct PpOcrDetector {
    pool: Arc<SessionPool>,
    config: PpOcrDetConfig,
}

impl PpOcrDetector {
    /// Create a detector wrapping an already-loaded [`SessionPool`].
    #[must_use]
    pub fn new(pool: Arc<SessionPool>, config: PpOcrDetConfig) -> Self {
        Self { pool, config }
    }

    /// Load `ocr_ppocr_det` from `manifest` under `models_dir` and enforce `policy`.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
        config: PpOcrDetConfig,
    ) -> Result<Self, DocumentError> {
        let entry = manifest.require(PPOCR_DET_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = SessionPool::load_model(entry, &model_path, policy, threads, ep)?;
        Ok(Self::new(Arc::new(pool), config))
    }

    /// Prime the ONNX Runtime session pool with a `[1, 3, 736, 736]` warm-up pass.
    pub fn warm_up(&self) -> Result<(), DocumentError> {
        self.pool.warm_up(DET_INPUT_NAME, &[1, 3, 736, 736])?;
        Ok(())
    }

    /// Borrow the underlying [`SessionPool`].
    #[must_use]
    pub fn pool(&self) -> &SessionPool {
        &self.pool
    }

    /// Active detector configuration.
    #[must_use]
    pub fn config(&self) -> &PpOcrDetConfig {
        &self.config
    }

    /// Detect text boxes in `img`, sorted top-to-bottom and left-to-right.
    pub fn detect(&self, img: &RgbImage) -> Result<Vec<DetectedTextBox>, DocumentError> {
        let (orig_w, orig_h) = (img.width, img.height);
        if orig_w == 0 || orig_h == 0 {
            return Err(DocumentError::Ocr(format!(
                "invalid image dimensions for OCR detection: {orig_w}x{orig_h}"
            )));
        }
        let expected_len = (orig_w as usize)
            .checked_mul(orig_h as usize)
            .and_then(|px| px.checked_mul(3))
            .ok_or_else(|| DocumentError::Ocr("image dimensions overflow".to_owned()))?;
        if img.data.len() != expected_len {
            return Err(DocumentError::Ocr(format!(
                "rgb buffer length {} does not match {orig_w}x{orig_h}x3",
                img.data.len()
            )));
        }

        let min_side = orig_h.min(orig_w);
        let ratio = if min_side < self.config.limit_side_len {
            self.config.limit_side_len as f32 / min_side as f32
        } else {
            1.0
        };
        let resize_h = (((orig_h as f32 * ratio) / 32.0).round() as u32 * 32).max(32);
        let resize_w = (((orig_w as f32 * ratio) / 32.0).round() as u32 * 32).max(32);

        let resized = resize_rgb_bilinear(img, resize_w, resize_h)?;
        let input = rgb_to_nchw_normalized(&resized, ChannelOrder::Bgr, [0.5; 3], [0.5; 3])?;
        let tensor_ref =
            TensorRef::from_array_view(&input).map_err(ekyc_inference::InferenceError::from)?;

        let mut session = self.pool.checkout()?;
        let outputs = session.run(ort::inputs![DET_INPUT_NAME => tensor_ref])?;
        let out_val = outputs.get(DET_OUTPUT_NAME).ok_or_else(|| {
            DocumentError::Ocr(format!(
                "missing detection output tensor '{DET_OUTPUT_NAME}'"
            ))
        })?;
        let (shape, prob_slice) = out_val.try_extract_tensor::<f32>()?;

        if shape.len() != 4
            || shape[0] != 1
            || shape[1] != 1
            || shape[2] != i64::from(resize_h)
            || shape[3] != i64::from(resize_w)
        {
            return Err(DocumentError::Ocr(format!(
                "unexpected detection output shape {shape:?}, expected [1, 1, {resize_h}, {resize_w}]"
            )));
        }

        let rw = resize_w as usize;
        let rh = resize_h as usize;
        let mut mask: Vec<u8> = prob_slice
            .iter()
            .map(|&p| u8::from(p > self.config.thresh))
            .collect();

        if self.config.use_dilation {
            mask = dilate_2x2(&mask, rw, rh);
        }

        let components = extract_8cc_boundaries(&mask, rw, rh, self.config.max_candidates);
        let mut raw_boxes = Vec::new();

        for boundary in components {
            let Some((quad, sside)) = min_area_rect_from_points(&boundary) else {
                continue;
            };
            if sside < self.config.min_size {
                continue;
            }

            let score = box_score_fast(prob_slice, rw, rh, &quad);
            if score < self.config.box_thresh {
                continue;
            }

            let Some((expanded_quad, expanded_sside)) =
                unclip_quad(&quad, self.config.unclip_ratio)
            else {
                continue;
            };
            if expanded_sside < self.config.min_size + 2.0 {
                continue;
            }

            let mut scaled = [(0.0_f32, 0.0_f32); 4];
            let sx = orig_w as f32 / resize_w as f32;
            let sy = orig_h as f32 / resize_h as f32;
            for (dst, &(px, py)) in scaled.iter_mut().zip(expanded_quad.iter()) {
                let x = (px * sx).round().clamp(0.0, orig_w as f32);
                let y = (py * sy).round().clamp(0.0, orig_h as f32);
                *dst = (x, y);
            }

            let mut ordered = order_points_clockwise(scaled);
            let max_x = (orig_w - 1) as f32;
            let max_y = (orig_h - 1) as f32;
            for pt in &mut ordered {
                pt.0 = pt.0.clamp(0.0, max_x);
                pt.1 = pt.1.clamp(0.0, max_y);
            }

            let rect_w = (ordered[1].0 - ordered[0].0).hypot(ordered[1].1 - ordered[0].1) as i32;
            let rect_h = (ordered[3].0 - ordered[0].0).hypot(ordered[3].1 - ordered[0].1) as i32;
            if rect_w <= 3 || rect_h <= 3 {
                continue;
            }

            raw_boxes.push(DetectedTextBox {
                quad: ordered,
                score,
            });
        }

        Ok(sort_boxes(raw_boxes))
    }
}

pub(crate) fn resize_rgb_bilinear(
    img: &RgbImage,
    dst_w: u32,
    dst_h: u32,
) -> Result<RgbImage, DocumentError> {
    if img.width == dst_w && img.height == dst_h {
        return Ok(img.clone());
    }
    let src = ImageRef::new(img.width, img.height, &img.data, PixelType::U8x3)
        .map_err(|e| DocumentError::Ocr(format!("failed to wrap source image: {e}")))?;
    let mut dst = Image::new(dst_w, dst_h, PixelType::U8x3);
    let mut resizer = Resizer::new();
    let opts = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(FilterType::Bilinear));
    resizer
        .resize(&src, &mut dst, &opts)
        .map_err(|e| DocumentError::Ocr(format!("bilinear resize failed: {e}")))?;
    Ok(RgbImage::new(dst_w, dst_h, dst.into_vec())?)
}

/// Binary `2x2` dilation matching OpenCV `cv2.dilate(mask, np.ones((2, 2)))` with anchor `(1, 1)`.
fn dilate_2x2(mask: &[u8], w: usize, h: usize) -> Vec<u8> {
    let mut out = vec![0_u8; w * h];
    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            let mut val = mask[row + x];
            if val == 0 && x > 0 {
                val |= mask[row + x - 1];
            }
            if val == 0 && y > 0 {
                val |= mask[row - w + x];
            }
            if val == 0 && x > 0 && y > 0 {
                val |= mask[row - w + x - 1];
            }
            out[row + x] = val;
        }
    }
    out
}

/// 8-connected component labeling collecting boundary pixel coordinates per component.
fn extract_8cc_boundaries(
    mask: &[u8],
    w: usize,
    h: usize,
    max_candidates: usize,
) -> Vec<Vec<(f32, f32)>> {
    let mut visited = vec![false; w * h];
    let mut queue = VecDeque::new();
    let mut components = Vec::new();

    for sy in 0..h {
        for sx in 0..w {
            let start = sy * w + sx;
            if mask[start] == 0 || visited[start] {
                continue;
            }
            visited[start] = true;
            queue.push_back(start);

            let mut boundary = Vec::new();
            while let Some(idx) = queue.pop_front() {
                let cx = idx % w;
                let cy = idx / w;

                let is_boundary = cx == 0
                    || cy == 0
                    || cx + 1 == w
                    || cy + 1 == h
                    || mask[idx - 1] == 0
                    || mask[idx + 1] == 0
                    || mask[idx - w] == 0
                    || mask[idx + w] == 0;
                if is_boundary {
                    boundary.push((cx as f32, cy as f32));
                }

                let y0 = cy.saturating_sub(1);
                let y1 = (cy + 1).min(h - 1);
                let x0 = cx.saturating_sub(1);
                let x1 = (cx + 1).min(w - 1);
                for ny in y0..=y1 {
                    let nrow = ny * w;
                    for nx in x0..=x1 {
                        let nidx = nrow + nx;
                        if mask[nidx] != 0 && !visited[nidx] {
                            visited[nidx] = true;
                            queue.push_back(nidx);
                        }
                    }
                }
            }

            if boundary.len() >= 3 {
                components.push(boundary);
                if components.len() >= max_candidates {
                    return components;
                }
            }
        }
    }

    components
}

fn cross(o: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    (a.0 - o.0) * (b.1 - o.1) - (a.1 - o.1) * (b.0 - o.0)
}

/// Andrew's monotone chain 2D convex hull.
fn convex_hull(points: &[(f32, f32)]) -> Vec<(f32, f32)> {
    let mut pts = points.to_vec();
    pts.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    pts.dedup_by(|a, b| (a.0 - b.0).abs() < 1e-6 && (a.1 - b.1).abs() < 1e-6);

    if pts.len() < 3 {
        return pts;
    }

    let mut lower: Vec<(f32, f32)> = Vec::with_capacity(pts.len());
    for &p in &pts {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0 {
            lower.pop();
        }
        lower.push(p);
    }

    let mut upper: Vec<(f32, f32)> = Vec::with_capacity(pts.len());
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0 {
            upper.pop();
        }
        upper.push(p);
    }

    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

/// Rotating-calipers minimum-area bounding rectangle over the convex hull of `points`.
fn min_area_rect_from_points(points: &[(f32, f32)]) -> Option<([(f32, f32); 4], f32)> {
    let hull = convex_hull(points);
    if hull.len() < 3 {
        return None;
    }

    let mut best_area = f32::INFINITY;
    let mut best_rect = [(0.0_f32, 0.0_f32); 4];
    let mut best_min_side = 0.0_f32;

    for i in 0..hull.len() {
        let p0 = hull[i];
        let p1 = hull[(i + 1) % hull.len()];
        let dx = p1.0 - p0.0;
        let dy = p1.1 - p0.1;
        let len = dx.hypot(dy);
        if len < 1e-6 {
            continue;
        }
        let ux = dx / len;
        let uy = dy / len;
        let vx = -uy;
        let vy = ux;

        let mut min_u = f32::INFINITY;
        let mut max_u = f32::NEG_INFINITY;
        let mut min_v = f32::INFINITY;
        let mut max_v = f32::NEG_INFINITY;

        for &(px, py) in &hull {
            let proj_u = px * ux + py * uy;
            let proj_v = px * vx + py * vy;
            min_u = min_u.min(proj_u);
            max_u = max_u.max(proj_u);
            min_v = min_v.min(proj_v);
            max_v = max_v.max(proj_v);
        }

        let w = max_u - min_u;
        let h = max_v - min_v;
        let area = w * h;
        if area < best_area {
            best_area = area;
            best_min_side = w.min(h);
            best_rect = [
                (ux * min_u + vx * min_v, uy * min_u + vy * min_v),
                (ux * max_u + vx * min_v, uy * max_u + vy * min_v),
                (ux * max_u + vx * max_v, uy * max_u + vy * max_v),
                (ux * min_u + vx * max_v, uy * min_u + vy * max_v),
            ];
        }
    }

    if !best_area.is_finite() {
        return None;
    }

    Some((order_points_clockwise(best_rect), best_min_side))
}

/// Order 4 points clockwise as `[top_left, top_right, bottom_right, bottom_left]`
/// matching `_get_mini_boxes` / `_order_points_clockwise`.
pub(crate) fn order_points_clockwise(pts: [(f32, f32); 4]) -> [(f32, f32); 4] {
    let mut x_sorted = pts;
    x_sorted.sort_by(|a, b| a.0.total_cmp(&b.0));

    let (tl, bl) = if x_sorted[1].1 > x_sorted[0].1 {
        (x_sorted[0], x_sorted[1])
    } else {
        (x_sorted[1], x_sorted[0])
    };
    let (tr, br) = if x_sorted[3].1 > x_sorted[2].1 {
        (x_sorted[2], x_sorted[3])
    } else {
        (x_sorted[3], x_sorted[2])
    };

    [tl, tr, br, bl]
}

/// Mean probability inside the quad using scanline polygon rasterization over its clamped bbox.
fn box_score_fast(prob_map: &[f32], w: usize, h: usize, quad: &[(f32, f32); 4]) -> f32 {
    let min_x = quad.iter().map(|p| p.0).fold(f32::INFINITY, f32::min);
    let max_x = quad.iter().map(|p| p.0).fold(f32::NEG_INFINITY, f32::max);
    let min_y = quad.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
    let max_y = quad.iter().map(|p| p.1).fold(f32::NEG_INFINITY, f32::max);

    let xmin = (min_x.floor() as isize).clamp(0, w as isize - 1) as usize;
    let xmax = (max_x.ceil() as isize).clamp(0, w as isize - 1) as usize;
    let ymin = (min_y.floor() as isize).clamp(0, h as isize - 1) as usize;
    let ymax = (max_y.ceil() as isize).clamp(0, h as isize - 1) as usize;

    // Integer-snapped local polygon coordinates matching cv2.fillPoly(mask, [b.astype(int32)], 1).
    let poly: [(f32, f32); 4] = quad.map(|(x, y)| {
        (
            (x as i32 - xmin as i32) as f32,
            (y as i32 - ymin as i32) as f32,
        )
    });

    let box_w = xmax - xmin + 1;
    let box_h = ymax - ymin + 1;
    let mut sum = 0.0_f64;
    let mut count = 0_usize;

    for ry in 0..box_h {
        let sy = ry as f32;
        let mut xs = [0.0_f32; 4];
        let mut nx = 0_usize;

        for i in 0..4 {
            let (x0, y0) = poly[i];
            let (x1, y1) = poly[(i + 1) % 4];
            if (y0 <= sy && y1 > sy) || (y1 <= sy && y0 > sy) {
                let t = (sy - y0) / (y1 - y0);
                xs[nx] = x0 + t * (x1 - x0);
                nx += 1;
            }
        }

        if nx >= 2 {
            xs[..nx].sort_by(|a, b| a.total_cmp(b));
            for pair in xs[..nx].as_chunks::<2>().0 {
                let start = (pair[0].ceil() as isize).clamp(0, box_w as isize - 1) as usize;
                let end = (pair[1].floor() as isize).clamp(0, box_w as isize - 1) as usize;
                if start <= end {
                    let row_offset = (ymin + ry) * w + xmin;
                    for rx in start..=end {
                        sum += f64::from(prob_map[row_offset + rx]);
                        count += 1;
                    }
                }
            }
        } else {
            // Include bottom/horizontal boundary pixels if scanline hit only vertices/edges.
            for rx in 0..box_w {
                let sx = rx as f32;
                if point_in_convex_quad(sx, sy, &poly) {
                    sum += f64::from(prob_map[(ymin + ry) * w + xmin + rx]);
                    count += 1;
                }
            }
        }
    }

    if count == 0 {
        0.0
    } else {
        (sum / count as f64) as f32
    }
}

fn point_in_convex_quad(px: f32, py: f32, quad: &[(f32, f32); 4]) -> bool {
    let mut pos = false;
    let mut neg = false;
    for i in 0..4 {
        let a = quad[i];
        let b = quad[(i + 1) % 4];
        let c = (b.0 - a.0) * (py - a.1) - (b.1 - a.1) * (px - a.0);
        if c > 1e-4 {
            pos = true;
        } else if c < -1e-4 {
            neg = true;
        }
        if pos && neg {
            return false;
        }
    }
    true
}

/// Expand the 4-corner rectangle outward by `distance = area * unclip_ratio / perimeter`.
fn unclip_quad(quad: &[(f32, f32); 4], unclip_ratio: f32) -> Option<([(f32, f32); 4], f32)> {
    // Shoelace area
    let mut area2 = 0.0_f32;
    let mut perimeter = 0.0_f32;
    for i in 0..4 {
        let p0 = quad[i];
        let p1 = quad[(i + 1) % 4];
        area2 += p0.0 * p1.1 - p1.0 * p0.1;
        perimeter += (p1.0 - p0.0).hypot(p1.1 - p0.1);
    }
    let area = 0.5 * area2.abs();
    if perimeter <= 1e-6 || area <= 1e-6 {
        return None;
    }

    let distance = area * unclip_ratio / perimeter;

    // Local rectangle axes from ordered [TL, TR, BR, BL]
    let ux_raw = (quad[1].0 - quad[0].0) + (quad[2].0 - quad[3].0);
    let uy_raw = (quad[1].1 - quad[0].1) + (quad[2].1 - quad[3].1);
    let u_len = ux_raw.hypot(uy_raw);
    let vx_raw = (quad[3].0 - quad[0].0) + (quad[2].0 - quad[1].0);
    let vy_raw = (quad[3].1 - quad[0].1) + (quad[2].1 - quad[1].1);
    let v_len = vx_raw.hypot(vy_raw);
    if u_len <= 1e-6 || v_len <= 1e-6 {
        return None;
    }

    let ux = ux_raw / u_len;
    let uy = uy_raw / u_len;
    let vx = vx_raw / v_len;
    let vy = vy_raw / v_len;

    let expanded = [
        (
            quad[0].0 - ux * distance - vx * distance,
            quad[0].1 - uy * distance - vy * distance,
        ),
        (
            quad[1].0 + ux * distance - vx * distance,
            quad[1].1 + uy * distance - vy * distance,
        ),
        (
            quad[2].0 + ux * distance + vx * distance,
            quad[2].1 + uy * distance + vy * distance,
        ),
        (
            quad[3].0 - ux * distance + vx * distance,
            quad[3].1 - uy * distance + vy * distance,
        ),
    ];

    let w = (expanded[1].0 - expanded[0].0).hypot(expanded[1].1 - expanded[0].1);
    let h = (expanded[3].0 - expanded[0].0).hypot(expanded[3].1 - expanded[0].1);
    Some((expanded, w.min(h)))
}

/// Sort boxes top-to-bottom and left-to-right matching `_sort_boxes` in `ppocr_ref.py`.
fn sort_boxes(mut boxes: Vec<DetectedTextBox>) -> Vec<DetectedTextBox> {
    if boxes.is_empty() {
        return boxes;
    }
    boxes.sort_by(|a, b| a.quad[0].1.total_cmp(&b.quad[0].1));

    let mut line_ids = Vec::with_capacity(boxes.len());
    let mut current_line = 0_usize;
    line_ids.push(current_line);
    for i in 1..boxes.len() {
        if boxes[i].quad[0].1 - boxes[i - 1].quad[0].1 >= BOX_SORT_Y_THRESHOLD {
            current_line += 1;
        }
        line_ids.push(current_line);
    }

    let mut indexed: Vec<(usize, usize, DetectedTextBox)> = boxes
        .into_iter()
        .enumerate()
        .map(|(i, b)| (line_ids[i], i, b))
        .collect();
    indexed.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.2.quad[0].0.total_cmp(&b.2.quad[0].0))
            .then_with(|| a.1.cmp(&b.1))
    });
    indexed.into_iter().map(|(_, _, b)| b).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convex_hull_and_min_area_rect_axis_aligned() {
        let pts = vec![
            (10.0, 20.0),
            (50.0, 20.0),
            (50.0, 35.0),
            (10.0, 35.0),
            (30.0, 25.0),
        ];
        let (rect, sside) = min_area_rect_from_points(&pts).unwrap();
        assert!((sside - 15.0).abs() < 1e-4);
        assert!((rect[0].0 - 10.0).abs() < 1e-4 && (rect[0].1 - 20.0).abs() < 1e-4);
        assert!((rect[2].0 - 50.0).abs() < 1e-4 && (rect[2].1 - 35.0).abs() < 1e-4);
    }

    #[test]
    fn unclip_expands_outward_by_expected_distance() {
        // 40 x 10 rect => area = 400, perimeter = 100, ratio = 1.5 => distance = 6.0
        let quad = [(10.0, 10.0), (50.0, 10.0), (50.0, 20.0), (10.0, 20.0)];
        let (exp, sside) = unclip_quad(&quad, 1.5).unwrap();
        assert!((sside - 22.0).abs() < 1e-4);
        assert!((exp[0].0 - 4.0).abs() < 1e-4 && (exp[0].1 - 4.0).abs() < 1e-4);
        assert!((exp[2].0 - 56.0).abs() < 1e-4 && (exp[2].1 - 26.0).abs() < 1e-4);
    }

    #[test]
    fn sort_boxes_groups_same_row_within_threshold() {
        let b1 = DetectedTextBox {
            quad: [
                (200.0, 104.0),
                (300.0, 104.0),
                (300.0, 124.0),
                (200.0, 124.0),
            ],
            score: 0.9,
        };
        let b2 = DetectedTextBox {
            quad: [(38.0, 101.0), (84.0, 101.0), (84.0, 128.0), (38.0, 128.0)],
            score: 0.9,
        };
        let b3 = DetectedTextBox {
            quad: [(36.0, 146.0), (86.0, 146.0), (86.0, 169.0), (36.0, 169.0)],
            score: 0.9,
        };
        let sorted = sort_boxes(vec![b1, b3, b2]);
        assert_eq!(sorted[0].quad[0].0, 38.0);
        assert_eq!(sorted[1].quad[0].0, 200.0);
        assert_eq!(sorted[2].quad[0].1, 146.0);
    }
}
