//! v1 geometric ID-1 card edge localization and quadrilateral fitting.

use crate::error::DocumentError;
use ekyc_core::RgbImage;
use ekyc_imaging::resize_rgb;
use std::collections::VecDeque;

/// ISO/IEC 7810 ID-1 card aspect ratio (`85.60 mm / 53.98 mm`).
pub const ID1_ASPECT_RATIO: f32 = 85.60 / 53.98;
/// Allowed relative tolerance around ID-1 aspect ratio (`±15%`).
const ASPECT_TOLERANCE: f32 = 0.15;
/// Minimum fraction of image area a detected card must occupy.
const MIN_AREA_FRACTION: f32 = 0.15;
/// Maximum working dimension for fast edge localization.
const MAX_WORK_DIM: u32 = 640;

#[derive(Clone, Copy, Debug)]
struct Pt {
    x: f32,
    y: f32,
}

/// Locate the 4 corners `[top_left, top_right, bottom_right, bottom_left]` of an ID-1 card
/// in `img` using Sobel/Canny edge detection, foreground segmentation, convex hull quad fitting,
/// and ID-1 aspect-ratio / area validation.
pub fn locate_card(img: &RgbImage) -> Result<[(f32, f32); 4], DocumentError> {
    if img.width < 64 || img.height < 64 {
        return Err(DocumentError::LowQuality(format!(
            "image dimensions {}x{} too small for localization",
            img.width, img.height
        )));
    }

    let (work, scale_x, scale_y) = downsample_for_locate(img)?;
    let w = work.width as usize;
    let h = work.height as usize;

    let mut gray = to_luma(&work);
    gray = gaussian_3x3(&gray, w, h);
    gray = gaussian_3x3(&gray, w, h);

    let (mag, dir) = sobel_grad(&gray, w, h);
    let max_mag = mag.iter().copied().fold(0.0_f32, f32::max);
    if max_mag < 12.0 {
        return Err(DocumentError::LowQuality(
            "insufficient edge contrast to locate card".to_owned(),
        ));
    }

    let nms = non_max_suppression(&mag, &dir, w, h);
    let edges = hysteresis_edges(&nms, w, h, max_mag);

    let mut candidates: Vec<([(f32, f32); 4], f32)> = Vec::new();

    // Candidate source 1: connected components of slightly dilated edge map.
    let dilated = dilate_3x3(&edges, w, h);
    let edge_comps = extract_large_components(&dilated, w, h, 0.12);
    for comp in edge_comps {
        if let Some(quad) = fit_quad_from_points(&comp)
            && let Some(scored) = validate_and_score_quad(quad, &edges, w, h)
        {
            candidates.push(scored);
        }
    }

    // Candidate source 2: foreground segmentation relative to image border / Otsu threshold.
    if let Some(fg_boundary) = extract_foreground_boundary(&gray, w, h)
        && let Some(quad) = fit_quad_from_points(&fg_boundary)
        && let Some(scored) = validate_and_score_quad(quad, &edges, w, h)
    {
        candidates.push(scored);
    }

    // Candidate source 3: global convex hull of strong edge pixels after filtering isolated speckles.
    let strong_pts = collect_dense_edge_points(&edges, w, h);
    if strong_pts.len() >= 16
        && let Some(quad) = fit_quad_from_points(&strong_pts)
        && let Some(scored) = validate_and_score_quad(quad, &edges, w, h)
    {
        candidates.push(scored);
    }

    let best = candidates
        .into_iter()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .ok_or_else(|| {
            DocumentError::LowQuality(
                "no quadrilateral matching ID-1 card geometry detected".to_owned(),
            )
        })?;

    Ok(best.0.map(|(x, y)| (x * scale_x, y * scale_y)))
}

fn downsample_for_locate(img: &RgbImage) -> Result<(RgbImage, f32, f32), DocumentError> {
    let max_side = img.width.max(img.height);
    if max_side <= MAX_WORK_DIM {
        return Ok((img.clone(), 1.0, 1.0));
    }
    let ratio = f32::from(MAX_WORK_DIM as u16) / max_side as f32;
    let dst_w = ((img.width as f32 * ratio).round() as u32).max(32);
    let dst_h = ((img.height as f32 * ratio).round() as u32).max(32);
    let resized = resize_rgb(img, dst_w, dst_h)?;
    let sx = img.width as f32 / dst_w as f32;
    let sy = img.height as f32 / dst_h as f32;
    Ok((resized, sx, sy))
}

fn to_luma(img: &RgbImage) -> Vec<f32> {
    img.data
        .as_chunks::<3>()
        .0
        .iter()
        .map(|px| {
            0.299_f32 * f32::from(px[0])
                + 0.587_f32 * f32::from(px[1])
                + 0.114_f32 * f32::from(px[2])
        })
        .collect()
}

fn gaussian_3x3(src: &[f32], w: usize, h: usize) -> Vec<f32> {
    let mut dst = src.to_vec();
    for y in 1..(h - 1) {
        for x in 1..(w - 1) {
            let i = y * w + x;
            let val = src[i - w - 1]
                + 2.0 * src[i - w]
                + src[i - w + 1]
                + 2.0 * src[i - 1]
                + 4.0 * src[i]
                + 2.0 * src[i + 1]
                + src[i + w - 1]
                + 2.0 * src[i + w]
                + src[i + w + 1];
            dst[i] = val / 16.0;
        }
    }
    dst
}

fn sobel_grad(src: &[f32], w: usize, h: usize) -> (Vec<f32>, Vec<u8>) {
    let mut mag = vec![0.0_f32; w * h];
    let mut dir = vec![0_u8; w * h];
    for y in 1..(h - 1) {
        for x in 1..(w - 1) {
            let i = y * w + x;
            let tl = src[i - w - 1];
            let tc = src[i - w];
            let tr = src[i - w + 1];
            let ml = src[i - 1];
            let mr = src[i + 1];
            let bl = src[i + w - 1];
            let bc = src[i + w];
            let br = src[i + w + 1];

            let gx = -tl + tr - 2.0 * ml + 2.0 * mr - bl + br;
            let gy = -tl - 2.0 * tc - tr + bl + 2.0 * bc + br;
            mag[i] = gx.hypot(gy);

            // Quantize gradient angle into 4 directions: 0 (H), 1 (45), 2 (V), 3 (135)
            let mut angle = gy.atan2(gx).to_degrees();
            if angle < 0.0 {
                angle += 180.0;
            }
            dir[i] = if !(22.5..157.5).contains(&angle) {
                0
            } else if angle < 67.5 {
                1
            } else if angle < 112.5 {
                2
            } else {
                3
            };
        }
    }
    (mag, dir)
}

fn non_max_suppression(mag: &[f32], dir: &[u8], w: usize, h: usize) -> Vec<f32> {
    let mut out = vec![0.0_f32; w * h];
    for y in 1..(h - 1) {
        for x in 1..(w - 1) {
            let i = y * w + x;
            let m = mag[i];
            if m == 0.0 {
                continue;
            }
            let (n1, n2) = match dir[i] {
                0 => (mag[i - 1], mag[i + 1]),
                1 => (mag[i - w + 1], mag[i + w - 1]),
                2 => (mag[i - w], mag[i + w]),
                _ => (mag[i - w - 1], mag[i + w + 1]),
            };
            if m >= n1 && m >= n2 {
                out[i] = m;
            }
        }
    }
    out
}

fn hysteresis_edges(nms: &[f32], w: usize, h: usize, max_mag: f32) -> Vec<bool> {
    let mut nonzero: Vec<f32> = nms.iter().copied().filter(|&v| v > 4.0).collect();
    let high = if nonzero.is_empty() {
        max_mag * 0.25
    } else {
        let idx = (nonzero.len() * 82) / 100;
        let (_, nth, _) = nonzero.select_nth_unstable_by(idx, f32::total_cmp);
        nth.clamp(18.0, 120.0)
    };
    let low = (high * 0.45).max(8.0);

    let mut edges = vec![false; w * h];
    let mut queue = VecDeque::new();
    for (idx, &v) in nms.iter().enumerate() {
        if v >= high {
            edges[idx] = true;
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        let x = idx % w;
        let y = idx / w;
        for dy in -1_isize..=1 {
            for dx in -1_isize..=1 {
                if dx == 0 && dy == 0 {
                    continue;
                }
                let nx = x as isize + dx;
                let ny = y as isize + dy;
                if nx >= 0 && nx < w as isize && ny >= 0 && ny < h as isize {
                    let nidx = ny as usize * w + nx as usize;
                    if !edges[nidx] && nms[nidx] >= low {
                        edges[nidx] = true;
                        queue.push_back(nidx);
                    }
                }
            }
        }
    }
    edges
}

fn dilate_3x3(src: &[bool], w: usize, h: usize) -> Vec<bool> {
    let mut dst = vec![false; w * h];
    for y in 1..(h - 1) {
        for x in 1..(w - 1) {
            let mut any = false;
            'outer: for dy in -1_isize..=1 {
                for dx in -1_isize..=1 {
                    let ny = (y as isize + dy) as usize;
                    let nx = (x as isize + dx) as usize;
                    if src[ny * w + nx] {
                        any = true;
                        break 'outer;
                    }
                }
            }
            dst[y * w + x] = any;
        }
    }
    dst
}

fn extract_large_components(
    mask: &[bool],
    w: usize,
    h: usize,
    min_bbox_fraction: f32,
) -> Vec<Vec<Pt>> {
    let mut visited = vec![false; w * h];
    let min_area = (w * h) as f32 * min_bbox_fraction;
    let mut result = Vec::new();
    let mut queue = VecDeque::new();

    for start in 0..(w * h) {
        if !mask[start] || visited[start] {
            continue;
        }
        visited[start] = true;
        queue.push_back(start);

        let mut pts = Vec::new();
        let mut min_x = w;
        let mut max_x = 0_usize;
        let mut min_y = h;
        let mut max_y = 0_usize;

        while let Some(idx) = queue.pop_front() {
            let x = idx % w;
            let y = idx / w;
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            min_y = min_y.min(y);
            max_y = max_y.max(y);
            pts.push(Pt {
                x: x as f32,
                y: y as f32,
            });

            for dy in -1_isize..=1 {
                for dx in -1_isize..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let nx = x as isize + dx;
                    let ny = y as isize + dy;
                    if nx >= 0 && nx < w as isize && ny >= 0 && ny < h as isize {
                        let nidx = ny as usize * w + nx as usize;
                        if mask[nidx] && !visited[nidx] {
                            visited[nidx] = true;
                            queue.push_back(nidx);
                        }
                    }
                }
            }
        }

        let bbox_area = ((max_x - min_x + 1) * (max_y - min_y + 1)) as f32;
        if bbox_area >= min_area && pts.len() >= 40 {
            result.push(pts);
        }
    }

    result
}

/// Extract foreground boundary points by contrasting against the outer border luminance.
fn extract_foreground_boundary(gray: &[f32], w: usize, h: usize) -> Option<Vec<Pt>> {
    let mut border_vals = Vec::with_capacity(2 * (w + h));
    for x in 0..w {
        border_vals.push(gray[x]);
        border_vals.push(gray[(h - 1) * w + x]);
    }
    for y in 1..(h - 1) {
        border_vals.push(gray[y * w]);
        border_vals.push(gray[y * w + (w - 1)]);
    }
    border_vals.sort_by(f32::total_cmp);
    let bg_luma = border_vals[border_vals.len() / 2];

    // Measure contrast spread of foreground vs border
    let mut diffs: Vec<f32> = gray.iter().map(|&v| (v - bg_luma).abs()).collect();
    diffs.sort_by(f32::total_cmp);
    let p85 = diffs[(diffs.len() * 85) / 100];
    if p85 < 25.0 {
        return None;
    }
    let thresh = (p85 * 0.45).max(18.0);

    let fg: Vec<bool> = gray
        .iter()
        .map(|&v| (v - bg_luma).abs() >= thresh)
        .collect();

    // Find largest connected foreground component and collect its boundary pixels.
    let mut visited = vec![false; w * h];
    let mut queue = VecDeque::new();
    let mut best_comp: Vec<usize> = Vec::new();

    for start in 0..(w * h) {
        if !fg[start] || visited[start] {
            continue;
        }
        visited[start] = true;
        queue.push_back(start);
        let mut comp = Vec::new();

        while let Some(idx) = queue.pop_front() {
            comp.push(idx);
            let x = idx % w;
            let y = idx / w;
            for (nx, ny) in [
                (x.wrapping_sub(1), y),
                (x + 1, y),
                (x, y.wrapping_sub(1)),
                (x, y + 1),
            ] {
                if nx < w && ny < h {
                    let nidx = ny * w + nx;
                    if fg[nidx] && !visited[nidx] {
                        visited[nidx] = true;
                        queue.push_back(nidx);
                    }
                }
            }
        }

        if comp.len() > best_comp.len() {
            best_comp = comp;
        }
    }

    if (best_comp.len() as f32) < (w * h) as f32 * MIN_AREA_FRACTION {
        return None;
    }

    let mut in_best = vec![false; w * h];
    for &idx in &best_comp {
        in_best[idx] = true;
    }

    let mut boundary = Vec::new();
    for &idx in &best_comp {
        let x = idx % w;
        let y = idx / w;
        let is_edge = x == 0
            || y == 0
            || x + 1 == w
            || y + 1 == h
            || !in_best[idx - 1]
            || !in_best[idx + 1]
            || !in_best[idx - w]
            || !in_best[idx + w];
        if is_edge {
            boundary.push(Pt {
                x: x as f32,
                y: y as f32,
            });
        }
    }

    Some(boundary)
}

fn collect_dense_edge_points(edges: &[bool], w: usize, h: usize) -> Vec<Pt> {
    let mut pts = Vec::new();
    for y in 2..(h - 2) {
        for x in 2..(w - 2) {
            if !edges[y * w + x] {
                continue;
            }
            let mut count = 0_u32;
            for dy in -2_isize..=2 {
                for dx in -2_isize..=2 {
                    let ny = (y as isize + dy) as usize;
                    let nx = (x as isize + dx) as usize;
                    if edges[ny * w + nx] {
                        count += 1;
                    }
                }
            }
            if count >= 4 {
                pts.push(Pt {
                    x: x as f32,
                    y: y as f32,
                });
            }
        }
    }
    pts
}

/// Fit a 4-corner quadrilateral to a point cloud via convex hull + Visvalingam-Whyatt simplification.
fn fit_quad_from_points(pts: &[Pt]) -> Option<[(f32, f32); 4]> {
    let mut hull = convex_hull(pts);
    if hull.len() < 4 {
        return None;
    }

    // Simplify convex hull down to 4 vertices by removing the vertex contributing least triangle area.
    while hull.len() > 4 {
        let n = hull.len();
        let mut min_idx = 0;
        let mut min_area = f32::INFINITY;
        for i in 0..n {
            let prev = hull[(i + n - 1) % n];
            let cur = hull[i];
            let next = hull[(i + 1) % n];
            let area =
                ((cur.x - prev.x) * (next.y - prev.y) - (cur.y - prev.y) * (next.x - prev.x)).abs();
            if area < min_area {
                min_area = area;
                min_idx = i;
            }
        }
        hull.remove(min_idx);
    }

    order_quad_corners(hull)
}

fn convex_hull(points: &[Pt]) -> Vec<Pt> {
    if points.len() < 3 {
        return points.to_vec();
    }
    let mut sorted = points.to_vec();
    sorted.sort_by(|a, b| a.x.total_cmp(&b.x).then_with(|| a.y.total_cmp(&b.y)));

    let cross =
        |o: Pt, a: Pt, b: Pt| -> f32 { (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x) };

    let mut lower: Vec<Pt> = Vec::new();
    for &p in &sorted {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0 {
            lower.pop();
        }
        lower.push(p);
    }

    let mut upper: Vec<Pt> = Vec::new();
    for &p in sorted.iter().rev() {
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

/// Order 4 convex hull vertices as `[TL, TR, BR, BL]` in image coordinates (Y down).
fn order_quad_corners(pts: Vec<Pt>) -> Option<[(f32, f32); 4]> {
    if pts.len() != 4 {
        return None;
    }
    let cx = pts.iter().map(|p| p.x).sum::<f32>() / 4.0;
    let cy = pts.iter().map(|p| p.y).sum::<f32>() / 4.0;

    // Sort clockwise in image coordinates (increasing atan2(y - cy, x - cx)).
    let mut ordered = pts;
    ordered.sort_by(|a, b| {
        let ang_a = (a.y - cy).atan2(a.x - cx);
        let ang_b = (b.y - cy).atan2(b.x - cx);
        ang_a.total_cmp(&ang_b)
    });

    // Find the vertex closest to top-left (minimum x + y) and rotate cyclically.
    let tl_idx = ordered
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| (a.x + a.y).total_cmp(&(b.x + b.y)))?
        .0;
    ordered.rotate_left(tl_idx);

    Some([
        (ordered[0].x, ordered[0].y),
        (ordered[1].x, ordered[1].y),
        (ordered[2].x, ordered[2].y),
        (ordered[3].x, ordered[3].y),
    ])
}

fn validate_and_score_quad(
    quad: [(f32, f32); 4],
    edges: &[bool],
    w: usize,
    h: usize,
) -> Option<([(f32, f32); 4], f32)> {
    // Verify strict convexity (consistent cross-product signs).
    let mut pos = false;
    let mut neg = false;
    for i in 0..4 {
        let p0 = quad[i];
        let p1 = quad[(i + 1) % 4];
        let p2 = quad[(i + 2) % 4];
        let cross = (p1.0 - p0.0) * (p2.1 - p1.1) - (p1.1 - p0.1) * (p2.0 - p1.0);
        if cross > 1e-3 {
            pos = true;
        } else if cross < -1e-3 {
            neg = true;
        } else {
            return None;
        }
    }
    if pos && neg {
        return None;
    }

    let dist = |a: (f32, f32), b: (f32, f32)| -> f32 { (a.0 - b.0).hypot(a.1 - b.1) };
    let top = dist(quad[0], quad[1]);
    let right = dist(quad[1], quad[2]);
    let bottom = dist(quad[3], quad[2]);
    let left = dist(quad[0], quad[3]);

    let w_est = 0.5 * (top + bottom);
    let h_est = 0.5 * (left + right);
    if w_est < 20.0 || h_est < 20.0 {
        return None;
    }

    // Check area >= 15% of image area via Shoelace formula.
    let area = 0.5
        * (0..4)
            .map(|i| {
                let p0 = quad[i];
                let p1 = quad[(i + 1) % 4];
                p0.0 * p1.1 - p1.0 * p0.1
            })
            .sum::<f32>()
            .abs();
    let img_area = (w * h) as f32;
    let area_frac = area / img_area;
    if area_frac < MIN_AREA_FRACTION {
        return None;
    }

    // Check ID-1 aspect ratio within ±15%.
    let aspect = w_est / h_est;
    let min_aspect = ID1_ASPECT_RATIO * (1.0 - ASPECT_TOLERANCE);
    let max_aspect = ID1_ASPECT_RATIO * (1.0 + ASPECT_TOLERANCE);
    if aspect < min_aspect || aspect > max_aspect {
        return None;
    }

    // Score candidate by edge alignment along all 4 perimeter segments + aspect fit.
    let edge_support = perimeter_edge_support(quad, edges, w, h);
    let aspect_err = ((aspect - ID1_ASPECT_RATIO) / ID1_ASPECT_RATIO).abs();
    let score = edge_support * 2.0 + (1.0 - aspect_err) * 0.5 + area_frac * 0.25;

    Some((quad, score))
}

fn perimeter_edge_support(quad: [(f32, f32); 4], edges: &[bool], w: usize, h: usize) -> f32 {
    let samples_per_edge = 24;
    let mut hits = 0_u32;
    let total = 4 * samples_per_edge;

    for i in 0..4 {
        let p0 = quad[i];
        let p1 = quad[(i + 1) % 4];
        for s in 0..samples_per_edge {
            let t = (s as f32 + 0.5) / samples_per_edge as f32;
            let px = (p0.0 + t * (p1.0 - p0.0)).round() as isize;
            let py = (p0.1 + t * (p1.1 - p0.1)).round() as isize;
            let mut found = false;
            'search: for dy in -2_isize..=2 {
                for dx in -2_isize..=2 {
                    let nx = px + dx;
                    let ny = py + dy;
                    if nx >= 0
                        && nx < w as isize
                        && ny >= 0
                        && ny < h as isize
                        && edges[ny as usize * w + nx as usize]
                    {
                        found = true;
                        break 'search;
                    }
                }
            }
            if found {
                hits += 1;
            }
        }
    }

    hits as f32 / total as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_rejects_too_small_and_blank_images() {
        let tiny = RgbImage::new(40, 30, vec![100; 40 * 30 * 3]).unwrap();
        assert!(matches!(
            locate_card(&tiny),
            Err(DocumentError::LowQuality(_))
        ));

        let blank = RgbImage::new(400, 300, vec![120; 400 * 300 * 3]).unwrap();
        assert!(matches!(
            locate_card(&blank),
            Err(DocumentError::LowQuality(_))
        ));
    }

    #[test]
    fn locate_rejects_wrong_aspect_ratio_rectangle() {
        // Draw a high-contrast square (aspect 1.0, outside ID-1 1.5858 ± 15%) on dark background.
        let w = 400_u32;
        let h = 400_u32;
        let mut data = vec![20_u8; (w * h * 3) as usize];
        for y in 80..320 {
            for x in 80..320 {
                let idx = (y as usize * w as usize + x as usize) * 3;
                data[idx] = 220;
                data[idx + 1] = 220;
                data[idx + 2] = 220;
            }
        }
        let img = RgbImage::new(w, h, data).unwrap();
        assert!(matches!(
            locate_card(&img),
            Err(DocumentError::LowQuality(_))
        ));
    }

    #[test]
    fn locate_finds_synthetic_id1_rectangle() {
        let w = 500_u32;
        let h = 400_u32;
        let mut data = vec![25_u8; (w * h * 3) as usize];
        // Draw a 317x200 card (aspect 1.585) at [90..407, 100..300]
        for y in 100..300 {
            for x in 90..407 {
                let idx = (y as usize * w as usize + x as usize) * 3;
                data[idx] = 200;
                data[idx + 1] = 220;
                data[idx + 2] = 235;
            }
        }
        let img = RgbImage::new(w, h, data).unwrap();
        let quad = locate_card(&img).unwrap();
        let expected = [
            (90.0_f32, 100.0),
            (406.0, 100.0),
            (406.0, 299.0),
            (90.0, 299.0),
        ];
        for (e, g) in quad.iter().zip(expected.iter()) {
            let err = (e.0 - g.0).hypot(e.1 - g.1);
            assert!(err < 8.0, "corner error {err} too high: est={quad:?}");
        }
    }
}
