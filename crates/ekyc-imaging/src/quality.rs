//! Pixel-level image quality metrics: blur (Laplacian variance), glare ratio, and luminance.

use crate::error::ImagingError;
use ekyc_core::RgbImage;

/// Threshold above which Rec. 601 luminance is considered saturated glare.
const GLARE_LUMA_THRESHOLD: f32 = 250.0;

/// Objective image quality metrics computed on an RGB8 image.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualityMetrics {
    /// Variance of the 3x3 discrete Laplacian on grayscale luminance (higher = sharper).
    pub blur_laplacian_var: f32,
    /// Fraction of pixels with saturated luminance (`>= 250.0` in `[0, 255]`).
    pub glare_ratio: f32,
    /// Mean Rec. 601 luminance in `[0.0, 255.0]`.
    pub mean_luminance: f32,
}

/// Compute [`QualityMetrics`] for an RGB8 image.
pub fn compute_quality_metrics(img: &RgbImage) -> Result<QualityMetrics, ImagingError> {
    if img.width == 0 || img.height == 0 {
        return Err(ImagingError::InvalidDimensions {
            width: img.width,
            height: img.height,
        });
    }

    let w = img.width as usize;
    let h = img.height as usize;
    let total_pixels = w * h;

    let mut luma = Vec::with_capacity(total_pixels);
    let mut luma_sum = 0.0_f64;
    let mut glare_count = 0_usize;

    for px in img.data.as_chunks::<3>().0 {
        let y = 0.299_f32 * f32::from(px[0])
            + 0.587_f32 * f32::from(px[1])
            + 0.114_f32 * f32::from(px[2]);
        luma.push(y);
        luma_sum += f64::from(y);
        if y >= GLARE_LUMA_THRESHOLD {
            glare_count += 1;
        }
    }

    let mean_luminance = (luma_sum / total_pixels as f64) as f32;
    let glare_ratio = (glare_count as f64 / total_pixels as f64) as f32;

    if w < 3 || h < 3 {
        return Ok(QualityMetrics {
            blur_laplacian_var: 0.0,
            glare_ratio,
            mean_luminance,
        });
    }

    let interior_count = (w - 2) * (h - 2);
    let mut lap_responses = Vec::with_capacity(interior_count);
    let mut lap_sum = 0.0_f64;

    for row in 1..(h - 1) {
        let row_above = (row - 1) * w;
        let row_cur = row * w;
        let row_below = (row + 1) * w;
        for col in 1..(w - 1) {
            let center = f64::from(luma[row_cur + col]);
            let up = f64::from(luma[row_above + col]);
            let down = f64::from(luma[row_below + col]);
            let left = f64::from(luma[row_cur + col - 1]);
            let right = f64::from(luma[row_cur + col + 1]);
            let resp = up + down + left + right - 4.0 * center;
            lap_responses.push(resp);
            lap_sum += resp;
        }
    }

    let lap_mean = lap_sum / interior_count as f64;
    let lap_var = lap_responses
        .iter()
        .map(|&v| {
            let d = v - lap_mean;
            d * d
        })
        .sum::<f64>()
        / interior_count as f64;

    Ok(QualityMetrics {
        blur_laplacian_var: lap_var as f32,
        glare_ratio,
        mean_luminance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharp_checkerboard_has_higher_laplacian_var_than_flat() {
        let w = 32_u32;
        let h = 32_u32;
        let flat = RgbImage::new(w, h, vec![128; (w * h * 3) as usize]).unwrap();
        let flat_q = compute_quality_metrics(&flat).unwrap();
        assert!(flat_q.blur_laplacian_var.abs() < 1e-6);
        assert!((flat_q.mean_luminance - 128.0).abs() < 1e-4);
        assert!(flat_q.glare_ratio.abs() < 1e-6);

        let mut checker = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                let v = if (x + y) % 2 == 0 { 200 } else { 40 };
                checker.extend_from_slice(&[v, v, v]);
            }
        }
        let sharp = RgbImage::new(w, h, checker).unwrap();
        let sharp_q = compute_quality_metrics(&sharp).unwrap();
        assert!(sharp_q.blur_laplacian_var > 1000.0);
    }

    #[test]
    fn glare_ratio_detects_saturated_pixels() {
        let mut data = vec![100_u8; 10 * 10 * 3];
        // Make top 2 rows pure white (20% of pixels)
        for px in data.as_chunks_mut::<3>().0.iter_mut().take(20) {
            px[0] = 255;
            px[1] = 255;
            px[2] = 255;
        }
        let img = RgbImage::new(10, 10, data).unwrap();
        let q = compute_quality_metrics(&img).unwrap();
        assert!((q.glare_ratio - 0.2).abs() < 1e-5);
    }
}
