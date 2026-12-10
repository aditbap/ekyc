//! 5-point facial landmark similarity transform alignment (ArcFace / SFace 112x112).

use crate::error::ImagingError;
use crate::warp::sample_bilinear_rgb;
use ekyc_core::{AlignedFace, Landmarks5, RgbImage};

/// Standard ArcFace / SFace 5-point reference template for a 112x112 aligned face crop
/// (right eye, left eye, nose tip, right mouth corner, left mouth corner).
pub const ARCFACE_TEMPLATE_112: [(f32, f32); 5] = [
    (38.2946, 51.6963),
    (73.5318, 51.5014),
    (56.0252, 71.7366),
    (41.5493, 92.3655),
    (70.7299, 92.2041),
];

/// 2D similarity transform matrix:
/// `x' = a * x - b * y + tx`
/// `y' = b * x + a * y + ty`
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SimilarityTransform {
    /// `scale * cos(theta)`.
    pub a: f64,
    /// `scale * sin(theta)`.
    pub b: f64,
    /// Translation along X.
    pub tx: f64,
    /// Translation along Y.
    pub ty: f64,
}

impl SimilarityTransform {
    /// Apply the forward similarity transform to a 2D point.
    #[must_use]
    pub fn apply(&self, p: (f32, f32)) -> (f32, f32) {
        let x = f64::from(p.0);
        let y = f64::from(p.1);
        let nx = self.a * x - self.b * y + self.tx;
        let ny = self.b * x + self.a * y + self.ty;
        (nx as f32, ny as f32)
    }

    /// Apply the inverse similarity transform to a 2D point `(x', y') -> (x, y)`.
    #[must_use]
    pub fn apply_inverse(&self, x_prime: f64, y_prime: f64) -> (f64, f64) {
        let det = self.a * self.a + self.b * self.b;
        let dx = x_prime - self.tx;
        let dy = y_prime - self.ty;
        let sx = (self.a * dx + self.b * dy) / det;
        let sy = (-self.b * dx + self.a * dy) / det;
        (sx, sy)
    }
}

/// Estimate the least-squares 2D similarity transform (no reflection) mapping `src` points to `dst`
/// points using Umeyama's closed-form solution.
pub fn estimate_similarity_transform(
    src: &[(f32, f32); 5],
    dst: &[(f32, f32); 5],
) -> Result<SimilarityTransform, ImagingError> {
    let n = 5.0_f64;

    let mut mu_x = (0.0_f64, 0.0_f64);
    let mut mu_y = (0.0_f64, 0.0_f64);
    for (&(sx, sy), &(dx, dy)) in src.iter().zip(dst.iter()) {
        if !sx.is_finite() || !sy.is_finite() || !dx.is_finite() || !dy.is_finite() {
            return Err(ImagingError::Transform(
                "non-finite landmark coordinates".to_owned(),
            ));
        }
        mu_x.0 += f64::from(sx);
        mu_x.1 += f64::from(sy);
        mu_y.0 += f64::from(dx);
        mu_y.1 += f64::from(dy);
    }
    mu_x.0 /= n;
    mu_x.1 /= n;
    mu_y.0 /= n;
    mu_y.1 /= n;

    let mut var_x = 0.0_f64;
    let mut c_cos = 0.0_f64;
    let mut c_sin = 0.0_f64;

    for (&(sx, sy), &(dx, dy)) in src.iter().zip(dst.iter()) {
        let x0 = f64::from(sx) - mu_x.0;
        let x1 = f64::from(sy) - mu_x.1;
        let y0 = f64::from(dx) - mu_y.0;
        let y1 = f64::from(dy) - mu_y.1;

        var_x += x0 * x0 + x1 * x1;
        c_cos += x0 * y0 + x1 * y1;
        c_sin += x0 * y1 - x1 * y0;
    }

    var_x /= n;
    c_cos /= n;
    c_sin /= n;

    if var_x < 1e-12 || !var_x.is_finite() {
        return Err(ImagingError::Transform(
            "degenerate source landmarks (zero variance)".to_owned(),
        ));
    }

    let norm = c_cos.hypot(c_sin);
    if norm < 1e-12 || !norm.is_finite() {
        return Err(ImagingError::Transform(
            "degenerate landmark correspondence".to_owned(),
        ));
    }

    let a = c_cos / var_x;
    let b = c_sin / var_x;
    let tx = mu_y.0 - (a * mu_x.0 - b * mu_x.1);
    let ty = mu_y.1 - (b * mu_x.0 + a * mu_x.1);

    Ok(SimilarityTransform { a, b, tx, ty })
}

/// Align a detected face to the standard 112x112 ArcFace / SFace crop using 5 facial landmarks.
pub fn align_face(img: &RgbImage, landmarks: &Landmarks5) -> Result<AlignedFace, ImagingError> {
    if img.width == 0 || img.height == 0 {
        return Err(ImagingError::InvalidDimensions {
            width: img.width,
            height: img.height,
        });
    }

    let transform = estimate_similarity_transform(&landmarks.0, &ARCFACE_TEMPLATE_112)?;
    let size = AlignedFace::SIZE;
    let mut out = vec![0_u8; (size as usize) * (size as usize) * 3];

    for dy in 0..size {
        let y = f64::from(dy);
        for dx in 0..size {
            let x = f64::from(dx);
            let (sx, sy) = transform.apply_inverse(x, y);
            let rgb = sample_bilinear_rgb(img, sx, sy);
            let idx = (dy as usize * size as usize + dx as usize) * 3;
            out[idx..idx + 3].copy_from_slice(&rgb);
        }
    }

    let rgb_img = RgbImage::new(size, size, out)?;
    Ok(AlignedFace::new(rgb_img)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transformed_template_landmarks_map_back_within_half_pixel() {
        // Apply a known similarity transform (scale 2.3, rotation 18 deg, translation (140, 85))
        // to ARCFACE_TEMPLATE_112, then recover the inverse transform and verify <= 0.5 px error.
        let scale = 2.3_f64;
        let theta = 18.0_f64.to_radians();
        let tx = 140.0_f64;
        let ty = 85.0_f64;

        let src: [(f32, f32); 5] = ARCFACE_TEMPLATE_112.map(|(x, y)| {
            let x64 = f64::from(x);
            let y64 = f64::from(y);
            let sx = scale * (theta.cos() * x64 - theta.sin() * y64) + tx;
            let sy = scale * (theta.sin() * x64 + theta.cos() * y64) + ty;
            (sx as f32, sy as f32)
        });

        let estimated = estimate_similarity_transform(&src, &ARCFACE_TEMPLATE_112).unwrap();
        for (&s, &expected) in src.iter().zip(ARCFACE_TEMPLATE_112.iter()) {
            let mapped = estimated.apply(s);
            let err = ((mapped.0 - expected.0).powi(2) + (mapped.1 - expected.1).powi(2)).sqrt();
            assert!(
                err <= 0.5,
                "landmark alignment error {err} px > 0.5 px (mapped={mapped:?}, expected={expected:?})"
            );
            assert!(err < 1e-4, "expected near-exact recovery, got {err}");
        }
    }

    #[test]
    fn align_face_produces_112x112_preserving_eye_marker() {
        let w = 224_u32;
        let h = 224_u32;
        let mut data = vec![30_u8; (w * h * 3) as usize];
        // Scale template by 2x into a 224x224 image and place a white patch at right eye.
        let src_landmarks = ARCFACE_TEMPLATE_112.map(|(x, y)| (x * 2.0, y * 2.0));
        let rx = src_landmarks[0].0.round() as u32;
        let ry = src_landmarks[0].1.round() as u32;
        for dy in -2_i32..=2 {
            for dx in -2_i32..=2 {
                let px = (rx as i32 + dx) as usize;
                let py = (ry as i32 + dy) as usize;
                let idx = (py * w as usize + px) * 3;
                data[idx] = 250;
                data[idx + 1] = 250;
                data[idx + 2] = 250;
            }
        }
        let img = RgbImage::new(w, h, data).unwrap();
        let aligned = align_face(&img, &Landmarks5(src_landmarks)).unwrap();
        assert_eq!(aligned.image.width, 112);
        assert_eq!(aligned.image.height, 112);

        let tx = ARCFACE_TEMPLATE_112[0].0.round() as usize;
        let ty = ARCFACE_TEMPLATE_112[0].1.round() as usize;
        let idx = (ty * 112 + tx) * 3;
        assert!(aligned.image.data[idx] > 200);
    }
}
