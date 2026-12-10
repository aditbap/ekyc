//! Perspective homography warping (DLT + Gaussian elimination + bilinear interpolation).

use crate::error::ImagingError;
use ekyc_core::RgbImage;

/// Sample an RGB8 image at floating-point `(sx, sy)` with bilinear interpolation.
///
/// Coordinates outside `[-0.5, width - 0.5] x [-0.5, height - 0.5]` return black `[0, 0, 0]`.
#[inline]
pub(crate) fn sample_bilinear_rgb(img: &RgbImage, sx: f64, sy: f64) -> [u8; 3] {
    let w = f64::from(img.width);
    let h = f64::from(img.height);
    if !sx.is_finite() || !sy.is_finite() || sx < -0.5 || sy < -0.5 || sx > w - 0.5 || sy > h - 0.5
    {
        return [0, 0, 0];
    }

    let x_clamped = sx.clamp(0.0, w - 1.0);
    let y_clamped = sy.clamp(0.0, h - 1.0);

    let x0 = x_clamped.floor() as u32;
    let y0 = y_clamped.floor() as u32;
    let x1 = (x0 + 1).min(img.width - 1);
    let y1 = (y0 + 1).min(img.height - 1);

    let fx = x_clamped - f64::from(x0);
    let fy = y_clamped - f64::from(y0);
    let w00 = (1.0 - fx) * (1.0 - fy);
    let w10 = fx * (1.0 - fy);
    let w01 = (1.0 - fx) * fy;
    let w11 = fx * fy;

    let stride = img.width as usize * 3;
    let i00 = y0 as usize * stride + x0 as usize * 3;
    let i10 = y0 as usize * stride + x1 as usize * 3;
    let i01 = y1 as usize * stride + x0 as usize * 3;
    let i11 = y1 as usize * stride + x1 as usize * 3;

    let mut out = [0_u8; 3];
    for (c, out_c) in out.iter_mut().enumerate() {
        let v = w00 * f64::from(img.data[i00 + c])
            + w10 * f64::from(img.data[i10 + c])
            + w01 * f64::from(img.data[i01 + c])
            + w11 * f64::from(img.data[i11 + c]);
        *out_c = v.round().clamp(0.0, 255.0) as u8;
    }
    out
}

/// Solve an `8x8` linear system `A * x = b` via Gaussian elimination with partial pivoting.
fn solve_8x8(mut a: [[f64; 8]; 8], mut b: [f64; 8]) -> Result<[f64; 8], ImagingError> {
    for col in 0..8 {
        let mut pivot_row = col;
        let mut pivot_val = a[col][col].abs();
        for (row, r_slice) in a.iter().enumerate().skip(col + 1) {
            let v = r_slice[col].abs();
            if v > pivot_val {
                pivot_val = v;
                pivot_row = row;
            }
        }

        if pivot_val < 1e-12 || !pivot_val.is_finite() {
            return Err(ImagingError::Transform(
                "singular homography matrix (collinear or degenerate quad)".to_owned(),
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
            return Err(ImagingError::Transform(
                "non-finite homography solution".to_owned(),
            ));
        }
    }
    Ok(x)
}

/// Compute homography `H` (`[h0..h7, 1.0]`) mapping destination `(x, y)` to source `(u, v)`.
fn compute_dst_to_src_homography(
    src_quad: [(f32, f32); 4],
    dst_w: u32,
    dst_h: u32,
) -> Result<[f64; 8], ImagingError> {
    for &(sx, sy) in &src_quad {
        if !sx.is_finite() || !sy.is_finite() {
            return Err(ImagingError::Transform(
                "non-finite corner coordinates in source quad".to_owned(),
            ));
        }
    }

    let max_x = f64::from(dst_w.saturating_sub(1).max(1));
    let max_y = f64::from(dst_h.saturating_sub(1).max(1));
    let dst_quad = [(0.0, 0.0), (max_x, 0.0), (max_x, max_y), (0.0, max_y)];

    let mut a = [[0.0_f64; 8]; 8];
    let mut b = [0.0_f64; 8];

    for i in 0..4 {
        let (x, y) = dst_quad[i];
        let u = f64::from(src_quad[i].0);
        let v = f64::from(src_quad[i].1);

        let r0 = 2 * i;
        a[r0] = [x, y, 1.0, 0.0, 0.0, 0.0, -x * u, -y * u];
        b[r0] = u;

        let r1 = 2 * i + 1;
        a[r1] = [0.0, 0.0, 0.0, x, y, 1.0, -x * v, -y * v];
        b[r1] = v;
    }

    solve_8x8(a, b)
}

/// Perspective-warp a quadrilateral region (`[top_left, top_right, bottom_right, bottom_left]`)
/// from `img` into a rectified `dst_w x dst_h` RGB8 image using DLT homography and bilinear interpolation.
pub fn perspective_warp(
    img: &RgbImage,
    src_quad: [(f32, f32); 4],
    dst_w: u32,
    dst_h: u32,
) -> Result<RgbImage, ImagingError> {
    if img.width == 0 || img.height == 0 {
        return Err(ImagingError::InvalidDimensions {
            width: img.width,
            height: img.height,
        });
    }
    if dst_w == 0 || dst_h == 0 {
        return Err(ImagingError::InvalidDimensions {
            width: dst_w,
            height: dst_h,
        });
    }

    let h = compute_dst_to_src_homography(src_quad, dst_w, dst_h)?;
    let out_len = (dst_w as usize)
        .checked_mul(dst_h as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or(ImagingError::InvalidDimensions {
            width: dst_w,
            height: dst_h,
        })?;
    let mut out = vec![0_u8; out_len];

    for dy in 0..dst_h {
        let y = f64::from(dy);
        for dx in 0..dst_w {
            let x = f64::from(dx);
            let denom = h[6] * x + h[7] * y + 1.0;
            let rgb = if denom.abs() < 1e-12 {
                [0, 0, 0]
            } else {
                let sx = (h[0] * x + h[1] * y + h[2]) / denom;
                let sy = (h[3] * x + h[4] * y + h[5]) / denom;
                sample_bilinear_rgb(img, sx, sy)
            };
            let idx = (dy as usize * dst_w as usize + dx as usize) * 3;
            out[idx..idx + 3].copy_from_slice(&rgb);
        }
    }

    Ok(RgbImage::new(dst_w, dst_h, out)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_warp_preserves_image() {
        let w = 20_u32;
        let h = 12_u32;
        let mut data = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                data.extend_from_slice(&[(x * 10) as u8, (y * 15) as u8, ((x + y) * 5) as u8]);
            }
        }
        let img = RgbImage::new(w, h, data).unwrap();
        let quad = [
            (0.0, 0.0),
            ((w - 1) as f32, 0.0),
            ((w - 1) as f32, (h - 1) as f32),
            (0.0, (h - 1) as f32),
        ];
        let warped = perspective_warp(&img, quad, w, h).unwrap();
        assert_eq!(warped, img);
    }

    #[test]
    fn warped_rect_extracts_subregion_color() {
        let w = 100_u32;
        let h = 100_u32;
        let mut data = vec![20_u8; (w * h * 3) as usize];
        // Paint a bright red rectangle at [20..80, 30..70]
        for y in 30..70 {
            for x in 20..80 {
                let idx = (y as usize * w as usize + x as usize) * 3;
                data[idx] = 220;
                data[idx + 1] = 30;
                data[idx + 2] = 40;
            }
        }
        let img = RgbImage::new(w, h, data).unwrap();
        let quad = [(22.0, 32.0), (77.0, 32.0), (77.0, 67.0), (22.0, 67.0)];
        let warped = perspective_warp(&img, quad, 60, 40).unwrap();
        for &px in warped.data.as_chunks::<3>().0 {
            assert_eq!(px, [220, 30, 40]);
        }
    }

    #[test]
    fn degenerate_quad_returns_error() {
        let img = RgbImage::new(10, 10, vec![0; 300]).unwrap();
        let quad = [(1.0, 1.0), (2.0, 2.0), (3.0, 3.0), (4.0, 4.0)];
        assert!(matches!(
            perspective_warp(&img, quad, 10, 10),
            Err(ImagingError::Transform(_))
        ));
    }
}
