//! Cryptographic (SHA-256) and perceptual (64-bit DCT pHash) image hashing.

use crate::error::ImagingError;
use crate::resize::resize_rgb;
use ekyc_core::RgbImage;
use rustfft::{FftPlanner, num_complex::Complex};
use sha2::{Digest, Sha256};
use std::f64::consts::PI;

const PHASH_SIZE: usize = 32;
const PHASH_LOW_FREQ: usize = 8;

/// Compute lowercase hex SHA-256 digest of raw bytes.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute Hamming distance (number of differing bits) between two 64-bit hashes.
#[must_use]
pub const fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Compute a 64-bit DCT perceptual hash (pHash) of an RGB8 image.
///
/// Steps:
/// 1. Resize image to 32x32 RGB8.
/// 2. Convert to Rec. 601 grayscale luminance.
/// 3. Compute 2D Type-II DCT via FFT (Makhoul's N-point algorithm).
/// 4. Extract top-left 8x8 coefficients and threshold each against the 64-element median.
pub fn phash_64(img: &RgbImage) -> Result<u64, ImagingError> {
    let small = resize_rgb(img, PHASH_SIZE as u32, PHASH_SIZE as u32)?;

    let mut grid = [0.0_f64; PHASH_SIZE * PHASH_SIZE];
    for (idx, chunk) in small.data.as_chunks::<3>().0.iter().enumerate() {
        let r = f64::from(chunk[0]);
        let g = f64::from(chunk[1]);
        let b = f64::from(chunk[2]);
        grid[idx] = 0.299 * r + 0.587 * g + 0.114 * b;
    }

    let mut planner = FftPlanner::<f64>::new();
    let fft = planner.plan_fft_forward(PHASH_SIZE);

    // Precompute phase factors exp(-i * pi * k / (2 * N)) for Makhoul's DCT-II.
    let mut twiddles = [Complex::new(0.0, 0.0); PHASH_SIZE];
    for (k, tw) in twiddles.iter_mut().enumerate() {
        let angle = -PI * (k as f64) / (2.0 * PHASH_SIZE as f64);
        *tw = Complex::new(angle.cos(), angle.sin());
    }

    // 1D DCT-II across all rows.
    for row in 0..PHASH_SIZE {
        let offset = row * PHASH_SIZE;
        dct_ii_32(&mut grid[offset..offset + PHASH_SIZE], &*fft, &twiddles);
    }

    // 1D DCT-II across all columns.
    let mut col_buf = [0.0_f64; PHASH_SIZE];
    for col in 0..PHASH_SIZE {
        for row in 0..PHASH_SIZE {
            col_buf[row] = grid[row * PHASH_SIZE + col];
        }
        dct_ii_32(&mut col_buf, &*fft, &twiddles);
        for row in 0..PHASH_SIZE {
            grid[row * PHASH_SIZE + col] = col_buf[row];
        }
    }

    // Extract top-left 8x8 block.
    let mut low_freq = [0.0_f64; PHASH_LOW_FREQ * PHASH_LOW_FREQ];
    for r in 0..PHASH_LOW_FREQ {
        for c in 0..PHASH_LOW_FREQ {
            low_freq[r * PHASH_LOW_FREQ + c] = grid[r * PHASH_SIZE + c];
        }
    }

    let median = median_64(&low_freq);
    let mut hash = 0_u64;
    for (i, &val) in low_freq.iter().enumerate() {
        if val > median {
            hash |= 1_u64 << i;
        }
    }

    Ok(hash)
}

/// In-place 32-point unnormalized Type-II DCT using Makhoul's N-point FFT reordering.
fn dct_ii_32(data: &mut [f64], fft: &dyn rustfft::Fft<f64>, twiddles: &[Complex<f64>; PHASH_SIZE]) {
    let mut buf = [Complex::new(0.0, 0.0); PHASH_SIZE];
    let half = PHASH_SIZE / 2;
    for i in 0..half {
        buf[i] = Complex::new(data[2 * i], 0.0);
        buf[PHASH_SIZE - 1 - i] = Complex::new(data[2 * i + 1], 0.0);
    }
    fft.process(&mut buf);
    for (k, (out, (&val, &tw))) in data
        .iter_mut()
        .zip(buf.iter().zip(twiddles.iter()))
        .enumerate()
    {
        let prod = val * tw;
        // Scale factor 2 * Re(...) matches sum_{n=0}^{N-1} 2 * x[n] * cos(pi*(n+0.5)*k/N)
        // Wait: for standard sum x[n] cos(...), real part of val * tw is exact!
        let _ = k;
        *out = prod.re;
    }
}

fn median_64(vals: &[f64; 64]) -> f64 {
    let mut sorted = *vals;
    sorted.sort_by(f64::total_cmp);
    0.5 * (sorted[31] + sorted[32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn dct_matches_naive_formula() {
        let input: [f64; 32] = std::array::from_fn(|i| ((i * 17 + 5) % 256) as f64);
        let mut naive = [0.0_f64; 32];
        for (k, out) in naive.iter_mut().enumerate() {
            let mut sum = 0.0;
            for (n, &x) in input.iter().enumerate() {
                sum += x * (PI * (n as f64 + 0.5) * (k as f64) / 32.0).cos();
            }
            *out = sum;
        }

        let mut fast = input;
        let mut planner = FftPlanner::<f64>::new();
        let fft = planner.plan_fft_forward(32);
        let mut twiddles = [Complex::new(0.0, 0.0); 32];
        for (k, tw) in twiddles.iter_mut().enumerate() {
            let angle = -PI * (k as f64) / 64.0;
            *tw = Complex::new(angle.cos(), angle.sin());
        }
        dct_ii_32(&mut fast, &*fft, &twiddles);

        for (a, b) in naive.iter().zip(fast.iter()) {
            assert!((a - b).abs() < 1e-9, "mismatch: naive={a}, fast={b}");
        }
    }

    #[test]
    fn phash_identical_and_slightly_brightened_images_are_close() {
        let w = 128_u32;
        let h = 128_u32;
        let mut data1 = Vec::with_capacity((w * h * 3) as usize);
        let mut data2 = Vec::with_capacity((w * h * 3) as usize);
        let mut data3 = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                let r = (((x * 3 + y * 5) % 200) + 20) as u8;
                let g = (((x * 7 + y * 2) % 200) + 20) as u8;
                let b = (((x + y * 11) % 200) + 20) as u8;
                data1.extend_from_slice(&[r, g, b]);
                // Slightly brightened version of same image
                data2.extend_from_slice(&[
                    r.saturating_add(15),
                    g.saturating_add(15),
                    b.saturating_add(15),
                ]);
                // Completely different gradient pattern
                data3.extend_from_slice(&[
                    ((255 - x * 2) & 0xFF) as u8,
                    ((y * 2) & 0xFF) as u8,
                    (((x ^ y) * 4) & 0xFF) as u8,
                ]);
            }
        }

        let img1 = RgbImage::new(w, h, data1).unwrap();
        let img2 = RgbImage::new(w, h, data2).unwrap();
        let img3 = RgbImage::new(w, h, data3).unwrap();

        let h1 = phash_64(&img1).unwrap();
        let h1_dup = phash_64(&img1).unwrap();
        let h2 = phash_64(&img2).unwrap();
        let h3 = phash_64(&img3).unwrap();

        assert_eq!(hamming_distance(h1, h1_dup), 0);
        assert!(
            hamming_distance(h1, h2) <= 8,
            "brightened distance too high: {}",
            hamming_distance(h1, h2)
        );
        assert!(
            hamming_distance(h1, h3) > 12,
            "different image distance too low: {}",
            hamming_distance(h1, h3)
        );
    }
}
