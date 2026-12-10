//! Helpers for converting [`ekyc_core::RgbImage`] buffers into `ndarray` tensors.

use ekyc_core::RgbImage;
use ndarray::Array4;

use crate::error::InferenceError;

/// Channel ordering expected by an ONNX vision model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelOrder {
    /// Red, Green, Blue.
    #[default]
    Rgb,
    /// Blue, Green, Red (e.g. OpenCV Zoo models such as YuNet).
    Bgr,
}

/// Convert an [`RgbImage`] into a contiguous `[1, 3, H, W]` `f32` tensor.
///
/// Each pixel value `x` (`0..=255` as `f32`) in output channel `c` is transformed as:
/// `(x * scale - mean[c]) / std[c]`, after reordering channels according to `order`.
pub fn image_to_nchw_f32(
    image: &RgbImage,
    order: ChannelOrder,
    scale: f32,
    mean: [f32; 3],
    std: [f32; 3],
) -> Result<Array4<f32>, InferenceError> {
    if image.width == 0 || image.height == 0 {
        return Err(InferenceError::InvalidTensor(
            "image dimensions must be non-zero".to_owned(),
        ));
    }

    let width = image.width as usize;
    let height = image.height as usize;
    let pixel_count = width
        .checked_mul(height)
        .ok_or_else(|| InferenceError::InvalidTensor("image dimensions overflow".to_owned()))?;
    let expected_len = pixel_count
        .checked_mul(3)
        .ok_or_else(|| InferenceError::InvalidTensor("image buffer length overflow".to_owned()))?;

    if image.data.len() != expected_len {
        return Err(InferenceError::InvalidTensor(format!(
            "rgb buffer length {} does not match {}x{}x3 ({})",
            image.data.len(),
            image.width,
            image.height,
            expected_len
        )));
    }

    if !scale.is_finite()
        || mean.iter().any(|v| !v.is_finite())
        || std.iter().any(|v| !v.is_finite() || *v == 0.0)
    {
        return Err(InferenceError::InvalidTensor(
            "normalization parameters must be finite with non-zero std".to_owned(),
        ));
    }

    let inv_std = [1.0 / std[0], 1.0 / std[1], 1.0 / std[2]];
    let mut buffer = vec![0.0_f32; expected_len];

    let (c0_slice, rest) = buffer.split_at_mut(pixel_count);
    let (c1_slice, c2_slice) = rest.split_at_mut(pixel_count);

    let (src_idx0, src_idx1, src_idx2) = match order {
        ChannelOrder::Rgb => (0_usize, 1_usize, 2_usize),
        ChannelOrder::Bgr => (2_usize, 1_usize, 0_usize),
    };

    let (pixels, _) = image.data.as_chunks::<3>();
    for (idx, px) in pixels.iter().enumerate() {
        c0_slice[idx] = (f32::from(px[src_idx0]) * scale - mean[0]) * inv_std[0];
        c1_slice[idx] = (f32::from(px[src_idx1]) * scale - mean[1]) * inv_std[1];
        c2_slice[idx] = (f32::from(px[src_idx2]) * scale - mean[2]) * inv_std[2];
    }

    Array4::from_shape_vec((1, 3, height, width), buffer)
        .map_err(|e| InferenceError::InvalidTensor(format!("failed to build NCHW tensor: {e}")))
}

/// Convert an [`RgbImage`] into an unnormalized `[1, 3, H, W]` `f32` tensor in `[0.0, 255.0]`.
pub fn rgb_to_nchw_raw(
    image: &RgbImage,
    order: ChannelOrder,
) -> Result<Array4<f32>, InferenceError> {
    image_to_nchw_f32(image, order, 1.0, [0.0; 3], [1.0; 3])
}

/// Convert an [`RgbImage`] into a `[1, 3, H, W]` `f32` tensor scaled to `[0.0, 1.0]`.
pub fn rgb_to_nchw_unit(
    image: &RgbImage,
    order: ChannelOrder,
) -> Result<Array4<f32>, InferenceError> {
    image_to_nchw_f32(image, order, 1.0 / 255.0, [0.0; 3], [1.0; 3])
}

/// Convert an [`RgbImage`] into a `[1, 3, H, W]` `f32` tensor normalized as `(x / 255.0 - mean) / std`.
pub fn rgb_to_nchw_normalized(
    image: &RgbImage,
    order: ChannelOrder,
    mean: [f32; 3],
    std: [f32; 3],
) -> Result<Array4<f32>, InferenceError> {
    image_to_nchw_f32(image, order, 1.0 / 255.0, mean, std)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn converts_rgb_and_bgr_layouts() {
        // 2x1 image: pixel0=(10, 20, 30), pixel1=(40, 50, 60)
        let img = RgbImage::new(2, 1, vec![10, 20, 30, 40, 50, 60]).unwrap();

        let rgb = rgb_to_nchw_raw(&img, ChannelOrder::Rgb).unwrap();
        assert_eq!(rgb.shape(), &[1, 3, 1, 2]);
        assert_eq!(rgb[[0, 0, 0, 0]], 10.0);
        assert_eq!(rgb[[0, 1, 0, 0]], 20.0);
        assert_eq!(rgb[[0, 2, 0, 0]], 30.0);
        assert_eq!(rgb[[0, 0, 0, 1]], 40.0);

        let bgr = rgb_to_nchw_raw(&img, ChannelOrder::Bgr).unwrap();
        assert_eq!(bgr[[0, 0, 0, 0]], 30.0);
        assert_eq!(bgr[[0, 1, 0, 0]], 20.0);
        assert_eq!(bgr[[0, 2, 0, 0]], 10.0);
        assert_eq!(bgr[[0, 0, 0, 1]], 60.0);
    }

    #[test]
    fn normalizes_values_and_rejects_invalid_params() {
        let img = RgbImage::new(1, 1, vec![255, 0, 128]).unwrap();
        let unit = rgb_to_nchw_unit(&img, ChannelOrder::Rgb).unwrap();
        assert!((unit[[0, 0, 0, 0]] - 1.0).abs() < 1e-6);
        assert!((unit[[0, 1, 0, 0]] - 0.0).abs() < 1e-6);

        let norm = rgb_to_nchw_normalized(&img, ChannelOrder::Rgb, [0.5; 3], [0.5; 3]).unwrap();
        assert!((norm[[0, 0, 0, 0]] - 1.0).abs() < 1e-6);
        assert!((norm[[0, 1, 0, 0]] + 1.0).abs() < 1e-6);

        let bad_std = rgb_to_nchw_normalized(&img, ChannelOrder::Rgb, [0.0; 3], [1.0, 0.0, 1.0]);
        assert!(matches!(bad_std, Err(InferenceError::InvalidTensor(_))));
    }
}
