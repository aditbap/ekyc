//! Fast RGB8 image resizing backed by `fast_image_resize`.

use crate::error::ImagingError;
use ekyc_core::RgbImage;
use fast_image_resize::images::{Image, ImageRef};
use fast_image_resize::{PixelType, ResizeOptions, Resizer};

/// Resize an RGB8 image to `(dst_w, dst_h)` using `fast_image_resize` (Lanczos3 convolution).
pub fn resize_rgb(img: &RgbImage, dst_w: u32, dst_h: u32) -> Result<RgbImage, ImagingError> {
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
    if img.width == dst_w && img.height == dst_h {
        return Ok(img.clone());
    }

    let src = ImageRef::new(img.width, img.height, &img.data, PixelType::U8x3)
        .map_err(|e| ImagingError::Resize(e.to_string()))?;
    let mut dst = Image::new(dst_w, dst_h, PixelType::U8x3);
    let mut resizer = Resizer::new();
    resizer
        .resize(&src, &mut dst, &ResizeOptions::new())
        .map_err(|e| ImagingError::Resize(e.to_string()))?;

    Ok(RgbImage::new(dst_w, dst_h, dst.into_vec())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_valid_and_rejects_zero() {
        let img = RgbImage::new(16, 8, vec![120; 16 * 8 * 3]).unwrap();
        let resized = resize_rgb(&img, 32, 16).unwrap();
        assert_eq!(resized.width, 32);
        assert_eq!(resized.height, 16);
        assert_eq!(resized.data.len(), 32 * 16 * 3);
        assert!(resized.data.iter().all(|&p| p == 120));

        assert!(matches!(
            resize_rgb(&img, 0, 16),
            Err(ImagingError::InvalidDimensions { .. })
        ));
    }
}
