//! Safe image decoding with decompression-bomb protection, magic-byte validation, and EXIF handling.

use crate::error::ImagingError;
use crate::hash::sha256_bytes;
use ekyc_core::RgbImage;
use exif::{In, Reader as ExifReader, Tag, Value};
use image::imageops::{flip_horizontal, flip_vertical, rotate90, rotate180, rotate270};
use image::{ImageReader, Limits};
use std::io::Cursor;

/// Resource limits enforced before and during image decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Maximum compressed input payload size in bytes (default: 10 MiB).
    pub max_bytes: usize,
    /// Maximum allowed image width in pixels (default: 4096).
    pub max_width: u32,
    /// Maximum allowed image height in pixels (default: 4096).
    pub max_height: u32,
    /// Maximum total pixel count `width * height` (default: `16_777_216`).
    pub max_pixels: u64,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_bytes: 10 * 1024 * 1024,
            max_width: 4096,
            max_height: 4096,
            max_pixels: 16_777_216,
        }
    }
}

/// Supported image container formats verified via magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageFormat {
    /// JPEG (`FF D8 FF`).
    Jpeg,
    /// PNG (`89 50 4E 47 0D 0A 1A 0A`).
    Png,
    /// WebP (`RIFF .... WEBP`).
    Webp,
}

impl ImageFormat {
    /// Convert to `image::ImageFormat`.
    const fn to_image_crate(self) -> image::ImageFormat {
        match self {
            Self::Jpeg => image::ImageFormat::Jpeg,
            Self::Png => image::ImageFormat::Png,
            Self::Webp => image::ImageFormat::WebP,
        }
    }
}

/// Extracted EXIF metadata stored separately for integrity/forensic inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExifMetadata {
    /// EXIF Orientation tag (`1..=8`) if present.
    pub orientation: Option<u16>,
    /// EXIF Software tag if present.
    pub software: Option<String>,
    /// EXIF Camera Make tag if present.
    pub camera_make: Option<String>,
    /// EXIF Camera Model tag if present.
    pub camera_model: Option<String>,
    /// EXIF DateTimeOriginal (or DateTime fallback) if present.
    pub datetime: Option<String>,
}

/// Result of safely decoding an untrusted image payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    /// Orientation-corrected RGB8 image buffer.
    pub image: RgbImage,
    /// Detected image container format.
    pub format: ImageFormat,
    /// Extracted EXIF metadata (empty defaults if absent).
    pub exif: ExifMetadata,
    /// Lowercase hex SHA-256 digest of the original compressed input bytes.
    pub sha256: String,
}

/// Sniff container format strictly from magic bytes.
pub fn sniff_magic(bytes: &[u8]) -> Result<ImageFormat, ImagingError> {
    if bytes.is_empty() {
        return Err(ImagingError::EmptyInput);
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Ok(ImageFormat::Jpeg);
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Ok(ImageFormat::Png);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Ok(ImageFormat::Webp);
    }
    Err(ImagingError::UnsupportedFormat)
}

/// Parse EXIF metadata without failing decode if EXIF is absent or malformed.
fn extract_exif(bytes: &[u8]) -> ExifMetadata {
    let Ok(exif) = ExifReader::new().read_from_container(&mut Cursor::new(bytes)) else {
        return ExifMetadata::default();
    };

    let orientation = exif
        .get_field(Tag::Orientation, In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .and_then(|v| u16::try_from(v).ok());

    let software = read_ascii_tag(&exif, Tag::Software);
    let camera_make = read_ascii_tag(&exif, Tag::Make);
    let camera_model = read_ascii_tag(&exif, Tag::Model);
    let datetime = read_ascii_tag(&exif, Tag::DateTimeOriginal)
        .or_else(|| read_ascii_tag(&exif, Tag::DateTime));

    ExifMetadata {
        orientation,
        software,
        camera_make,
        camera_model,
        datetime,
    }
}

fn read_ascii_tag(exif: &exif::Exif, tag: Tag) -> Option<String> {
    let field = exif.get_field(tag, In::PRIMARY)?;
    match &field.value {
        Value::Ascii(vecs) => {
            let joined = vecs
                .iter()
                .filter_map(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim_matches('\0').trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        _ => {
            let rendered = field
                .display_value()
                .with_unit(exif)
                .to_string()
                .trim()
                .to_owned();
            if rendered.is_empty() {
                None
            } else {
                Some(rendered)
            }
        }
    }
}

/// Apply EXIF orientation `1..=8` to an `image::RgbImage`.
fn apply_orientation(img: image::RgbImage, orientation: Option<u16>) -> image::RgbImage {
    match orientation {
        Some(2) => flip_horizontal(&img),
        Some(3) => rotate180(&img),
        Some(4) => flip_vertical(&img),
        Some(5) => flip_horizontal(&rotate90(&img)),
        Some(6) => rotate90(&img),
        Some(7) => flip_horizontal(&rotate270(&img)),
        Some(8) => rotate270(&img),
        _ => img,
    }
}

/// Safely decode untrusted image bytes, enforcing payload size, magic-byte validation,
/// header dimension limits (before full allocation), and EXIF orientation normalization.
pub fn decode_safe(bytes: &[u8], limits: &DecodeLimits) -> Result<DecodedImage, ImagingError> {
    if bytes.is_empty() {
        return Err(ImagingError::EmptyInput);
    }
    if bytes.len() > limits.max_bytes {
        return Err(ImagingError::PayloadTooLarge {
            size: bytes.len(),
            max: limits.max_bytes,
        });
    }

    let format = sniff_magic(bytes)?;
    let crate_fmt = format.to_image_crate();
    let sha256 = sha256_bytes(bytes);

    // Read header dimensions BEFORE full pixel buffer allocation.
    let dim_reader = ImageReader::with_format(Cursor::new(bytes), crate_fmt);
    let (width, height) = dim_reader
        .into_dimensions()
        .map_err(|e| ImagingError::Decode(e.to_string()))?;

    if width == 0 || height == 0 {
        return Err(ImagingError::InvalidDimensions { width, height });
    }

    let total_pixels = u64::from(width) * u64::from(height);
    if width > limits.max_width || height > limits.max_height || total_pixels > limits.max_pixels {
        return Err(ImagingError::DimensionsExceeded {
            width,
            height,
            max_width: limits.max_width,
            max_height: limits.max_height,
            max_pixels: limits.max_pixels,
        });
    }

    let mut decoder_limits = Limits::default();
    decoder_limits.max_image_width = Some(limits.max_width);
    decoder_limits.max_image_height = Some(limits.max_height);
    decoder_limits.max_alloc = Some(limits.max_pixels.saturating_mul(16).max(64 * 1024 * 1024));

    let mut reader = ImageReader::with_format(Cursor::new(bytes), crate_fmt);
    reader.limits(decoder_limits);

    let dyn_img = reader
        .decode()
        .map_err(|e| ImagingError::Decode(e.to_string()))?;
    let rgb = dyn_img.to_rgb8();

    let exif = extract_exif(bytes);
    let oriented = apply_orientation(rgb, exif.orientation);
    let (out_w, out_h) = oriented.dimensions();
    let image = RgbImage::new(out_w, out_h, oriented.into_raw())?;

    Ok(DecodedImage {
        image,
        format,
        exif,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::codecs::png::PngEncoder;
    use image::{ColorType, ImageEncoder};

    fn make_valid_png(w: u32, h: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        let data = vec![120_u8; (w * h * 3) as usize];
        PngEncoder::new(&mut buf)
            .write_image(&data, w, h, ColorType::Rgb8.into())
            .unwrap();
        buf
    }

    fn make_valid_jpeg(w: u32, h: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        let data = vec![120_u8; (w * h * 3) as usize];
        let mut enc = image::codecs::jpeg::JpegEncoder::new(&mut buf);
        enc.encode(&data, w, h, ColorType::Rgb8.into()).unwrap();
        buf
    }

    #[test]
    fn decode_valid_png_and_jpeg() {
        let limits = DecodeLimits::default();
        let png = make_valid_png(16, 12);
        let decoded_png = decode_safe(&png, &limits).unwrap();
        assert_eq!(decoded_png.format, ImageFormat::Png);
        assert_eq!(decoded_png.image.width, 16);
        assert_eq!(decoded_png.image.height, 12);
        assert_eq!(decoded_png.sha256, sha256_bytes(&png));

        let jpg = make_valid_jpeg(16, 12);
        let decoded_jpg = decode_safe(&jpg, &limits).unwrap();
        assert_eq!(decoded_jpg.format, ImageFormat::Jpeg);
        assert_eq!(decoded_jpg.image.width, 16);
        assert_eq!(decoded_jpg.image.height, 12);
    }

    #[test]
    fn adversarial_empty_truncated_polyglot_never_panic() {
        let limits = DecodeLimits::default();

        // 1. Empty bytes
        assert!(matches!(
            decode_safe(&[], &limits),
            Err(ImagingError::EmptyInput)
        ));

        // 2. Truncated PNG
        let png = make_valid_png(32, 32);
        assert!(decode_safe(&png[..12], &limits).is_err());
        assert!(decode_safe(&png[..png.len() / 2], &limits).is_err());

        // 3. Truncated JPEG
        let jpg = make_valid_jpeg(32, 32);
        assert!(decode_safe(&jpg[..4], &limits).is_err());
        assert!(decode_safe(&jpg[..jpg.len() / 2], &limits).is_err());

        // 4. Polyglot / non-image bytes
        assert!(matches!(
            decode_safe(b"<html><script>alert(1)</script></html>", &limits),
            Err(ImagingError::UnsupportedFormat)
        ));
        // Fake JPEG magic followed by garbage
        let mut fake_jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        fake_jpg.extend_from_slice(b"not a real jpeg payload");
        assert!(decode_safe(&fake_jpg, &limits).is_err());
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFF_u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    #[test]
    fn adversarial_fake_huge_png_ihdr_rejected_before_allocation() {
        // Construct a minimal PNG header + IHDR with valid CRC claiming 1_000_000 x 1_000_000 pixels.
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&1_000_000_u32.to_be_bytes()); // width
        ihdr.extend_from_slice(&1_000_000_u32.to_be_bytes()); // height
        ihdr.push(8); // bit depth
        ihdr.push(2); // color type RGB
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace

        let mut evil_png = Vec::new();
        evil_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        evil_png.extend_from_slice(&13_u32.to_be_bytes());
        evil_png.extend_from_slice(&ihdr);
        evil_png.extend_from_slice(&crc32(&ihdr).to_be_bytes());
        // Minimal IDAT + IEND chunks so the PNG header reader sees a complete stream structure.
        let idat = b"IDAT\x78\x9c\x03\x00\x00\x00\x00\x01";
        evil_png.extend_from_slice(&8_u32.to_be_bytes());
        evil_png.extend_from_slice(idat);
        evil_png.extend_from_slice(&crc32(idat).to_be_bytes());
        evil_png.extend_from_slice(&0_u32.to_be_bytes());
        evil_png.extend_from_slice(b"IEND");
        evil_png.extend_from_slice(&crc32(b"IEND").to_be_bytes());

        let err = decode_safe(&evil_png, &DecodeLimits::default()).unwrap_err();
        assert!(
            matches!(
                err,
                ImagingError::DimensionsExceeded {
                    width: 1_000_000,
                    height: 1_000_000,
                    ..
                }
            ),
            "expected DimensionsExceeded, got: {err:?}"
        );
    }

    #[test]
    fn payload_exceeding_max_bytes_rejected() {
        let limits = DecodeLimits {
            max_bytes: 100,
            ..DecodeLimits::default()
        };
        let png = make_valid_png(64, 64);
        assert!(png.len() > 100);
        assert!(matches!(
            decode_safe(&png, &limits),
            Err(ImagingError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn orientation_transforms_map_top_left_marker_correctly() {
        // 3x2 image with a distinct red pixel at (0, 0) and green at (2, 0).
        let mut img = image::RgbImage::new(3, 2);
        img.put_pixel(0, 0, image::Rgb([255, 0, 0]));
        img.put_pixel(2, 0, image::Rgb([0, 255, 0]));

        // Orientation 6 = 90 deg CW -> (3x2) becomes (2x3); (0,0) -> (1,0), (2,0) -> (1,2)
        let o6 = apply_orientation(img.clone(), Some(6));
        assert_eq!(o6.dimensions(), (2, 3));
        assert_eq!(o6.get_pixel(1, 0).0, [255, 0, 0]);
        assert_eq!(o6.get_pixel(1, 2).0, [0, 255, 0]);

        // Orientation 3 = 180 deg -> (0,0) -> (2,1)
        let o3 = apply_orientation(img.clone(), Some(3));
        assert_eq!(o3.dimensions(), (3, 2));
        assert_eq!(o3.get_pixel(2, 1).0, [255, 0, 0]);

        // Orientation 8 = 270 deg CW -> (0,0) -> (0,2)
        let o8 = apply_orientation(img, Some(8));
        assert_eq!(o8.dimensions(), (2, 3));
        assert_eq!(o8.get_pixel(0, 2).0, [255, 0, 0]);
    }
}
