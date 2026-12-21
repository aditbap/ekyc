//! Synthetic fixture builders for end-to-end eKYC MVP tests.

use ekyc_core::RgbImage;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder};
use std::f32::consts::PI;
use std::path::Path;

/// Input values rendered onto a synthetic Indonesian KTP-el card for E2E testing.
#[derive(Debug, Clone, Copy)]
pub struct SyntheticKtpInput<'a> {
    /// 16-digit NIK string.
    pub nik: &'a str,
    /// Full name (`Nama`).
    pub nama: &'a str,
    /// Place and birth date (`Tempat/Tgl Lahir`, e.g. `"JAKARTA, 01-01-1990"`).
    pub ttl: &'a str,
    /// Gender string (`"LAKI-LAKI"` or `"PEREMPUAN"`).
    pub gender: &'a str,
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '0' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x04],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06],
        _ => [0x00; 7],
    }
}

struct RgbCanvas<'a> {
    buf: &'a mut [u8],
    width: u32,
    height: u32,
}

fn draw_text(canvas: &mut RgbCanvas<'_>, x0: u32, y0: u32, scale: u32, text: &str, color: [u8; 3]) {
    let pitch = 6 * scale;
    for (ci, ch) in text.chars().enumerate() {
        let g = glyph_5x7(ch.to_ascii_uppercase());
        let cx = x0 + ci as u32 * pitch;
        for (row, &bits) in g.iter().enumerate() {
            for col in 0..5_u32 {
                if (bits >> (4 - col)) & 1 == 1 {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = cx + col * scale + dx;
                            let py = y0 + row as u32 * scale + dy;
                            if px < canvas.width && py < canvas.height {
                                let idx = (py as usize * canvas.width as usize + px as usize) * 3;
                                canvas.buf[idx..idx + 3].copy_from_slice(&color);
                            }
                        }
                    }
                }
            }
        }
    }
}

const KTP_CARD_W: u32 = 856;
const KTP_CARD_H: u32 = 540;

fn render_ktp_card_buf(
    spec: &SyntheticKtpInput<'_>,
    portrait_path: &Path,
) -> Result<Vec<u8>, String> {
    let card_w = KTP_CARD_W;
    let card_h = KTP_CARD_H;
    let mut card = vec![0_u8; (card_w * card_h * 3) as usize];

    for y in 0..card_h {
        let r = (198 + (y * 18) / card_h) as u8;
        let g = (228 + (y * 14) / card_h) as u8;
        let b = (242 + (y * 8) / card_h) as u8;
        for x in 0..card_w {
            let idx = (y as usize * card_w as usize + x as usize) * 3;
            card[idx] = r;
            card[idx + 1] = g;
            card[idx + 2] = b;
        }
    }

    // Composite a 180x220 aspect-preserved center crop from `portrait_path` into (640..820, 110..330).
    let portrait = image::open(portrait_path)
        .map_err(|e| format!("open portrait fixture: {e}"))?
        .to_rgb8();
    let (pw, ph) = portrait.dimensions();
    let box_w = 180_u32;
    let box_h = 220_u32;
    let crop_w = box_w.min(pw);
    let crop_h = box_h.min(ph);
    let src_x0 = (pw - crop_w) / 2;
    let src_y0 = (ph - crop_h) / 2;
    let dst_x0 = 640_u32 + (box_w - crop_w) / 2;
    let dst_y0 = 110_u32 + (box_h - crop_h) / 2;
    let portrait_raw = portrait.into_raw();

    for py in 0..crop_h {
        for px in 0..crop_w {
            let s_idx = ((src_y0 + py) as usize * pw as usize + (src_x0 + px) as usize) * 3;
            let d_idx = ((dst_y0 + py) as usize * card_w as usize + (dst_x0 + px) as usize) * 3;
            card[d_idx..d_idx + 3].copy_from_slice(&portrait_raw[s_idx..s_idx + 3]);
        }
    }

    let ink = [15_u8, 18, 22];
    let mut canvas = RgbCanvas {
        buf: &mut card,
        width: card_w,
        height: card_h,
    };
    draw_text(&mut canvas, 210, 20, 3, "PROVINSI DKI JAKARTA", ink);
    draw_text(&mut canvas, 235, 50, 3, "KOTA JAKARTA PUSAT", ink);
    draw_text(&mut canvas, 36, 98, 3, "NIK", ink);
    draw_text(&mut canvas, 205, 98, 3, &format!(": {}", spec.nik), ink);

    let rows: [(&str, &str); 11] = [
        ("NAMA", spec.nama),
        ("TEMPAT/TGL LAHIR", spec.ttl),
        ("JENIS KELAMIN", spec.gender),
        ("ALAMAT", "JL MERDEKA NO 10"),
        ("RT/RW", "001/002"),
        ("KEL/DESA", "GAMBIR"),
        ("KECAMATAN", "GAMBIR"),
        ("AGAMA", "ISLAM"),
        ("STATUS PERKAWINAN", "BELUM KAWIN"),
        ("PEKERJAAN", "KARYAWAN SWASTA"),
        ("KEWARGANEGARAAN", "WNI"),
    ];
    for (i, (label, val)) in rows.iter().enumerate() {
        let y = 142 + i as u32 * 30;
        draw_text(&mut canvas, 36, y, 2, label, ink);
        draw_text(&mut canvas, 255, y, 2, &format!(": {val}"), ink);
    }
    draw_text(&mut canvas, 36, 472, 2, "BERLAKU HINGGA", ink);
    draw_text(&mut canvas, 255, 472, 2, ": SEUMUR HIDUP", ink);

    Ok(card)
}

fn frame_ktp_card_png(card: &[u8]) -> Result<Vec<u8>, String> {
    let card_w = KTP_CARD_W;
    let card_h = KTP_CARD_H;
    let frame_w = 1020_u32;
    let frame_h = 680_u32;
    let off_x = (frame_w - card_w) / 2;
    let off_y = (frame_h - card_h) / 2;
    let mut frame = vec![0_u8; (frame_w * frame_h * 3) as usize];
    for px in frame.as_chunks_mut::<3>().0 {
        *px = [28, 32, 38];
    }
    for y in 0..card_h {
        let src_row = (y as usize * card_w as usize) * 3;
        let dst_row = ((off_y + y) as usize * frame_w as usize + off_x as usize) * 3;
        let row_bytes = card_w as usize * 3;
        frame[dst_row..dst_row + row_bytes].copy_from_slice(&card[src_row..src_row + row_bytes]);
    }

    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(&frame, frame_w, frame_h, ColorType::Rgb8.into())
        .map_err(|e| format!("encode synthetic KTP PNG: {e}"))?;
    Ok(out)
}

/// Render a synthetic `856x540` Indonesian KTP card containing crisp bitmap text and an embedded
/// `180x220` center-cropped portrait from `portrait_path`, framed on a `1020x680` dark background
/// so card edge localization and perspective normalization succeed reliably.
pub fn render_e2e_ktp_card_png(
    spec: &SyntheticKtpInput<'_>,
    portrait_path: &Path,
) -> Result<Vec<u8>, String> {
    let card = render_ktp_card_buf(spec, portrait_path)?;
    frame_ktp_card_png(&card)
}

/// Render a synthetic KTP card with a periodic 2D sinusoidal moiré overlay inside the `856x540`
/// card area while keeping the `1020x680` dark matte border intact, simulating screen recapture.
pub fn render_e2e_screen_recaptured_ktp_png(
    spec: &SyntheticKtpInput<'_>,
    portrait_path: &Path,
) -> Result<Vec<u8>, String> {
    let mut card = render_ktp_card_buf(spec, portrait_path)?;
    let w = KTP_CARD_W as usize;
    let h = KTP_CARD_H as usize;
    let fx = 42.0 / 256.0;
    let fy = 54.0 / 256.0;
    for y in 0..h {
        for x in 0..w {
            let wave = 42.0 * (2.0 * PI * (fx * x as f32 + fy * y as f32)).sin();
            let idx = (y * w + x) * 3;
            for c in 0..3 {
                card[idx + c] = (f32::from(card[idx + c]) + wave).clamp(0.0, 255.0) as u8;
            }
        }
    }
    frame_ktp_card_png(&card)
}

/// Load an image from `path` and encode `count` identical JPEG frames (`quality = 92`) for selfie upload.
pub fn load_image_as_jpeg_frames(path: &Path, count: usize) -> Result<Vec<Vec<u8>>, String> {
    let img = image::open(path)
        .map_err(|e| format!("open selfie fixture: {e}"))?
        .to_rgb8();
    let (w, h) = img.dimensions();
    let raw = img.into_raw();
    let mut jpg = Vec::new();
    JpegEncoder::new_with_quality(&mut jpg, 92)
        .write_image(&raw, w, h, ColorType::Rgb8.into())
        .map_err(|e| format!("encode selfie JPEG: {e}"))?;
    Ok(vec![jpg; count])
}

/// Load a portrait image and produce `count` slightly shifted/shaded JPEG frames simulating a
/// hand-held printed photo: consecutive DCT pHashes differ cleanly (`Hamming > 1`) so stream
/// replay detection passes, while the face stays frontal and static so active liveness rejects.
pub fn load_printed_photo_selfie_frames(path: &Path, count: usize) -> Result<Vec<Vec<u8>>, String> {
    let img = image::open(path)
        .map_err(|e| format!("open selfie fixture: {e}"))?
        .to_rgb8();
    let (src_w, src_h) = img.dimensions();
    let raw = img.into_raw();

    let margin_x = (src_w / 16).max(4);
    let margin_y = (src_h / 16).max(4);
    let crop_w = src_w.saturating_sub(margin_x * 2).max(16);
    let crop_h = src_h.saturating_sub(margin_y * 2).max(16);

    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let phase = i % 4;
        let off_x = match phase {
            0 => 0,
            1 => margin_x * 2,
            2 => margin_x / 2,
            _ => (margin_x * 3) / 2,
        }
        .min(src_w - crop_w);
        let off_y = match phase {
            0 => 0,
            1 => margin_y / 2,
            2 => margin_y * 2,
            _ => (margin_y * 3) / 2,
        }
        .min(src_h - crop_h);

        let mut frame_buf = vec![0_u8; (crop_w * crop_h * 3) as usize];
        let angle_x: f32 = match phase {
            0 => 22.0,
            1 => -22.0,
            2 => 10.0,
            _ => -10.0,
        };
        let angle_y: f32 = match phase {
            0 => 10.0,
            1 => -10.0,
            2 => -22.0,
            _ => 22.0,
        };

        for y in 0..crop_h {
            let ny = (y as f32 / crop_h.max(1) as f32) * 2.0 - 1.0;
            for x in 0..crop_w {
                let nx = (x as f32 / crop_w.max(1) as f32) * 2.0 - 1.0;
                let shade = angle_x * nx + angle_y * ny;
                let s_idx = (((off_y + y) * src_w + (off_x + x)) * 3) as usize;
                let d_idx = ((y * crop_w + x) * 3) as usize;
                for c in 0..3 {
                    let v = f32::from(raw[s_idx + c]) + shade;
                    frame_buf[d_idx + c] = v.clamp(0.0, 255.0) as u8;
                }
            }
        }

        let _ = RgbImage::new(crop_w, crop_h, frame_buf.clone())
            .map_err(|e| format!("construct printed frame: {e}"))?;

        let mut jpg = Vec::new();
        JpegEncoder::new_with_quality(&mut jpg, 92)
            .write_image(&frame_buf, crop_w, crop_h, ColorType::Rgb8.into())
            .map_err(|e| format!("encode printed photo JPEG: {e}"))?;
        frames.push(jpg);
    }

    Ok(frames)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ekyc_imaging::{decode_safe, hamming_distance, phash_64};
    use std::path::PathBuf;

    #[test]
    fn printed_photo_frames_have_distinct_consecutive_phashes() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests/golden/face_recognition_sface/002/input.png");
        let frames = load_printed_photo_selfie_frames(&path, 6).unwrap();
        assert_eq!(frames.len(), 6);
        let phashes: Vec<u64> = frames
            .iter()
            .map(|b| {
                let decoded = decode_safe(b, &Default::default()).unwrap();
                phash_64(&decoded.image).unwrap()
            })
            .collect();
        for pair in phashes.windows(2) {
            let dist = hamming_distance(pair[0], pair[1]);
            assert!(
                dist > 1,
                "expected consecutive printed photo frames to differ by >1 bit, got {dist}"
            );
        }
    }
}
