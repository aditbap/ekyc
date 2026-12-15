//! Synthetic fixture builders for end-to-end eKYC MVP tests.

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder};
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

/// Render a synthetic `856x540` Indonesian KTP card containing crisp bitmap text and an embedded
/// `180x220` center-cropped portrait from `portrait_path`, framed on a `1020x680` dark background
/// so card edge localization and perspective normalization succeed reliably.
pub fn render_e2e_ktp_card_png(
    spec: &SyntheticKtpInput<'_>,
    portrait_path: &Path,
) -> Result<Vec<u8>, String> {
    let card_w = 856_u32;
    let card_h = 540_u32;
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

    // Frame the 856x540 card inside a 1020x680 dark matte background for card localization.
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
