#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use ekyc_core::{Gender, OcrEngine, RgbImage};
use ekyc_document::ktp::normalize::levenshtein;
use ekyc_document::{PpOcrEngine, parse_ktp};
use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};
use serde::Deserialize;
use time::Month;

#[derive(Debug, Deserialize)]
struct GoldenExpected {
    lines: Vec<GoldenLine>,
}

#[derive(Debug, Deserialize)]
struct GoldenLine {
    text: String,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load_engine() -> PpOcrEngine {
    let root = workspace_root();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let models_dir = root.join("models").join("bin");
    let engine = PpOcrEngine::from_manifest(
        &manifest,
        &models_dir,
        &LicensePolicy::production(),
        1,
        ExecutionProvider::Cpu,
    )
    .unwrap();
    engine.warm_up().unwrap();
    engine
}

fn load_rgb_png(path: &std::path::Path) -> RgbImage {
    let img = image::open(path).unwrap().to_rgb8();
    let (w, h) = img.dimensions();
    RgbImage::new(w, h, img.into_raw()).unwrap()
}

fn char_similarity(a: &str, b: &str) -> f64 {
    let max_len = a.chars().count().max(b.chars().count());
    if max_len == 0 {
        return 1.0;
    }
    let dist = levenshtein(a, b);
    1.0 - (dist as f64 / max_len as f64)
}

#[test]
fn golden_ppocr_parity_and_ktp_parsing() {
    let engine = load_engine();
    let golden_root = workspace_root()
        .join("tests")
        .join("golden")
        .join("ocr_ppocr");
    let mut all_rust = String::new();
    let mut all_py = String::new();

    // Case 001: Male Jakarta KTP
    {
        let case_dir = golden_root.join("001");
        let img = load_rgb_png(&case_dir.join("input.png"));
        let expected: GoldenExpected =
            serde_json::from_slice(&std::fs::read(case_dir.join("expected.json")).unwrap())
                .unwrap();

        let lines = engine.recognize(&img).unwrap();
        let rust_joined = lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let py_joined = expected
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let sim = char_similarity(&rust_joined, &py_joined);
        assert!(
            sim >= 0.98,
            "golden 001 similarity {sim:.4} < 0.98\nRUST:\n{rust_joined}\nPYTHON:\n{py_joined}"
        );
        all_rust.push_str(&rust_joined);
        all_py.push_str(&py_joined);

        let ktp = parse_ktp(&lines);
        assert_eq!(
            ktp.nik.as_ref().map(|r| r.expose().as_str()),
            Some("3171010101900001")
        );
        assert_eq!(
            ktp.nama.as_ref().map(|r| r.expose().as_str()),
            Some("BUDI SANTOSO")
        );
        assert_eq!(ktp.tempat_lahir.as_deref(), Some("JAKARTA"));
        assert_eq!(
            ktp.tanggal_lahir.as_ref().map(|r| r.expose().as_str()),
            Some("01-01-1990")
        );
        let dob = ktp.dob.as_ref().unwrap().expose();
        assert_eq!(dob.year(), 1990);
        assert_eq!(dob.month(), Month::January);
        assert_eq!(dob.day(), 1);
        assert_eq!(ktp.jenis_kelamin, Some(Gender::Male));
        assert_eq!(ktp.provinsi.as_deref(), Some("DKI JAKARTA"));
        assert_eq!(ktp.kabupaten_kota.as_deref(), Some("KOTA JAKARTA PUSAT"));
        assert_eq!(
            ktp.alamat.as_ref().map(|r| r.expose().as_str()),
            Some("JL MERDEKA NO 10")
        );
        assert_eq!(
            ktp.rt_rw.as_ref().map(|r| r.expose().as_str()),
            Some("001/002")
        );
        assert_eq!(
            ktp.kel_desa.as_ref().map(|r| r.expose().as_str()),
            Some("GAMBIR")
        );
        assert_eq!(ktp.kecamatan.as_deref(), Some("GAMBIR"));
        assert_eq!(ktp.agama.as_deref(), Some("ISLAM"));
        assert_eq!(ktp.status_perkawinan.as_deref(), Some("BELUM KAWIN"));
        assert_eq!(ktp.pekerjaan.as_deref(), Some("KARYAWAN SWASTA"));
        assert_eq!(ktp.kewarganegaraan.as_deref(), Some("WNI"));
        assert_eq!(ktp.berlaku_hingga.as_deref(), Some("SEUMUR HIDUP"));
        assert!(ktp.consistency >= 0.90, "consistency: {}", ktp.consistency);
    }

    // Case 002: Female Bandung KTP
    {
        let case_dir = golden_root.join("002");
        let img = load_rgb_png(&case_dir.join("input.png"));
        let expected: GoldenExpected =
            serde_json::from_slice(&std::fs::read(case_dir.join("expected.json")).unwrap())
                .unwrap();

        let lines = engine.recognize(&img).unwrap();
        let rust_joined = lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let py_joined = expected
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let sim = char_similarity(&rust_joined, &py_joined);
        assert!(
            sim >= 0.98,
            "golden 002 similarity {sim:.4} < 0.98\nRUST:\n{rust_joined}\nPYTHON:\n{py_joined}"
        );
        all_rust.push('\n');
        all_rust.push_str(&rust_joined);
        all_py.push('\n');
        all_py.push_str(&py_joined);

        let ktp = parse_ktp(&lines);
        assert_eq!(
            ktp.nik.as_ref().map(|r| r.expose().as_str()),
            Some("3273014105950002")
        );
        assert_eq!(
            ktp.nama.as_ref().map(|r| r.expose().as_str()),
            Some("SITI RAHMAWATI")
        );
        assert_eq!(ktp.tempat_lahir.as_deref(), Some("BANDUNG"));
        assert_eq!(
            ktp.tanggal_lahir.as_ref().map(|r| r.expose().as_str()),
            Some("01-05-1995")
        );
        let dob = ktp.dob.as_ref().unwrap().expose();
        assert_eq!(dob.year(), 1995);
        assert_eq!(dob.month(), Month::May);
        assert_eq!(dob.day(), 1);
        assert_eq!(ktp.jenis_kelamin, Some(Gender::Female));
        assert_eq!(ktp.provinsi.as_deref(), Some("JAWA BARAT"));
        assert_eq!(ktp.kabupaten_kota.as_deref(), Some("KOTA BANDUNG"));
        assert_eq!(ktp.agama.as_deref(), Some("ISLAM"));
        assert_eq!(ktp.status_perkawinan.as_deref(), Some("KAWIN"));
        assert_eq!(ktp.pekerjaan.as_deref(), Some("WIRASWASTA"));
        assert_eq!(ktp.kewarganegaraan.as_deref(), Some("WNI"));
        assert!(ktp.consistency >= 0.90, "consistency: {}", ktp.consistency);
    }

    // Case 003: Non-KTP / textless geometric card (low-confidence noise, no parsed NIK)
    {
        let case_dir = golden_root.join("003");
        let img = load_rgb_png(&case_dir.join("input.png"));
        let expected: GoldenExpected =
            serde_json::from_slice(&std::fs::read(case_dir.join("expected.json")).unwrap())
                .unwrap();

        let lines = engine.recognize(&img).unwrap();
        let rust_joined = lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let py_joined = expected
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(lines.len(), expected.lines.len());
        assert!(
            lines.iter().all(|l| l.confidence < 0.5),
            "expected low confidence on textless card, got {lines:?}"
        );
        assert!(
            parse_ktp(&lines).nik.is_none(),
            "textless card must not produce a NIK"
        );
        all_rust.push('\n');
        all_rust.push_str(&rust_joined);
        all_py.push('\n');
        all_py.push_str(&py_joined);
    }

    let overall_sim = char_similarity(&all_rust, &all_py);
    assert!(
        overall_sim >= 0.98,
        "aggregate golden similarity {overall_sim:.4} < 0.98"
    );
}

/// 5x7 bitmap glyph rows (5 bits per row, MSB on the left).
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

struct Canvas<'a> {
    buf: &'a mut [u8],
    width: u32,
    height: u32,
}

fn draw_text(canvas: &mut Canvas<'_>, x0: u32, y0: u32, scale: u32, text: &str, color: [u8; 3]) {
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

struct SyntheticKtpSpec<'a> {
    provinsi: &'a str,
    kota: &'a str,
    nik: &'a str,
    nama: &'a str,
    ttl: &'a str,
    gender: &'a str,
    alamat: &'a str,
    rt_rw: &'a str,
    kel_desa: &'a str,
    kecamatan: &'a str,
    agama: &'a str,
    status: &'a str,
    pekerjaan: &'a str,
}

fn render_synthetic_ktp(spec: &SyntheticKtpSpec<'_>) -> RgbImage {
    let w = 856_u32;
    let h = 540_u32;
    let mut data = vec![0_u8; (w * h * 3) as usize];

    // Light cyan KTP gradient background
    for y in 0..h {
        let r = (198 + (y * 18) / h) as u8;
        let g = (228 + (y * 14) / h) as u8;
        let b = (242 + (y * 8) / h) as u8;
        for x in 0..w {
            let idx = (y as usize * w as usize + x as usize) * 3;
            data[idx] = r;
            data[idx + 1] = g;
            data[idx + 2] = b;
        }
    }

    // Photo placeholder rectangle on the right side
    for y in 110..330 {
        for x in 630..790 {
            let idx = (y as usize * w as usize + x as usize) * 3;
            data[idx] = 180;
            data[idx + 1] = 40;
            data[idx + 2] = 45;
        }
    }

    let ink = [15_u8, 18, 22];
    let mut canvas = Canvas {
        buf: &mut data,
        width: w,
        height: h,
    };
    draw_text(
        &mut canvas,
        210,
        20,
        3,
        &format!("PROVINSI {}", spec.provinsi),
        ink,
    );
    draw_text(&mut canvas, 235, 50, 3, spec.kota, ink);

    draw_text(&mut canvas, 36, 98, 3, "NIK", ink);
    draw_text(&mut canvas, 205, 98, 3, &format!(": {}", spec.nik), ink);

    let rows: [(&str, &str); 11] = [
        ("NAMA", spec.nama),
        ("TEMPAT/TGL LAHIR", spec.ttl),
        ("JENIS KELAMIN", spec.gender),
        ("ALAMAT", spec.alamat),
        ("RT/RW", spec.rt_rw),
        ("KEL/DESA", spec.kel_desa),
        ("KECAMATAN", spec.kecamatan),
        ("AGAMA", spec.agama),
        ("STATUS PERKAWINAN", spec.status),
        ("PEKERJAAN", spec.pekerjaan),
        ("KEWARGANEGARAAN", "WNI"),
    ];

    for (i, (label, val)) in rows.iter().enumerate() {
        let y = 142 + i as u32 * 30;
        draw_text(&mut canvas, 36, y, 2, label, ink);
        draw_text(&mut canvas, 255, y, 2, &format!(": {val}"), ink);
    }

    draw_text(&mut canvas, 36, 472, 2, "BERLAKU HINGGA", ink);
    draw_text(&mut canvas, 255, 472, 2, ": SEUMUR HIDUP", ink);

    RgbImage::new(w, h, data).unwrap()
}

#[test]
fn synthetic_ktp_nik_exact_match_benchmark() {
    let engine = load_engine();

    let provinces = [
        ("DKI JAKARTA", "KOTA JAKARTA PUSAT", "317101"),
        ("JAWA BARAT", "KOTA BANDUNG", "327301"),
        ("JAWA TENGAH", "KOTA SEMARANG", "337401"),
        ("JAWA TIMUR", "KOTA SURABAYA", "357801"),
        ("BANTEN", "KOTA TANGERANG", "367101"),
    ];
    let names = [
        "BUDI SANTOSO",
        "SITI RAHMAWATI",
        "AGUS PRASETYO",
        "DEWI LESTARI",
        "HENDRA WIJAYA",
    ];
    let places = ["JAKARTA", "BANDUNG", "SEMARANG", "SURABAYA", "TANGERANG"];

    let total = 24_usize;
    let mut exact_nik_matches = 0_usize;

    for i in 0..total {
        let (prov, kota, prefix6) = provinces[i % provinces.len()];
        let is_female = i % 2 == 1;
        let day = ((i % 27) + 1) as u32;
        let nik_day = if is_female { day + 40 } else { day };
        let month = ((i % 12) + 1) as u32;
        let year_2d = (80 + (i % 19)) as u32;
        let year_4d = 1900 + year_2d;
        let serial = (1 + i) as u32;

        let nik = format!("{prefix6}{nik_day:02}{month:02}{year_2d:02}{serial:04}");
        let dob_str = format!("{day:02}-{month:02}-{year_4d:04}");
        let ttl = format!("{}, {dob_str}", places[i % places.len()]);
        let gender = if is_female { "PEREMPUAN" } else { "LAKI-LAKI" };
        let name = names[i % names.len()];

        let img = render_synthetic_ktp(&SyntheticKtpSpec {
            provinsi: prov,
            kota,
            nik: &nik,
            nama: name,
            ttl: &ttl,
            gender,
            alamat: "JL MERDEKA NO 10",
            rt_rw: "001/002",
            kel_desa: "GAMBIR",
            kecamatan: "GAMBIR",
            agama: "ISLAM",
            status: "KAWIN",
            pekerjaan: "KARYAWAN SWASTA",
        });

        let lines = engine.recognize(&img).unwrap();
        let parsed = parse_ktp(&lines);
        if parsed.nik.as_ref().map(|r| r.expose().as_str()) == Some(nik.as_str()) {
            exact_nik_matches += 1;
        }
    }

    let rate = exact_nik_matches as f64 / total as f64;
    assert!(
        rate >= 0.95,
        "synthetic KTP NIK exact-match rate {exact_nik_matches}/{total} ({:.1}%) < 95%",
        rate * 100.0
    );
}
