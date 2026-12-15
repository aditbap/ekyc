//! Classic signal-processing forgery and screen-recapture detectors for normalized ID-1 KTP cards.

pub mod ela;
pub mod fft_moire;
pub mod layout;
pub mod noise;
pub mod recapture;

pub use ela::{ElaConfig, ElaSignal};
pub use fft_moire::{FftMoireConfig, FftMoireSignal};
pub use layout::{
    LayoutConfig, LayoutConsistencySignal, evaluate_layout_consistency,
    evaluate_layout_consistency_with_config,
};
pub use noise::{NoiseConfig, NoiseResidualSignal};
pub use recapture::{
    RECAPTURE_INPUT_SIZE, RECAPTURE_MODEL_NAME, RecaptureClass, RecaptureClassifier,
    RecaptureConfig, RecapturePrediction, preprocess_recapture, softmax_3,
};

use ekyc_core::{
    ForgerySignal, ModuleError, NormalizedDocument, ReasonCode, RgbImage, SignalResult, TextLine,
};
use serde::{Deserialize, Serialize};

use crate::normalize::{KTP_CANONICAL_HEIGHT, KTP_CANONICAL_WIDTH};

/// Combined configuration for [`ForgeryAnalyzer`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ForgeryConfig {
    /// Error Level Analysis configuration.
    pub ela: ElaConfig,
    /// SRM-style noise residual configuration.
    pub noise: NoiseConfig,
    /// 2D FFT spectral moiré configuration.
    pub fft_moire: FftMoireConfig,
    /// Card and OCR template layout configuration.
    pub layout: LayoutConfig,
}

/// Result produced by a single named forgery signal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalOutcome {
    /// Canonical signal identifier (e.g., `"ela"`, `"noise_residual"`, `"fft_moire"`, `"layout_consistency"`).
    pub name: String,
    /// Structured signal evaluation result.
    pub result: SignalResult,
}

/// Aggregated report returned by [`ForgeryAnalyzer`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForgeryReport {
    /// Aggregated anomaly score in `[0.0, 1.0]` (higher means more suspicious).
    pub overall_score: f32,
    /// `true` if any recapture-oriented signal (e.g., `fft_moire`) was flagged.
    pub recapture_suspected: bool,
    /// `true` if any digital tampering/splice/layout signal was flagged.
    pub tamper_suspected: bool,
    /// Individual results from all evaluated signals.
    pub signals: Vec<SignalOutcome>,
}

impl ForgeryReport {
    /// Borrow all evaluated signal outcomes (`forgery_signals`).
    #[must_use]
    pub fn forgery_signals(&self) -> &[SignalOutcome] {
        &self.signals
    }
}

/// Composite analyzer running all classic document forgery and recapture signals.
#[derive(Debug, Clone, Default)]
pub struct ForgeryAnalyzer {
    ela: ElaSignal,
    noise: NoiseResidualSignal,
    fft_moire: FftMoireSignal,
    layout: LayoutConsistencySignal,
}

impl ForgeryAnalyzer {
    /// Construct a [`ForgeryAnalyzer`] from [`ForgeryConfig`].
    #[must_use]
    pub fn new(config: ForgeryConfig) -> Self {
        Self {
            ela: ElaSignal::new(config.ela),
            noise: NoiseResidualSignal::new(config.noise),
            fft_moire: FftMoireSignal::new(config.fft_moire),
            layout: LayoutConsistencySignal::new(config.layout),
        }
    }

    /// Evaluate all 4 classic image-based forgery signals on `doc`.
    pub fn analyze(&self, doc: &NormalizedDocument) -> Result<ForgeryReport, ModuleError> {
        self.analyze_with_ocr(doc, None)
    }

    /// Evaluate all 4 classic image-based forgery signals plus optional OCR bounding-box layout validation.
    pub fn analyze_with_ocr(
        &self,
        doc: &NormalizedDocument,
        ocr_lines: Option<&[TextLine]>,
    ) -> Result<ForgeryReport, ModuleError> {
        let detectors: [&dyn ForgerySignal; 4] =
            [&self.ela, &self.noise, &self.fft_moire, &self.layout];

        let mut signals = Vec::with_capacity(if ocr_lines.is_some() { 5 } else { 4 });
        for detector in detectors {
            let result = detector.evaluate(doc)?;
            signals.push(SignalOutcome {
                name: detector.name().to_owned(),
                result,
            });
        }

        if let Some(lines) = ocr_lines {
            let ocr_result = evaluate_layout_consistency_with_config(
                lines,
                doc.image.width,
                doc.image.height,
                self.layout.config(),
            );
            signals.push(SignalOutcome {
                name: "ocr_layout_consistency".to_owned(),
                result: ocr_result,
            });
        }

        let max_score = signals
            .iter()
            .map(|s| s.result.score)
            .fold(0.0_f32, f32::max);
        let mean_score = if signals.is_empty() {
            0.0
        } else {
            signals.iter().map(|s| s.result.score).sum::<f32>() / signals.len() as f32
        };
        let overall_score = (0.65 * max_score + 0.35 * mean_score).clamp(0.0, 1.0);

        let recapture_suspected = signals
            .iter()
            .any(|s| s.result.flagged && s.result.reason == Some(ReasonCode::DocumentRecaptured));
        let tamper_suspected = signals
            .iter()
            .any(|s| s.result.flagged && s.result.reason == Some(ReasonCode::DocumentForged));

        Ok(ForgeryReport {
            overall_score,
            recapture_suspected,
            tamper_suspected,
            signals,
        })
    }
}

pub(crate) fn validate_image_dimensions(
    img: &RgbImage,
    min_w: u32,
    min_h: u32,
) -> Result<(usize, usize), ModuleError> {
    if img.width < min_w || img.height < min_h {
        return Err(ModuleError::InvalidInput(format!(
            "document image {}x{} smaller than minimum {}x{}",
            img.width, img.height, min_w, min_h
        )));
    }
    let w = img.width as usize;
    let h = img.height as usize;
    let expected = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| ModuleError::InvalidInput("image dimensions overflow".to_owned()))?;
    if img.data.len() != expected {
        return Err(ModuleError::InvalidInput(format!(
            "rgb buffer length {} does not match {}x{}x3 ({expected})",
            img.data.len(),
            img.width,
            img.height
        )));
    }
    Ok((w, h))
}

pub(crate) fn rgb_to_luma(img: &RgbImage) -> Vec<f32> {
    img.data
        .as_chunks::<3>()
        .0
        .iter()
        .map(|px| {
            0.299_f32 * f32::from(px[0])
                + 0.587_f32 * f32::from(px[1])
                + 0.114_f32 * f32::from(px[2])
        })
        .collect()
}

/// Canonical portrait bounds `(640..820, 110..330)` scaled proportionally to `(w, h)`.
pub(crate) fn portrait_bounds(w: usize, h: usize) -> (usize, usize, usize, usize) {
    let sx = w as f32 / KTP_CANONICAL_WIDTH as f32;
    let sy = h as f32 / KTP_CANONICAL_HEIGHT as f32;
    let px0 = ((640.0 * sx).round() as usize).min(w.saturating_sub(2));
    let px1 = ((820.0 * sx).round() as usize).clamp(px0 + 1, w);
    let py0 = ((110.0 * sy).round() as usize).min(h.saturating_sub(2));
    let py1 = ((330.0 * sy).round() as usize).clamp(py0 + 1, h);
    (px0, px1, py0, py1)
}

pub(crate) fn median_f32(values: &mut [f32]) -> f32 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_unstable_by(f32::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        0.5 * (values[mid - 1] + values[mid])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::ImageFormat;
    use image::codecs::jpeg::JpegEncoder;
    use std::f32::consts::PI;

    fn lcg_noise(seed: &mut u64) -> f32 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        // Box-Muller-like triangular approximation in [-1, 1] * ~1.73 -> unit-ish variance.
        let u1 = ((*seed >> 32) as f32) / (u32::MAX as f32) - 0.5;
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let u2 = ((*seed >> 32) as f32) / (u32::MAX as f32) - 0.5;
        (u1 + u2) * 1.4
    }

    fn build_clean_synthetic_ktp(noise_amp: f32) -> RgbImage {
        let w = KTP_CANONICAL_WIDTH as usize;
        let h = KTP_CANONICAL_HEIGHT as usize;
        let mut data = vec![0_u8; w * h * 3];
        let mut seed = 0x5EED_CAFE_1234_5678_u64;

        for y in 0..h {
            for x in 0..w {
                // Soft cyan-blue KTP card background gradient.
                let gx = x as f32 / w as f32;
                let gy = y as f32 / h as f32;
                let mut r = 175.0 + 18.0 * gx + 10.0 * gy;
                let mut g = 212.0 + 12.0 * gx + 8.0 * gy;
                let mut b = 232.0 - 8.0 * gx + 6.0 * gy;

                // Header band (simulated variable-width printed text glyphs).
                let hdr_cell = ((x / 8).wrapping_mul(2_654_435_761) ^ (y / 20)) & 0x07;
                if (22..38).contains(&y) && (230..510).contains(&x) && hdr_cell < 5 {
                    r = 25.0;
                    g = 32.0;
                    b = 45.0;
                }
                if (50..66).contains(&y) && (250..470).contains(&x) && hdr_cell > 2 {
                    r = 28.0;
                    g = 34.0;
                    b = 46.0;
                }

                // Left-side text rows (x in 40..560) with variable non-periodic character blobs.
                for row_idx in 0..11 {
                    let ry0 = 104 + row_idx * 32;
                    let ry1 = ry0 + 14;
                    if (ry0..ry1).contains(&y)
                        && ((40..170).contains(&x) || (210..500).contains(&x))
                    {
                        let cell_hash = ((x / 7).wrapping_mul(2_246_822_519)
                            ^ (row_idx.wrapping_mul(374_761_393)))
                            & 0x0F;
                        if cell_hash < 10 {
                            r = 30.0;
                            g = 35.0;
                            b = 45.0;
                        }
                    }
                }

                // Canonical portrait region (640..820, 110..330).
                if (640..820).contains(&x) && (110..330).contains(&y) {
                    // Red KTP portrait backdrop.
                    r = 188.0;
                    g = 42.0;
                    b = 46.0;

                    let dx = x as f32 - 730.0;
                    let dy_head = (y as f32 - 195.0) / 1.25;
                    if dx * dx + dy_head * dy_head <= 46.0 * 46.0 {
                        // Skin-tone gradient.
                        r = 216.0 - 0.18 * dx.abs();
                        g = 172.0 - 0.16 * dx.abs();
                        b = 142.0 - 0.14 * dx.abs();
                        // Hair top.
                        if y < 168 {
                            r = 32.0;
                            g = 28.0;
                            b = 26.0;
                        }
                        // Eyes.
                        if (184..191).contains(&y)
                            && ((708..720).contains(&x) || (740..752).contains(&x))
                        {
                            r = 35.0;
                            g = 30.0;
                            b = 28.0;
                        }
                    } else if y > 248 && dx.abs() < 68.0 {
                        // Collar/shirt.
                        r = 235.0;
                        g = 238.0;
                        b = 242.0;
                    }
                }

                let n = if noise_amp > 0.0 {
                    lcg_noise(&mut seed) * noise_amp
                } else {
                    0.0
                };
                let idx = (y * w + x) * 3;
                data[idx] = (r + n).clamp(0.0, 255.0).round() as u8;
                data[idx + 1] = (g + n).clamp(0.0, 255.0).round() as u8;
                data[idx + 2] = (b + n).clamp(0.0, 255.0).round() as u8;
            }
        }

        RgbImage::new(KTP_CANONICAL_WIDTH, KTP_CANONICAL_HEIGHT, data).unwrap()
    }

    fn jpeg_roundtrip(img: &RgbImage, quality: u8) -> RgbImage {
        let mut buf = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut buf, quality);
        enc.encode(
            &img.data,
            img.width,
            img.height,
            image::ExtendedColorType::Rgb8,
        )
        .unwrap();
        let decoded = image::load_from_memory_with_format(&buf, ImageFormat::Jpeg)
            .unwrap()
            .to_rgb8();
        RgbImage::new(decoded.width(), decoded.height(), decoded.into_raw()).unwrap()
    }

    fn text_line(text: &str, x0: f32, y0: f32, x1: f32, y1: f32) -> TextLine {
        TextLine {
            text: text.to_owned(),
            confidence: 0.98,
            quad: [(x0, y0), (x1, y0), (x1, y1), (x0, y1)],
        }
    }

    #[test]
    fn forgery_clean_synthetic_ktp_passes_all_signals() {
        for noise_amp in [0.0_f32, 2.2_f32] {
            let card = build_clean_synthetic_ktp(noise_amp);
            let doc = NormalizedDocument {
                image: card,
                raw_bytes: None,
            };

            let ela = ElaSignal::default().evaluate(&doc).unwrap();
            assert!(!ela.flagged, "clean ELA flagged unexpectedly: {ela:?}");
            assert!(ela.score < 0.45, "clean ELA score too high: {}", ela.score);

            let noise = NoiseResidualSignal::default().evaluate(&doc).unwrap();
            assert!(
                !noise.flagged,
                "clean Noise flagged unexpectedly: {noise:?}"
            );
            assert!(
                noise.score < 0.45,
                "clean Noise score too high: {}",
                noise.score
            );

            let fft = FftMoireSignal::default().evaluate(&doc).unwrap();
            assert!(!fft.flagged, "clean FFT flagged unexpectedly: {fft:?}");
            assert!(fft.score < 0.45, "clean FFT score too high: {}", fft.score);

            let layout = LayoutConsistencySignal::default().evaluate(&doc).unwrap();
            assert!(
                !layout.flagged,
                "clean Layout flagged unexpectedly: {layout:?}"
            );
            assert!(
                layout.score < 0.35,
                "clean Layout score too high: {}",
                layout.score
            );

            let analyzer = ForgeryAnalyzer::default();
            let report = analyzer.analyze(&doc).unwrap();
            assert!(!report.tamper_suspected);
            assert!(!report.recapture_suspected);
            assert!(report.overall_score < 0.40);
        }
    }

    #[test]
    fn forgery_clean_jpeg_ktp_passes_all_signals() {
        let card = jpeg_roundtrip(&build_clean_synthetic_ktp(2.0), 92);
        let doc = NormalizedDocument {
            image: card,
            raw_bytes: None,
        };
        let report = ForgeryAnalyzer::default().analyze(&doc).unwrap();
        assert!(
            !report.tamper_suspected && !report.recapture_suspected,
            "clean JPEG KTP unexpectedly flagged: {report:?}"
        );
    }

    #[test]
    fn forgery_ela_detects_pasted_recompressed_photo_splice() {
        // Authentic card was previously JPEG-compressed (Q75), then a fresh uncompressed/Q98
        // textured portrait splice is pasted into the portrait zone (classic ELA mismatch).
        let mut card = jpeg_roundtrip(&build_clean_synthetic_ktp(1.8), 75);
        let w = card.width as usize;

        // Build a fresh high-detail portrait splice (not yet quantized at Q75).
        let splice = build_clean_synthetic_ktp(9.5);
        for y in 110..330 {
            for x in 640..820 {
                let idx = (y * w + x) * 3;
                card.data[idx..(idx + 3)].copy_from_slice(&splice.data[idx..(idx + 3)]);
            }
        }

        let doc = NormalizedDocument {
            image: card,
            raw_bytes: None,
        };

        let ela = ElaSignal::default().evaluate(&doc).unwrap();
        assert!(ela.flagged, "ELA failed to flag pasted splice: {ela:?}");
        assert_eq!(ela.reason, Some(ReasonCode::DocumentForged));

        let report = ForgeryAnalyzer::default().analyze(&doc).unwrap();
        assert!(report.tamper_suspected);
        let ela_outcome = report.signals.iter().find(|s| s.name == "ela").unwrap();
        assert!(ela_outcome.result.flagged);
    }

    #[test]
    fn forgery_noise_detects_locally_smoothed_patch() {
        // Card has realistic uniform sensor grain; an attacker smooths/resamples a tampered patch.
        let mut card = build_clean_synthetic_ktp(3.2);
        let w = card.width as usize;
        let orig = card.data.clone();

        // Apply heavy 7x7 box blur (simulating local airbrushing/resampling) over the portrait + right-center region.
        let radius = 3_isize;
        for y in 115..325 {
            for x in 642..818 {
                let mut sums = [0_u32; 3];
                let mut cnt = 0_u32;
                for dy in -radius..=radius {
                    for dx in -radius..=radius {
                        let sy = (y as isize + dy) as usize;
                        let sx = (x as isize + dx) as usize;
                        let sidx = (sy * w + sx) * 3;
                        sums[0] += u32::from(orig[sidx]);
                        sums[1] += u32::from(orig[sidx + 1]);
                        sums[2] += u32::from(orig[sidx + 2]);
                        cnt += 1;
                    }
                }
                let didx = (y * w + x) * 3;
                card.data[didx] = (sums[0] / cnt) as u8;
                card.data[didx + 1] = (sums[1] / cnt) as u8;
                card.data[didx + 2] = (sums[2] / cnt) as u8;
            }
        }

        let doc = NormalizedDocument {
            image: card,
            raw_bytes: None,
        };

        let noise = NoiseResidualSignal::default().evaluate(&doc).unwrap();
        assert!(
            noise.flagged,
            "NoiseResidualSignal failed to flag smoothed patch: {noise:?}"
        );
        assert_eq!(noise.reason, Some(ReasonCode::DocumentForged));
    }

    #[test]
    fn forgery_fft_moire_detects_periodic_sinusoidal_and_checkerboard_patterns() {
        // Case 1: Diagonal sinusoidal screen moiré wave in mid-high frequency band.
        let mut card_sine = build_clean_synthetic_ktp(1.5);
        let w = card_sine.width as usize;
        let h = card_sine.height as usize;
        let fx = 42.0 / 256.0;
        let fy = 54.0 / 256.0;
        for y in 0..h {
            for x in 0..w {
                let wave = 16.0 * (2.0 * PI * (fx * x as f32 + fy * y as f32)).sin();
                let idx = (y * w + x) * 3;
                for c in 0..3 {
                    card_sine.data[idx + c] =
                        (f32::from(card_sine.data[idx + c]) + wave).clamp(0.0, 255.0) as u8;
                }
            }
        }
        let doc_sine = NormalizedDocument {
            image: card_sine,
            raw_bytes: None,
        };
        let res_sine = FftMoireSignal::default().evaluate(&doc_sine).unwrap();
        assert!(
            res_sine.flagged,
            "FftMoireSignal failed to flag sinusoidal moiré: {res_sine:?}"
        );
        assert_eq!(res_sine.reason, Some(ReasonCode::DocumentRecaptured));

        // Case 2: Periodic sub-pixel grid / checkerboard moiré pattern.
        let mut card_grid = build_clean_synthetic_ktp(1.5);
        for y in 0..h {
            for x in 0..w {
                let grid = 20.0
                    * (2.0 * PI * (x as f32 * 0.25 + y as f32 * 0.18)).cos()
                    * (2.0 * PI * (x as f32 * 0.18 - y as f32 * 0.25)).cos();
                let idx = (y * w + x) * 3;
                for c in 0..3 {
                    card_grid.data[idx + c] =
                        (f32::from(card_grid.data[idx + c]) + grid).clamp(0.0, 255.0) as u8;
                }
            }
        }
        let doc_grid = NormalizedDocument {
            image: card_grid,
            raw_bytes: None,
        };
        let report_grid = ForgeryAnalyzer::default().analyze(&doc_grid).unwrap();
        assert!(
            report_grid.recapture_suspected,
            "ForgeryAnalyzer failed to suspect recapture on grid moiré: {report_grid:?}"
        );
    }

    #[test]
    fn forgery_ocr_layout_consistency_valid_and_anomalous_boxes() {
        let valid_lines = vec![
            text_line("PROVINSI DKI JAKARTA", 220.0, 18.0, 496.0, 41.0),
            text_line("KOTA JAKARTA PUSAT", 244.0, 51.0, 465.0, 70.0),
            text_line("NIK", 38.0, 101.0, 84.0, 128.0),
            text_line(": 3171010101900001", 210.0, 104.0, 431.0, 126.0),
            text_line("Nama", 37.0, 146.0, 86.0, 169.0),
            text_line(": BUDI SANTOSO", 208.0, 147.0, 342.0, 167.0),
            text_line("Gol. Darah", 420.0, 205.0, 510.0, 222.0),
            text_line(": O", 525.0, 205.0, 560.0, 222.0),
            text_line("JAKARTA", 665.0, 390.0, 775.0, 412.0),
        ];

        let valid_res =
            evaluate_layout_consistency(&valid_lines, KTP_CANONICAL_WIDTH, KTP_CANONICAL_HEIGHT);
        assert!(
            !valid_res.flagged,
            "valid KTP OCR layout flagged unexpectedly: {valid_res:?}"
        );
        assert!(valid_res.score < 0.20);
        // Ensure zero PII / text leaked into details.
        let details_str = valid_res.details.to_string();
        assert!(!details_str.contains("BUDI"));
        assert!(!details_str.contains("317101"));

        // Anomalous OCR boxes: crossing portrait exclusion zone, overlapping boxes, giant pasted height.
        let anomalous_lines = vec![
            text_line("PROVINSI DKI JAKARTA", 220.0, 18.0, 496.0, 41.0),
            text_line("NIK", 38.0, 101.0, 84.0, 128.0),
            text_line("TAMPERED_NIK", 40.0, 102.0, 420.0, 127.0), // overlaps NIK
            text_line("PORTRAIT_INTRUSION", 630.0, 180.0, 800.0, 240.0), // crosses portrait + tall
            text_line("GIANT_PASTE", 200.0, 260.0, 460.0, 340.0), // 80px height outlier
        ];

        let bad_res = evaluate_layout_consistency(
            &anomalous_lines,
            KTP_CANONICAL_WIDTH,
            KTP_CANONICAL_HEIGHT,
        );
        assert!(
            bad_res.flagged,
            "anomalous OCR layout was not flagged: {bad_res:?}"
        );
        assert_eq!(bad_res.reason, Some(ReasonCode::DocumentForged));
        let bad_details_str = bad_res.details.to_string();
        assert!(!bad_details_str.contains("TAMPERED_NIK"));
        assert!(!bad_details_str.contains("GIANT_PASTE"));
    }

    #[test]
    fn forgery_analyzer_reports_all_four_signals_and_optional_ocr() {
        let doc = NormalizedDocument {
            image: build_clean_synthetic_ktp(1.5),
            raw_bytes: None,
        };
        let analyzer = ForgeryAnalyzer::default();
        let report = analyzer.analyze(&doc).unwrap();
        let names: Vec<&str> = report.signals.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["ela", "noise_residual", "fft_moire", "layout_consistency"]
        );
        assert_eq!(report.forgery_signals().len(), 4);

        let bad_lines = vec![
            text_line("PROVINSI", 220.0, 18.0, 400.0, 40.0),
            text_line("INTRUDE", 630.0, 160.0, 810.0, 230.0),
            text_line("OVERLAP_A", 100.0, 200.0, 300.0, 222.0),
            text_line("OVERLAP_B", 120.0, 202.0, 310.0, 224.0),
        ];
        let ocr_report = analyzer.analyze_with_ocr(&doc, Some(&bad_lines)).unwrap();
        assert_eq!(ocr_report.signals.len(), 5);
        assert!(ocr_report.tamper_suspected);
    }

    #[test]
    fn forgery_rejects_invalid_and_tiny_images() {
        let tiny = NormalizedDocument {
            image: RgbImage::new(12, 12, vec![120; 12 * 12 * 3]).unwrap(),
            raw_bytes: None,
        };
        assert!(matches!(
            ForgeryAnalyzer::default().analyze(&tiny),
            Err(ModuleError::InvalidInput(_))
        ));

        let mismatched = NormalizedDocument {
            image: RgbImage {
                width: 100,
                height: 100,
                data: vec![0; 10],
            },
            raw_bytes: None,
        };
        assert!(matches!(
            ElaSignal::default().evaluate(&mismatched),
            Err(ModuleError::InvalidInput(_))
        ));
    }

    #[test]
    fn forgery_layout_detects_missing_portrait_and_bad_aspect() {
        // Erase portrait region to flat card background.
        let mut blank_portrait = build_clean_synthetic_ktp(0.0);
        let w = blank_portrait.width as usize;
        for y in 110..330 {
            for x in 640..820 {
                let idx = (y * w + x) * 3;
                blank_portrait.data[idx] = 190;
                blank_portrait.data[idx + 1] = 220;
                blank_portrait.data[idx + 2] = 232;
            }
        }
        let doc = NormalizedDocument {
            image: blank_portrait,
            raw_bytes: None,
        };
        let res = LayoutConsistencySignal::default().evaluate(&doc).unwrap();
        assert!(
            res.flagged,
            "LayoutConsistencySignal failed to flag blank portrait: {res:?}"
        );
        assert_eq!(res.reason, Some(ReasonCode::DocumentForged));

        // Square image violating ID-1 aspect ratio plus flat interior.
        let square = NormalizedDocument {
            image: RgbImage::new(200, 200, vec![200; 200 * 200 * 3]).unwrap(),
            raw_bytes: None,
        };
        let sq_res = LayoutConsistencySignal::default()
            .evaluate(&square)
            .unwrap();
        assert!(sq_res.flagged);
        assert_eq!(sq_res.reason, Some(ReasonCode::DocumentForged));
    }

    #[test]
    fn forgery_scaled_dimensions_and_small_fft_crop() {
        // Exercise proportional scaling in ELA/Noise/Layout and bilinear resize in FftMoire (<256px).
        let small = ekyc_imaging::resize_rgb(&build_clean_synthetic_ktp(1.8), 214, 135).unwrap();
        let doc = NormalizedDocument {
            image: small,
            raw_bytes: None,
        };
        let report = ForgeryAnalyzer::default().analyze(&doc).unwrap();
        assert_eq!(report.signals.len(), 4);
        assert!(!report.recapture_suspected);
    }
}
