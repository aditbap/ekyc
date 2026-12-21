//! Document forgery and screen/print recapture detection check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ForgerySignal, ModuleError, ReasonCode, Workflow};
use ekyc_document::{ForgeryAnalyzer, ForgeryReport, SignalOutcome};
use serde_json::json;
use std::sync::Arc;
use std::time::Instant;

/// Runs classic signal-processing forgery and recapture detectors (`ELA`, `NoiseResidual`,
/// `FftMoire`, `LayoutConsistency`) plus optional ONNX [`ekyc_document::RecaptureClassifier`]
/// on the normalized ID-1 document image.
pub struct DocForgeryCheck;

const DEPS: &[CheckId] = &[CheckId::DocClassify];

fn run_forgery_analysis(
    analyzer: &ForgeryAnalyzer,
    recapture_classifier: Option<&Arc<dyn ForgerySignal>>,
    doc: &ekyc_core::NormalizedDocument,
) -> Result<(ForgeryReport, Option<String>), ModuleError> {
    let mut report = analyzer.analyze(doc)?;
    let mut cnn_signal_name = None;

    if let Some(classifier) = recapture_classifier {
        let name = classifier.name().to_owned();
        let result = classifier.evaluate(doc)?;
        report.signals.push(SignalOutcome {
            name: name.clone(),
            result,
        });
        cnn_signal_name = Some(name);

        let max_score = report
            .signals
            .iter()
            .map(|s| s.result.score)
            .fold(0.0_f32, f32::max);
        let mean_score = if report.signals.is_empty() {
            0.0
        } else {
            report.signals.iter().map(|s| s.result.score).sum::<f32>() / report.signals.len() as f32
        };
        report.overall_score = (0.65 * max_score + 0.35 * mean_score).clamp(0.0, 1.0);
        report.recapture_suspected = report.signals.iter().any(|s| {
            s.result.flagged
                && (s.result.reason == Some(ReasonCode::DocumentRecaptured)
                    || cnn_signal_name.as_deref() == Some(s.name.as_str()))
        });
        report.tamper_suspected = report
            .signals
            .iter()
            .any(|s| s.result.flagged && s.result.reason == Some(ReasonCode::DocumentForged));
    }

    Ok((report, cnn_signal_name))
}

fn determine_recapture_label(
    report: &ForgeryReport,
    cnn_signal_name: Option<&str>,
) -> &'static str {
    if let Some(name) = cnn_signal_name
        && let Some(cnn_outcome) = report.signals.iter().find(|s| s.name == name)
        && cnn_outcome.result.flagged
    {
        return match cnn_outcome
            .result
            .details
            .get("predicted_class")
            .and_then(|v| v.as_str())
        {
            Some("print") => "print",
            Some("screen") => "screen",
            _ => "screen",
        };
    }

    if let Some(fft_outcome) = report.signals.iter().find(|s| s.name == "fft_moire")
        && fft_outcome.result.flagged
    {
        return "screen";
    }

    if report.recapture_suspected {
        return "screen";
    }

    "genuine"
}

#[async_trait]
impl Check for DocForgeryCheck {
    fn id(&self) -> CheckId {
        CheckId::DocForgery
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly) {
            return outcome_inconclusive(
                CheckId::DocForgery,
                None,
                Vec::new(),
                json!({ "skipped": "selfie_only_workflow" }),
                start,
            );
        }

        let normalized_doc = {
            let artifacts = ctx.artifacts.read().await;
            artifacts.normalized_document.clone()
        };

        let Some(doc) = normalized_doc else {
            return outcome_inconclusive(
                CheckId::DocForgery,
                None,
                Vec::new(),
                json!({ "skipped": "normalized document missing" }),
                start,
            );
        };

        let forgery_config = ctx.config.forgery_config.clone();
        let recapture_classifier = ctx.engines.recapture_classifier.clone();

        let analysis_res = tokio::task::spawn_blocking(move || {
            let analyzer = ForgeryAnalyzer::new(forgery_config);
            run_forgery_analysis(&analyzer, recapture_classifier.as_ref(), &doc)
        })
        .await;

        let (report, cnn_signal_name) = match analysis_res {
            Ok(Ok(res)) => res,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::DocForgery, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::DocForgery,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.doc_forgery_score = Some(report.overall_score);
            artifacts.doc_recapture = Some(report.recapture_suspected);
        }

        let recapture_label = determine_recapture_label(&report, cnn_signal_name.as_deref());
        let details = json!({
            "score": report.overall_score,
            "recapture": recapture_label,
            "tamper_suspected": report.tamper_suspected,
            "recapture_suspected": report.recapture_suspected,
            "signals": report.forgery_signals(),
        });

        let mut reasons = Vec::new();
        if report.recapture_suspected {
            reasons.push(ReasonCode::DocumentRecaptured);
        }
        if report.tamper_suspected {
            reasons.push(ReasonCode::DocumentForged);
        }

        if reasons.is_empty() {
            outcome_pass(
                CheckId::DocForgery,
                Some(report.overall_score),
                details,
                None,
                start,
            )
        } else {
            outcome_fail(
                CheckId::DocForgery,
                Some(report.overall_score),
                reasons,
                details,
                None,
                start,
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::context::PipelineEngines;
    use ekyc_core::{CheckStatus, NormalizedDocument, RgbImage, SessionId, SignalResult, TenantId};
    use ekyc_decision::Policy;
    use ekyc_document::{KTP_CANONICAL_HEIGHT, KTP_CANONICAL_WIDTH, normalize_ktp};
    use image::codecs::jpeg::JpegEncoder;
    use std::f32::consts::PI;
    use std::path::PathBuf;

    const FINANCIAL_YAML: &str = include_str!("../../../../policies/default-financial.yaml");

    fn synthetic_ktp_card(noise_amp: f32) -> RgbImage {
        let w = KTP_CANONICAL_WIDTH as usize;
        let h = KTP_CANONICAL_HEIGHT as usize;
        let mut data = vec![0_u8; w * h * 3];
        let mut seed = 0x5EED_CAFE_1234_5678_u64;

        for y in 0..h {
            for x in 0..w {
                let gx = x as f32 / w as f32;
                let gy = y as f32 / h as f32;
                let mut r = 175.0 + 18.0 * gx + 10.0 * gy;
                let mut g = 212.0 + 12.0 * gx + 8.0 * gy;
                let mut b = 232.0 - 8.0 * gx + 6.0 * gy;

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

                if (640..820).contains(&x) && (110..330).contains(&y) {
                    r = 188.0;
                    g = 42.0;
                    b = 46.0;
                    let dx = x as f32 - 730.0;
                    let dy = (y as f32 - 195.0) / 1.25;
                    if dx * dx + dy * dy <= 46.0 * 46.0 {
                        r = 216.0 - 0.18 * dx.abs();
                        g = 172.0 - 0.16 * dx.abs();
                        b = 142.0 - 0.14 * dx.abs();
                    }
                }

                let n = if noise_amp > 0.0 {
                    seed = seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let u = ((seed >> 32) as f32) / (u32::MAX as f32) - 0.5;
                    u * noise_amp * 2.0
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

    struct StubRecaptureCnn {
        flagged: bool,
        class_label: &'static str,
        score: f32,
    }

    impl ForgerySignal for StubRecaptureCnn {
        fn name(&self) -> &'static str {
            "recapture_cnn"
        }

        fn evaluate(&self, _doc: &NormalizedDocument) -> Result<SignalResult, ModuleError> {
            Ok(SignalResult {
                score: self.score,
                flagged: self.flagged,
                reason: if self.flagged {
                    Some(ReasonCode::DocumentRecaptured)
                } else {
                    None
                },
                details: json!({
                    "predicted_class": self.class_label,
                }),
            })
        }
    }

    async fn ctx_with_doc(
        doc: NormalizedDocument,
        cnn: Option<Arc<dyn ForgerySignal>>,
    ) -> CheckContext {
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        let engines = PipelineEngines {
            recapture_classifier: cnn,
            ..PipelineEngines::default()
        };
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_engines(engines);
        ctx.artifacts.write().await.normalized_document = Some(doc);
        ctx
    }

    #[tokio::test]
    async fn clean_synthetic_ktp_passes_doc_forgery_check() {
        let doc = NormalizedDocument {
            image: synthetic_ktp_card(1.5),
            raw_bytes: None,
        };
        let ctx = ctx_with_doc(doc, None).await;
        let outcome = DocForgeryCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Pass, "outcome: {outcome:?}");
        assert!(outcome.reason_codes.is_empty());
        assert_eq!(outcome.details["recapture"], json!("genuine"));
        assert_eq!(outcome.details["tamper_suspected"], json!(false));
        assert_eq!(outcome.details["recapture_suspected"], json!(false));

        let artifacts = ctx.artifacts.read().await;
        assert_eq!(artifacts.doc_recapture, Some(false));
        assert!(artifacts.doc_forgery_score.unwrap() < 0.90);
    }

    #[tokio::test]
    async fn e2e_ktp_with_embedded_portrait_does_not_false_flag() {
        // Replicate `render_e2e_ktp_card_png` layout with a real portrait fixture.
        let portrait_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/golden/face_recognition_sface/001/input.png");
        if !portrait_path.exists() {
            return;
        }
        let portrait = image::open(&portrait_path).unwrap().to_rgb8();
        let (pw, ph) = portrait.dimensions();
        let portrait_raw = portrait.into_raw();

        let w = KTP_CANONICAL_WIDTH;
        let h = KTP_CANONICAL_HEIGHT;
        let mut card = vec![0_u8; (w * h * 3) as usize];
        for y in 0..h {
            let r = (198 + (y * 18) / h) as u8;
            let g = (228 + (y * 14) / h) as u8;
            let b = (242 + (y * 8) / h) as u8;
            for x in 0..w {
                let idx = (y as usize * w as usize + x as usize) * 3;
                card[idx] = r;
                card[idx + 1] = g;
                card[idx + 2] = b;
            }
        }
        let box_w = 180_u32;
        let box_h = 220_u32;
        let crop_w = box_w.min(pw);
        let crop_h = box_h.min(ph);
        let src_x0 = (pw - crop_w) / 2;
        let src_y0 = (ph - crop_h) / 2;
        let dst_x0 = 640_u32 + (box_w - crop_w) / 2;
        let dst_y0 = 110_u32 + (box_h - crop_h) / 2;
        for py in 0..crop_h {
            for px in 0..crop_w {
                let s_idx = ((src_y0 + py) as usize * pw as usize + (src_x0 + px) as usize) * 3;
                let d_idx = ((dst_y0 + py) as usize * w as usize + (dst_x0 + px) as usize) * 3;
                card[d_idx..d_idx + 3].copy_from_slice(&portrait_raw[s_idx..s_idx + 3]);
            }
        }
        // Render realistic 5x7 bitmap text rows matching `tests/e2e/src/lib.rs::render_e2e_ktp_card_png`.
        fn glyph(ch: char) -> [u8; 7] {
            match ch {
                '0' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
                '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
                '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
                '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
                '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
                'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
                'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
                'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
                'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
                'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
                'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
                'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
                'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
                'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
                'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
                'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
                'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
                'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
                'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
                'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
                'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
                ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
                '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
                _ => [0x00; 7],
            }
        }
        let mut draw_str = |x0: u32, y0: u32, scale: u32, text: &str| {
            let pitch = 6 * scale;
            for (ci, ch) in text.chars().enumerate() {
                let g = glyph(ch);
                let cx = x0 + ci as u32 * pitch;
                for (row, &bits) in g.iter().enumerate() {
                    for col in 0..5_u32 {
                        if (bits >> (4 - col)) & 1 == 1 {
                            for dy in 0..scale {
                                for dx in 0..scale {
                                    let px = cx + col * scale + dx;
                                    let py = y0 + row as u32 * scale + dy;
                                    if px < w && py < h {
                                        let idx = (py as usize * w as usize + px as usize) * 3;
                                        card[idx] = 15;
                                        card[idx + 1] = 18;
                                        card[idx + 2] = 22;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        draw_str(210, 20, 3, "PROVINSI DKI JAKARTA");
        draw_str(36, 98, 3, "NIK : 3171010101900001");
        let rows = [
            ("NAMA", "BUDI SANTOSO"),
            ("TEMPAT/TGL LAHIR", "JAKARTA 01-01-1990"),
            ("JENIS KELAMIN", "LAKI-LAKI"),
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
            draw_str(36, y, 2, label);
            draw_str(255, y, 2, &format!(": {val}"));
        }

        let img = RgbImage::new(w, h, card).unwrap();
        let doc = NormalizedDocument {
            image: img,
            raw_bytes: None,
        };
        let ctx = ctx_with_doc(doc, None).await;
        let outcome = DocForgeryCheck.run(&ctx).await;

        let artifacts = ctx.artifacts.read().await;
        assert_eq!(
            artifacts.doc_recapture,
            Some(false),
            "unexpected recapture on synthetic E2E KTP: {outcome:?}"
        );
        assert!(
            artifacts.doc_forgery_score.unwrap() < 0.90,
            "unexpected high forgery score on synthetic E2E KTP: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn ktp_synthetic_fixture_does_not_false_flag() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/ktp_synthetic/pos_01_centered.png");
        if !fixture.exists() {
            return;
        }
        let decoded = image::open(&fixture).unwrap().to_rgb8();
        let rgb = RgbImage::new(decoded.width(), decoded.height(), decoded.into_raw()).unwrap();
        let doc = normalize_ktp(&rgb, &Default::default()).unwrap();
        let ctx = ctx_with_doc(doc, None).await;
        let outcome = DocForgeryCheck.run(&ctx).await;

        let artifacts = ctx.artifacts.read().await;
        assert_eq!(artifacts.doc_recapture, Some(false), "{outcome:?}");
        assert!(artifacts.doc_forgery_score.unwrap() < 0.90, "{outcome:?}");
    }

    #[tokio::test]
    async fn fft_moire_triggers_screen_recapture_fail() {
        let mut card = synthetic_ktp_card(1.5);
        let w = card.width as usize;
        let h = card.height as usize;
        let fx = 42.0 / 256.0;
        let fy = 54.0 / 256.0;
        for y in 0..h {
            for x in 0..w {
                let wave = 16.0 * (2.0 * PI * (fx * x as f32 + fy * y as f32)).sin();
                let idx = (y * w + x) * 3;
                for c in 0..3 {
                    card.data[idx + c] =
                        (f32::from(card.data[idx + c]) + wave).clamp(0.0, 255.0) as u8;
                }
            }
        }
        let doc = NormalizedDocument {
            image: card,
            raw_bytes: None,
        };
        let ctx = ctx_with_doc(doc, None).await;
        let outcome = DocForgeryCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Fail);
        assert!(
            outcome
                .reason_codes
                .contains(&ReasonCode::DocumentRecaptured)
        );
        assert_eq!(outcome.details["recapture"], json!("screen"));
        assert_eq!(outcome.details["recapture_suspected"], json!(true));
    }

    #[tokio::test]
    async fn ela_splice_triggers_document_forged_fail() {
        let base = synthetic_ktp_card(1.8);
        let mut jpg = Vec::new();
        JpegEncoder::new_with_quality(&mut jpg, 75)
            .encode(
                &base.data,
                base.width,
                base.height,
                image::ExtendedColorType::Rgb8,
            )
            .unwrap();
        let decoded = image::load_from_memory(&jpg).unwrap().to_rgb8();
        let mut card =
            RgbImage::new(decoded.width(), decoded.height(), decoded.into_raw()).unwrap();

        let splice = synthetic_ktp_card(9.5);
        let w = card.width as usize;
        for y in 110..330 {
            for x in 640..820 {
                let idx = (y * w + x) * 3;
                card.data[idx..idx + 3].copy_from_slice(&splice.data[idx..idx + 3]);
            }
        }

        let doc = NormalizedDocument {
            image: card,
            raw_bytes: None,
        };
        let ctx = ctx_with_doc(doc, None).await;
        let outcome = DocForgeryCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Fail);
        assert!(outcome.reason_codes.contains(&ReasonCode::DocumentForged));
        assert_eq!(outcome.details["tamper_suspected"], json!(true));
    }

    #[tokio::test]
    async fn optional_recapture_cnn_sets_print_label_and_flags() {
        let doc = NormalizedDocument {
            image: synthetic_ktp_card(1.5),
            raw_bytes: None,
        };
        let cnn = Arc::new(StubRecaptureCnn {
            flagged: true,
            class_label: "print",
            score: 0.92,
        });
        let ctx = ctx_with_doc(doc, Some(cnn)).await;
        let outcome = DocForgeryCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Fail);
        assert!(
            outcome
                .reason_codes
                .contains(&ReasonCode::DocumentRecaptured)
        );
        assert_eq!(outcome.details["recapture"], json!("print"));
        assert_eq!(outcome.details["recapture_suspected"], json!(true));
        assert_eq!(ctx.artifacts.read().await.doc_recapture, Some(true));
    }

    #[tokio::test]
    async fn selfie_only_skips_with_inconclusive() {
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::SelfieOnly,
            policy,
        );
        let outcome = DocForgeryCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Inconclusive);
        assert!(outcome.reason_codes.is_empty());
    }
}
