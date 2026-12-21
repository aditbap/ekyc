#![allow(clippy::unwrap_used)]

use ekyc_core::{
    AlignedFace, BBox, CheckId, CheckStatus, DetectedFace, Embedding, FaceDetector, FaceEmbedder,
    FaceQuality, Landmarks5, ModelId, ModuleError, OcrEngine, PassiveLiveness, ReasonCode,
    RgbImage, SessionId, TenantId, TextLine, Workflow,
};
use ekyc_decision::{Outcome, Policy};
use ekyc_imaging::ARCFACE_TEMPLATE_112;
use ekyc_pipeline::{CheckContext, DagConfig, DagRunner, PipelineEngines};
use image::ImageEncoder;
use image::codecs::png::PngEncoder;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const FINANCIAL_V1_YAML: &str = include_str!("../../../policies/default-financial.v1.yaml");
const FINANCIAL_V2_YAML: &str = include_str!("../../../policies/default-financial.yaml");

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("ktp_synthetic")
        .join(name);
    std::fs::read(path).unwrap()
}

fn synthetic_selfie_png(seed: u8) -> Vec<u8> {
    let w = 240_u32;
    let h = 240_u32;
    let mut buf = vec![0_u8; (w * h * 3) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 3) as usize;
            let pattern = if seed.is_multiple_of(2) {
                (((x / 24) + (y / 24)) % 2) as u8 * 80
            } else {
                (((x / 16) ^ (y / 32)) & 1) as u8 * 90
            };
            buf[idx] = seed.wrapping_add((x % 200) as u8).saturating_add(pattern);
            buf[idx + 1] = 100_u8.wrapping_add((y % 120) as u8);
            buf[idx + 2] = 150_u8.wrapping_add(((x ^ y) % 80) as u8);
        }
    }
    let mut png = Vec::new();
    let encoder = PngEncoder::new(&mut png);
    encoder
        .write_image(&buf, w, h, image::ExtendedColorType::Rgb8)
        .unwrap();
    png
}

struct MockOcrEngine {
    lines: Vec<TextLine>,
}

impl OcrEngine for MockOcrEngine {
    fn recognize(&self, _img: &RgbImage) -> Result<Vec<TextLine>, ModuleError> {
        Ok(self.lines.clone())
    }
}

struct MockFaceDetector {
    detect_doc: bool,
    detect_selfie: bool,
}

impl FaceDetector for MockFaceDetector {
    fn detect(&self, img: &RgbImage) -> Result<Vec<DetectedFace>, ModuleError> {
        // Normalized KTP images are 856x540; synthetic selfie frames are 240x240.
        if img.width == 856 && img.height == 540 {
            if !self.detect_doc {
                return Ok(Vec::new());
            }
            let landmarks = Landmarks5(ARCFACE_TEMPLATE_112.map(|(x, y)| (620.0 + x, 160.0 + y)));
            return Ok(vec![DetectedFace {
                bbox: BBox {
                    x: 620.0,
                    y: 160.0,
                    w: 112.0,
                    h: 112.0,
                },
                landmarks,
                score: 0.99,
            }]);
        }

        if !self.detect_selfie {
            return Ok(Vec::new());
        }
        let landmarks = Landmarks5(ARCFACE_TEMPLATE_112.map(|(x, y)| (x * 2.0, y * 2.0)));
        Ok(vec![DetectedFace {
            bbox: BBox {
                x: 40.0,
                y: 30.0,
                w: 160.0,
                h: 180.0,
            },
            landmarks,
            score: 0.98,
        }])
    }
}

struct MockFaceQuality {
    score: f32,
}

impl FaceQuality for MockFaceQuality {
    fn score(&self, _aligned: &AlignedFace) -> Result<f32, ModuleError> {
        Ok(self.score)
    }
}

struct MockPassiveLiveness {
    score: f32,
}

impl PassiveLiveness for MockPassiveLiveness {
    fn score(&self, _img: &RgbImage, _face: &DetectedFace) -> Result<f32, ModuleError> {
        Ok(self.score)
    }
}

struct MockFaceEmbedder {
    model_id: ModelId,
    orthogonal_second: bool,
    calls: AtomicUsize,
}

impl MockFaceEmbedder {
    fn new(orthogonal_second: bool) -> Self {
        Self {
            model_id: ModelId {
                name: "sface_mock".to_owned(),
                version: "1".to_owned(),
            },
            orthogonal_second,
            calls: AtomicUsize::new(0),
        }
    }
}

impl FaceEmbedder for MockFaceEmbedder {
    fn embed(&self, _aligned: &AlignedFace) -> Result<Embedding, ModuleError> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut vec = vec![0.0_f32; 128];
        if self.orthogonal_second && idx % 2 == 1 {
            vec[1] = 1.0;
        } else {
            vec[0] = 1.0;
        }
        Embedding(vec).l2_normalize()
    }

    fn model_id(&self) -> &ModelId {
        &self.model_id
    }
}

fn valid_ktp_lines(nik: &str) -> Vec<TextLine> {
    let quad = [(0.0, 0.0), (100.0, 0.0), (100.0, 20.0), (0.0, 20.0)];
    vec![
        TextLine {
            text: "PROVINSI DKI JAKARTA".to_owned(),
            confidence: 0.99,
            quad,
        },
        TextLine {
            text: "KOTA JAKARTA PUSAT".to_owned(),
            confidence: 0.99,
            quad,
        },
        TextLine {
            text: format!("NIK : {nik}"),
            confidence: 0.99,
            quad,
        },
        TextLine {
            text: "Nama : BUDI SANTOSO".to_owned(),
            confidence: 0.98,
            quad,
        },
        TextLine {
            text: "Tempat/Tgl Lahir : JAKARTA, 15-08-1990".to_owned(),
            confidence: 0.98,
            quad,
        },
        TextLine {
            text: "Jenis Kelamin : LAKI-LAKI".to_owned(),
            confidence: 0.99,
            quad,
        },
    ]
}

fn build_engines(
    nik: &str,
    detect_selfie: bool,
    liveness_score: f32,
    mismatch_faces: bool,
) -> PipelineEngines {
    PipelineEngines {
        face_detector: Some(Arc::new(MockFaceDetector {
            detect_doc: true,
            detect_selfie,
        })),
        face_quality: Some(Arc::new(MockFaceQuality { score: 0.92 })),
        passive_liveness: Some(Arc::new(MockPassiveLiveness {
            score: liveness_score,
        })),
        face_embedder: Some(Arc::new(MockFaceEmbedder::new(mismatch_faces))),
        ocr_engine: Some(Arc::new(MockOcrEngine {
            lines: valid_ktp_lines(nik),
        })),
        ..Default::default()
    }
}

#[tokio::test]
async fn end_to_end_happy_path_approves_with_phase2_stubs_inconclusive() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V1_YAML).unwrap());
    let nik = "3171011508900001";
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("pos_01_centered.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10), synthetic_selfie_png(20)])
        .with_engines(build_engines(nik, true, 0.96, false)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(!res.short_circuited);
    assert_eq!(res.outcomes.len(), 17);
    assert_eq!(res.decision.outcome, Outcome::Approved);
    assert!(res.decision.reason_codes.is_empty());

    // Remaining stub/unconfigured checks must return Inconclusive with empty reason codes.
    for stub_id in [
        CheckId::DocClassify,
        CheckId::ActiveLiveness,
        CheckId::Injection,
        CheckId::Dedup,
    ] {
        let outcome = &res.outcomes[&stub_id];
        assert_eq!(outcome.status, CheckStatus::Inconclusive);
        assert!(outcome.reason_codes.is_empty());
    }
    assert_eq!(res.outcomes[&CheckId::DocForgery].status, CheckStatus::Pass);

    // Ensure no raw NIK or name PII leaks into serialized CheckOutcome diagnostics.
    let serialized = serde_json::to_string(&res.outcomes).unwrap();
    assert!(!serialized.contains(nik));
    assert!(!serialized.contains("BUDI SANTOSO"));
}

#[tokio::test]
async fn end_to_end_v2_happy_path_enforces_injection_and_approves_distinct_frames() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V2_YAML).unwrap());
    let nik = "3171011508900001";
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("pos_01_centered.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10), synthetic_selfie_png(21)])
        .with_engines(build_engines(nik, true, 0.96, false)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(!res.short_circuited);
    assert_eq!(res.outcomes[&CheckId::Injection].status, CheckStatus::Pass);
    assert_eq!(res.decision.policy, "default-financial@2");
    assert_eq!(res.decision.outcome, Outcome::Approved);
    assert!(res.decision.reason_codes.is_empty());
}

#[tokio::test]
async fn end_to_end_rejects_invalid_nik() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V2_YAML).unwrap());
    // Feb 31 is invalid in any century.
    let invalid_nik = "3171013102900001";
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("pos_01_centered.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10)])
        .with_engines(build_engines(invalid_nik, true, 0.96, false)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(!res.short_circuited);
    assert_eq!(
        res.outcomes[&CheckId::NikValidate].status,
        CheckStatus::Fail
    );
    assert_eq!(res.decision.outcome, Outcome::Rejected);
    assert!(res.decision.reason_codes.contains(&ReasonCode::NikInvalid));
}

#[tokio::test]
async fn end_to_end_rejects_face_mismatch() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V2_YAML).unwrap());
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("pos_01_centered.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10)])
        .with_engines(build_engines("3171011508900001", true, 0.96, true)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(!res.short_circuited);
    assert_eq!(res.outcomes[&CheckId::FaceMatch].status, CheckStatus::Fail);
    assert_eq!(res.decision.outcome, Outcome::Rejected);
    assert!(
        res.decision
            .reason_codes
            .contains(&ReasonCode::FaceMismatch)
    );
}

#[tokio::test]
async fn end_to_end_rejects_passive_liveness_failure() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V2_YAML).unwrap());
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("pos_01_centered.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10)])
        .with_engines(build_engines("3171011508900001", true, 0.12, false)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(!res.short_circuited);
    assert_eq!(
        res.outcomes[&CheckId::PassiveLiveness].status,
        CheckStatus::Fail
    );
    assert_eq!(res.decision.outcome, Outcome::Rejected);
    assert!(
        res.decision
            .reason_codes
            .contains(&ReasonCode::LivenessFailed)
    );
}

#[tokio::test]
async fn end_to_end_blurry_document_short_circuits_with_low_quality() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V2_YAML).unwrap());
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("neg_02_blurry.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10)])
        .with_engines(build_engines("3171011508900001", true, 0.96, false)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(res.short_circuited);
    assert_eq!(res.outcomes[&CheckId::DocQuality].status, CheckStatus::Fail);
    assert!(!res.outcomes.contains_key(&CheckId::OcrExtract));
    assert!(!res.outcomes.contains_key(&CheckId::NikValidate));
    assert!(!res.outcomes.contains_key(&CheckId::FaceMatch));
    assert_eq!(res.decision.outcome, Outcome::Rejected);
    assert_eq!(res.decision.risk_score, 100);
    assert_eq!(res.decision.reason_codes, vec![ReasonCode::LowQuality]);
}

#[tokio::test]
async fn end_to_end_selfie_no_face_short_circuits_with_low_quality() {
    let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_V2_YAML).unwrap());
    let ctx = Arc::new(
        CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_document_bytes(fixture_bytes("pos_01_centered.png"))
        .with_selfie_frames(vec![synthetic_selfie_png(10)])
        .with_engines(build_engines("3171011508900001", false, 0.96, false)),
    );

    let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
    let res = runner.run(&ctx).await;

    assert!(res.short_circuited);
    assert_eq!(
        res.outcomes[&CheckId::SelfieDetect].status,
        CheckStatus::Fail
    );
    assert!(!res.outcomes.contains_key(&CheckId::SelfieQuality));
    assert!(!res.outcomes.contains_key(&CheckId::PassiveLiveness));
    assert!(!res.outcomes.contains_key(&CheckId::FaceMatch));
    assert_eq!(res.decision.outcome, Outcome::Rejected);
    assert_eq!(res.decision.reason_codes, vec![ReasonCode::LowQuality]);
}
