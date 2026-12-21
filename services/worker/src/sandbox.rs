//! Deterministic mock ML engines for `EKYC_ENV=sandbox`.
//!
//! These engines implement the synchronous `ekyc_core` trait contracts without loading
//! ONNX Runtime models. Scenarios are driven deterministically by the average RGB pixel
//! color of the input image so any synthetic or solid-color test fixture can trigger
//! specific pipeline decisions without altering production code paths.
//!
//! Never enable `sandbox` mode in production.

use ekyc_core::{
    AlignedFace, BBox, DetectedFace, Embedding, FaceDetector, FaceEmbedder, FaceQuality,
    Landmarks5, ModelId, ModuleError, OcrEngine, PassiveLiveness, RgbImage, TextLine,
};
use ekyc_pipeline::PipelineEngines;
use std::sync::Arc;

/// Embedding vector dimensionality matching SFace (`face_recognition_sface`).
pub const SANDBOX_EMBEDDING_DIM: usize = 128;

/// Valid Kepmendagri NIK (`317101` = Gambir, Jakarta Pusat; Male, born `15-08-1990`).
pub const SANDBOX_VALID_NIK: &str = "3171011508900001";

/// Intentionally invalid NIK returned when the document image triggers [`SandboxTrigger::RedTrigger`].
pub const SANDBOX_INVALID_NIK: &str = "9999999999999999";

/// Standard ArcFace/SFace 5-point reference template coordinates inside a 112x112 frame.
const ARCFACE_REF_112: [(f32, f32); 5] = [
    (38.2946, 51.6963),
    (73.5318, 51.5014),
    (56.0252, 71.7366),
    (41.5493, 92.3655),
    (70.7299, 92.2041),
];

/// Deterministic test scenario inferred from an image's average RGB channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxTrigger {
    /// Dominant red (`r > 180.0 && g < 80.0 && b < 80.0`):
    /// - document image: returns invalid NIK (`NIK_INVALID` reject)
    /// - selfie image: returns low passive liveness `0.05` (`LIVENESS_FAILED` reject)
    RedTrigger,
    /// Dominant blue (`b > 180.0 && r < 80.0 && g < 80.0`):
    /// - selfie image: returns orthogonal embedding (cosine similarity `0.0`, `FACE_MISMATCH` reject)
    BlueTrigger,
    /// Dominant yellow (`r > 180.0 && g > 160.0 && b < 80.0`):
    /// - selfie image: returns borderline embedding (cosine similarity `0.30`, `FACE_BORDERLINE` review)
    YellowTrigger,
    /// All other images: clean pass defaults.
    Default,
}

/// Compute the mean `(r, g, b)` channel intensities in `[0.0, 255.0]` for `img`.
#[must_use]
pub fn average_rgb(img: &RgbImage) -> (f32, f32, f32) {
    let (pixels, _) = img.data.as_chunks::<3>();
    let count = pixels.len();
    if count == 0 {
        return (0.0, 0.0, 0.0);
    }

    let mut sum_r = 0_u64;
    let mut sum_g = 0_u64;
    let mut sum_b = 0_u64;
    for px in pixels {
        sum_r += u64::from(px[0]);
        sum_g += u64::from(px[1]);
        sum_b += u64::from(px[2]);
    }

    let denom = count as f32;
    (
        sum_r as f32 / denom,
        sum_g as f32 / denom,
        sum_b as f32 / denom,
    )
}

/// Classify `img` into a [`SandboxTrigger`] from its average pixel RGB color.
#[must_use]
pub fn classify_trigger(img: &RgbImage) -> SandboxTrigger {
    let (r, g, b) = average_rgb(img);
    if r > 180.0 && g < 80.0 && b < 80.0 {
        SandboxTrigger::RedTrigger
    } else if b > 180.0 && r < 80.0 && g < 80.0 {
        SandboxTrigger::BlueTrigger
    } else if r > 180.0 && g > 160.0 && b < 80.0 {
        SandboxTrigger::YellowTrigger
    } else {
        SandboxTrigger::Default
    }
}

/// Deterministic mock [`FaceDetector`] returning one centered face with valid 5-point landmarks.
#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxFaceDetector;

impl FaceDetector for SandboxFaceDetector {
    fn detect(&self, img: &RgbImage) -> Result<Vec<DetectedFace>, ModuleError> {
        if img.width == 0 || img.height == 0 {
            return Ok(Vec::new());
        }

        let w = img.width as f32;
        let h = img.height as f32;
        // Scale the 112x112 ArcFace template into a centered square occupying 60% of the short
        // edge so similarity alignment stays strictly inside source bounds without zero padding.
        let side = (w.min(h) * 0.6).max(1.0);
        let ox = (w - side) * 0.5;
        let oy = (h - side) * 0.5;
        let scale = side / 112.0;

        let landmarks =
            Landmarks5(ARCFACE_REF_112.map(|(lx, ly)| (ox + lx * scale, oy + ly * scale)));
        let bbox = BBox {
            x: ox,
            y: oy,
            w: side,
            h: side,
        };

        Ok(vec![DetectedFace {
            bbox,
            landmarks,
            score: 0.99,
        }])
    }
}

/// Deterministic mock [`FaceQuality`] always returning `0.85`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxFaceQuality;

impl FaceQuality for SandboxFaceQuality {
    fn score(&self, _aligned: &AlignedFace) -> Result<f32, ModuleError> {
        Ok(0.85)
    }
}

/// Deterministic mock [`PassiveLiveness`] returning `0.05` on red images and `0.95` otherwise.
#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxPassiveLiveness;

impl PassiveLiveness for SandboxPassiveLiveness {
    fn score(&self, img: &RgbImage, _face: &DetectedFace) -> Result<f32, ModuleError> {
        match classify_trigger(img) {
            SandboxTrigger::RedTrigger => Ok(0.05),
            SandboxTrigger::BlueTrigger
            | SandboxTrigger::YellowTrigger
            | SandboxTrigger::Default => Ok(0.95),
        }
    }
}

/// Deterministic mock [`FaceEmbedder`] returning 128-dim unit vectors keyed by crop color.
#[derive(Debug, Clone)]
pub struct SandboxFaceEmbedder {
    model_id: ModelId,
}

impl SandboxFaceEmbedder {
    /// Construct a new sandbox embedder tagged as `sandbox_face_embedder@v1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            model_id: ModelId {
                name: "sandbox_face_embedder".to_owned(),
                version: "v1".to_owned(),
            },
        }
    }
}

impl Default for SandboxFaceEmbedder {
    fn default() -> Self {
        Self::new()
    }
}

impl FaceEmbedder for SandboxFaceEmbedder {
    fn embed(&self, aligned: &AlignedFace) -> Result<Embedding, ModuleError> {
        let mut vec = vec![0.0_f32; SANDBOX_EMBEDDING_DIM];
        match classify_trigger(&aligned.image) {
            SandboxTrigger::BlueTrigger => {
                // Orthogonal to the default unit vector: cosine similarity 0.0 (FACE_MISMATCH).
                vec[1] = 1.0;
            }
            SandboxTrigger::YellowTrigger => {
                // Cosine similarity 0.30 vs default (between reject=0.250 and accept=0.363).
                let c0 = 0.30_f32;
                let c1 = (1.0_f32 - c0 * c0).sqrt();
                vec[0] = c0;
                vec[1] = c1;
            }
            SandboxTrigger::RedTrigger | SandboxTrigger::Default => {
                vec[0] = 1.0;
            }
        }
        Ok(Embedding(vec))
    }

    fn model_id(&self) -> &ModelId {
        &self.model_id
    }
}

/// Deterministic mock [`OcrEngine`] returning structured Indonesian KTP-el text lines.
#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxOcrEngine;

fn text_line(text: &str, x0: f32, y0: f32, x1: f32, y1: f32) -> TextLine {
    TextLine {
        text: text.to_owned(),
        confidence: 0.98,
        quad: [(x0, y0), (x1, y0), (x1, y1), (x0, y1)],
    }
}

impl OcrEngine for SandboxOcrEngine {
    fn recognize(&self, img: &RgbImage) -> Result<Vec<TextLine>, ModuleError> {
        let nik = match classify_trigger(img) {
            SandboxTrigger::RedTrigger => SANDBOX_INVALID_NIK,
            SandboxTrigger::BlueTrigger
            | SandboxTrigger::YellowTrigger
            | SandboxTrigger::Default => SANDBOX_VALID_NIK,
        };

        let nik_value = format!(": {nik}");
        Ok(vec![
            text_line("PROVINSI DKI JAKARTA", 220.0, 18.0, 496.0, 41.0),
            text_line("KOTA JAKARTA PUSAT", 244.0, 51.0, 465.0, 70.0),
            text_line("NIK", 38.0, 101.0, 84.0, 128.0),
            text_line(&nik_value, 210.0, 104.0, 431.0, 126.0),
            text_line("Nama", 37.0, 146.0, 86.0, 169.0),
            text_line(": SANDBOX USER", 208.0, 147.0, 380.0, 167.0),
            text_line("Tempat/Tgl Lahir", 38.0, 176.0, 163.0, 195.0),
            text_line(": JAKARTA, 15-08-1990", 210.0, 177.0, 410.0, 194.0),
            text_line("Jenis Kelamin", 38.0, 205.0, 143.0, 222.0),
            text_line(": LAKI-LAKI", 210.0, 205.0, 310.0, 222.0),
            text_line("Gol. Darah", 420.0, 205.0, 510.0, 222.0),
            text_line(": O", 525.0, 205.0, 560.0, 222.0),
            text_line("Alamat", 38.0, 234.0, 110.0, 251.0),
            text_line(": JL. SANDBOX NO. 1", 210.0, 234.0, 400.0, 251.0),
            text_line("RT/RW", 38.0, 263.0, 105.0, 280.0),
            text_line(": 001/001", 210.0, 263.0, 300.0, 280.0),
            text_line("Kel/Desa", 38.0, 292.0, 120.0, 309.0),
            text_line(": GAMBIR", 210.0, 292.0, 310.0, 309.0),
            text_line("Kecamatan", 38.0, 321.0, 130.0, 338.0),
            text_line(": GAMBIR", 210.0, 321.0, 310.0, 338.0),
            text_line("Agama", 38.0, 350.0, 105.0, 367.0),
            text_line(": ISLAM", 210.0, 350.0, 290.0, 367.0),
            text_line("Status Perkawinan", 38.0, 379.0, 175.0, 396.0),
            text_line(": BELUM KAWIN", 210.0, 379.0, 340.0, 396.0),
            text_line("Pekerjaan", 38.0, 408.0, 125.0, 425.0),
            text_line(": KARYAWAN SWASTA", 210.0, 408.0, 390.0, 425.0),
            text_line("Kewarganegaraan", 38.0, 437.0, 175.0, 454.0),
            text_line(": WNI", 210.0, 437.0, 270.0, 454.0),
            text_line("Berlaku Hingga", 38.0, 466.0, 160.0, 483.0),
            text_line(": SEUMUR HIDUP", 210.0, 466.0, 350.0, 483.0),
        ])
    }
}

/// Build a [`PipelineEngines`] bundle backed by deterministic sandbox mock engines.
#[must_use]
pub fn sandbox_pipeline_engines() -> PipelineEngines {
    PipelineEngines {
        face_detector: Some(Arc::new(SandboxFaceDetector)),
        face_quality: Some(Arc::new(SandboxFaceQuality)),
        passive_liveness: Some(Arc::new(SandboxPassiveLiveness)),
        face_embedder: Some(Arc::new(SandboxFaceEmbedder::new())),
        ocr_engine: Some(Arc::new(SandboxOcrEngine)),
        ..PipelineEngines::default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ekyc_core::{Gender, ReasonCode, SessionId, TenantId, Workflow, parse_nik};
    use ekyc_decision::{Outcome, Policy};
    use ekyc_document::parse_ktp;
    use ekyc_pipeline::{CheckContext, DagConfig, DagRunner, default_v1_checks};
    use image::codecs::png::PngEncoder;
    use image::{ColorType, ImageEncoder};
    use std::io::Cursor;

    const DEFAULT_POLICY_YAML: &str = include_str!("../../../policies/default-financial.yaml");

    fn solid_rgb(width: u32, height: u32, r: u8, g: u8, b: u8) -> RgbImage {
        let mut data = Vec::with_capacity((width * height * 3) as usize);
        for _ in 0..(width * height) {
            data.extend_from_slice(&[r, g, b]);
        }
        RgbImage::new(width, height, data).unwrap()
    }

    /// Generate a textured PNG centered around `(r, g, b)` so document quality checks
    /// (blur Laplacian variance, glare, luminance) and forgery heuristics pass cleanly.
    fn textured_png(width: u32, height: u32, base: (u8, u8, u8)) -> Vec<u8> {
        let mut data = vec![0_u8; (width * height * 3) as usize];
        let mut seed = 0x1234_5678_9ABC_DEF0_u64;
        for y in 0..height {
            for x in 0..width {
                // High-frequency deterministic pseudo-noise balanced around zero (amplitude +/-18)
                // preserves the mean RGB trigger color while passing blur variance checks.
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let delta = ((seed >> 58) as i16) - 31; // roughly [-31, +32]
                let n = (delta * 18) / 32;
                let idx = ((y * width + x) * 3) as usize;
                data[idx] = (i16::from(base.0) + n).clamp(0, 255) as u8;
                data[idx + 1] = (i16::from(base.1) + n).clamp(0, 255) as u8;
                data[idx + 2] = (i16::from(base.2) + n).clamp(0, 255) as u8;
            }
        }
        let mut buf = Cursor::new(Vec::new());
        PngEncoder::new(&mut buf)
            .write_image(&data, width, height, ColorType::Rgb8.into())
            .unwrap();
        buf.into_inner()
    }

    fn aligned_solid(r: u8, g: u8, b: u8) -> AlignedFace {
        AlignedFace::new(solid_rgb(AlignedFace::SIZE, AlignedFace::SIZE, r, g, b)).unwrap()
    }

    async fn run_sandbox_dag(
        doc_bytes: Vec<u8>,
        selfie_frames: Vec<Vec<u8>>,
    ) -> ekyc_decision::Decision {
        let policy = Arc::new(Policy::from_yaml_str(DEFAULT_POLICY_YAML).unwrap());
        let runner = DagRunner::new(default_v1_checks(), DagConfig::default()).unwrap();
        let ctx = Arc::new(
            CheckContext::new(
                SessionId::new(),
                TenantId::new(),
                Workflow::KtpSelfie,
                policy,
            )
            .with_document_bytes(doc_bytes)
            .with_selfie_frames(selfie_frames)
            .with_engines(sandbox_pipeline_engines()),
        );

        let report = runner.run(&ctx).await;
        assert!(
            !report.short_circuited,
            "sandbox DAG unexpectedly short-circuited: {:?}",
            report.decision
        );
        report.decision
    }

    #[test]
    fn classifies_all_trigger_colors() {
        assert_eq!(
            classify_trigger(&solid_rgb(16, 16, 220, 30, 30)),
            SandboxTrigger::RedTrigger
        );
        assert_eq!(
            classify_trigger(&solid_rgb(16, 16, 30, 30, 220)),
            SandboxTrigger::BlueTrigger
        );
        assert_eq!(
            classify_trigger(&solid_rgb(16, 16, 230, 210, 30)),
            SandboxTrigger::YellowTrigger
        );
        assert_eq!(
            classify_trigger(&solid_rgb(16, 16, 128, 128, 128)),
            SandboxTrigger::Default
        );
        assert_eq!(
            classify_trigger(&solid_rgb(16, 16, 40, 180, 60)),
            SandboxTrigger::Default
        );
    }

    #[test]
    fn valid_sandbox_nik_and_ocr_lines_parse_cleanly() {
        let engines = sandbox_pipeline_engines();
        let info = parse_nik(SANDBOX_VALID_NIK, &engines.wilayah).unwrap();
        assert_eq!(info.province, "31");
        assert_eq!(info.regency, "3171");
        assert_eq!(info.district, "317101");
        assert_eq!(info.gender, Gender::Male);
        assert_eq!(info.day, 15);
        assert_eq!(info.month, 8);
        assert_eq!(info.yy, 90);
        assert_eq!(info.serial, "0001");

        let lines = SandboxOcrEngine
            .recognize(&solid_rgb(64, 64, 120, 130, 140))
            .unwrap();
        let parsed = parse_ktp(&lines);
        assert_eq!(
            parsed.nik.as_ref().map(|r| r.expose().as_str()),
            Some(SANDBOX_VALID_NIK)
        );
        assert_eq!(
            parsed.nama.as_ref().map(|r| r.expose().as_str()),
            Some("SANDBOX USER")
        );
        assert_eq!(
            parsed.tanggal_lahir.as_ref().map(|r| r.expose().as_str()),
            Some("15-08-1990")
        );
        assert_eq!(parsed.jenis_kelamin, Some(Gender::Male));
        assert_eq!(parsed.provinsi.as_deref(), Some("DKI JAKARTA"));
        assert_eq!(parsed.kabupaten_kota.as_deref(), Some("KOTA JAKARTA PUSAT"));
        assert!(parsed.consistency > 0.95);
    }

    #[test]
    fn embedding_cosine_similarities_match_scenarios() {
        let embedder = SandboxFaceEmbedder::new();
        let doc_emb = embedder.embed(&aligned_solid(120, 120, 120)).unwrap();
        let default_emb = embedder.embed(&aligned_solid(110, 130, 110)).unwrap();
        let blue_emb = embedder.embed(&aligned_solid(20, 20, 220)).unwrap();
        let yellow_emb = embedder.embed(&aligned_solid(230, 210, 20)).unwrap();

        assert_eq!(doc_emb.0.len(), SANDBOX_EMBEDDING_DIM);
        assert!((doc_emb.cosine_similarity(&default_emb).unwrap() - 1.0).abs() < 1e-6);
        assert!(doc_emb.cosine_similarity(&blue_emb).unwrap().abs() < 1e-6);
        assert!((doc_emb.cosine_similarity(&yellow_emb).unwrap() - 0.30).abs() < 1e-5);
    }

    #[test]
    fn sandbox_pipeline_engines_populates_all_five_engines() {
        let engines = sandbox_pipeline_engines();
        assert!(engines.face_detector.is_some());
        assert!(engines.face_quality.is_some());
        assert!(engines.passive_liveness.is_some());
        assert!(engines.face_embedder.is_some());
        assert!(engines.ocr_engine.is_some());
    }

    #[tokio::test]
    async fn dag_produces_expected_outcomes_for_all_triggers() {
        let default_doc = textured_png(856, 540, (128, 128, 128));
        let default_selfie = textured_png(320, 320, (128, 128, 128));
        let red_doc = textured_png(856, 540, (220, 30, 30));
        let red_selfie = textured_png(320, 320, (220, 30, 30));
        let blue_selfie = textured_png(320, 320, (30, 30, 220));
        let yellow_selfie = textured_png(320, 320, (230, 210, 30));

        let approved = run_sandbox_dag(default_doc.clone(), vec![default_selfie.clone()]).await;
        assert_eq!(
            approved.outcome,
            Outcome::Approved,
            "expected Approved for default images, got {approved:?}"
        );
        assert!(approved.reason_codes.is_empty());

        let liveness_fail = run_sandbox_dag(default_doc.clone(), vec![red_selfie]).await;
        assert_eq!(liveness_fail.outcome, Outcome::Rejected);
        assert!(
            liveness_fail
                .reason_codes
                .contains(&ReasonCode::LivenessFailed),
            "got {liveness_fail:?}"
        );

        let face_mismatch = run_sandbox_dag(default_doc.clone(), vec![blue_selfie]).await;
        assert_eq!(face_mismatch.outcome, Outcome::Rejected);
        assert!(
            face_mismatch
                .reason_codes
                .contains(&ReasonCode::FaceMismatch),
            "got {face_mismatch:?}"
        );

        let face_borderline = run_sandbox_dag(default_doc, vec![yellow_selfie]).await;
        assert_eq!(face_borderline.outcome, Outcome::ManualReview);
        assert!(
            face_borderline
                .reason_codes
                .contains(&ReasonCode::FaceBorderline),
            "got {face_borderline:?}"
        );

        let nik_invalid = run_sandbox_dag(red_doc, vec![default_selfie]).await;
        assert_eq!(nik_invalid.outcome, Outcome::Rejected);
        assert!(
            nik_invalid.reason_codes.contains(&ReasonCode::NikInvalid),
            "got {nik_invalid:?}"
        );
    }
}
