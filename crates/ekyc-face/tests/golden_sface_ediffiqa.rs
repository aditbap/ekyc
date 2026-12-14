#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use ekyc_core::{
    Embedding, FaceDetector, FaceEmbedder, FaceQuality, Landmarks5, ModelId, RgbImage,
};
use ekyc_face::{
    EdiffiqaQuality, FaceMatcher, MatchVerdict, SFaceEmbedder, YuNetConfig, YuNetDetector,
};
use ekyc_imaging::align_face;
use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenEdiffiqa {
    input_landmarks: [[f32; 2]; 5],
    quality_score: f32,
}

#[derive(Debug, Deserialize)]
struct GoldenSFace {
    input_landmarks: [[f32; 2]; 5],
    embedding_dim: usize,
    embedding: Vec<f32>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load_rgb_image(path: &Path) -> RgbImage {
    let img = image::open(path).unwrap().to_rgb8();
    let (w, h) = img.dimensions();
    RgbImage::new(w, h, img.into_raw()).unwrap()
}

fn to_landmarks5(pts: [[f32; 2]; 5]) -> Landmarks5 {
    Landmarks5(pts.map(|p| (p[0], p[1])))
}

#[test]
fn ediffiqa_golden_parity_golden_landmarks_and_live_yunet() {
    let root = repo_root();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let models_dir = root.join("models").join("bin");
    let policy = LicensePolicy::production();

    let detector = YuNetDetector::from_manifest(
        &manifest,
        &models_dir,
        &policy,
        1,
        ExecutionProvider::Cpu,
        YuNetConfig::default(),
    )
    .unwrap();
    let quality =
        EdiffiqaQuality::from_manifest(&manifest, &models_dir, &policy, 1, ExecutionProvider::Cpu)
            .unwrap();
    quality.warm_up().unwrap();

    for case_id in ["001", "002", "003"] {
        let case_dir = root
            .join("tests")
            .join("golden")
            .join("face_quality_ediffiqa")
            .join(case_id);
        let img = load_rgb_image(&case_dir.join("input.png"));
        let expected: GoldenEdiffiqa =
            serde_json::from_str(&std::fs::read_to_string(case_dir.join("expected.json")).unwrap())
                .unwrap();

        // 1. Aligned from golden landmarks
        let aligned_golden = align_face(&img, &to_landmarks5(expected.input_landmarks)).unwrap();
        let score_golden = FaceQuality::score(&quality, &aligned_golden).unwrap();
        let diff_golden = (score_golden - expected.quality_score).abs();
        assert!(
            diff_golden <= 1e-3,
            "case {case_id} (golden landmarks): |{score_golden} - {}| = {diff_golden} > 1e-3",
            expected.quality_score
        );

        // 2. End-to-end smoke check with live YuNet detection + alignment
        // (upstream YuNet allows up to 2 px / 0.95 IoU drift vs Python cv2.resize)
        let faces = detector.detect(&img).unwrap();
        assert!(!faces.is_empty(), "case {case_id}: YuNet detected 0 faces");
        let aligned_live = align_face(&img, &faces[0].landmarks).unwrap();
        let score_live = FaceQuality::score(&quality, &aligned_live).unwrap();
        assert!(
            score_live.is_finite(),
            "case {case_id} (live YuNet): non-finite score {score_live}"
        );
        let diff_live = (score_live - expected.quality_score).abs();
        assert!(
            diff_live <= 0.01,
            "case {case_id} (live YuNet): |{score_live} - {}| = {diff_live} > 0.01",
            expected.quality_score
        );
    }
}

#[test]
fn sface_golden_parity_and_matcher_verdicts() {
    let root = repo_root();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let models_dir = root.join("models").join("bin");
    let policy = LicensePolicy::production();

    let detector = YuNetDetector::from_manifest(
        &manifest,
        &models_dir,
        &policy,
        1,
        ExecutionProvider::Cpu,
        YuNetConfig::default(),
    )
    .unwrap();
    let embedder =
        SFaceEmbedder::from_manifest(&manifest, &models_dir, &policy, 1, ExecutionProvider::Cpu)
            .unwrap();
    embedder.warm_up().unwrap();

    assert_eq!(
        embedder.model_id(),
        &ModelId {
            name: "face_recognition_sface".to_owned(),
            version: "2021dec".to_owned(),
        }
    );

    let mut embeddings = Vec::new();
    for case_id in ["001", "002", "003"] {
        let case_dir = root
            .join("tests")
            .join("golden")
            .join("face_recognition_sface")
            .join(case_id);
        let img = load_rgb_image(&case_dir.join("input.png"));
        let expected: GoldenSFace =
            serde_json::from_str(&std::fs::read_to_string(case_dir.join("expected.json")).unwrap())
                .unwrap();

        let aligned_golden = align_face(&img, &to_landmarks5(expected.input_landmarks)).unwrap();
        let emb_golden = embedder.embed(&aligned_golden).unwrap();
        assert_eq!(emb_golden.0.len(), expected.embedding_dim);

        let exp_emb = Embedding(expected.embedding).l2_normalize().unwrap();
        let cos_golden = emb_golden.cosine_similarity(&exp_emb).unwrap();
        assert!(
            cos_golden >= 0.999,
            "case {case_id} (golden landmarks): cosine={cos_golden} < 0.999"
        );

        let faces = detector.detect(&img).unwrap();
        assert!(!faces.is_empty(), "case {case_id}: YuNet detected 0 faces");
        let aligned_live = align_face(&img, &faces[0].landmarks).unwrap();
        let emb_live = embedder.embed(&aligned_live).unwrap();
        let cos_live = emb_live.cosine_similarity(&exp_emb).unwrap();
        assert!(
            cos_live >= 0.999,
            "case {case_id} (live YuNet): cosine={cos_live} < 0.999"
        );

        embeddings.push(emb_live);
    }

    let matcher = FaceMatcher::default();
    assert!(!matcher.config().calibrated);

    // 001 (david1) vs 002 (david2) -> Match
    let same_person = matcher.compare(&embeddings[0], &embeddings[1]).unwrap();
    assert_eq!(same_person.verdict, MatchVerdict::Match);
    assert!(!same_person.calibrated);
    assert_eq!(same_person.model_id, *embedder.model_id());

    // 001 (david1) vs 003 (grace_hopper) -> Mismatch
    let diff_person = matcher.compare(&embeddings[0], &embeddings[2]).unwrap();
    assert_eq!(diff_person.verdict, MatchVerdict::Mismatch);
}
