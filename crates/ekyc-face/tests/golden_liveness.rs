#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use ekyc_core::{BBox, FaceDetector, PassiveLiveness, RgbImage};
use ekyc_face::{FaceError, MiniFasNetLiveness, PassiveLivenessConfig, YuNetConfig, YuNetDetector};
use ekyc_inference::{
    ExecutionProvider, InferenceError, LicensePolicy, ModelManifest, verify_model_bytes,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenLiveness {
    input_bbox: [f32; 4],
    p_real: f32,
    scale: f32,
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

fn dev_noncommercial_policy() -> LicensePolicy {
    LicensePolicy {
        env: "dev".to_owned(),
        allow_noncommercial_models: true,
    }
}

#[test]
fn manifest_blocks_minifasnet_in_prod_policy() {
    let root = repo_root();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let entry = manifest.require("liveness_minifasnet").unwrap();
    assert!(!entry.commercial_ok);

    let prod_with_flag = LicensePolicy {
        env: "prod".to_owned(),
        allow_noncommercial_models: true,
    };
    let err = verify_model_bytes(entry, b"dummy", &prod_with_flag).unwrap_err();
    assert!(matches!(err, InferenceError::NonCommercialBlocked { .. }));
}

#[test]
#[ignore = "noncommercial"]
fn minifasnet_rejected_in_prod_even_when_allow_noncommercial_true() {
    let root = repo_root();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let models_dir = root.join("models").join("bin");
    let prod_with_flag = LicensePolicy {
        env: "prod".to_owned(),
        allow_noncommercial_models: true,
    };

    let err = MiniFasNetLiveness::from_manifest(
        &manifest,
        &models_dir,
        &prod_with_flag,
        1,
        ExecutionProvider::Cpu,
        PassiveLivenessConfig::default(),
    )
    .unwrap_err();

    assert!(matches!(
        err,
        FaceError::Inference(InferenceError::NonCommercialBlocked { .. })
    ));
}

#[test]
#[ignore = "noncommercial"]
fn minifasnet_golden_parity_all_cases() {
    let root = repo_root();
    let manifest = ModelManifest::from_file(root.join("models").join("manifest.toml")).unwrap();
    let models_dir = root.join("models").join("bin");

    let detector = YuNetDetector::from_manifest(
        &manifest,
        &models_dir,
        &LicensePolicy::production(),
        1,
        ExecutionProvider::Cpu,
        YuNetConfig::default(),
    )
    .unwrap();

    let liveness = MiniFasNetLiveness::from_manifest(
        &manifest,
        &models_dir,
        &dev_noncommercial_policy(),
        1,
        ExecutionProvider::Cpu,
        PassiveLivenessConfig::default(),
    )
    .unwrap();
    liveness.warm_up().unwrap();

    for case_id in ["001", "002", "003"] {
        let case_dir = root
            .join("tests")
            .join("golden")
            .join("liveness_minifas")
            .join(case_id);
        let img = load_rgb_image(&case_dir.join("input.png"));
        let expected: GoldenLiveness =
            serde_json::from_str(&std::fs::read_to_string(case_dir.join("expected.json")).unwrap())
                .unwrap();
        assert!((expected.scale - 2.7).abs() < 1e-6);

        // 1. Using golden input_bbox
        let golden_bbox = BBox {
            x: expected.input_bbox[0],
            y: expected.input_bbox[1],
            w: expected.input_bbox[2],
            h: expected.input_bbox[3],
        };
        let score_golden_bbox = liveness.score_face(&img, &golden_bbox).unwrap();
        let diff_bbox = (score_golden_bbox - expected.p_real).abs();
        assert!(
            diff_bbox <= 1e-3,
            "case {case_id} (golden bbox): |{score_golden_bbox} - {}| = {diff_bbox} > 1e-3",
            expected.p_real
        );

        // 2. End-to-end smoke check with live YuNet detection via PassiveLiveness trait
        // (upstream YuNet sub-pixel bbox drift can quantize integer crop_size by 1 px)
        let faces = detector.detect(&img).unwrap();
        assert!(!faces.is_empty(), "case {case_id}: YuNet detected 0 faces");
        let score_live = PassiveLiveness::score(&liveness, &img, &faces[0]).unwrap();
        assert!(
            score_live.is_finite() && (0.0..=1.0).contains(&score_live),
            "case {case_id} (live YuNet): invalid score {score_live}"
        );
        assert_eq!(
            score_live >= 0.5,
            expected.p_real >= 0.5,
            "case {case_id} (live YuNet): classification mismatch ({score_live} vs {})",
            expected.p_real
        );
        let diff_live = (score_live - expected.p_real).abs();
        assert!(
            diff_live <= 0.05,
            "case {case_id} (live YuNet): |{score_live} - {}| = {diff_live} > 0.05",
            expected.p_real
        );
    }
}
