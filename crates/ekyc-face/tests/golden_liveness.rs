#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ekyc_core::{BBox, FaceDetector, PassiveLiveness, RgbImage};
use ekyc_face::{FaceError, MiniFasNetLiveness, PassiveLivenessConfig, YuNetConfig, YuNetDetector};
use ekyc_inference::{
    ExecutionProvider, InferenceError, LicensePolicy, ModelManifest, verify_model_bytes,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenMultiScale {
    scales: Vec<f32>,
    per_scale: BTreeMap<String, f32>,
    ensemble_mean: f32,
}

#[derive(Debug, Deserialize)]
struct GoldenLiveness {
    input_bbox: [f32; 4],
    p_real: f32,
    scale: f32,
    multi_scale: GoldenMultiScale,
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
    assert_eq!(liveness.config().scales, vec![1.0, 2.7, 4.0]);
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
        assert_eq!(expected.multi_scale.scales, vec![1.0, 2.7, 4.0]);

        // 1. Per-scale and ensemble mean parity using golden input_bbox
        let golden_bbox = BBox {
            x: expected.input_bbox[0],
            y: expected.input_bbox[1],
            w: expected.input_bbox[2],
            h: expected.input_bbox[3],
        };
        let per_scale = liveness.score_face_per_scale(&img, &golden_bbox).unwrap();
        assert_eq!(per_scale.len(), 3);
        for &(scale, rust_p_real) in &per_scale {
            let key = format!("{scale:.1}");
            let golden_scale = expected
                .multi_scale
                .per_scale
                .get(&key)
                .copied()
                .unwrap_or_else(|| panic!("case {case_id}: missing golden scale '{key}'"));
            let diff = (rust_p_real - golden_scale).abs();
            eprintln!(
                "case={case_id} scale={key} rust={rust_p_real:.6} golden={golden_scale:.6} abs_diff={diff:.2e}"
            );
            assert!(
                diff <= 1e-3,
                "case {case_id} scale {key} (golden bbox): |{rust_p_real} - {golden_scale}| = {diff} > 1e-3"
            );
            if (scale - 2.7).abs() < 1e-6 {
                let diff_single = (rust_p_real - expected.p_real).abs();
                assert!(
                    diff_single <= 1e-3,
                    "case {case_id} single-scale 2.7: |{rust_p_real} - {}| = {diff_single} > 1e-3",
                    expected.p_real
                );
            }
        }

        let score_golden_bbox = liveness.score_face(&img, &golden_bbox).unwrap();
        let diff_ensemble = (score_golden_bbox - expected.multi_scale.ensemble_mean).abs();
        eprintln!(
            "case={case_id} ensemble_mean rust={score_golden_bbox:.6} golden={:.6} abs_diff={diff_ensemble:.2e}",
            expected.multi_scale.ensemble_mean
        );
        assert!(
            diff_ensemble <= 1e-3,
            "case {case_id} ensemble_mean (golden bbox): |{score_golden_bbox} - {}| = {diff_ensemble} > 1e-3",
            expected.multi_scale.ensemble_mean
        );

        // 2. End-to-end smoke check with live YuNet detection via score_per_scale + PassiveLiveness trait
        // (upstream YuNet sub-pixel bbox drift can quantize integer crop_size by 1 px)
        let faces = detector.detect(&img).unwrap();
        assert!(!faces.is_empty(), "case {case_id}: YuNet detected 0 faces");
        let live_per_scale = liveness.score_per_scale(&img, &faces[0]).unwrap();
        assert_eq!(live_per_scale.len(), 3);
        let score_live = PassiveLiveness::score(&liveness, &img, &faces[0]).unwrap();
        assert!(
            score_live.is_finite() && (0.0..=1.0).contains(&score_live),
            "case {case_id} (live YuNet): invalid score {score_live}"
        );
        assert_eq!(
            score_live >= 0.5,
            expected.multi_scale.ensemble_mean >= 0.5,
            "case {case_id} (live YuNet): classification mismatch ({score_live} vs {})",
            expected.multi_scale.ensemble_mean
        );
        let diff_live = (score_live - expected.multi_scale.ensemble_mean).abs();
        eprintln!(
            "case={case_id} live_yunet={score_live:.6} golden_ensemble={:.6} abs_diff={diff_live:.2e}",
            expected.multi_scale.ensemble_mean
        );
        assert!(
            diff_live <= 0.05,
            "case {case_id} (live YuNet): |{score_live} - {}| = {diff_live} > 0.05",
            expected.multi_scale.ensemble_mean
        );
    }
}
