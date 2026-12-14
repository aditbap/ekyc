#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use ekyc_core::{BBox, DetectedFace, FaceDetector, RgbImage};
use ekyc_face::{YuNetConfig, YuNetDetector};
use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenFace {
    bbox: [f32; 4],
    landmarks: [[f32; 2]; 5],
    score: f32,
}

#[derive(Debug, Deserialize)]
struct GoldenYuNet {
    faces: Vec<GoldenFace>,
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

fn build_detector() -> YuNetDetector {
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
    detector.warm_up().unwrap();
    detector
}

fn best_match<'a>(expected: &BBox, candidates: &'a [DetectedFace]) -> &'a DetectedFace {
    candidates
        .iter()
        .max_by(|a, b| expected.iou(&a.bbox).total_cmp(&expected.iou(&b.bbox)))
        .unwrap()
}

fn assert_case_parity(detector: &YuNetDetector, case_id: &str) {
    let case_dir = repo_root()
        .join("tests")
        .join("golden")
        .join("face_detection_yunet")
        .join(case_id);
    let img = load_rgb_image(&case_dir.join("input.png"));
    let expected: GoldenYuNet =
        serde_json::from_str(&std::fs::read_to_string(case_dir.join("expected.json")).unwrap())
            .unwrap();

    let detected = FaceDetector::detect(detector, &img).unwrap();
    assert_eq!(
        detected.len(),
        expected.faces.len(),
        "case {case_id}: expected {} faces, got {}",
        expected.faces.len(),
        detected.len()
    );

    for (idx, exp) in expected.faces.iter().enumerate() {
        let exp_bbox = BBox {
            x: exp.bbox[0],
            y: exp.bbox[1],
            w: exp.bbox[2],
            h: exp.bbox[3],
        };
        let matched = best_match(&exp_bbox, &detected);
        let iou = exp_bbox.iou(&matched.bbox);
        assert!(
            iou >= 0.95,
            "case {case_id} face {idx}: bbox IoU {iou:.6} < 0.95 (expected={exp_bbox:?}, got={:?})",
            matched.bbox
        );

        assert!(
            (matched.score - exp.score).abs() < 0.02,
            "case {case_id} face {idx}: score drift {} vs {}",
            matched.score,
            exp.score
        );

        let mut max_lm_err = 0.0_f32;
        for (k, exp_pt) in exp.landmarks.iter().enumerate() {
            let got_pt = matched.landmarks.0[k];
            let err = ((got_pt.0 - exp_pt[0]).powi(2) + (got_pt.1 - exp_pt[1]).powi(2)).sqrt();
            max_lm_err = max_lm_err.max(err);
        }
        assert!(
            max_lm_err <= 2.0,
            "case {case_id} face {idx}: max landmark error {max_lm_err:.4} px > 2.0 px"
        );
    }
}

#[test]
fn yunet_golden_parity_all_cases() {
    let detector = build_detector();
    for case_id in ["001", "002", "003", "004"] {
        assert_case_parity(&detector, case_id);
    }
}
