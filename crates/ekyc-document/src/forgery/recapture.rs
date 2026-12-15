//! ONNX MobileNetV3-Small document recapture CNN wrapper (`doc_recapture_v1`, contract `recapture_v1`).

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use ekyc_core::{
    ForgerySignal, ModelRef, ModuleError, NormalizedDocument, ReasonCode, RgbImage, SignalResult,
};
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, InferenceError, LicensePolicy, ModelManifest, SessionPool,
    rgb_to_nchw_normalized,
};
use ndarray::Array4;
use ort::value::TensorRef;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::DocumentError;
use crate::ocr::det::resize_rgb_bilinear;

use super::validate_image_dimensions;

/// Manifest model name for the 3-class document recapture CNN (`doc_recapture_v1`).
pub const RECAPTURE_MODEL_NAME: &str = "doc_recapture_v1";

/// Square spatial input dimension (`224x224`) expected by `doc_recapture_v1`.
pub const RECAPTURE_INPUT_SIZE: u32 = 224;

const RECAPTURE_INPUT_NAME: &str = "input";
const RECAPTURE_OUTPUT_NAME: &str = "logits";
const IMAGENET_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
const IMAGENET_STD: [f32; 3] = [0.229, 0.224, 0.225];

/// Predicted document capture class emitted by [`RecaptureClassifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecaptureClass {
    /// Original physical document photographed directly (not recaptured).
    Genuine,
    /// Document photographed from a digital screen (monitor, phone, tablet, laptop).
    Screen,
    /// Document photographed from a printed copy (inkjet, laser, or forged print).
    Print,
}

impl RecaptureClass {
    /// Canonical lowercase class label (`"genuine"`, `"screen"`, `"print"`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Genuine => "genuine",
            Self::Screen => "screen",
            Self::Print => "print",
        }
    }
}

impl fmt::Display for RecaptureClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for [`RecaptureClassifier`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RecaptureConfig {
    /// Decision threshold on `recapture_score = P(screen) + P(print)` (default: `0.50`).
    pub recapture_threshold: f32,
}

impl Default for RecaptureConfig {
    fn default() -> Self {
        Self {
            recapture_threshold: 0.50,
        }
    }
}

impl RecaptureConfig {
    /// Validate that `recapture_threshold` is finite and within `[0.0, 1.0]`.
    pub fn validate(&self) -> Result<(), DocumentError> {
        if !self.recapture_threshold.is_finite() || !(0.0..=1.0).contains(&self.recapture_threshold)
        {
            return Err(DocumentError::Core(ModuleError::InvalidInput(format!(
                "RecaptureConfig.recapture_threshold must be finite in [0.0, 1.0], got {}",
                self.recapture_threshold
            ))));
        }
        Ok(())
    }
}

/// Output of [`RecaptureClassifier::predict`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RecapturePrediction {
    /// Argmax class across `[Genuine, Screen, Print]`.
    pub class: RecaptureClass,
    /// Softmax class probabilities ordered as `[P(genuine), P(screen), P(print)]`.
    pub probabilities: [f32; 3],
    /// Combined recapture probability `P(screen) + P(print)` clamped to `[0.0, 1.0]`.
    pub recapture_score: f32,
}

/// ONNX MobileNetV3-Small 3-class document recapture classifier (`[1, 3, 224, 224]` ImageNet RGB -> `logits [1, 3]`).
#[derive(Debug, Clone)]
pub struct RecaptureClassifier {
    pool: Arc<SessionPool>,
    config: RecaptureConfig,
}

impl RecaptureClassifier {
    /// Wrap an existing [`SessionPool`] loaded with `doc_recapture_v1`.
    #[must_use]
    pub fn new(pool: Arc<SessionPool>, config: RecaptureConfig) -> Self {
        Self { pool, config }
    }

    /// Load `doc_recapture_v1` from `manifest` under `models_dir` after verifying license and SHA-256.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
        config: RecaptureConfig,
    ) -> Result<Self, DocumentError> {
        config.validate()?;
        let entry = manifest.require(RECAPTURE_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = Arc::new(SessionPool::load_model(
            entry,
            &model_path,
            policy,
            threads,
            ep,
        )?);
        Ok(Self::new(pool, config))
    }

    /// Prime ONNX Runtime buffers with a zeroed `[1, 3, 224, 224]` input tensor.
    pub fn warm_up(&self) -> Result<(), DocumentError> {
        let size = RECAPTURE_INPUT_SIZE as usize;
        self.pool
            .warm_up(RECAPTURE_INPUT_NAME, &[1, 3, size, size])?;
        Ok(())
    }

    /// Loaded model provenance metadata.
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        self.pool.model_ref()
    }

    /// Active recapture classifier configuration.
    #[must_use]
    pub fn config(&self) -> &RecaptureConfig {
        &self.config
    }

    /// Run 3-class recapture inference on an RGB8 document image.
    pub fn predict(&self, img: &RgbImage) -> Result<RecapturePrediction, DocumentError> {
        let input_tensor = preprocess_recapture(img)?;
        let tensor_ref = TensorRef::from_array_view(&input_tensor).map_err(InferenceError::from)?;

        let mut session = self.pool.checkout()?;
        let outputs = session.run(ort::inputs![RECAPTURE_INPUT_NAME => tensor_ref])?;
        let value = outputs.get(RECAPTURE_OUTPUT_NAME).ok_or_else(|| {
            DocumentError::Core(ModuleError::Model(format!(
                "missing recapture CNN output tensor '{RECAPTURE_OUTPUT_NAME}'"
            )))
        })?;
        let (_shape, data) = value.try_extract_tensor::<f32>()?;
        if data.len() != 3 {
            return Err(DocumentError::Core(ModuleError::Model(format!(
                "recapture CNN output expected 3 logits, got {}",
                data.len()
            ))));
        }

        let probabilities = softmax_3([data[0], data[1], data[2]])?;
        let class = argmax_class(probabilities);
        let recapture_score = (probabilities[1] + probabilities[2]).clamp(0.0, 1.0);

        debug!(
            predicted_class = class.as_str(),
            recapture_score, "recapture CNN prediction completed"
        );

        Ok(RecapturePrediction {
            class,
            probabilities,
            recapture_score,
        })
    }
}

impl ForgerySignal for RecaptureClassifier {
    fn name(&self) -> &'static str {
        "recapture_cnn"
    }

    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError> {
        self.config.validate()?;
        let pred = self.predict(&doc.image)?;
        let flagged = pred.recapture_score >= self.config.recapture_threshold;
        let reason = if flagged {
            Some(ReasonCode::DocumentRecaptured)
        } else {
            None
        };
        let details = serde_json::json!({
            "predicted_class": pred.class.as_str(),
            "p_genuine": pred.probabilities[0],
            "p_screen": pred.probabilities[1],
            "p_print": pred.probabilities[2],
            "threshold": self.config.recapture_threshold,
        });

        Ok(SignalResult {
            score: pred.recapture_score,
            flagged,
            reason,
            details,
        })
    }
}

/// Bilinear-resize `img` to `224x224` RGB and apply ImageNet normalization into `[1, 3, 224, 224]` NCHW `f32`.
pub fn preprocess_recapture(img: &RgbImage) -> Result<Array4<f32>, DocumentError> {
    let _ = validate_image_dimensions(img, 1, 1)?;
    let resized = resize_rgb_bilinear(img, RECAPTURE_INPUT_SIZE, RECAPTURE_INPUT_SIZE)?;
    Ok(rgb_to_nchw_normalized(
        &resized,
        ChannelOrder::Rgb,
        IMAGENET_MEAN,
        IMAGENET_STD,
    )?)
}

/// Numerically stable 3-class softmax returning `[P(genuine), P(screen), P(print)]`.
pub fn softmax_3(logits: [f32; 3]) -> Result<[f32; 3], DocumentError> {
    if logits.iter().any(|v| !v.is_finite()) {
        return Err(DocumentError::Core(ModuleError::Model(
            "non-finite logits in recapture softmax_3".to_owned(),
        )));
    }
    let max_logit = logits[0].max(logits[1]).max(logits[2]);
    let e0 = (logits[0] - max_logit).exp();
    let e1 = (logits[1] - max_logit).exp();
    let e2 = (logits[2] - max_logit).exp();
    let sum = e0 + e1 + e2;
    if !sum.is_finite() || sum <= 0.0 {
        return Err(DocumentError::Core(ModuleError::Model(
            "invalid softmax denominator in recapture classifier".to_owned(),
        )));
    }
    Ok([e0 / sum, e1 / sum, e2 / sum])
}

fn argmax_class(probs: [f32; 3]) -> RecaptureClass {
    if probs[1] >= probs[0] && probs[1] >= probs[2] {
        RecaptureClass::Screen
    } else if probs[2] >= probs[0] && probs[2] >= probs[1] {
        RecaptureClass::Print
    } else {
        RecaptureClass::Genuine
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ekyc_inference::ModelEntry;
    use std::sync::atomic::{AtomicU64, Ordering};

    // Minimal opset-9 ONNX graph:
    //   input "input" [1, 3, 224, 224] -> ReduceMean(axes=[2, 3], keepdims=0) -> output "logits" [1, 3].
    // Because ImageNet-normalized R, G, B channel means map directly to logits [c0, c1, c2],
    // solid red -> Genuine, solid green -> Screen, solid blue -> Print.
    const SYNTHETIC_RECAPTURE_ONNX: &[u8] = &[
        0x08, 0x07, 0x12, 0x09, 0x65, 0x6b, 0x79, 0x63, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x3a, 0x8a,
        0x01, 0x0a, 0x3b, 0x0a, 0x05, 0x69, 0x6e, 0x70, 0x75, 0x74, 0x12, 0x06, 0x6c, 0x6f, 0x67,
        0x69, 0x74, 0x73, 0x22, 0x0a, 0x52, 0x65, 0x64, 0x75, 0x63, 0x65, 0x4d, 0x65, 0x61, 0x6e,
        0x2a, 0x0d, 0x0a, 0x04, 0x61, 0x78, 0x65, 0x73, 0x40, 0x02, 0x40, 0x03, 0xa0, 0x01, 0x07,
        0x2a, 0x0f, 0x0a, 0x08, 0x6b, 0x65, 0x65, 0x70, 0x64, 0x69, 0x6d, 0x73, 0x18, 0x00, 0xa0,
        0x01, 0x02, 0x12, 0x0e, 0x74, 0x65, 0x73, 0x74, 0x5f, 0x72, 0x65, 0x63, 0x61, 0x70, 0x74,
        0x75, 0x72, 0x65, 0x5a, 0x21, 0x0a, 0x05, 0x69, 0x6e, 0x70, 0x75, 0x74, 0x12, 0x18, 0x0a,
        0x16, 0x08, 0x01, 0x12, 0x12, 0x0a, 0x02, 0x08, 0x01, 0x0a, 0x02, 0x08, 0x03, 0x0a, 0x03,
        0x08, 0xe0, 0x01, 0x0a, 0x03, 0x08, 0xe0, 0x01, 0x62, 0x18, 0x0a, 0x06, 0x6c, 0x6f, 0x67,
        0x69, 0x74, 0x73, 0x12, 0x0e, 0x0a, 0x0c, 0x08, 0x01, 0x12, 0x08, 0x0a, 0x02, 0x08, 0x01,
        0x0a, 0x02, 0x08, 0x03, 0x42, 0x04, 0x0a, 0x00, 0x10, 0x09,
    ];
    const SYNTHETIC_RECAPTURE_SHA256: &str =
        "0906d8a4c92105fcfefd650b640225ad83caa3be79b7e22a61c68c24448a000a";

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn load_synthetic_classifier(
        config: RecaptureConfig,
    ) -> (RecaptureClassifier, std::path::PathBuf) {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_dir = std::env::temp_dir().join(format!(
            "ekyc_recapture_test_{}_{}",
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let model_path = tmp_dir.join("synthetic_recapture.onnx");
        std::fs::write(&model_path, SYNTHETIC_RECAPTURE_ONNX).unwrap();

        let entry = ModelEntry {
            name: RECAPTURE_MODEL_NAME.to_owned(),
            version: "test".to_owned(),
            file: "synthetic_recapture.onnx".to_owned(),
            url: "https://example.invalid/synthetic_recapture.onnx".to_owned(),
            sha256: SYNTHETIC_RECAPTURE_SHA256.to_owned(),
            source: "synthetic-test".to_owned(),
            code_license: "Apache-2.0".to_owned(),
            weights_license: "Apache-2.0".to_owned(),
            training_data: "Synthetic".to_owned(),
            attribution: String::new(),
            commercial_ok: true,
            reviewed_by: "test".to_owned(),
            reviewed_at: "2026-12-16".to_owned(),
            input_contract: "recapture_v1".to_owned(),
        };

        let pool = Arc::new(
            SessionPool::load_model(
                &entry,
                &model_path,
                &LicensePolicy::production(),
                1,
                ExecutionProvider::Cpu,
            )
            .unwrap(),
        );

        (RecaptureClassifier::new(pool, config), tmp_dir)
    }

    fn solid_image(width: u32, height: u32, rgb: [u8; 3]) -> RgbImage {
        let px_count = (width as usize) * (height as usize);
        let mut data = Vec::with_capacity(px_count * 3);
        for _ in 0..px_count {
            data.extend_from_slice(&rgb);
        }
        RgbImage::new(width, height, data).unwrap()
    }

    #[test]
    fn forgery_recapture_imagenet_preprocessing_and_softmax_3() {
        // Constant [255, 0, 128] image resized from 320x200 to 224x224 preserves exact pixel values.
        let img = solid_image(320, 200, [255, 0, 128]);
        let tensor = preprocess_recapture(&img).unwrap();
        assert_eq!(tensor.shape(), &[1, 3, 224, 224]);

        let expected_r = (1.0_f32 - IMAGENET_MEAN[0]) / IMAGENET_STD[0];
        let expected_g = (0.0_f32 - IMAGENET_MEAN[1]) / IMAGENET_STD[1];
        let expected_b = (128.0_f32 / 255.0 - IMAGENET_MEAN[2]) / IMAGENET_STD[2];

        assert!((tensor[[0, 0, 0, 0]] - expected_r).abs() < 1e-5);
        assert!((tensor[[0, 1, 112, 112]] - expected_g).abs() < 1e-5);
        assert!((tensor[[0, 2, 223, 223]] - expected_b).abs() < 1e-5);

        // Softmax stability on large logits and sum-to-1 invariant.
        let probs = softmax_3([1000.0, 999.0, 998.0]).unwrap();
        assert!(probs.iter().all(|p| p.is_finite() && *p > 0.0));
        assert!((probs[0] + probs[1] + probs[2] - 1.0).abs() < 1e-6);
        assert!(probs[0] > probs[1] && probs[1] > probs[2]);

        // Equal logits -> uniform 1/3.
        let uniform = softmax_3([2.0, 2.0, 2.0]).unwrap();
        for p in uniform {
            assert!((p - 1.0 / 3.0).abs() < 1e-6);
        }

        // Non-finite logits fail closed.
        assert!(softmax_3([f32::NAN, 0.0, 1.0]).is_err());
        assert!(softmax_3([0.0, f32::INFINITY, 1.0]).is_err());
    }

    #[test]
    fn forgery_recapture_classifier_predicts_genuine_screen_print_and_evaluates_signal() {
        let (classifier, tmp_dir) = load_synthetic_classifier(RecaptureConfig::default());
        classifier.warm_up().unwrap();
        assert_eq!(classifier.model_ref().name, RECAPTURE_MODEL_NAME);
        assert_eq!(classifier.name(), "recapture_cnn");

        // 1. Red KTP-dimension image (856x540) -> Genuine, not flagged.
        let genuine_img = solid_image(856, 540, [255, 0, 0]);
        let genuine_pred = classifier.predict(&genuine_img).unwrap();
        assert_eq!(genuine_pred.class, RecaptureClass::Genuine);
        assert!(genuine_pred.probabilities[0] > 0.90);
        assert!(genuine_pred.recapture_score < 0.10);

        let genuine_doc = NormalizedDocument {
            image: genuine_img,
            raw_bytes: None,
        };
        let genuine_sig = classifier.evaluate(&genuine_doc).unwrap();
        assert!(!genuine_sig.flagged);
        assert_eq!(genuine_sig.reason, None);
        assert!((genuine_sig.score - genuine_pred.recapture_score).abs() < 1e-6);
        assert_eq!(genuine_sig.details["predicted_class"], "genuine");
        assert_eq!(genuine_sig.details["threshold"], 0.5);

        // 2. Green image -> Screen, flagged with DocumentRecaptured.
        let screen_img = solid_image(400, 250, [0, 255, 0]);
        let screen_pred = classifier.predict(&screen_img).unwrap();
        assert_eq!(screen_pred.class, RecaptureClass::Screen);
        assert!(screen_pred.probabilities[1] > 0.90);
        assert!(screen_pred.recapture_score > 0.90);

        let screen_doc = NormalizedDocument {
            image: screen_img,
            raw_bytes: None,
        };
        let screen_sig = classifier.evaluate(&screen_doc).unwrap();
        assert!(screen_sig.flagged);
        assert_eq!(screen_sig.reason, Some(ReasonCode::DocumentRecaptured));
        assert_eq!(screen_sig.details["predicted_class"], "screen");

        // 3. Blue image -> Print, flagged with DocumentRecaptured.
        let print_img = solid_image(224, 224, [0, 0, 255]);
        let print_pred = classifier.predict(&print_img).unwrap();
        assert_eq!(print_pred.class, RecaptureClass::Print);
        assert!(print_pred.probabilities[2] > 0.90);
        assert!(print_pred.recapture_score > 0.90);

        let print_doc = NormalizedDocument {
            image: print_img,
            raw_bytes: None,
        };
        let print_sig = classifier.evaluate(&print_doc).unwrap();
        assert!(print_sig.flagged);
        assert_eq!(print_sig.reason, Some(ReasonCode::DocumentRecaptured));
        assert_eq!(print_sig.details["predicted_class"], "print");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn forgery_recapture_rejects_invalid_inputs_and_configs() {
        let invalid_cfg = RecaptureConfig {
            recapture_threshold: f32::NAN,
        };
        assert!(invalid_cfg.validate().is_err());
        assert!(
            RecaptureConfig {
                recapture_threshold: 1.5
            }
            .validate()
            .is_err()
        );

        let (classifier, tmp_dir) = load_synthetic_classifier(invalid_cfg);
        let valid_doc = NormalizedDocument {
            image: solid_image(224, 224, [255, 0, 0]),
            raw_bytes: None,
        };
        assert!(matches!(
            classifier.evaluate(&valid_doc),
            Err(ModuleError::InvalidInput(_))
        ));

        let bad_img = RgbImage {
            width: 64,
            height: 64,
            data: vec![0; 10],
        };
        assert!(matches!(
            classifier.predict(&bad_img),
            Err(DocumentError::Core(ModuleError::InvalidInput(_)))
        ));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
