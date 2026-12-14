//! PP-OCRv4 text detection (`det`) and recognition (`rec`) pipeline.

pub mod det;
pub mod rec;

use std::path::Path;

use ekyc_core::{ModuleError, OcrEngine, RgbImage, TextLine};
use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};

use crate::error::DocumentError;
pub use det::{DetectedTextBox, PPOCR_DET_MODEL_NAME, PpOcrDetConfig, PpOcrDetector};
pub use rec::{PPOCR_REC_MODEL_NAME, PpOcrRecognizer, parse_dict_str};

/// Combined PP-OCRv4 text detection and recognition engine implementing [`OcrEngine`].
#[derive(Debug, Clone)]
pub struct PpOcrEngine {
    det: PpOcrDetector,
    rec: PpOcrRecognizer,
}

impl PpOcrEngine {
    /// Construct an engine from pre-initialized detector and recognizer instances.
    #[must_use]
    pub fn new(det: PpOcrDetector, rec: PpOcrRecognizer) -> Self {
        Self { det, rec }
    }

    /// Load both `ocr_ppocr_det` and `ocr_ppocr_rec` from `manifest` under `models_dir`.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
    ) -> Result<Self, DocumentError> {
        let det = PpOcrDetector::from_manifest(
            manifest,
            models_dir,
            policy,
            threads,
            ep,
            PpOcrDetConfig::default(),
        )?;
        let rec = PpOcrRecognizer::from_manifest(manifest, models_dir, policy, threads, ep)?;
        Ok(Self::new(det, rec))
    }

    /// Warm up both detection and recognition ONNX Runtime session pools.
    pub fn warm_up(&self) -> Result<(), DocumentError> {
        self.det.warm_up()?;
        self.rec.warm_up()?;
        Ok(())
    }

    /// Access the underlying text detector.
    #[must_use]
    pub fn detector(&self) -> &PpOcrDetector {
        &self.det
    }

    /// Access the underlying text recognizer.
    #[must_use]
    pub fn recognizer(&self) -> &PpOcrRecognizer {
        &self.rec
    }

    /// Run PP-OCRv4 detection followed by CTC recognition, returning [`DocumentError`] on failure.
    pub fn recognize_document(&self, img: &RgbImage) -> Result<Vec<TextLine>, DocumentError> {
        let boxes = self.det.detect(img)?;
        self.rec.recognize_boxes(img, &boxes)
    }
}

impl OcrEngine for PpOcrEngine {
    fn recognize(&self, img: &RgbImage) -> Result<Vec<TextLine>, ModuleError> {
        self.recognize_document(img).map_err(ModuleError::from)
    }
}
