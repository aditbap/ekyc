//! eDifFIQA(T) ONNX face image quality assessor (`ediffiqa_tiny_jun2024.onnx`, contract `ediffiqa_v1`).

use std::path::Path;
use std::sync::Arc;

use ekyc_core::{AlignedFace, FaceQuality, ModelRef, ModuleError};
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, LicensePolicy, ModelManifest, SessionPool,
    rgb_to_nchw_normalized,
};
use ort::value::TensorRef;
use tracing::debug;

use crate::error::FaceError;

/// Manifest model name for eDifFIQA(T) face image quality assessment.
pub const EDIFFIQA_MODEL_NAME: &str = "face_quality_ediffiqa";

/// eDifFIQA(T) ONNX face image quality assessor (`[1, 3, 112, 112]` RGB normalized to `[-1, 1]`).
#[derive(Debug, Clone)]
pub struct EdiffiqaQuality {
    pool: Arc<SessionPool>,
}

impl EdiffiqaQuality {
    /// Wrap an existing [`SessionPool`] loaded with `face_quality_ediffiqa`.
    #[must_use]
    pub fn new(pool: Arc<SessionPool>) -> Self {
        Self { pool }
    }

    /// Load `face_quality_ediffiqa` from `manifest` + `models_dir` after verifying license and SHA-256.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
    ) -> Result<Self, FaceError> {
        let entry = manifest.require(EDIFFIQA_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = Arc::new(SessionPool::load_model(
            entry,
            &model_path,
            policy,
            threads,
            ep,
        )?);
        Ok(Self::new(pool))
    }

    /// Prime ONNX Runtime buffers with a zeroed `[1, 3, 112, 112]` input tensor.
    pub fn warm_up(&self) -> Result<(), FaceError> {
        let size = AlignedFace::SIZE as usize;
        self.pool.warm_up("input", &[1, 3, size, size])?;
        Ok(())
    }

    /// Loaded model provenance metadata.
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        self.pool.model_ref()
    }

    /// Compute the scalar quality score for an aligned 112x112 face crop (higher is better).
    pub fn assess(&self, aligned: &AlignedFace) -> Result<f32, FaceError> {
        let size = AlignedFace::SIZE;
        let expected_len = (size as usize) * (size as usize) * 3;
        if aligned.image.width != size
            || aligned.image.height != size
            || aligned.image.data.len() != expected_len
        {
            return Err(FaceError::InvalidInput(format!(
                "aligned face must be {size}x{size} ({expected_len} bytes), got {}x{} ({} bytes)",
                aligned.image.width,
                aligned.image.height,
                aligned.image.data.len()
            )));
        }

        let input_tensor =
            rgb_to_nchw_normalized(&aligned.image, ChannelOrder::Rgb, [0.5; 3], [0.5; 3])?;
        let tensor_ref = TensorRef::from_array_view(&input_tensor)?;

        let mut session = self.pool.checkout()?;
        let outputs = session.run(ort::inputs!["input" => tensor_ref])?;
        let value = outputs
            .get("output")
            .ok_or_else(|| FaceError::ModelOutput("missing eDifFIQA output 'output'".to_owned()))?;
        let (_shape, data) = value.try_extract_tensor::<f32>()?;
        if data.len() != 1 {
            return Err(FaceError::ModelOutput(format!(
                "eDifFIQA output expected 1 scalar element, got {}",
                data.len()
            )));
        }
        let score = data[0];
        if !score.is_finite() {
            return Err(FaceError::ModelOutput(
                "eDifFIQA returned non-finite quality score".to_owned(),
            ));
        }

        debug!(score, "eDifFIQA assessment completed");
        Ok(score)
    }
}

impl FaceQuality for EdiffiqaQuality {
    fn score(&self, aligned: &AlignedFace) -> Result<f32, ModuleError> {
        self.assess(aligned).map_err(Into::into)
    }
}
