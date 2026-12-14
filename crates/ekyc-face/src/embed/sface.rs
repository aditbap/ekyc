//! SFace ONNX face embedding extractor (`face_recognition_sface_2021dec.onnx`, contract `sface_v1`).

use std::path::Path;
use std::sync::Arc;

use ekyc_core::{AlignedFace, Embedding, FaceEmbedder, ModelId, ModelRef, ModuleError};
use ekyc_inference::{
    ChannelOrder, ExecutionProvider, LicensePolicy, ModelManifest, SessionPool, rgb_to_nchw_raw,
};
use ort::value::TensorRef;
use tracing::debug;

use crate::error::FaceError;

/// Manifest model name for SFace face embedding extraction.
pub const SFACE_MODEL_NAME: &str = "face_recognition_sface";
/// Expected SFace embedding dimensionality.
pub const SFACE_EMBEDDING_DIM: usize = 128;

/// SFace ONNX face embedding extractor (`[1, 3, 112, 112]` raw RGB `[0, 255]`).
#[derive(Debug, Clone)]
pub struct SFaceEmbedder {
    pool: Arc<SessionPool>,
    model_id: ModelId,
}

impl SFaceEmbedder {
    /// Wrap an existing [`SessionPool`] loaded with `face_recognition_sface` and its [`ModelId`].
    #[must_use]
    pub fn new(pool: Arc<SessionPool>, model_id: ModelId) -> Self {
        Self { pool, model_id }
    }

    /// Load `face_recognition_sface` from `manifest` + `models_dir` after verifying license and SHA-256.
    pub fn from_manifest(
        manifest: &ModelManifest,
        models_dir: &Path,
        policy: &LicensePolicy,
        threads: usize,
        ep: ExecutionProvider,
    ) -> Result<Self, FaceError> {
        let entry = manifest.require(SFACE_MODEL_NAME)?;
        let model_path = models_dir.join(&entry.file);
        let pool = Arc::new(SessionPool::load_model(
            entry,
            &model_path,
            policy,
            threads,
            ep,
        )?);
        let model_id = ModelId {
            name: entry.name.clone(),
            version: entry.version.clone(),
        };
        Ok(Self::new(pool, model_id))
    }

    /// Prime ONNX Runtime buffers with a zeroed `[1, 3, 112, 112]` tensor on `"data"`.
    pub fn warm_up(&self) -> Result<(), FaceError> {
        let size = AlignedFace::SIZE as usize;
        self.pool.warm_up("data", &[1, 3, size, size])?;
        Ok(())
    }

    /// Loaded model provenance metadata.
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        self.pool.model_ref()
    }

    /// Extract an L2-normalized 128-D embedding from an aligned 112x112 face crop.
    pub fn embed_face(&self, aligned: &AlignedFace) -> Result<Embedding, FaceError> {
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

        // SFace normalizes internally in the ONNX graph (`Sub(127.5)` + `Mul(1/128)`), so pass raw [0, 255] RGB.
        let input_tensor = rgb_to_nchw_raw(&aligned.image, ChannelOrder::Rgb)?;
        let tensor_ref = TensorRef::from_array_view(&input_tensor)?;

        let mut session = self.pool.checkout()?;
        let outputs = session.run(ort::inputs!["data" => tensor_ref])?;
        let value = outputs
            .get("fc1")
            .ok_or_else(|| FaceError::ModelOutput("missing SFace output 'fc1'".to_owned()))?;
        let (_shape, data) = value.try_extract_tensor::<f32>()?;
        if data.len() != SFACE_EMBEDDING_DIM {
            return Err(FaceError::ModelOutput(format!(
                "SFace output 'fc1' expected {SFACE_EMBEDDING_DIM} elements, got {}",
                data.len()
            )));
        }
        if data.iter().any(|v| !v.is_finite()) {
            return Err(FaceError::ModelOutput(
                "SFace output 'fc1' contains non-finite values".to_owned(),
            ));
        }

        let normalized = Embedding(data.to_vec())
            .l2_normalize()
            .map_err(|e| FaceError::ModelOutput(e.to_string()))?;

        debug!(dim = normalized.0.len(), "SFace embedding extracted");
        Ok(normalized)
    }
}

impl FaceEmbedder for SFaceEmbedder {
    fn embed(&self, aligned: &AlignedFace) -> Result<Embedding, ModuleError> {
        self.embed_face(aligned).map_err(Into::into)
    }

    fn model_id(&self) -> &ModelId {
        &self.model_id
    }
}
