//! Model manifest schema and TOML loader (`models/manifest.toml`).

use std::path::Path;

use ekyc_core::ModelRef;
use serde::{Deserialize, Serialize};

use crate::error::InferenceError;

/// Parsed contents of `models/manifest.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelManifest {
    /// Registered model entries.
    #[serde(default)]
    pub model: Vec<ModelEntry>,
}

/// Single model entry in `models/manifest.toml` (see `docs/MODELS.md` §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEntry {
    /// Logical model identifier used by inference code (e.g. `face_detection_yunet`).
    pub name: String,
    /// Model release/version tag (e.g. `2023mar`).
    pub version: String,
    /// Filename relative to `EKYC_MODELS_DIR`.
    pub file: String,
    /// Official upstream download URL.
    pub url: String,
    /// Expected SHA-256 hex digest of the ONNX weights file.
    pub sha256: String,
    /// Upstream repository or documentation URL.
    pub source: String,
    /// License of the reference/training code.
    pub code_license: String,
    /// License of the model weights.
    pub weights_license: String,
    /// Training dataset(s) and any dataset restrictions.
    pub training_data: String,
    /// Mandatory attribution notice (e.g. for CC-BY models).
    pub attribution: String,
    /// Whether both weights and training data are cleared for commercial production use.
    pub commercial_ok: bool,
    /// Reviewer identifier who approved `commercial_ok`.
    pub reviewed_by: String,
    /// ISO-8601 review date.
    pub reviewed_at: String,
    /// Preprocessing/postprocessing contract ID from `docs/MODELS.md`.
    pub input_contract: String,
}

impl ModelEntry {
    /// Convert this manifest entry into an [`ekyc_core::ModelRef`].
    #[must_use]
    pub fn model_ref(&self) -> ModelRef {
        ModelRef {
            name: self.name.clone(),
            version: self.version.clone(),
            sha256: self.sha256.to_ascii_lowercase(),
        }
    }
}

impl ModelManifest {
    /// Load and parse a `manifest.toml` file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, InferenceError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_str(&content)
    }

    /// Parse a `manifest.toml` document from a TOML string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(toml_str: &str) -> Result<Self, InferenceError> {
        Ok(toml::from_str(toml_str)?)
    }

    /// Look up a model entry by its logical `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ModelEntry> {
        self.model.iter().find(|entry| entry.name == name)
    }

    /// Look up a model entry by `name`, returning [`InferenceError::ModelNotFound`] if absent.
    pub fn require(&self, name: &str) -> Result<&ModelEntry, InferenceError> {
        self.get(name).ok_or_else(|| InferenceError::ModelNotFound {
            name: name.to_owned(),
        })
    }
}

impl std::str::FromStr for ModelManifest {
    type Err = InferenceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SAMPLE_TOML: &str = r#"
[[model]]
name            = "face_detection_yunet"
version         = "2023mar"
file            = "face_detection_yunet_2023mar.onnx"
url             = "https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx"
sha256          = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
source          = "https://github.com/opencv/opencv_zoo/tree/main/models/face_detection_yunet"
code_license    = "MIT"
weights_license = "MIT"
training_data   = "WIDER FACE"
attribution     = ""
commercial_ok   = true
reviewed_by     = "sec-review"
reviewed_at     = "2026-12-10"
input_contract  = "yunet_v1"
"#;

    #[test]
    fn parse_and_lookup_manifest() {
        let manifest = ModelManifest::from_str(SAMPLE_TOML).unwrap();
        assert_eq!(manifest.model.len(), 1);
        let entry = manifest.get("face_detection_yunet").unwrap();
        assert_eq!(entry.version, "2023mar");
        assert!(entry.commercial_ok);
        assert_eq!(entry.input_contract, "yunet_v1");
        assert!(manifest.get("missing").is_none());
        assert!(matches!(
            manifest.require("missing"),
            Err(InferenceError::ModelNotFound { .. })
        ));
    }

    #[test]
    fn parse_repo_manifest_file() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("models")
            .join("manifest.toml");
        let manifest = ModelManifest::from_file(path).unwrap();
        assert_eq!(manifest.model.len(), 6);
        for expected in [
            "face_detection_yunet",
            "face_recognition_sface",
            "face_quality_ediffiqa",
            "liveness_minifasnet",
            "ocr_ppocr_det",
            "ocr_ppocr_rec",
        ] {
            assert!(
                manifest.get(expected).is_some(),
                "missing manifest entry: {expected}"
            );
        }
    }
}
