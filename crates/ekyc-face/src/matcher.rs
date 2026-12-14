//! 1:1 face embedding similarity matcher and threshold verdict classification.

use ekyc_core::{Embedding, ModelId};
use serde::{Deserialize, Serialize};

use crate::embed::sface::SFACE_MODEL_NAME;
use crate::error::FaceError;

/// Threshold configuration for [`FaceMatcher`].
///
/// # Calibration Warning
///
/// The default thresholds (`accept_threshold = 0.363`, `reject_threshold = 0.250`,
/// `calibrated = false`) are **UNCALIBRATED** values taken from OpenCV Zoo's LFW SFace
/// reference until empirical calibration on KTP-to-selfie data is completed in T4.3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaceMatcherConfig {
    /// Cosine similarity at or above which two faces are classified as [`MatchVerdict::Match`].
    ///
    /// **UNCALIBRATED** (OpenCV Zoo LFW SFace default `0.363` until T4.3).
    pub accept_threshold: f32,
    /// Cosine similarity below which two faces are classified as [`MatchVerdict::Mismatch`].
    /// Similarities in `[reject_threshold, accept_threshold)` map to [`MatchVerdict::Borderline`].
    ///
    /// **UNCALIBRATED** (default `0.250` until T4.3).
    pub reject_threshold: f32,
    /// Indicates whether thresholds have been calibrated on target KTP-selfie evaluation data.
    pub calibrated: bool,
}

impl Default for FaceMatcherConfig {
    fn default() -> Self {
        Self {
            accept_threshold: 0.363,
            reject_threshold: 0.250,
            calibrated: false,
        }
    }
}

/// Three-band decision verdict produced by [`FaceMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchVerdict {
    /// Similarity meets or exceeds `accept_threshold`.
    Match,
    /// Similarity falls in `[reject_threshold, accept_threshold)` and warrants review.
    Borderline,
    /// Similarity falls below `reject_threshold` or could not be computed cleanly (fail-closed).
    Mismatch,
}

/// Outcome of a 1:1 face embedding comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchResult {
    /// Cosine similarity between the two L2-normalized embeddings.
    pub similarity: f32,
    /// Verdict band derived from `similarity` and [`FaceMatcherConfig`].
    pub verdict: MatchVerdict,
    /// Embedding model identifier associated with this comparison.
    pub model_id: ModelId,
    /// Whether the thresholds used to produce `verdict` are calibrated.
    pub calibrated: bool,
}

/// 1:1 cosine-similarity face matcher with fail-closed non-finite handling and model checks.
#[derive(Debug, Clone)]
pub struct FaceMatcher {
    config: FaceMatcherConfig,
    model_id: ModelId,
}

impl Default for FaceMatcher {
    fn default() -> Self {
        Self::with_config(FaceMatcherConfig::default())
    }
}

impl FaceMatcher {
    /// Create a [`FaceMatcher`] with explicit threshold configuration and expected [`ModelId`].
    #[must_use]
    pub fn new(config: FaceMatcherConfig, model_id: ModelId) -> Self {
        Self { config, model_id }
    }

    /// Create a [`FaceMatcher`] using `config` and the default SFace `ModelId` (`face_recognition_sface@2021dec`).
    #[must_use]
    pub fn with_config(config: FaceMatcherConfig) -> Self {
        Self {
            config,
            model_id: ModelId {
                name: SFACE_MODEL_NAME.to_owned(),
                version: "2021dec".to_owned(),
            },
        }
    }

    /// Active matcher configuration.
    #[must_use]
    pub fn config(&self) -> &FaceMatcherConfig {
        &self.config
    }

    /// Expected embedding [`ModelId`].
    #[must_use]
    pub fn model_id(&self) -> &ModelId {
        &self.model_id
    }

    /// Compare two embeddings from the matcher's configured model using cosine similarity.
    ///
    /// Non-finite similarity scores fail closed to [`MatchVerdict::Mismatch`].
    pub fn compare(&self, a: &Embedding, b: &Embedding) -> Result<MatchResult, FaceError> {
        self.validate_config()?;
        let similarity = a
            .cosine_similarity(b)
            .map_err(|e| FaceError::InvalidInput(e.to_string()))?;

        let verdict = self.classify_similarity(similarity);
        Ok(MatchResult {
            similarity,
            verdict,
            model_id: self.model_id.clone(),
            calibrated: self.config.calibrated,
        })
    }

    /// Compare two embeddings while enforcing that both carry the same [`ModelId`] as `self`.
    pub fn compare_with_models(
        &self,
        a: &Embedding,
        a_model: &ModelId,
        b: &Embedding,
        b_model: &ModelId,
    ) -> Result<MatchResult, FaceError> {
        if a_model != b_model {
            return Err(FaceError::ModelMismatch {
                expected: format!("{}@{}", a_model.name, a_model.version),
                actual: format!("{}@{}", b_model.name, b_model.version),
            });
        }
        if a_model != &self.model_id {
            return Err(FaceError::ModelMismatch {
                expected: format!("{}@{}", self.model_id.name, self.model_id.version),
                actual: format!("{}@{}", a_model.name, a_model.version),
            });
        }
        self.compare(a, b)
    }

    /// Classify a raw similarity score into a [`MatchVerdict`] (non-finite fails closed to [`MatchVerdict::Mismatch`]).
    #[must_use]
    pub fn classify_similarity(&self, similarity: f32) -> MatchVerdict {
        if !similarity.is_finite()
            || !self.config.accept_threshold.is_finite()
            || !self.config.reject_threshold.is_finite()
        {
            return MatchVerdict::Mismatch;
        }
        if similarity >= self.config.accept_threshold {
            MatchVerdict::Match
        } else if similarity >= self.config.reject_threshold {
            MatchVerdict::Borderline
        } else {
            MatchVerdict::Mismatch
        }
    }

    fn validate_config(&self) -> Result<(), FaceError> {
        if !self.config.accept_threshold.is_finite() || !self.config.reject_threshold.is_finite() {
            return Err(FaceError::InvalidInput(
                "matcher thresholds must be finite".to_owned(),
            ));
        }
        if self.config.reject_threshold > self.config.accept_threshold {
            return Err(FaceError::InvalidInput(format!(
                "reject_threshold ({}) cannot exceed accept_threshold ({})",
                self.config.reject_threshold, self.config.accept_threshold
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_marked_uncalibrated_with_expected_thresholds() {
        let cfg = FaceMatcherConfig::default();
        assert!(!cfg.calibrated);
        assert!((cfg.accept_threshold - 0.363).abs() < 1e-6);
        assert!((cfg.reject_threshold - 0.250).abs() < 1e-6);
    }

    #[test]
    fn verdict_bands_and_non_finite_fail_closed() {
        let matcher = FaceMatcher::default();
        assert_eq!(matcher.classify_similarity(0.50), MatchVerdict::Match);
        assert_eq!(matcher.classify_similarity(0.363), MatchVerdict::Match);
        assert_eq!(matcher.classify_similarity(0.30), MatchVerdict::Borderline);
        assert_eq!(matcher.classify_similarity(0.250), MatchVerdict::Borderline);
        assert_eq!(matcher.classify_similarity(0.10), MatchVerdict::Mismatch);
        assert_eq!(
            matcher.classify_similarity(f32::NAN),
            MatchVerdict::Mismatch
        );
        assert_eq!(
            matcher.classify_similarity(f32::INFINITY),
            MatchVerdict::Mismatch
        );
    }

    #[test]
    fn compare_with_models_rejects_mismatch() {
        let matcher = FaceMatcher::default();
        let a = Embedding(vec![1.0, 0.0]);
        let b = Embedding(vec![1.0, 0.0]);
        let sface = matcher.model_id().clone();
        let other = ModelId {
            name: "other_model".to_owned(),
            version: "v2".to_owned(),
        };

        let err = matcher
            .compare_with_models(&a, &sface, &b, &other)
            .unwrap_err();
        assert!(matches!(err, FaceError::ModelMismatch { .. }));

        let err_matcher = matcher
            .compare_with_models(&a, &other, &b, &other)
            .unwrap_err();
        assert!(matches!(err_matcher, FaceError::ModelMismatch { .. }));
    }
}
