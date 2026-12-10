//! Commercial license gate and SHA-256 integrity verification for ONNX models.

use sha2::{Digest, Sha256};

use crate::{error::InferenceError, manifest::ModelEntry};

/// Runtime policy controlling whether non-commercial model weights may be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicensePolicy {
    /// Active environment (`"dev"`, `"staging"`, `"prod"`).
    pub env: String,
    /// Mirrors `EKYC_ALLOW_NONCOMMERCIAL_MODELS`. Always rejected when `env == "prod"`.
    pub allow_noncommercial_models: bool,
}

impl LicensePolicy {
    /// Strict production policy (`env = "prod"`, non-commercial weights blocked).
    #[must_use]
    pub fn production() -> Self {
        Self {
            env: "prod".to_owned(),
            allow_noncommercial_models: false,
        }
    }

    /// Returns `true` if `env` is `"prod"` (case-insensitive).
    #[must_use]
    pub fn is_prod(&self) -> bool {
        self.env.trim().eq_ignore_ascii_case("prod")
    }
}

/// Verify license policy compliance and SHA-256 digest before loading model bytes into ONNX Runtime.
///
/// Rules:
/// - In `prod`, `allow_noncommercial_models = true` is a hard startup/load error even if the model
///   itself is marked `commercial_ok = true`, preventing misconfigured production deployments.
/// - If `!entry.commercial_ok`, loading is blocked in `prod` and whenever
///   `!policy.allow_noncommercial_models`.
/// - SHA-256 of `bytes` must match `entry.sha256` (case-insensitive hex).
pub fn verify_model_bytes(
    entry: &ModelEntry,
    bytes: &[u8],
    policy: &LicensePolicy,
) -> Result<(), InferenceError> {
    let is_prod = policy.is_prod();

    if is_prod && policy.allow_noncommercial_models {
        return Err(InferenceError::NonCommercialBlocked {
            name: entry.name.clone(),
            weights_license: entry.weights_license.clone(),
            env: policy.env.clone(),
        });
    }

    if !entry.commercial_ok && (is_prod || !policy.allow_noncommercial_models) {
        return Err(InferenceError::NonCommercialBlocked {
            name: entry.name.clone(),
            weights_license: entry.weights_license.clone(),
            env: policy.env.clone(),
        });
    }

    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(entry.sha256.trim()) {
        return Err(InferenceError::ChecksumMismatch {
            name: entry.name.clone(),
            expected: entry.sha256.trim().to_ascii_lowercase(),
            actual,
        });
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_entry(commercial_ok: bool, bytes: &[u8]) -> ModelEntry {
        let sha256 = hex::encode(Sha256::digest(bytes));
        ModelEntry {
            name: "test_model".to_owned(),
            version: "v1".to_owned(),
            file: "test.onnx".to_owned(),
            url: "https://example.com/test.onnx".to_owned(),
            sha256,
            source: "https://example.com".to_owned(),
            code_license: "Apache-2.0".to_owned(),
            weights_license: "NonCommercial".to_owned(),
            training_data: "Internal".to_owned(),
            attribution: String::new(),
            commercial_ok,
            reviewed_by: String::new(),
            reviewed_at: String::new(),
            input_contract: "test_v1".to_owned(),
        }
    }

    #[test]
    fn checksum_mismatch_fails() {
        let bytes = b"valid onnx bytes";
        let mut entry = sample_entry(true, bytes);
        entry.sha256 = "0".repeat(64);
        let policy = LicensePolicy::production();

        let err = verify_model_bytes(&entry, bytes, &policy).unwrap_err();
        assert!(matches!(err, InferenceError::ChecksumMismatch { .. }));
    }

    #[test]
    fn noncommercial_blocked_in_prod_even_when_flag_true() {
        let bytes = b"model weights";
        let entry = sample_entry(false, bytes);
        let policy = LicensePolicy {
            env: "prod".to_owned(),
            allow_noncommercial_models: true,
        };

        let err = verify_model_bytes(&entry, bytes, &policy).unwrap_err();
        assert!(matches!(err, InferenceError::NonCommercialBlocked { .. }));
    }

    #[test]
    fn commercial_model_also_blocked_in_prod_if_allow_noncommercial_flag_true() {
        let bytes = b"model weights";
        let entry = sample_entry(true, bytes);
        let policy = LicensePolicy {
            env: "prod".to_owned(),
            allow_noncommercial_models: true,
        };

        let err = verify_model_bytes(&entry, bytes, &policy).unwrap_err();
        assert!(matches!(err, InferenceError::NonCommercialBlocked { .. }));
    }

    #[test]
    fn noncommercial_blocked_in_dev_when_flag_false() {
        let bytes = b"model weights";
        let entry = sample_entry(false, bytes);
        let policy = LicensePolicy {
            env: "dev".to_owned(),
            allow_noncommercial_models: false,
        };

        let err = verify_model_bytes(&entry, bytes, &policy).unwrap_err();
        assert!(matches!(err, InferenceError::NonCommercialBlocked { .. }));
    }

    #[test]
    fn noncommercial_allowed_in_dev_when_flag_true_and_sha_matches() {
        let bytes = b"model weights";
        let mut entry = sample_entry(false, bytes);
        entry.sha256 = entry.sha256.to_ascii_uppercase();
        let policy = LicensePolicy {
            env: "dev".to_owned(),
            allow_noncommercial_models: true,
        };

        assert!(verify_model_bytes(&entry, bytes, &policy).is_ok());
    }
}
