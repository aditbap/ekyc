//! Standardized machine-readable decision reason codes.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Machine-readable reason codes attached to verification decisions and check outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    /// Passive or active presentation attack detection failed.
    LivenessFailed,
    /// Stream/frame injection or virtual camera detected.
    InjectionDetected,
    /// Selfie face embedding does not match document face photo.
    FaceMismatch,
    /// Face similarity falls in the borderline manual-review zone.
    FaceBorderline,
    /// Document shows strong signs of digital forgery or tampering.
    DocumentForged,
    /// Document was photographed from a screen or printed copy.
    DocumentRecaptured,
    /// NIK failed structural, date, serial, or region validation.
    NikInvalid,
    /// NIK birth date does not match printed birth date.
    NikDobMismatch,
    /// NIK gender encoding does not match printed gender.
    NikGenderMismatch,
    /// NIK region code does not match printed address/province/city.
    NikAddressMismatch,
    /// Passport TD3 MRZ format or check-digit verification failed.
    MrzInvalid,
    /// Face matches an already-verified or blocked identity in 1:N index.
    DuplicateFace,
    /// Document image hash/pHash matches another session.
    DuplicateDocument,
    /// Image quality (blur, glare, framing, face quality) insufficient for verification.
    LowQuality,
    /// Internal check module errored or timed out (fail-closed to manual review).
    ModuleError,
}

impl ReasonCode {
    /// Canonical `SCREAMING_SNAKE_CASE` string code.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LivenessFailed => "LIVENESS_FAILED",
            Self::InjectionDetected => "INJECTION_DETECTED",
            Self::FaceMismatch => "FACE_MISMATCH",
            Self::FaceBorderline => "FACE_BORDERLINE",
            Self::DocumentForged => "DOCUMENT_FORGED",
            Self::DocumentRecaptured => "DOCUMENT_RECAPTURED",
            Self::NikInvalid => "NIK_INVALID",
            Self::NikDobMismatch => "NIK_DOB_MISMATCH",
            Self::NikGenderMismatch => "NIK_GENDER_MISMATCH",
            Self::NikAddressMismatch => "NIK_ADDRESS_MISMATCH",
            Self::MrzInvalid => "MRZ_INVALID",
            Self::DuplicateFace => "DUPLICATE_FACE",
            Self::DuplicateDocument => "DUPLICATE_DOCUMENT",
            Self::LowQuality => "LOW_QUALITY",
            Self::ModuleError => "MODULE_ERROR",
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
