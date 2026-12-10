//! Error types for cryptographic, authentication, and audit verification operations.

use thiserror::Error;

/// Errors returned by `ekyc-security` operations.
#[derive(Debug, Error)]
pub enum SecurityError {
    /// API key format is malformed.
    #[error("invalid API key format")]
    InvalidApiKeyFormat,

    /// Password hashing or verification failed.
    #[error("credential hash error: {0}")]
    CredentialHash(String),

    /// HMAC signature mismatch or malformed hex signature.
    #[error("invalid signature")]
    InvalidSignature,

    /// Request timestamp fell outside the allowed replay window.
    #[error("timestamp out of allowed window")]
    TimestampExpired,

    /// PASETO token issuance, parsing, or verification failed.
    #[error("token error: {0}")]
    Token(String),

    /// Requested token TTL exceeds the maximum allowed session lifetime.
    #[error("token ttl {0}s exceeds maximum 900s")]
    TokenTtlTooLong(u64),

    /// Token session ID does not match the requested route session ID.
    #[error("token session mismatch")]
    TokenSessionMismatch,

    /// Symmetric encryption or decryption failed (including AAD mismatch).
    #[error("encryption/decryption error")]
    Crypto,

    /// KMS wrap/unwrap or key loading failed.
    #[error("kms error: {0}")]
    Kms(String),

    /// Underlying I/O error (e.g., reading or writing key files).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Errors returned when verifying the `audit_log` hash chain.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuditVerifyError {
    /// Sequence numbers were not contiguous starting at 1.
    #[error("audit sequence gap at seq {seq}: expected {expected_seq}")]
    SequenceGap {
        /// Observed sequence number.
        seq: i64,
        /// Expected contiguous sequence number.
        expected_seq: i64,
    },

    /// `prev_hash` did not match the previous entry's `entry_hash` (or genesis).
    #[error("audit prev_hash mismatch at seq {seq}")]
    PrevHashMismatch {
        /// Sequence number of the offending row.
        seq: i64,
    },

    /// `entry_hash` did not match the recomputed SHA-256 digest.
    #[error("audit entry_hash mismatch at seq {seq}")]
    EntryHashMismatch {
        /// Sequence number of the tampered row.
        seq: i64,
    },
}
