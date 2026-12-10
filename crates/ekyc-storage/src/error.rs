//! Storage error types for PostgreSQL repositories and encrypted object storage.

use ekyc_core::{IdError, TransitionError};
use ekyc_security::SecurityError;
use thiserror::Error;

/// Errors returned by `ekyc-storage` database and blob operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Underlying PostgreSQL query or migration error.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    /// Database migration execution error.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    /// Cryptographic or KMS error during envelope encryption/decryption.
    #[error("security error: {0}")]
    Security(#[from] SecurityError),

    /// Invalid prefixed ULID stored or supplied.
    #[error("id parse error: {0}")]
    Id(#[from] IdError),

    /// Session status transition was rejected by the domain state machine.
    #[error("transition error: {0}")]
    Transition(#[from] TransitionError),

    /// Object storage (S3/MinIO) error.
    #[error("blob store error: {0}")]
    Blob(String),

    /// Requested record was not found (or belonged to another tenant).
    #[error("record not found")]
    NotFound,

    /// Invalid enum value encountered in database row.
    #[error("invalid enum value in database: {0}")]
    InvalidEnum(String),
}
