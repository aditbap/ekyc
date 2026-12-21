//! PostgreSQL repositories, S3 encrypted blob storage, and pgvector 1:N deduplication index.

pub mod artifacts;
pub mod audit;
pub mod blob;
pub mod credentials;
pub mod db;
pub mod embeddings;
pub mod error;
pub mod fingerprints;
pub mod idempotency;
pub mod results;
pub mod reviews;
pub mod sessions;
pub mod tenants;
pub mod webhooks;

pub use blob::{BlobContext, BlobStore, S3BlobStore, S3Config, StoredBlob, canonical_object_key};
pub use db::DbPool;
pub use error::StorageError;
