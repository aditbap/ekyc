//! Encrypted S3/MinIO blob storage using per-artifact envelope encryption.

use crate::error::StorageError;
use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_credential_types::Credentials;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::Region;
use aws_sdk_s3::primitives::ByteStream;
use ekyc_core::{ArtifactId, SessionId, TenantId};
use ekyc_security::envelope::{artifact_aad, decrypt_artifact, encrypt_artifact};
use ekyc_security::kms::Kms;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Metadata returned when storing an encrypted artifact in object storage.
#[derive(Debug, Clone)]
pub struct StoredBlob {
    /// Object key `{tenant_id}/{session_id}/{artifact_id}.bin`.
    pub object_key: String,
    /// SHA-256 of the plaintext bytes.
    pub sha256: Vec<u8>,
    /// KMS-wrapped DEK bytes.
    pub wrapped_dek: Vec<u8>,
}

/// Artifact identity and KMS context needed for envelope encryption and AAD binding.
#[derive(Debug, Clone, Copy)]
pub struct BlobContext<'a> {
    /// Owning tenant ID.
    pub tenant_id: &'a TenantId,
    /// Owning session ID.
    pub session_id: &'a SessionId,
    /// Artifact ID.
    pub artifact_id: &'a ArtifactId,
    /// Artifact kind (`doc_front`, `selfie_frame`, etc.).
    pub kind: &'a str,
    /// Tenant KEK reference in KMS.
    pub kek_ref: &'a str,
}

/// Encrypted object storage contract.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Envelope-encrypt `plaintext` and upload it under `{tenant_id}/{session_id}/{artifact_id}.bin`.
    async fn put_encrypted(
        &self,
        ctx: BlobContext<'_>,
        plaintext: &[u8],
    ) -> Result<StoredBlob, StorageError>;

    /// Download and decrypt an artifact verifying its AAD (`tenant_id|session_id|artifact_id|kind`).
    async fn get_decrypted(
        &self,
        ctx: BlobContext<'_>,
        wrapped_dek: &[u8],
        object_key: &str,
    ) -> Result<Vec<u8>, StorageError>;

    /// Delete an object from storage.
    async fn delete(&self, object_key: &str) -> Result<(), StorageError>;

    /// Probe bucket accessibility for readiness checks.
    async fn health_check(&self) -> Result<(), StorageError>;
}

/// Configuration for [`S3BlobStore`].
#[derive(Debug, Clone)]
pub struct S3Config {
    /// S3 or MinIO endpoint URL (e.g. `http://localhost:9000`).
    pub endpoint: String,
    /// Bucket name (e.g. `ekyc-artifacts`).
    pub bucket: String,
    /// Access key ID.
    pub access_key: String,
    /// Secret access key.
    pub secret_key: String,
    /// AWS region (e.g. `us-east-1`).
    pub region: String,
}

/// S3/MinIO-backed [`BlobStore`] using path-style addressing and [`ekyc_security::envelope`].
#[derive(Clone)]
pub struct S3BlobStore {
    client: Client,
    bucket: String,
    kms: Arc<dyn Kms>,
}

impl S3BlobStore {
    /// Build an [`S3BlobStore`] pointing at `config.endpoint` with `force_path_style(true)`.
    pub async fn new(config: &S3Config, kms: Arc<dyn Kms>) -> Self {
        let creds = Credentials::new(
            config.access_key.clone(),
            config.secret_key.clone(),
            None,
            None,
            "ekyc-static",
        );
        let sdk_cfg = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(config.region.clone()))
            .credentials_provider(creds)
            .load()
            .await;

        let s3_cfg = aws_sdk_s3::config::Builder::from(&sdk_cfg)
            .endpoint_url(&config.endpoint)
            .force_path_style(true)
            .build();

        Self {
            client: Client::from_conf(s3_cfg),
            bucket: config.bucket.clone(),
            kms,
        }
    }

    /// Fetch raw ciphertext bytes directly from S3 (for testing encryption-at-rest).
    pub async fn get_raw_bytes(&self, object_key: &str) -> Result<Vec<u8>, StorageError> {
        let resp = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(object_key)
            .send()
            .await
            .map_err(|e| StorageError::Blob(e.to_string()))?;

        let data = resp
            .body
            .collect()
            .await
            .map_err(|e| StorageError::Blob(e.to_string()))?;
        Ok(data.into_bytes().to_vec())
    }
}

/// Canonical object key: `{tenant_id}/{session_id}/{artifact_id}.bin`.
#[must_use]
pub fn canonical_object_key(
    tenant_id: &TenantId,
    session_id: &SessionId,
    artifact_id: &ArtifactId,
) -> String {
    format!("{tenant_id}/{session_id}/{artifact_id}.bin")
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn put_encrypted(
        &self,
        ctx: BlobContext<'_>,
        plaintext: &[u8],
    ) -> Result<StoredBlob, StorageError> {
        let object_key = canonical_object_key(ctx.tenant_id, ctx.session_id, ctx.artifact_id);
        let aad = artifact_aad(ctx.tenant_id, ctx.session_id, ctx.artifact_id, ctx.kind);
        let sha256 = Sha256::digest(plaintext).to_vec();
        let encrypted = encrypt_artifact(&*self.kms, ctx.kek_ref, &aad, plaintext).await?;

        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(&object_key)
            .body(ByteStream::from(encrypted.ciphertext))
            .send()
            .await
            .map_err(|e| StorageError::Blob(e.to_string()))?;

        Ok(StoredBlob {
            object_key,
            sha256,
            wrapped_dek: encrypted.wrapped_dek,
        })
    }

    async fn get_decrypted(
        &self,
        ctx: BlobContext<'_>,
        wrapped_dek: &[u8],
        object_key: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let ciphertext = self.get_raw_bytes(object_key).await?;
        let aad = artifact_aad(ctx.tenant_id, ctx.session_id, ctx.artifact_id, ctx.kind);
        let plaintext =
            decrypt_artifact(&*self.kms, ctx.kek_ref, &aad, wrapped_dek, &ciphertext).await?;
        Ok(plaintext)
    }

    async fn delete(&self, object_key: &str) -> Result<(), StorageError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(object_key)
            .send()
            .await
            .map_err(|e| StorageError::Blob(e.to_string()))?;
        Ok(())
    }

    async fn health_check(&self) -> Result<(), StorageError> {
        self.client
            .head_bucket()
            .bucket(&self.bucket)
            .send()
            .await
            .map_err(|e| StorageError::Blob(e.to_string()))?;
        Ok(())
    }
}
