//! Shared application state and storage/readiness abstractions.

use crate::middleware::rate_limit::RateLimiter;
use crate::settings::Settings;
use async_trait::async_trait;
use ekyc_core::TenantId;
use ekyc_security::token::{SessionTokenIssuer, SessionTokenVerifier};
use ekyc_storage::credentials::CredentialRecord;
use ekyc_storage::idempotency::IdempotencyRecord;
use ekyc_storage::{BlobStore, DbPool, StorageError, credentials, idempotency};
use metrics_exporter_prometheus::PrometheusHandle;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

/// Lookup abstraction for active tenant API credentials.
#[async_trait]
pub trait AuthStore: Send + Sync {
    /// Fetch an active (non-revoked) credential by its 8-character `key_prefix`.
    async fn find_active_credential_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<CredentialRecord>, StorageError>;
}

#[async_trait]
impl AuthStore for DbPool {
    async fn find_active_credential_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<CredentialRecord>, StorageError> {
        credentials::find_active_by_prefix(self, prefix).await
    }
}

/// Storage abstraction for HTTP POST idempotency keys.
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// Look up an active idempotency entry for `(tenant_id, key)`.
    async fn get(
        &self,
        tenant_id: &TenantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StorageError>;

    /// Persist an idempotency record until `expires_at`.
    async fn put(
        &self,
        tenant_id: &TenantId,
        key: &str,
        request_hash: &[u8],
        status_code: i16,
        response_body: &serde_json::Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError>;
}

#[async_trait]
impl IdempotencyStore for DbPool {
    async fn get(
        &self,
        tenant_id: &TenantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        idempotency::get(self, tenant_id, key).await
    }

    async fn put(
        &self,
        tenant_id: &TenantId,
        key: &str,
        request_hash: &[u8],
        status_code: i16,
        response_body: &serde_json::Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        idempotency::put(
            self,
            tenant_id,
            key,
            request_hash,
            status_code,
            response_body,
            expires_at,
        )
        .await
    }
}

/// Readiness probe checking backing dependencies (`Postgres`, `Redis`, `S3`).
#[async_trait]
pub trait ReadinessProbe: Send + Sync {
    /// Verify all backing services are reachable.
    async fn check(&self) -> Result<(), String>;
}

/// Live readiness probe checking PostgreSQL, Redis, and S3/MinIO.
pub struct LiveReadinessProbe {
    /// PostgreSQL connection pool.
    pub db: DbPool,
    /// Redis client.
    pub redis: redis::Client,
    /// S3 encrypted blob store.
    pub blob: Arc<dyn BlobStore>,
}

#[async_trait]
impl ReadinessProbe for LiveReadinessProbe {
    async fn check(&self) -> Result<(), String> {
        self.db
            .health_check()
            .await
            .map_err(|e| format!("postgres: {e}"))?;

        let mut conn = self
            .redis
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| format!("redis ping: {e}"))?;
        if pong != "PONG" {
            return Err(format!("redis unexpected ping response: {pong}"));
        }

        self.blob
            .health_check()
            .await
            .map_err(|e| format!("s3: {e}"))?;

        Ok(())
    }
}

/// Shared state injected into Axum handlers and middleware.
#[derive(Clone)]
pub struct AppState {
    /// Credential store.
    pub auth_store: Arc<dyn AuthStore>,
    /// Idempotency store.
    pub idempotency_store: Arc<dyn IdempotencyStore>,
    /// Rate limiter.
    pub rate_limiter: Arc<dyn RateLimiter>,
    /// Readiness probe.
    pub readiness: Arc<dyn ReadinessProbe>,
    /// PASETO v4.public token issuer.
    pub token_issuer: SessionTokenIssuer,
    /// PASETO v4.public token verifier.
    pub token_verifier: SessionTokenVerifier,
    /// Optional Prometheus metrics handle.
    pub prometheus: Option<PrometheusHandle>,
    /// Service settings.
    pub settings: Settings,
}

/// In-memory [`AuthStore`] for offline unit tests.
#[derive(Default)]
pub struct InMemoryAuthStore {
    creds: Mutex<HashMap<String, CredentialRecord>>,
}

impl InMemoryAuthStore {
    /// Register an active credential in memory.
    pub fn insert(&self, record: CredentialRecord) {
        if let Ok(mut guard) = self.creds.lock() {
            guard.insert(record.key_prefix.clone(), record);
        }
    }
}

#[async_trait]
impl AuthStore for InMemoryAuthStore {
    async fn find_active_credential_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Option<CredentialRecord>, StorageError> {
        let guard = self
            .creds
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        Ok(guard
            .get(prefix)
            .filter(|c| c.revoked_at.is_none())
            .cloned())
    }
}

/// In-memory [`IdempotencyStore`] for offline unit tests.
#[derive(Default)]
pub struct InMemoryIdempotencyStore {
    entries: Mutex<HashMap<(TenantId, String), IdempotencyRecord>>,
}

#[async_trait]
impl IdempotencyStore for InMemoryIdempotencyStore {
    async fn get(
        &self,
        tenant_id: &TenantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StorageError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        let now = OffsetDateTime::now_utc();
        Ok(guard
            .get(&(*tenant_id, key.to_owned()))
            .filter(|r| r.expires_at > now)
            .cloned())
    }

    async fn put(
        &self,
        tenant_id: &TenantId,
        key: &str,
        request_hash: &[u8],
        status_code: i16,
        response_body: &serde_json::Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| StorageError::Blob("lock poisoned".to_owned()))?;
        guard.insert(
            (*tenant_id, key.to_owned()),
            IdempotencyRecord {
                request_hash: request_hash.to_vec(),
                status_code,
                response_body: response_body.clone(),
                expires_at,
            },
        );
        Ok(())
    }
}

/// Always-ready probe for unit tests.
pub struct AlwaysReadyProbe;

#[async_trait]
impl ReadinessProbe for AlwaysReadyProbe {
    async fn check(&self) -> Result<(), String> {
        Ok(())
    }
}
