//! Typed configuration for the `worker` service loaded via `figment`.

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default Redis stream name for pipeline verification jobs.
pub const DEFAULT_PIPELINE_STREAM: &str = "jobs:pipeline";
/// Default Redis consumer group name for pipeline workers.
pub const DEFAULT_PIPELINE_GROUP: &str = "workers";
/// Default Redis stream name for outbound webhook jobs.
pub const DEFAULT_WEBHOOK_STREAM: &str = "jobs:webhook";

/// Configuration validation errors for [`WorkerSettings`].
#[derive(Debug, Error)]
pub enum SettingsError {
    /// Failed to load configuration via figment.
    #[error("failed to load worker settings: {0}")]
    Figment(#[from] Box<figment::Error>),

    /// Non-commercial models were explicitly enabled in `prod`.
    #[error("EKYC_ALLOW_NONCOMMERCIAL_MODELS=true is forbidden when env=prod")]
    NonCommercialInProd,

    /// Invalid numeric configuration value.
    #[error("invalid worker setting: {0}")]
    Invalid(String),
}

/// Configuration settings for the `worker` service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSettings {
    /// Deployment environment (`dev`, `staging`, `prod`, `sandbox`).
    pub env: String,
    /// Internal health/readiness/Prometheus metrics listen address (`:9091`).
    pub metrics_addr: String,
    /// PostgreSQL connection string.
    pub database_url: String,
    /// Redis connection string.
    pub redis_url: String,
    /// S3/MinIO endpoint URL.
    pub s3_endpoint: String,
    /// S3/MinIO bucket name for encrypted artifacts.
    pub s3_bucket: String,
    /// S3/MinIO access key.
    pub s3_access_key: String,
    /// S3/MinIO secret key.
    pub s3_secret_key: String,
    /// S3 region name.
    pub s3_region: String,
    /// KMS specifier (e.g. `local:.secrets/kek-dev`).
    pub kms: String,
    /// Directory containing ONNX model binaries.
    pub models_dir: String,
    /// Path to `models/manifest.toml`.
    pub models_manifest: String,
    /// Allow non-commercial models in non-prod environments (MUST be false in `prod`).
    pub allow_noncommercial_models: bool,
    /// Thread pool size for CPU-bound inference.
    pub inference_threads: usize,
    /// ONNX Runtime execution provider (`cpu` or `cuda`).
    pub ort_ep: String,
    /// Directory containing YAML policy definitions.
    pub policies_dir: String,
    /// Redis stream name for pipeline jobs.
    pub pipeline_stream: String,
    /// Redis consumer group name for pipeline workers.
    pub pipeline_group: String,
    /// Redis stream name for webhook jobs.
    pub webhook_stream: String,
    /// Unique Redis consumer identifier for this worker instance.
    pub consumer_name: String,
    /// Minimum idle time in ms before a pending message is reclaimed via `XAUTOCLAIM` (default: 5 min).
    pub claim_idle_ms: u64,
    /// Interval in ms between reaper sweeps.
    pub reaper_interval_ms: u64,
    /// Redis `XREADGROUP` block duration in ms.
    pub read_block_ms: usize,
    /// Maximum attempts before failing closed to `manual_review` with `MODULE_ERROR`.
    pub max_attempts: u32,
    /// Per-node DAG timeout in ms.
    pub per_node_timeout_ms: u64,
    /// Whole-session DAG timeout in ms.
    pub session_timeout_ms: u64,
    /// Tracing filter directive.
    pub log: String,
}

impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            env: "dev".to_owned(),
            metrics_addr: "0.0.0.0:9091".to_owned(),
            database_url: "postgres://ekyc:ekyc@localhost:5432/ekyc".to_owned(),
            redis_url: "redis://localhost:6379".to_owned(),
            s3_endpoint: "http://localhost:9000".to_owned(),
            s3_bucket: "ekyc-artifacts".to_owned(),
            s3_access_key: "minioadmin".to_owned(),
            s3_secret_key: "minioadmin".to_owned(),
            s3_region: "us-east-1".to_owned(),
            kms: "local:.secrets/kek-dev".to_owned(),
            models_dir: "./models/bin".to_owned(),
            models_manifest: "./models/manifest.toml".to_owned(),
            allow_noncommercial_models: false,
            inference_threads: 4,
            ort_ep: "cpu".to_owned(),
            policies_dir: "./policies".to_owned(),
            pipeline_stream: DEFAULT_PIPELINE_STREAM.to_owned(),
            pipeline_group: DEFAULT_PIPELINE_GROUP.to_owned(),
            webhook_stream: DEFAULT_WEBHOOK_STREAM.to_owned(),
            consumer_name: format!("worker-{}", std::process::id()),
            claim_idle_ms: 300_000,
            reaper_interval_ms: 30_000,
            read_block_ms: 2_000,
            max_attempts: 3,
            per_node_timeout_ms: 10_000,
            session_timeout_ms: 60_000,
            log: "info,worker=debug,ekyc=debug".to_owned(),
        }
    }
}

impl WorkerSettings {
    /// Load settings from defaults, `config/{EKYC_ENV}.toml` (if present), optional
    /// `config/worker.{EKYC_ENV}.toml`, and `EKYC_*` environment variables.
    pub fn load() -> Result<Self, SettingsError> {
        let env_name = std::env::var("EKYC_ENV").unwrap_or_else(|_| "dev".to_owned());
        let shared_path = format!("config/{env_name}.toml");
        let service_path = format!("config/worker.{env_name}.toml");

        let mut figment = Figment::from(Serialized::defaults(Self::default()));
        if std::path::Path::new(&shared_path).exists() {
            figment = figment
                .merge(Toml::file(&shared_path))
                // Shared config/dev.toml defines api's metrics_addr (:9090); keep worker default (:9091)
                // unless overridden by worker-specific config or EKYC_METRICS_ADDR.
                .merge(Serialized::default("metrics_addr", "0.0.0.0:9091"));
        }
        if std::path::Path::new(&service_path).exists() {
            figment = figment.merge(Toml::file(&service_path));
        }
        figment = figment.merge(Env::prefixed("EKYC_"));
        let settings: Self = figment.extract().map_err(Box::new)?;
        settings.validate()?;
        Ok(settings)
    }

    /// Enforce startup safety invariants.
    pub fn validate(&self) -> Result<(), SettingsError> {
        if self.env.trim().eq_ignore_ascii_case("prod") {
            if self.allow_noncommercial_models {
                return Err(SettingsError::NonCommercialInProd);
            }
            if self.s3_access_key.trim().is_empty() || self.s3_access_key.trim() == "minioadmin" {
                return Err(SettingsError::Invalid(
                    "s3_access_key must be non-empty and not 'minioadmin' in prod".to_owned(),
                ));
            }
            if self.s3_secret_key.trim().is_empty() || self.s3_secret_key.trim() == "minioadmin" {
                return Err(SettingsError::Invalid(
                    "s3_secret_key must be non-empty and not 'minioadmin' in prod".to_owned(),
                ));
            }
        }
        if self.max_attempts == 0 {
            return Err(SettingsError::Invalid(
                "max_attempts must be >= 1".to_owned(),
            ));
        }
        if self.per_node_timeout_ms == 0 || self.session_timeout_ms == 0 {
            return Err(SettingsError::Invalid(
                "DAG timeouts must be > 0 ms".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn valid_prod_settings() -> WorkerSettings {
        WorkerSettings {
            env: "prod".to_owned(),
            allow_noncommercial_models: false,
            s3_access_key: "prod-access-key".to_owned(),
            s3_secret_key: "prod-secret-key".to_owned(),
            ..WorkerSettings::default()
        }
    }

    #[test]
    fn valid_prod_settings_pass_validation() {
        assert!(valid_prod_settings().validate().is_ok());
    }

    #[test]
    fn rejects_empty_or_minioadmin_s3_credentials_in_prod() {
        let mut empty_access = valid_prod_settings();
        empty_access.s3_access_key = "   ".to_owned();
        assert!(matches!(
            empty_access.validate(),
            Err(SettingsError::Invalid(_))
        ));

        let mut minio_access = valid_prod_settings();
        minio_access.s3_access_key = "minioadmin".to_owned();
        assert!(matches!(
            minio_access.validate(),
            Err(SettingsError::Invalid(_))
        ));

        let mut empty_secret = valid_prod_settings();
        empty_secret.s3_secret_key = String::new();
        assert!(matches!(
            empty_secret.validate(),
            Err(SettingsError::Invalid(_))
        ));

        let mut minio_secret = valid_prod_settings();
        minio_secret.s3_secret_key = "minioadmin".to_owned();
        assert!(matches!(
            minio_secret.validate(),
            Err(SettingsError::Invalid(_))
        ));
    }

    #[test]
    fn prod_validation_is_case_insensitive() {
        let mut settings = valid_prod_settings();
        settings.env = "PROD".to_owned();
        settings.s3_access_key = "minioadmin".to_owned();
        assert!(matches!(
            settings.validate(),
            Err(SettingsError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_allow_noncommercial_models_in_prod() {
        let settings = WorkerSettings {
            env: "prod".to_owned(),
            allow_noncommercial_models: true,
            ..WorkerSettings::default()
        };
        assert!(matches!(
            settings.validate(),
            Err(SettingsError::NonCommercialInProd)
        ));
    }

    #[test]
    fn shared_config_does_not_overwrite_worker_metrics_port() {
        let figment = Figment::from(Serialized::defaults(WorkerSettings::default()))
            .merge(Toml::file("../../config/dev.toml"))
            .merge(Serialized::default("metrics_addr", "0.0.0.0:9091"));
        let settings: WorkerSettings = figment.extract().unwrap();
        assert_eq!(settings.metrics_addr, "0.0.0.0:9091");
        assert_eq!(settings.s3_bucket, "ekyc-artifacts");
    }
}
