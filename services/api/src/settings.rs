//! Typed service configuration loaded via `figment` (`defaults -> config/{env}.toml -> EKYC_*`).

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

/// Configuration settings for the `api` service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Deployment environment (`dev`, `staging`, `prod`, `sandbox`).
    pub env: String,
    /// Public HTTP listen address.
    pub bind_addr: String,
    /// Internal Prometheus metrics listen address.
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
    /// PASETO Ed25519 key specifier (e.g. `local:.secrets/paseto-dev.ed25519`).
    pub paseto_key: String,
    /// Public base URL for hosted verification flow (`https://verify.<domain>`).
    pub hosted_base_url: String,
    /// Allowed CORS origins for hosted flow.
    pub cors_origins: Vec<String>,
    /// Tracing filter directive.
    pub log: String,
    /// Allowed Bearer tokens for internal review console endpoints.
    pub reviewer_tokens: Vec<String>,
    /// Optional Base32 (or raw) secret for RFC 6238 HMAC-SHA1 TOTP (`X-Reviewer-Totp`).
    pub reviewer_totp_secret: Option<String>,
    /// Claim lock duration in seconds for manual review cases.
    pub review_lock_ttl_seconds: u64,
    /// Time-to-live in seconds for HMAC-signed internal artifact URLs.
    pub signed_url_ttl_seconds: u64,
    /// Secret key used to sign and verify `/internal/artifacts/{id}` URLs.
    pub signed_url_secret: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            env: "dev".to_owned(),
            bind_addr: "0.0.0.0:8080".to_owned(),
            metrics_addr: "0.0.0.0:9090".to_owned(),
            database_url: "postgres://ekyc:ekyc@localhost:5432/ekyc".to_owned(),
            redis_url: "redis://localhost:6379".to_owned(),
            s3_endpoint: "http://localhost:9000".to_owned(),
            s3_bucket: "ekyc-artifacts".to_owned(),
            s3_access_key: "minioadmin".to_owned(),
            s3_secret_key: "minioadmin".to_owned(),
            s3_region: "us-east-1".to_owned(),
            kms: "local:.secrets/kek-dev".to_owned(),
            paseto_key: "local:.secrets/paseto-dev.ed25519".to_owned(),
            hosted_base_url: "https://verify.ekyc.local".to_owned(),
            cors_origins: vec!["http://localhost:3000".to_owned()],
            log: "info,api=debug,ekyc=debug".to_owned(),
            reviewer_tokens: vec!["rev_dev_token".to_owned()],
            reviewer_totp_secret: None,
            review_lock_ttl_seconds: 900,
            signed_url_ttl_seconds: 300,
            signed_url_secret: "dev-signed-url-secret-change-in-prod".to_owned(),
        }
    }
}

impl Settings {
    /// Load settings from defaults, `config/{EKYC_ENV}.toml` (if present), and `EKYC_*` env vars.
    pub fn load() -> Result<Self, Box<figment::Error>> {
        let env_name = std::env::var("EKYC_ENV").unwrap_or_else(|_| "dev".to_owned());
        let config_path = format!("config/{env_name}.toml");

        let mut figment = Figment::from(Serialized::defaults(Self::default()));
        if std::path::Path::new(&config_path).exists() {
            figment = figment.merge(Toml::file(&config_path));
        }
        figment = figment.merge(Env::prefixed("EKYC_"));
        figment.extract().map_err(Box::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn figment_merges_toml_and_overrides_without_env_mutation() {
        let figment = Figment::from(Serialized::defaults(Settings::default()))
            .merge(Toml::file("../../config/dev.toml"))
            .merge(Serialized::default("env", "staging"));
        let settings: Settings = figment.extract().unwrap();
        assert_eq!(settings.env, "staging");
        assert_eq!(settings.s3_bucket, "ekyc-artifacts");
    }
}
