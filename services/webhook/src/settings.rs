//! Typed configuration for the `webhook` dispatcher service loaded via `figment`.

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default Redis stream name for outbound webhook jobs.
pub const DEFAULT_WEBHOOK_STREAM: &str = "jobs:webhook";
/// Default Redis consumer group name for webhook dispatchers.
pub const DEFAULT_WEBHOOK_GROUP: &str = "webhooks";

/// Default webhook retry backoff schedule: 1m, 5m, 30m, 2h, 12h.
pub const DEFAULT_RETRY_DELAYS_MS: [u64; 5] = [60_000, 300_000, 1_800_000, 7_200_000, 43_200_000];

/// Configuration validation errors for [`WebhookSettings`].
#[derive(Debug, Error)]
pub enum SettingsError {
    /// Failed to load configuration via figment.
    #[error("failed to load webhook settings: {0}")]
    Figment(#[from] Box<figment::Error>),

    /// Private/loopback webhook targets were enabled in `prod`.
    #[error("EKYC_ALLOW_PRIVATE_TARGETS=true is forbidden when env=prod")]
    PrivateTargetsInProd,

    /// Invalid configuration value.
    #[error("invalid webhook setting: {0}")]
    Invalid(String),
}

/// Configuration settings for the `webhook` service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSettings {
    /// Deployment environment (`dev`, `staging`, `prod`, `sandbox`).
    pub env: String,
    /// Internal health/readiness/Prometheus metrics listen address (`:9092`).
    pub metrics_addr: String,
    /// PostgreSQL connection string.
    pub database_url: String,
    /// Redis connection string.
    pub redis_url: String,
    /// Allow loopback/private/link-local webhook targets (MUST be false in `prod`).
    pub allow_private_targets: bool,
    /// Outbound HTTP request timeout in ms (default: 10s).
    pub http_timeout_ms: u64,
    /// Retry delay schedule in ms (default: `[60s, 300s, 1800s, 7200s, 43200s]`).
    pub retry_delays_ms: Vec<u64>,
    /// Database polling interval in ms for due retries.
    pub poll_interval_ms: u64,
    /// Redis `XREADGROUP` block duration in ms.
    pub read_block_ms: usize,
    /// Redis stream name for webhook jobs.
    pub webhook_stream: String,
    /// Redis consumer group name for webhook dispatchers.
    pub webhook_group: String,
    /// Unique Redis consumer identifier for this instance.
    pub consumer_name: String,
    /// Tracing filter directive.
    pub log: String,
}

impl Default for WebhookSettings {
    fn default() -> Self {
        Self {
            env: "dev".to_owned(),
            metrics_addr: "0.0.0.0:9092".to_owned(),
            database_url: "postgres://ekyc:ekyc@localhost:5432/ekyc".to_owned(),
            redis_url: "redis://localhost:6379".to_owned(),
            allow_private_targets: false,
            http_timeout_ms: 10_000,
            retry_delays_ms: DEFAULT_RETRY_DELAYS_MS.to_vec(),
            poll_interval_ms: 5_000,
            read_block_ms: 2_000,
            webhook_stream: DEFAULT_WEBHOOK_STREAM.to_owned(),
            webhook_group: DEFAULT_WEBHOOK_GROUP.to_owned(),
            consumer_name: format!("webhook-{}", std::process::id()),
            log: "info,webhook=debug,ekyc=debug".to_owned(),
        }
    }
}

impl WebhookSettings {
    /// Load settings from defaults, `config/{EKYC_ENV}.toml` (if present), optional
    /// `config/webhook.{EKYC_ENV}.toml`, and `EKYC_*` environment variables.
    pub fn load() -> Result<Self, SettingsError> {
        let env_name = std::env::var("EKYC_ENV").unwrap_or_else(|_| "dev".to_owned());
        let shared_path = format!("config/{env_name}.toml");
        let service_path = format!("config/webhook.{env_name}.toml");

        let mut figment = Figment::from(Serialized::defaults(Self::default()));
        if std::path::Path::new(&shared_path).exists() {
            figment = figment
                .merge(Toml::file(&shared_path))
                // Shared config/dev.toml defines api's metrics_addr (:9090); keep webhook default (:9092).
                .merge(Serialized::default("metrics_addr", "0.0.0.0:9092"));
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
        if self.env.trim().eq_ignore_ascii_case("prod") && self.allow_private_targets {
            return Err(SettingsError::PrivateTargetsInProd);
        }
        if self.http_timeout_ms == 0 {
            return Err(SettingsError::Invalid(
                "http_timeout_ms must be > 0".to_owned(),
            ));
        }
        if self.poll_interval_ms == 0 {
            return Err(SettingsError::Invalid(
                "poll_interval_ms must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn rejects_allow_private_targets_in_prod() {
        let settings = WebhookSettings {
            env: "prod".to_owned(),
            allow_private_targets: true,
            ..WebhookSettings::default()
        };
        assert!(matches!(
            settings.validate(),
            Err(SettingsError::PrivateTargetsInProd)
        ));
    }

    #[test]
    fn shared_config_does_not_overwrite_webhook_metrics_port() {
        let figment = Figment::from(Serialized::defaults(WebhookSettings::default()))
            .merge(Toml::file("../../config/dev.toml"))
            .merge(Serialized::default("metrics_addr", "0.0.0.0:9092"));
        let settings: WebhookSettings = figment.extract().unwrap();
        assert_eq!(settings.metrics_addr, "0.0.0.0:9092");
    }
}
