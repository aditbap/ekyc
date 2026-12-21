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
    /// KMS specifier (e.g. `local:.secrets/kek-dev` or `vault:https://vault.internal:8200`).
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

    /// Validate security and operational invariants for the loaded settings.
    pub fn validate(&self) -> Result<(), String> {
        if self.review_lock_ttl_seconds == 0 {
            return Err("review_lock_ttl_seconds must be greater than 0".to_owned());
        }
        if self.signed_url_ttl_seconds == 0 {
            return Err("signed_url_ttl_seconds must be greater than 0".to_owned());
        }

        if self.env.eq_ignore_ascii_case("prod") {
            if self.signed_url_secret == "dev-signed-url-secret-change-in-prod"
                || self.signed_url_secret.len() < 32
            {
                return Err(
                    "signed_url_secret must be at least 32 characters and not the dev default in prod"
                        .to_owned(),
                );
            }

            if self.reviewer_tokens.is_empty() {
                return Err("reviewer_tokens must not be empty in prod".to_owned());
            }
            for token in &self.reviewer_tokens {
                if token == "rev_dev_token" || token.len() < 16 {
                    return Err(
                        "reviewer_tokens must be at least 16 characters and not the dev default in prod"
                            .to_owned(),
                    );
                }
            }

            if self.s3_access_key.trim().is_empty() || self.s3_access_key == "minioadmin" {
                return Err(
                    "s3_access_key must be non-empty and not 'minioadmin' in prod".to_owned(),
                );
            }
            if self.s3_secret_key.trim().is_empty() || self.s3_secret_key == "minioadmin" {
                return Err(
                    "s3_secret_key must be non-empty and not 'minioadmin' in prod".to_owned(),
                );
            }

            if !self.hosted_base_url.starts_with("https://") {
                return Err("hosted_base_url must use https:// in prod".to_owned());
            }

            for origin in &self.cors_origins {
                let origin = origin.trim();
                if origin == "*"
                    || origin.starts_with("http://localhost")
                    || origin.starts_with("http://127.0.0.1")
                {
                    return Err(
                        "cors_origins must not contain wildcard or localhost HTTP origins in prod"
                            .to_owned(),
                    );
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_prod_settings() -> Settings {
        Settings {
            env: "prod".to_owned(),
            s3_access_key: "prod-access-key".to_owned(),
            s3_secret_key: "prod-secret-key-value".to_owned(),
            hosted_base_url: "https://verify.example.com".to_owned(),
            cors_origins: vec!["https://verify.example.com".to_owned()],
            reviewer_tokens: vec!["rev_prod_token_0123456789".to_owned()],
            signed_url_secret: "prod-signed-url-secret-value-at-least-32-chars".to_owned(),
            ..Settings::default()
        }
    }

    #[test]
    fn figment_merges_toml_and_overrides_without_env_mutation() {
        let figment = Figment::from(Serialized::defaults(Settings::default()))
            .merge(Toml::file("../../config/dev.toml"))
            .merge(Serialized::default("env", "staging"));
        let settings: Settings = figment.extract().unwrap();
        assert_eq!(settings.env, "staging");
        assert_eq!(settings.s3_bucket, "ekyc-artifacts");
    }

    #[test]
    fn dev_defaults_pass_validation() {
        assert!(Settings::default().validate().is_ok());
    }

    #[test]
    fn valid_prod_settings_pass_validation() {
        assert!(valid_prod_settings().validate().is_ok());
    }

    #[test]
    fn prod_check_is_case_insensitive() {
        let settings = Settings {
            env: "PROD".to_owned(),
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn zero_ttls_rejected_in_all_envs() {
        let dev = Settings {
            review_lock_ttl_seconds: 0,
            ..Settings::default()
        };
        assert!(dev.validate().is_err());

        let dev2 = Settings {
            signed_url_ttl_seconds: 0,
            ..Settings::default()
        };
        assert!(dev2.validate().is_err());

        let mut prod = valid_prod_settings();
        prod.review_lock_ttl_seconds = 0;
        assert!(prod.validate().is_err());

        let mut prod2 = valid_prod_settings();
        prod2.signed_url_ttl_seconds = 0;
        assert!(prod2.validate().is_err());
    }

    #[test]
    fn prod_rejects_dev_or_short_signed_url_secret() {
        let mut s = valid_prod_settings();
        s.signed_url_secret = "dev-signed-url-secret-change-in-prod".to_owned();
        assert!(s.validate().is_err());

        let mut short = valid_prod_settings();
        short.signed_url_secret = "a".repeat(31);
        assert!(short.validate().is_err());

        let mut exact = valid_prod_settings();
        exact.signed_url_secret = "a".repeat(32);
        assert!(exact.validate().is_ok());
    }

    #[test]
    fn prod_rejects_empty_dev_or_short_reviewer_tokens() {
        let mut empty = valid_prod_settings();
        empty.reviewer_tokens.clear();
        assert!(empty.validate().is_err());

        let mut dev = valid_prod_settings();
        dev.reviewer_tokens = vec!["rev_dev_token".to_owned()];
        assert!(dev.validate().is_err());

        let mut short = valid_prod_settings();
        short.reviewer_tokens = vec!["a".repeat(15)];
        assert!(short.validate().is_err());

        let mut mixed = valid_prod_settings();
        mixed.reviewer_tokens.push("short".to_owned());
        assert!(mixed.validate().is_err());
    }

    #[test]
    fn prod_rejects_minioadmin_or_empty_s3_credentials() {
        let mut access_default = valid_prod_settings();
        access_default.s3_access_key = "minioadmin".to_owned();
        assert!(access_default.validate().is_err());

        let mut access_empty = valid_prod_settings();
        access_empty.s3_access_key = "   ".to_owned();
        assert!(access_empty.validate().is_err());

        let mut secret_default = valid_prod_settings();
        secret_default.s3_secret_key = "minioadmin".to_owned();
        assert!(secret_default.validate().is_err());

        let mut secret_empty = valid_prod_settings();
        secret_empty.s3_secret_key = String::new();
        assert!(secret_empty.validate().is_err());
    }

    #[test]
    fn prod_rejects_non_https_hosted_base_url() {
        let mut http = valid_prod_settings();
        http.hosted_base_url = "http://verify.example.com".to_owned();
        assert!(http.validate().is_err());

        let mut empty = valid_prod_settings();
        empty.hosted_base_url = String::new();
        assert!(empty.validate().is_err());
    }

    #[test]
    fn prod_rejects_wildcard_and_localhost_cors_origins() {
        for bad in [
            "*",
            "http://localhost",
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://127.0.0.1:8080",
        ] {
            let mut s = valid_prod_settings();
            s.cors_origins = vec![bad.to_owned()];
            assert!(s.validate().is_err(), "expected origin '{bad}' to fail");
        }
    }
}
