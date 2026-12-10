//! API key parsing, generation, and Argon2id secret hashing.

use crate::error::SecurityError;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use ekyc_core::Redacted;
use rand::RngCore;
use rand::rngs::OsRng;

/// Parsed components of a client API key (`sk_{env}_{prefix8}_{secret32}`).
#[derive(Debug, Clone)]
pub struct ParsedApiKey {
    /// Environment tag (e.g. `dev`, `live`, `test`).
    pub env: String,
    /// 8-character lookup prefix (`prefix8`).
    pub prefix: String,
    /// Secret portion (`secret32`), redacted in logs and serialization.
    pub secret: Redacted<String>,
}

/// Newly generated API key returned once to the caller, plus its Argon2id PHC hash for storage.
#[derive(Debug, Clone)]
pub struct GeneratedApiKey {
    /// Full bearer token (`sk_{env}_{prefix8}_{secret32}`).
    pub full_key: Redacted<String>,
    /// 8-character lookup prefix stored in `api_credentials.key_prefix`.
    pub key_prefix: String,
    /// Raw secret used by clients for HMAC-SHA256 request signing.
    pub secret: Redacted<String>,
    /// Argon2id PHC hash stored in `api_credentials.secret_hash`.
    pub secret_hash: String,
}

/// Parse an API key string formatted as `sk_{env}_{prefix8}_{secret32}`.
pub fn parse_api_key(raw: &str) -> Result<ParsedApiKey, SecurityError> {
    let rest = raw
        .strip_prefix("sk_")
        .ok_or(SecurityError::InvalidApiKeyFormat)?;
    let mut parts = rest.splitn(3, '_');
    let env = parts.next().ok_or(SecurityError::InvalidApiKeyFormat)?;
    let prefix = parts.next().ok_or(SecurityError::InvalidApiKeyFormat)?;
    let secret = parts.next().ok_or(SecurityError::InvalidApiKeyFormat)?;

    if env.is_empty() || !env.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(SecurityError::InvalidApiKeyFormat);
    }
    if prefix.len() != 8 || !prefix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(SecurityError::InvalidApiKeyFormat);
    }
    if secret.len() < 32
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SecurityError::InvalidApiKeyFormat);
    }

    Ok(ParsedApiKey {
        env: env.to_owned(),
        prefix: prefix.to_owned(),
        secret: Redacted::new(secret.to_owned()),
    })
}

/// Generate a fresh API key for the given environment and hash its secret with Argon2id.
pub fn generate_api_key(env: &str) -> Result<GeneratedApiKey, SecurityError> {
    if env.is_empty() || !env.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(SecurityError::InvalidApiKeyFormat);
    }

    let mut prefix_bytes = [0u8; 4];
    let mut secret_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut prefix_bytes);
    OsRng.fill_bytes(&mut secret_bytes);

    let key_prefix = hex::encode(prefix_bytes);
    let secret_raw = hex::encode(secret_bytes);
    let full_key = format!("sk_{env}_{key_prefix}_{secret_raw}");

    let salt = SaltString::generate(&mut OsRng);
    let secret_hash = Argon2::default()
        .hash_password(secret_raw.as_bytes(), &salt)
        .map_err(|e| SecurityError::CredentialHash(e.to_string()))?
        .to_string();

    Ok(GeneratedApiKey {
        full_key: Redacted::new(full_key),
        key_prefix,
        secret: Redacted::new(secret_raw),
        secret_hash,
    })
}

/// Verify an extracted API key secret against a stored Argon2id PHC hash.
pub fn verify_api_secret(secret: &str, phc_hash: &str) -> Result<bool, SecurityError> {
    let parsed =
        PasswordHash::new(phc_hash).map_err(|e| SecurityError::CredentialHash(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_parse_and_verify_roundtrip() {
        let generated = generate_api_key("dev").unwrap();
        let parsed = parse_api_key(generated.full_key.expose()).unwrap();
        assert_eq!(parsed.env, "dev");
        assert_eq!(parsed.prefix, generated.key_prefix);
        assert_eq!(parsed.secret.expose(), generated.secret.expose());
        assert!(verify_api_secret(parsed.secret.expose(), &generated.secret_hash).unwrap());
        assert!(
            !verify_api_secret("wrong_secret_00000000000000000000", &generated.secret_hash)
                .unwrap()
        );
    }

    #[test]
    fn reject_malformed_api_keys() {
        assert!(parse_api_key("bad_key").is_err());
        assert!(parse_api_key("sk_dev_short_0123456789abcdef0123456789abcdef").is_err());
        assert!(parse_api_key("sk_dev_ab12cd34_tooshort").is_err());
        assert!(parse_api_key("sk__ab12cd34_0123456789abcdef0123456789abcdef").is_err());
    }
}
