//! PASETO v4.public (Ed25519) session token issuance and verification.

use crate::error::SecurityError;
use ekyc_core::{SessionId, TenantId};
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::footer::Footer;
use pasetors::keys::{AsymmetricKeyPair, AsymmetricPublicKey, AsymmetricSecretKey, Generate};
use pasetors::public;
use pasetors::token::{Public, UntrustedToken};
use pasetors::version4::V4;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// Maximum session token lifetime: 15 minutes (900 seconds).
pub const MAX_SESSION_TTL_SECS: u64 = 900;

/// Verified claims extracted from a PASETO v4.public session token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClaims {
    /// Bound verification session ID.
    pub sid: SessionId,
    /// Owning tenant ID.
    pub tid: TenantId,
    /// Granted capture scopes (e.g. `["capture"]`).
    pub scope: Vec<String>,
}

/// Issues PASETO v4.public session tokens signed with an Ed25519 secret key.
#[derive(Clone)]
pub struct SessionTokenIssuer {
    kid: String,
    secret_key: AsymmetricSecretKey<V4>,
}

impl SessionTokenIssuer {
    /// Create an issuer with key identifier `kid` and a V4 Ed25519 secret key.
    #[must_use]
    pub fn new(kid: impl Into<String>, secret_key: AsymmetricSecretKey<V4>) -> Self {
        Self {
            kid: kid.into(),
            secret_key,
        }
    }

    /// Generate an ephemeral in-memory keypair for tests or development.
    pub fn generate(kid: impl Into<String>) -> Result<Self, SecurityError> {
        let kp =
            AsymmetricKeyPair::<V4>::generate().map_err(|e| SecurityError::Token(e.to_string()))?;
        Ok(Self::new(kid, kp.secret))
    }

    /// Load an Ed25519 secret key from disk.
    pub fn from_file(kid: impl Into<String>, path: &Path) -> Result<Self, SecurityError> {
        let key = load_ed25519_key_file(path)?;
        Ok(Self::new(kid, key))
    }

    /// Key identifier placed in the PASETO footer (`{"kid": ...}`).
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Derive the corresponding public key for verification.
    pub fn public_key(&self) -> Result<AsymmetricPublicKey<V4>, SecurityError> {
        AsymmetricPublicKey::<V4>::try_from(&self.secret_key)
            .map_err(|e| SecurityError::Token(e.to_string()))
    }

    /// Issue a signed PASETO v4.public token bound to `sid`, `tid`, and `scope`.
    pub fn issue(
        &self,
        sid: &SessionId,
        tid: &TenantId,
        scope: &[&str],
        ttl: Duration,
    ) -> Result<String, SecurityError> {
        if ttl.as_secs() > MAX_SESSION_TTL_SECS {
            return Err(SecurityError::TokenTtlTooLong(ttl.as_secs()));
        }

        let mut claims =
            Claims::new_expires_in(&ttl).map_err(|e| SecurityError::Token(e.to_string()))?;
        claims
            .add_additional("sid", sid.to_string())
            .map_err(|e| SecurityError::Token(e.to_string()))?;
        claims
            .add_additional("tid", tid.to_string())
            .map_err(|e| SecurityError::Token(e.to_string()))?;
        claims
            .add_additional("scope", serde_json::json!(scope))
            .map_err(|e| SecurityError::Token(e.to_string()))?;

        let footer = footer_with_kid(&self.kid)?;

        public::sign(&self.secret_key, &claims, Some(&footer), None)
            .map_err(|e| SecurityError::Token(e.to_string()))
    }
}

fn footer_with_kid(kid: &str) -> Result<Footer, SecurityError> {
    let mut footer = Footer::new();
    let json = serde_json::to_vec(&serde_json::json!({ "kid": kid }))
        .map_err(|e| SecurityError::Token(e.to_string()))?;
    footer
        .parse_bytes(&json)
        .map_err(|e| SecurityError::Token(e.to_string()))?;
    Ok(footer)
}

/// Verifies PASETO v4.public session tokens against a keyring indexed by `kid`.
#[derive(Clone, Default)]
pub struct SessionTokenVerifier {
    keys: HashMap<String, AsymmetricPublicKey<V4>>,
}

#[derive(Deserialize)]
struct FooterKid {
    kid: String,
}

impl SessionTokenVerifier {
    /// Construct an empty verifier.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a verifier with a single `(kid, public_key)` entry.
    #[must_use]
    pub fn with_key(kid: impl Into<String>, public_key: AsymmetricPublicKey<V4>) -> Self {
        let mut keys = HashMap::new();
        keys.insert(kid.into(), public_key);
        Self { keys }
    }

    /// Register an additional public key for rotation.
    pub fn add_key(&mut self, kid: impl Into<String>, public_key: AsymmetricPublicKey<V4>) {
        self.keys.insert(kid.into(), public_key);
    }

    /// Verify token signature, expiration/nbf, footer `kid`, and optional expected `SessionId`.
    pub fn verify(
        &self,
        token_str: &str,
        expected_sid: Option<&SessionId>,
    ) -> Result<SessionClaims, SecurityError> {
        let untrusted = UntrustedToken::<Public, V4>::try_from(token_str)
            .map_err(|e| SecurityError::Token(e.to_string()))?;

        let footer_json: FooterKid = serde_json::from_slice(untrusted.untrusted_footer())
            .map_err(|e| SecurityError::Token(format!("missing or invalid kid footer: {e}")))?;
        let public_key = self
            .keys
            .get(&footer_json.kid)
            .ok_or_else(|| SecurityError::Token("unknown key id".to_owned()))?;

        let expected_footer = footer_with_kid(&footer_json.kid)?;

        let rules = ClaimsValidationRules::new();
        let trusted = public::verify(public_key, &untrusted, &rules, Some(&expected_footer), None)
            .map_err(|e| SecurityError::Token(e.to_string()))?;

        let claims = trusted
            .payload_claims()
            .ok_or_else(|| SecurityError::Token("missing payload claims".to_owned()))?;

        let sid_str = claims
            .get_claim("sid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SecurityError::Token("missing sid claim".to_owned()))?;
        let tid_str = claims
            .get_claim("tid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SecurityError::Token("missing tid claim".to_owned()))?;
        let scope_arr = claims
            .get_claim("scope")
            .and_then(|v| v.as_array())
            .ok_or_else(|| SecurityError::Token("missing scope claim".to_owned()))?;

        let sid = SessionId::from_str(sid_str).map_err(|e| SecurityError::Token(e.to_string()))?;
        let tid = TenantId::from_str(tid_str).map_err(|e| SecurityError::Token(e.to_string()))?;
        let mut scope = Vec::with_capacity(scope_arr.len());
        for item in scope_arr {
            let s = item
                .as_str()
                .ok_or_else(|| SecurityError::Token("non-string scope entry".to_owned()))?;
            scope.push(s.to_owned());
        }

        if let Some(expected) = expected_sid
            && &sid != expected
        {
            return Err(SecurityError::TokenSessionMismatch);
        }

        Ok(SessionClaims { sid, tid, scope })
    }
}

/// Generate a new Ed25519 PASETO v4 secret key file (64 bytes: seed || pk) with restricted permissions.
pub fn generate_ed25519_key_file(path: &Path) -> Result<(), SecurityError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let kp =
        AsymmetricKeyPair::<V4>::generate().map_err(|e| SecurityError::Token(e.to_string()))?;
    fs::write(path, kp.secret.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Load a PASETO v4 Ed25519 secret key (64 bytes) from disk.
pub fn load_ed25519_key_file(path: &Path) -> Result<AsymmetricSecretKey<V4>, SecurityError> {
    let bytes = fs::read(path)?;
    AsymmetricSecretKey::<V4>::from(&bytes).map_err(|e| SecurityError::Token(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_verify_and_reject_bad_tokens() {
        let issuer = SessionTokenIssuer::generate("k1").unwrap();
        let verifier = SessionTokenVerifier::with_key("k1", issuer.public_key().unwrap());

        let sid = SessionId::new();
        let tid = TenantId::new();
        let tok = issuer
            .issue(&sid, &tid, &["capture"], Duration::from_secs(300))
            .unwrap();

        let claims = verifier.verify(&tok, Some(&sid)).unwrap();
        assert_eq!(claims.sid, sid);
        assert_eq!(claims.tid, tid);
        assert_eq!(claims.scope, vec!["capture".to_owned()]);

        // Wrong expected sid
        let other_sid = SessionId::new();
        let err = verifier.verify(&tok, Some(&other_sid)).unwrap_err();
        assert!(matches!(err, SecurityError::TokenSessionMismatch));

        // Tampered token signature
        let mut tampered = tok.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(verifier.verify(&tampered, Some(&sid)).is_err());

        // TTL > 900s rejected
        assert!(matches!(
            issuer.issue(&sid, &tid, &["capture"], Duration::from_secs(901)),
            Err(SecurityError::TokenTtlTooLong(901))
        ));
    }

    #[test]
    fn rejects_expired_token() {
        let kp = AsymmetricKeyPair::<V4>::generate().unwrap();
        let verifier = SessionTokenVerifier::with_key("k1", kp.public);

        let sid = SessionId::new();
        let tid = TenantId::new();
        let mut claims = Claims::new().unwrap();
        claims.expiration("2020-01-01T00:00:00Z").unwrap();
        claims.not_before("2019-01-01T00:00:00Z").unwrap();
        claims.issued_at("2019-01-01T00:00:00Z").unwrap();
        claims.add_additional("sid", sid.to_string()).unwrap();
        claims.add_additional("tid", tid.to_string()).unwrap();
        claims
            .add_additional("scope", serde_json::json!(["capture"]))
            .unwrap();

        let footer = footer_with_kid("k1").unwrap();

        let expired_tok = public::sign(&kp.secret, &claims, Some(&footer), None).unwrap();
        let err = verifier.verify(&expired_tok, Some(&sid)).unwrap_err();
        assert!(matches!(err, SecurityError::Token(_)));
    }
}
