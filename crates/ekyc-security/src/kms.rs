//! Key Management Service abstraction with local file-backed and Vault Transit implementations.

use crate::error::SecurityError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

/// Key Management Service interface for wrapping and unwrapping per-artifact DEKs.
#[async_trait]
pub trait Kms: Send + Sync {
    /// Wrap a 32-byte Data Encryption Key (DEK) under the tenant's `kek_ref`.
    async fn wrap(&self, dek: &[u8; 32], kek_ref: &str) -> Result<Vec<u8>, SecurityError>;

    /// Unwrap a previously wrapped DEK using `kek_ref`, returning a zeroized buffer.
    async fn unwrap(
        &self,
        wrapped: &[u8],
        kek_ref: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecurityError>;
}

/// Development/on-prem KMS wrapping DEKs with a 32-byte KEK loaded from a local file.
pub struct LocalKms {
    kek: Zeroizing<[u8; 32]>,
}

impl LocalKms {
    /// Construct a [`LocalKms`] directly from a 32-byte Key Encryption Key.
    #[must_use]
    pub fn from_bytes(kek: [u8; 32]) -> Self {
        Self {
            kek: Zeroizing::new(kek),
        }
    }

    /// Load a 32-byte raw KEK file from disk.
    pub fn from_file(path: &Path) -> Result<Self, SecurityError> {
        let bytes = fs::read(path)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            SecurityError::Kms(format!("KEK file must be 32 bytes, got {}", v.len()))
        })?;
        Ok(Self::from_bytes(arr))
    }
}

#[async_trait]
impl Kms for LocalKms {
    async fn wrap(&self, dek: &[u8; 32], kek_ref: &str) -> Result<Vec<u8>, SecurityError> {
        let cipher = Aes256Gcm::new_from_slice(&*self.kek).map_err(|_| SecurityError::Crypto)?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: dek,
                    aad: kek_ref.as_bytes(),
                },
            )
            .map_err(|_| SecurityError::Crypto)?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    async fn unwrap(
        &self,
        wrapped: &[u8],
        kek_ref: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecurityError> {
        if wrapped.len() < 12 + 32 {
            return Err(SecurityError::Crypto);
        }
        let (nonce_bytes, ct) = wrapped.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&*self.kek).map_err(|_| SecurityError::Crypto)?;
        let pt = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: kek_ref.as_bytes(),
                },
            )
            .map_err(|_| SecurityError::Crypto)?;
        let arr: [u8; 32] = pt.try_into().map_err(|_| SecurityError::Crypto)?;
        Ok(Zeroizing::new(arr))
    }
}

/// Generate a fresh 32-byte random KEK file with `0600` Unix permissions.
pub fn generate_kek_file(path: &Path) -> Result<(), SecurityError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    fs::write(path, *key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Configuration for the HashiCorp Vault Transit secrets engine KMS backend.
#[derive(Clone)]
pub struct VaultTransitConfig {
    /// Base URL of the Vault server (e.g. `https://vault.internal:8200`).
    pub addr: String,
    /// Vault authentication token, zeroized on drop.
    pub token: Zeroizing<String>,
    /// Transit secrets engine mount path (defaults to `"transit"`).
    pub mount: String,
    /// Optional Vault Enterprise namespace sent via `X-Vault-Namespace`.
    pub namespace: Option<String>,
}

impl fmt::Debug for VaultTransitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitConfig")
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .field("mount", &self.mount)
            .field("namespace", &self.namespace)
            .finish()
    }
}

/// KMS backend wrapping and unwrapping DEKs via HashiCorp Vault Transit.
pub struct VaultTransitKms {
    client: reqwest::Client,
    addr: String,
    token: Zeroizing<String>,
    mount: String,
    namespace: Option<String>,
}

#[derive(Serialize)]
struct TransitEncryptRequest<'a> {
    plaintext: &'a str,
    context: &'a str,
}

#[derive(Serialize)]
struct TransitDecryptRequest<'a> {
    ciphertext: &'a str,
    context: &'a str,
}

#[derive(Deserialize)]
struct TransitResponse<T> {
    data: T,
}

#[derive(Deserialize)]
struct TransitEncryptData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct TransitDecryptData {
    plaintext: String,
}

impl VaultTransitKms {
    /// Construct a [`VaultTransitKms`] after validating configuration invariants.
    pub fn new(config: VaultTransitConfig) -> Result<Self, SecurityError> {
        let addr = config.addr.trim().trim_end_matches('/').to_owned();
        let has_valid_scheme = addr
            .strip_prefix("https://")
            .or_else(|| addr.strip_prefix("http://"))
            .is_some_and(|rest| !rest.is_empty());
        if !has_valid_scheme {
            return Err(SecurityError::Kms(
                "vault addr must be a non-empty http:// or https:// URL".to_owned(),
            ));
        }
        if config.token.trim().is_empty() {
            return Err(SecurityError::Kms(
                "vault token must not be empty".to_owned(),
            ));
        }
        let mount = config.mount.trim().trim_matches('/').to_owned();
        if mount.is_empty() {
            return Err(SecurityError::Kms(
                "vault transit mount must not be empty".to_owned(),
            ));
        }
        let namespace = config
            .namespace
            .map(|ns| ns.trim().to_owned())
            .filter(|ns| !ns.is_empty());

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| SecurityError::Kms("failed to build vault HTTP client".to_owned()))?;

        Ok(Self {
            client,
            addr,
            token: config.token,
            mount,
            namespace,
        })
    }

    /// Construct a [`VaultTransitKms`] from a `vault:<base_url>` spec and environment variables.
    ///
    /// Reads `VAULT_TOKEN` (required), `VAULT_NAMESPACE` (optional), and
    /// `VAULT_TRANSIT_MOUNT` (optional, defaults to `"transit"`).
    pub fn from_spec(spec: &str) -> Result<Self, SecurityError> {
        Self::from_spec_with_env(spec, |key| std::env::var(key).ok())
    }

    fn from_spec_with_env<F>(spec: &str, mut get_env: F) -> Result<Self, SecurityError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let Some(raw_addr) = spec.strip_prefix("vault:") else {
            return Err(SecurityError::Kms(
                "vault KMS spec must start with 'vault:'".to_owned(),
            ));
        };
        let addr = raw_addr.trim().trim_end_matches('/').to_owned();
        let token = get_env("VAULT_TOKEN")
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                SecurityError::Kms("VAULT_TOKEN is required for vault KMS".to_owned())
            })?;
        let namespace = get_env("VAULT_NAMESPACE")
            .map(|ns| ns.trim().to_owned())
            .filter(|ns| !ns.is_empty());
        let mount = get_env("VAULT_TRANSIT_MOUNT")
            .map(|m| m.trim().to_owned())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "transit".to_owned());

        Self::new(VaultTransitConfig {
            addr,
            token: Zeroizing::new(token),
            mount,
            namespace,
        })
    }

    fn apply_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = req.header("X-Vault-Token", self.token.as_str());
        match &self.namespace {
            Some(ns) => req.header("X-Vault-Namespace", ns.as_str()),
            None => req,
        }
    }
}

fn vault_key_name(kek_ref: &str) -> Result<&str, SecurityError> {
    let key_name = kek_ref.strip_prefix("vault:").unwrap_or(kek_ref).trim();
    if key_name.is_empty() {
        return Err(SecurityError::Kms(
            "vault key name must not be empty".to_owned(),
        ));
    }
    if key_name.contains('/') || key_name.contains("..") {
        return Err(SecurityError::Kms("invalid vault key name".to_owned()));
    }
    Ok(key_name)
}

#[async_trait]
impl Kms for VaultTransitKms {
    async fn wrap(&self, dek: &[u8; 32], kek_ref: &str) -> Result<Vec<u8>, SecurityError> {
        let key_name = vault_key_name(kek_ref)?;
        let url = format!("{}/v1/{}/encrypt/{key_name}", self.addr, self.mount);
        let plaintext = Zeroizing::new(STANDARD.encode(dek));
        let context = STANDARD.encode(kek_ref.as_bytes());
        let body = TransitEncryptRequest {
            plaintext: plaintext.as_str(),
            context: &context,
        };

        let resp = self
            .apply_headers(self.client.post(&url).json(&body))
            .send()
            .await
            .map_err(|_| SecurityError::Kms("vault transit encrypt request failed".to_owned()))?;

        if !resp.status().is_success() {
            return Err(SecurityError::Kms(format!(
                "vault transit encrypt failed with status {}",
                resp.status().as_u16()
            )));
        }

        let parsed: TransitResponse<TransitEncryptData> = resp.json().await.map_err(|_| {
            SecurityError::Kms("invalid vault transit encrypt response body".to_owned())
        })?;
        if parsed.data.ciphertext.is_empty() {
            return Err(SecurityError::Kms(
                "vault transit encrypt returned empty ciphertext".to_owned(),
            ));
        }
        Ok(parsed.data.ciphertext.into_bytes())
    }

    async fn unwrap(
        &self,
        wrapped: &[u8],
        kek_ref: &str,
    ) -> Result<Zeroizing<[u8; 32]>, SecurityError> {
        let key_name = vault_key_name(kek_ref)?;
        let ciphertext = std::str::from_utf8(wrapped).map_err(|_| {
            SecurityError::Kms("wrapped DEK is not valid UTF-8 vault ciphertext".to_owned())
        })?;
        if ciphertext.is_empty() {
            return Err(SecurityError::Kms(
                "wrapped vault ciphertext must not be empty".to_owned(),
            ));
        }

        let url = format!("{}/v1/{}/decrypt/{key_name}", self.addr, self.mount);
        let context = STANDARD.encode(kek_ref.as_bytes());
        let body = TransitDecryptRequest {
            ciphertext,
            context: &context,
        };

        let resp = self
            .apply_headers(self.client.post(&url).json(&body))
            .send()
            .await
            .map_err(|_| SecurityError::Kms("vault transit decrypt request failed".to_owned()))?;

        if !resp.status().is_success() {
            return Err(SecurityError::Kms(format!(
                "vault transit decrypt failed with status {}",
                resp.status().as_u16()
            )));
        }

        let parsed: TransitResponse<TransitDecryptData> = resp.json().await.map_err(|_| {
            SecurityError::Kms("invalid vault transit decrypt response body".to_owned())
        })?;
        let plaintext_b64 = Zeroizing::new(parsed.data.plaintext);
        let decoded =
            Zeroizing::new(STANDARD.decode(plaintext_b64.as_bytes()).map_err(|_| {
                SecurityError::Kms("invalid base64 plaintext from vault".to_owned())
            })?);
        if decoded.len() != 32 {
            return Err(SecurityError::Kms(format!(
                "vault unwrapped DEK must be 32 bytes, got {}",
                decoded.len()
            )));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&decoded);
        Ok(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        path: String,
        headers: HashMap<String, String>,
        body: serde_json::Value,
    }

    struct MockVault {
        addr: String,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockVault {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_mock_vault(forced_status: Option<(u16, &'static str)>) -> MockVault {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock vault");
        let port = listener.local_addr().expect("mock local addr").port();
        let addr = format!("http://127.0.0.1:{port}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let store: Arc<Mutex<HashMap<String, (String, String)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let reqs_bg = Arc::clone(&requests);

        let handle = tokio::spawn(async move {
            let mut counter = 0u64;
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let reqs_bg = Arc::clone(&reqs_bg);
                let store = Arc::clone(&store);
                counter += 1;
                let ct_id = format!("vault:v1:mock-cipher-{counter}");

                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    let header_end = loop {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };

                    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = header_text.lines();
                    let request_line = lines.next().unwrap_or_default();
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_owned();

                    let mut headers = HashMap::new();
                    let mut content_length = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let key = k.trim().to_ascii_lowercase();
                            let val = v.trim().to_owned();
                            if key == "content-length" {
                                content_length = val.parse().unwrap_or(0);
                            }
                            headers.insert(key, val);
                        }
                    }

                    let body_start = header_end + 4;
                    while buf.len() < body_start + content_length {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body_bytes = &buf[body_start..buf.len().min(body_start + content_length)];
                    let body: serde_json::Value =
                        serde_json::from_slice(body_bytes).unwrap_or(serde_json::Value::Null);

                    if let Ok(mut guard) = reqs_bg.lock() {
                        guard.push(RecordedRequest {
                            path: path.clone(),
                            headers,
                            body: body.clone(),
                        });
                    }

                    let (status, resp_body) = if let Some((code, msg)) = forced_status {
                        (code, msg.to_owned())
                    } else if path.contains("/encrypt/") {
                        let plaintext = body
                            .get("plaintext")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_owned();
                        let context = body
                            .get("context")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_owned();
                        if let Ok(mut guard) = store.lock() {
                            guard.insert(ct_id.clone(), (plaintext, context));
                        }
                        (
                            200u16,
                            serde_json::json!({ "data": { "ciphertext": ct_id } }).to_string(),
                        )
                    } else if path.contains("/decrypt/") {
                        let ciphertext = body
                            .get("ciphertext")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        let context = body
                            .get("context")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        let entry = store.lock().ok().and_then(|g| g.get(ciphertext).cloned());
                        match entry {
                            Some((pt, stored_ctx)) if stored_ctx == context => (
                                200u16,
                                serde_json::json!({ "data": { "plaintext": pt } }).to_string(),
                            ),
                            _ => (
                                400u16,
                                r#"{"errors":["context mismatch secret-detail"]}"#.to_owned(),
                            ),
                        }
                    } else {
                        (404u16, r#"{"errors":["not found"]}"#.to_owned())
                    };

                    let response = format!(
                        "HTTP/1.1 {status} MOCK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });

        MockVault {
            addr,
            requests,
            handle,
        }
    }

    #[tokio::test]
    async fn vault_wrap_unwrap_round_trip_and_headers() {
        let mock = spawn_mock_vault(None).await;
        let kms = VaultTransitKms::new(VaultTransitConfig {
            addr: format!("{}/", mock.addr),
            token: Zeroizing::new("s.test-vault-token".to_owned()),
            mount: "custom-transit".to_owned(),
            namespace: Some("tenant-ns".to_owned()),
        })
        .expect("construct VaultTransitKms");

        let dek = [0xABu8; 32];
        let kek_ref = "vault:tenant-alpha";
        let wrapped = kms.wrap(&dek, kek_ref).await.expect("wrap dek");
        let unwrapped = kms.unwrap(&wrapped, kek_ref).await.expect("unwrap dek");
        assert_eq!(*unwrapped, dek);

        let recorded = mock.requests.lock().expect("lock requests").clone();
        assert_eq!(recorded.len(), 2);

        let expected_ctx = STANDARD.encode(kek_ref.as_bytes());
        assert_eq!(recorded[0].path, "/v1/custom-transit/encrypt/tenant-alpha");
        assert_eq!(
            recorded[0].headers.get("x-vault-token").map(String::as_str),
            Some("s.test-vault-token")
        );
        assert_eq!(
            recorded[0]
                .headers
                .get("x-vault-namespace")
                .map(String::as_str),
            Some("tenant-ns")
        );
        assert_eq!(
            recorded[0].body.get("context").and_then(|v| v.as_str()),
            Some(expected_ctx.as_str())
        );

        assert_eq!(recorded[1].path, "/v1/custom-transit/decrypt/tenant-alpha");
        assert_eq!(
            recorded[1].headers.get("x-vault-token").map(String::as_str),
            Some("s.test-vault-token")
        );
        assert_eq!(
            recorded[1]
                .headers
                .get("x-vault-namespace")
                .map(String::as_str),
            Some("tenant-ns")
        );
        assert_eq!(
            recorded[1].body.get("context").and_then(|v| v.as_str()),
            Some(expected_ctx.as_str())
        );
    }

    #[tokio::test]
    async fn vault_unwrap_with_wrong_kek_ref_fails() {
        let mock = spawn_mock_vault(None).await;
        let kms = VaultTransitKms::new(VaultTransitConfig {
            addr: mock.addr.clone(),
            token: Zeroizing::new("s.test-vault-token".to_owned()),
            mount: "transit".to_owned(),
            namespace: None,
        })
        .expect("construct VaultTransitKms");

        let dek = [0x42u8; 32];
        let wrapped = kms.wrap(&dek, "vault:key-a").await.expect("wrap dek");
        let err = kms
            .unwrap(&wrapped, "vault:key-b")
            .await
            .expect_err("wrong kek_ref must fail");
        let msg = err.to_string();
        assert!(msg.contains("400"), "unexpected error: {msg}");
        assert!(
            !msg.contains("secret-detail"),
            "response body leaked in error: {msg}"
        );
    }

    #[tokio::test]
    async fn vault_non_2xx_fails_closed_without_leaking_body() {
        let mock = spawn_mock_vault(Some((403, r#"{"errors":["sensitive-vault-secret"]}"#))).await;
        let kms = VaultTransitKms::new(VaultTransitConfig {
            addr: mock.addr.clone(),
            token: Zeroizing::new("s.super-secret-token".to_owned()),
            mount: "transit".to_owned(),
            namespace: None,
        })
        .expect("construct VaultTransitKms");

        let err = kms
            .wrap(&[1u8; 32], "vault:key-a")
            .await
            .expect_err("403 must fail closed");
        assert!(matches!(err, SecurityError::Kms(_)));
        let msg = err.to_string();
        assert!(msg.contains("403"), "expected status code in error: {msg}");
        assert!(
            !msg.contains("sensitive-vault-secret"),
            "body leaked in error: {msg}"
        );
        assert!(
            !msg.contains("s.super-secret-token"),
            "token leaked in error: {msg}"
        );
    }

    #[test]
    fn vault_config_and_spec_validation() {
        let empty_token = VaultTransitKms::new(VaultTransitConfig {
            addr: "https://vault.internal:8200".to_owned(),
            token: Zeroizing::new("   ".to_owned()),
            mount: "transit".to_owned(),
            namespace: None,
        });
        assert!(matches!(empty_token, Err(SecurityError::Kms(_))));

        let bad_scheme = VaultTransitKms::new(VaultTransitConfig {
            addr: "ftp://vault.internal:8200".to_owned(),
            token: Zeroizing::new("s.valid".to_owned()),
            mount: "transit".to_owned(),
            namespace: None,
        });
        assert!(matches!(bad_scheme, Err(SecurityError::Kms(_))));

        let empty_mount = VaultTransitKms::new(VaultTransitConfig {
            addr: "https://vault.internal:8200".to_owned(),
            token: Zeroizing::new("s.valid".to_owned()),
            mount: "/".to_owned(),
            namespace: None,
        });
        assert!(matches!(empty_mount, Err(SecurityError::Kms(_))));

        let missing_prefix =
            VaultTransitKms::from_spec_with_env("http://vault.internal:8200", |_| {
                Some("s.valid".to_owned())
            });
        assert!(matches!(missing_prefix, Err(SecurityError::Kms(_))));

        let missing_token =
            VaultTransitKms::from_spec_with_env("vault:https://vault.internal:8200/", |_| None);
        assert!(matches!(missing_token, Err(SecurityError::Kms(_))));

        let ok = VaultTransitKms::from_spec_with_env("vault:https://vault.internal:8200/", |key| {
            match key {
                "VAULT_TOKEN" => Some("s.valid".to_owned()),
                "VAULT_NAMESPACE" => Some(String::new()),
                _ => None,
            }
        })
        .expect("valid spec");
        assert_eq!(ok.addr, "https://vault.internal:8200");
        assert_eq!(ok.mount, "transit");
        assert_eq!(ok.namespace, None);

        let custom =
            VaultTransitKms::from_spec_with_env(
                "vault:http://127.0.0.1:8200///",
                |key| match key {
                    "VAULT_TOKEN" => Some("s.valid".to_owned()),
                    "VAULT_NAMESPACE" => Some("org/prod".to_owned()),
                    "VAULT_TRANSIT_MOUNT" => Some("ekyc-transit".to_owned()),
                    _ => None,
                },
            )
            .expect("valid custom spec");
        assert_eq!(custom.addr, "http://127.0.0.1:8200");
        assert_eq!(custom.mount, "ekyc-transit");
        assert_eq!(custom.namespace.as_deref(), Some("org/prod"));
    }

    #[test]
    fn vault_config_debug_redacts_token() {
        let cfg = VaultTransitConfig {
            addr: "https://vault.internal:8200".to_owned(),
            token: Zeroizing::new("s.do-not-leak".to_owned()),
            mount: "transit".to_owned(),
            namespace: None,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("s.do-not-leak"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
