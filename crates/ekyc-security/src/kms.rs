//! Key Management Service abstraction and local file-backed KEK implementation.

use crate::error::SecurityError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use rand::RngCore;
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;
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
