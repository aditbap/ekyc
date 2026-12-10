//! Envelope encryption (per-artifact AES-256-GCM DEK wrapped via KMS).

use crate::error::SecurityError;
use crate::kms::Kms;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ekyc_core::{ArtifactId, SessionId, TenantId};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

/// Output of envelope encryption: `nonce(12) || ciphertext+tag` and KMS-wrapped DEK.
#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    /// AES-256-GCM encrypted bytes prefixed with the 12-byte random nonce.
    pub ciphertext: Vec<u8>,
    /// KMS-wrapped 32-byte DEK.
    pub wrapped_dek: Vec<u8>,
}

/// Build canonical AAD for an artifact: `tenant_id|session_id|artifact_id|kind`.
#[must_use]
pub fn artifact_aad(
    tenant_id: &TenantId,
    session_id: &SessionId,
    artifact_id: &ArtifactId,
    kind: &str,
) -> Vec<u8> {
    format!("{tenant_id}|{session_id}|{artifact_id}|{kind}").into_bytes()
}

/// Encrypt `plaintext` with a fresh 32-byte DEK bound to `aad`, wrapping the DEK with `kms`.
pub async fn encrypt_artifact(
    kms: &dyn Kms,
    kek_ref: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedBlob, SecurityError> {
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *dek);

    let cipher = Aes256Gcm::new_from_slice(&*dek).map_err(|_| SecurityError::Crypto)?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SecurityError::Crypto)?;

    let mut ciphertext = Vec::with_capacity(12 + ct.len());
    ciphertext.extend_from_slice(&nonce_bytes);
    ciphertext.extend_from_slice(&ct);

    let wrapped_dek = kms.wrap(&dek, kek_ref).await?;
    Ok(EncryptedBlob {
        ciphertext,
        wrapped_dek,
    })
}

/// Unwrap the DEK via `kms` and decrypt `ciphertext` (`nonce(12) || ct+tag`) verifying `aad`.
pub async fn decrypt_artifact(
    kms: &dyn Kms,
    kek_ref: &str,
    aad: &[u8],
    wrapped_dek: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, SecurityError> {
    if ciphertext.len() < 12 + 16 {
        return Err(SecurityError::Crypto);
    }
    let dek = kms.unwrap(wrapped_dek, kek_ref).await?;
    let (nonce_bytes, ct) = ciphertext.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(&*dek).map_err(|_| SecurityError::Crypto)?;
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .map_err(|_| SecurityError::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::LocalKms;

    #[tokio::test]
    async fn envelope_encrypt_decrypt_and_aad_mismatch() {
        let kms = LocalKms::from_bytes([42u8; 32]);
        let tid = TenantId::new();
        let sid = SessionId::new();
        let aid = ArtifactId::new();
        let aad = artifact_aad(&tid, &sid, &aid, "doc_front");
        let plaintext = b"synthetic-ktp-image-bytes";

        let enc = encrypt_artifact(&kms, "kek-dev", &aad, plaintext)
            .await
            .unwrap();
        assert_ne!(enc.ciphertext.as_slice(), plaintext);

        let dec = decrypt_artifact(&kms, "kek-dev", &aad, &enc.wrapped_dek, &enc.ciphertext)
            .await
            .unwrap();
        assert_eq!(dec, plaintext);

        // Wrong AAD must fail decryption
        let wrong_aad = artifact_aad(&tid, &sid, &aid, "selfie_frame");
        assert!(
            decrypt_artifact(
                &kms,
                "kek-dev",
                &wrong_aad,
                &enc.wrapped_dek,
                &enc.ciphertext
            )
            .await
            .is_err()
        );

        // Wrong kek_ref must fail unwrap
        assert!(
            decrypt_artifact(&kms, "other-kek", &aad, &enc.wrapped_dek, &enc.ciphertext)
                .await
                .is_err()
        );
    }
}
