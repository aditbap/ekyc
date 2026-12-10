//! HMAC-SHA256 request signing, capture MAC verification, and webhook signatures.

use crate::error::SecurityError;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Maximum allowed clock skew in seconds for request and webhook timestamps.
pub const MAX_TIMESTAMP_SKEW_SECS: u64 = 300;

/// Build the canonical string for server-to-server request signing:
/// `METHOD\nPATH_WITH_QUERY\nX-Timestamp\nhex(SHA256(body))`.
#[must_use]
pub fn canonical_request(
    method: &str,
    path_with_query: &str,
    timestamp: i64,
    body: &[u8],
) -> String {
    let body_hash = hex::encode(Sha256::digest(body));
    format!("{method}\n{path_with_query}\n{timestamp}\n{body_hash}")
}

/// Compute lowercase hex `HMAC-SHA256(secret, canonical_request(...))`.
#[must_use]
pub fn sign_request(
    secret: &str,
    method: &str,
    path_with_query: &str,
    timestamp: i64,
    body: &[u8],
) -> String {
    let canonical = canonical_request(method, path_with_query, timestamp, body);
    hmac_hex(secret.as_bytes(), canonical.as_bytes())
}

/// Verify request timestamp window (±300 s) and constant-time HMAC signature.
pub fn verify_request(
    secret: &str,
    method: &str,
    path_with_query: &str,
    timestamp: i64,
    now_unix: i64,
    body: &[u8],
    signature_hex: &str,
) -> Result<(), SecurityError> {
    if timestamp.abs_diff(now_unix) > MAX_TIMESTAMP_SKEW_SECS {
        return Err(SecurityError::TimestampExpired);
    }
    let expected = sign_request(secret, method, path_with_query, timestamp, body);
    constant_time_hex_eq(&expected, signature_hex)
}

/// Compute `X-Capture-Mac`: `hex(HMAC-SHA256(capture_key, nonce || hex(sha256(file)) || ts))`.
#[must_use]
pub fn sign_capture_mac(
    capture_key: &[u8; 32],
    nonce: &[u8],
    file_bytes: &[u8],
    timestamp: i64,
) -> String {
    let file_hash = hex::encode(Sha256::digest(file_bytes));
    let mut msg = Vec::with_capacity(nonce.len() + file_hash.len() + 24);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(file_hash.as_bytes());
    msg.extend_from_slice(timestamp.to_string().as_bytes());
    hmac_hex(capture_key, &msg)
}

/// Verify `X-Capture-Mac` and timestamp window (±300 s).
pub fn verify_capture_mac(
    capture_key: &[u8; 32],
    nonce: &[u8],
    file_bytes: &[u8],
    timestamp: i64,
    now_unix: i64,
    mac_hex: &str,
) -> Result<(), SecurityError> {
    if timestamp.abs_diff(now_unix) > MAX_TIMESTAMP_SKEW_SECS {
        return Err(SecurityError::TimestampExpired);
    }
    let expected = sign_capture_mac(capture_key, nonce, file_bytes, timestamp);
    constant_time_hex_eq(&expected, mac_hex)
}

/// Compute webhook signature header `v1=hex(HMAC-SHA256(secret, "{timestamp}.{raw_body}"))`.
#[must_use]
pub fn sign_webhook(secret: &str, timestamp: i64, raw_body: &[u8]) -> String {
    let mut msg = Vec::with_capacity(raw_body.len() + 24);
    msg.extend_from_slice(timestamp.to_string().as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(raw_body);
    format!("v1={}", hmac_hex(secret.as_bytes(), &msg))
}

/// Verify webhook signature header and timestamp window (±300 s).
pub fn verify_webhook(
    secret: &str,
    timestamp: i64,
    now_unix: i64,
    raw_body: &[u8],
    signature_header: &str,
) -> Result<(), SecurityError> {
    if timestamp.abs_diff(now_unix) > MAX_TIMESTAMP_SKEW_SECS {
        return Err(SecurityError::TimestampExpired);
    }
    let expected = sign_webhook(secret, timestamp, raw_body);
    let expected_hex = expected
        .strip_prefix("v1=")
        .ok_or(SecurityError::InvalidSignature)?;
    let provided_hex = signature_header
        .strip_prefix("v1=")
        .ok_or(SecurityError::InvalidSignature)?;
    constant_time_hex_eq(expected_hex, provided_hex)
}

fn hmac_hex(key: &[u8], msg: &[u8]) -> String {
    // INVARIANT: HMAC-SHA256 accepts keys of any length.
    #[allow(clippy::expect_used)]
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

fn constant_time_hex_eq(expected_hex: &str, provided_hex: &str) -> Result<(), SecurityError> {
    let expected = hex::decode(expected_hex).map_err(|_| SecurityError::InvalidSignature)?;
    let provided = hex::decode(provided_hex).map_err(|_| SecurityError::InvalidSignature)?;
    if expected.len() != provided.len() {
        return Err(SecurityError::InvalidSignature);
    }
    if bool::from(expected.ct_eq(&provided)) {
        Ok(())
    } else {
        Err(SecurityError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vectors {
        request_signing: RequestVec,
        webhook_signing: WebhookVec,
    }

    #[derive(Deserialize)]
    struct RequestVec {
        secret: String,
        method: String,
        path_with_query: String,
        timestamp: i64,
        body: String,
        body_sha256: String,
        canonical: String,
        signature: String,
    }

    #[derive(Deserialize)]
    struct WebhookVec {
        secret: String,
        timestamp: i64,
        body: String,
        signature: String,
    }

    #[test]
    fn matches_shared_hmac_test_vectors() {
        let raw = include_str!("../../../tests/vectors/hmac.json");
        let vecs: Vectors = serde_json::from_str(raw).unwrap();

        let rv = &vecs.request_signing;
        assert_eq!(
            hex::encode(Sha256::digest(rv.body.as_bytes())),
            rv.body_sha256
        );
        assert_eq!(
            canonical_request(
                &rv.method,
                &rv.path_with_query,
                rv.timestamp,
                rv.body.as_bytes()
            ),
            rv.canonical
        );
        let sig = sign_request(
            &rv.secret,
            &rv.method,
            &rv.path_with_query,
            rv.timestamp,
            rv.body.as_bytes(),
        );
        assert_eq!(sig, rv.signature);
        verify_request(
            &rv.secret,
            &rv.method,
            &rv.path_with_query,
            rv.timestamp,
            rv.timestamp + 10,
            rv.body.as_bytes(),
            &sig,
        )
        .unwrap();

        let err = verify_request(
            &rv.secret,
            &rv.method,
            &rv.path_with_query,
            rv.timestamp,
            rv.timestamp + 301,
            rv.body.as_bytes(),
            &sig,
        )
        .unwrap_err();
        assert!(matches!(err, SecurityError::TimestampExpired));

        let wv = &vecs.webhook_signing;
        let wh_sig = sign_webhook(&wv.secret, wv.timestamp, wv.body.as_bytes());
        assert_eq!(wh_sig, wv.signature);
        verify_webhook(
            &wv.secret,
            wv.timestamp,
            wv.timestamp,
            wv.body.as_bytes(),
            &wh_sig,
        )
        .unwrap();
    }

    #[test]
    fn capture_mac_roundtrip_and_tamper() {
        let key = [7u8; 32];
        let nonce = b"nonce-123";
        let file = b"fake-jpeg-bytes";
        let ts = 1_765_330_000;
        let mac = sign_capture_mac(&key, nonce, file, ts);
        verify_capture_mac(&key, nonce, file, ts, ts + 5, &mac).unwrap();
        assert!(verify_capture_mac(&key, nonce, b"tampered", ts, ts + 5, &mac).is_err());
    }
}
