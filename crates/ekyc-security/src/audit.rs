//! Tamper-evident SHA-256 hash chain for `audit_log` entries.

use crate::error::AuditVerifyError;
use sha2::{Digest, Sha256};

/// 32-byte zero hash used as `prev_hash` for `seq = 1`.
pub const GENESIS_PREV_HASH: [u8; 32] = [0u8; 32];

/// Borrowed fields hashed into a single `audit_log` entry hash.
#[derive(Debug, Clone, Copy)]
pub struct AuditEntryInput<'a> {
    /// Monotonic sequence number (`seq >= 1`).
    pub seq: i64,
    /// Optional tenant identifier.
    pub tenant_id: Option<&'a str>,
    /// Actor identifier (credential, reviewer, or service).
    pub actor: &'a str,
    /// Action verb (e.g. `session.created`).
    pub action: &'a str,
    /// Target identifier (e.g. `ses_...`).
    pub target: &'a str,
    /// SHA-256 digest of the action payload.
    pub payload_hash: &'a [u8],
    /// `entry_hash` of the preceding row (or [`GENESIS_PREV_HASH`]).
    pub prev_hash: &'a [u8],
}

/// Owned `audit_log` record for full-chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Monotonic sequence number.
    pub seq: i64,
    /// Optional tenant identifier.
    pub tenant_id: Option<String>,
    /// Actor identifier.
    pub actor: String,
    /// Action verb.
    pub action: String,
    /// Target identifier.
    pub target: String,
    /// Payload SHA-256 bytes.
    pub payload_hash: Vec<u8>,
    /// Previous entry hash bytes.
    pub prev_hash: Vec<u8>,
    /// Stored entry hash bytes.
    pub entry_hash: Vec<u8>,
}

/// Compute the deterministic length-prefixed SHA-256 entry hash for an audit row.
#[must_use]
pub fn compute_entry_hash(entry: &AuditEntryInput<'_>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(entry.seq.to_be_bytes());
    match entry.tenant_id {
        Some(tid) => {
            hasher.update([1u8]);
            update_len_prefixed(&mut hasher, tid.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    update_len_prefixed(&mut hasher, entry.actor.as_bytes());
    update_len_prefixed(&mut hasher, entry.action.as_bytes());
    update_len_prefixed(&mut hasher, entry.target.as_bytes());
    update_len_prefixed(&mut hasher, entry.payload_hash);
    update_len_prefixed(&mut hasher, entry.prev_hash);
    hasher.finalize().into()
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Verify an ordered slice of [`AuditRecord`] rows from `seq = 1`.
pub fn verify_chain(records: &[AuditRecord]) -> Result<(), AuditVerifyError> {
    let mut expected_prev: &[u8] = &GENESIS_PREV_HASH;

    for (expected_seq, rec) in (1_i64..).zip(records.iter()) {
        if rec.seq != expected_seq {
            return Err(AuditVerifyError::SequenceGap {
                seq: rec.seq,
                expected_seq,
            });
        }
        if rec.prev_hash.as_slice() != expected_prev {
            return Err(AuditVerifyError::PrevHashMismatch { seq: rec.seq });
        }
        let expected_hash = compute_entry_hash(&AuditEntryInput {
            seq: rec.seq,
            tenant_id: rec.tenant_id.as_deref(),
            actor: &rec.actor,
            action: &rec.action,
            target: &rec.target,
            payload_hash: &rec.payload_hash,
            prev_hash: &rec.prev_hash,
        });
        if rec.entry_hash.as_slice() != expected_hash {
            return Err(AuditVerifyError::EntryHashMismatch { seq: rec.seq });
        }

        expected_prev = &rec.entry_hash;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_record(seq: i64, action: &str, prev: &[u8]) -> AuditRecord {
        let payload_hash = Sha256::digest(action.as_bytes()).to_vec();
        let entry_hash = compute_entry_hash(&AuditEntryInput {
            seq,
            tenant_id: Some("ten_01"),
            actor: "system",
            action,
            target: "ses_01",
            payload_hash: &payload_hash,
            prev_hash: prev,
        })
        .to_vec();

        AuditRecord {
            seq,
            tenant_id: Some("ten_01".to_owned()),
            actor: "system".to_owned(),
            action: action.to_owned(),
            target: "ses_01".to_owned(),
            payload_hash,
            prev_hash: prev.to_vec(),
            entry_hash,
        }
    }

    #[test]
    fn valid_chain_passes_and_tamper_fails_at_exact_seq() {
        let r1 = make_record(1, "session.created", &GENESIS_PREV_HASH);
        let r2 = make_record(2, "session.submitted", &r1.entry_hash);
        let r3 = make_record(3, "decision.approved", &r2.entry_hash);

        verify_chain(&[r1.clone(), r2.clone(), r3.clone()]).unwrap();

        // Tamper entry 2's action
        let mut tampered = vec![r1, r2, r3];
        tampered[1].action = "decision.approved".to_owned();
        let err = verify_chain(&tampered).unwrap_err();
        assert_eq!(err, AuditVerifyError::EntryHashMismatch { seq: 2 });
    }
}
