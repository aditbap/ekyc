//! 1:N face and document deduplication check node (`T2.7`).

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode};
use serde_json::json;
use std::time::Instant;

/// Queries the tenant-scoped [`crate::context::FaceEmbeddingStore`] for 1:N face matches
/// against prior verified or blocked sessions and aggregates document reuse status.
pub struct DedupCheck;

const DEPS: &[CheckId] = &[CheckId::FaceMatch, CheckId::NikValidate];

const DEDUP_TOP_K: usize = 5;

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn sha256_raw(bytes: &[u8]) -> [u8; 32] {
    let hex_str = ekyc_imaging::sha256_bytes(bytes);
    let raw = hex_str.as_bytes();
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        if let (Some(&hi), Some(&lo)) = (raw.get(i * 2), raw.get(i * 2 + 1)) {
            *slot = (hex_nibble(hi) << 4) | hex_nibble(lo);
        }
    }
    out
}

/// Compute tenant-scoped HMAC-SHA256 digest of a trimmed NIK for privacy-preserving dedup.
#[must_use]
pub fn compute_nik_hash(key: &[u8], nik: &str) -> Vec<u8> {
    const BLOCK_SIZE: usize = 64;
    let mut k_pad = [0_u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256_raw(key);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let nik_trimmed = nik.trim();
    let mut inner = Vec::with_capacity(BLOCK_SIZE + nik_trimmed.len());
    for &b in &k_pad {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(nik_trimmed.as_bytes());
    let inner_hash = sha256_raw(&inner);

    let mut outer = Vec::with_capacity(BLOCK_SIZE + 32);
    for &b in &k_pad {
        outer.push(b ^ 0x5C);
    }
    outer.extend_from_slice(&inner_hash);
    sha256_raw(&outer).to_vec()
}

#[async_trait]
impl Check for DedupCheck {
    fn id(&self) -> CheckId {
        CheckId::Dedup
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        let (document_hits, selfie_embedding, nik_raw) = {
            let artifacts = ctx.artifacts.read().await;
            let doc_hits = u32::from(artifacts.dedup_document_reuse == Some(true));
            let emb = artifacts.selfie_embedding.clone();
            let nik = artifacts
                .ocr_output
                .as_ref()
                .and_then(|o| o.fields.nik.as_ref())
                .map(|r| r.expose().clone());
            (doc_hits, emb, nik)
        };

        let Some(store) = ctx.engines.face_embeddings.as_ref() else {
            return outcome_inconclusive(
                CheckId::Dedup,
                None,
                Vec::new(),
                json!({
                    "face_hits": 0,
                    "document_hits": document_hits,
                    "skipped": "face_embeddings store not configured",
                }),
                start,
            );
        };

        let Some((model_id, emb)) = selfie_embedding else {
            return outcome_inconclusive(
                CheckId::Dedup,
                None,
                Vec::new(),
                json!({
                    "face_hits": 0,
                    "document_hits": document_hits,
                    "skipped": "selfie_embedding not available",
                }),
                start,
            );
        };

        let model_key = format!("{}@{}", model_id.name, model_id.version);
        let current_nik_hash = ctx
            .nik_hmac_key
            .as_deref()
            .zip(nik_raw.as_deref())
            .filter(|(_, nik)| !nik.trim().is_empty())
            .map(|(key, nik)| compute_nik_hash(key, nik));

        let hits = match store
            .find_nearest(
                &ctx.tenant_id,
                &ctx.session_id,
                &model_key,
                &emb.0,
                DEDUP_TOP_K,
            )
            .await
        {
            Ok(h) => h,
            Err(err) => {
                return outcome_error(
                    CheckId::Dedup,
                    &format!("face embedding lookup failed: {err}"),
                    start,
                );
            }
        };

        let accept_sim = ctx.config.face_match.accept_similarity;
        let face_hits_usize = hits
            .iter()
            .filter(|hit| {
                hit.similarity.is_finite()
                    && hit.similarity >= accept_sim
                    && (hit.is_blocked
                        || hit.nik_hash != current_nik_hash
                        || current_nik_hash.is_none())
            })
            .count();
        let face_hits = u32::try_from(face_hits_usize).unwrap_or(u32::MAX);

        let same_nik_different_face = current_nik_hash.is_some()
            && hits.iter().any(|hit| {
                hit.nik_hash == current_nik_hash
                    && (!hit.similarity.is_finite() || hit.similarity < accept_sim)
            });

        let blocked_hit = hits.iter().any(|hit| {
            hit.is_blocked && hit.similarity.is_finite() && hit.similarity >= accept_sim
        });

        let top_sim = hits
            .iter()
            .map(|h| h.similarity)
            .filter(|s| s.is_finite())
            .fold(None::<f32>, |acc, s| Some(acc.map_or(s, |a| a.max(s))));

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.dedup_hits_other_identity = Some(face_hits);
        }

        let details = json!({
            "face_hits": face_hits,
            "document_hits": document_hits,
            "top_similarity": top_sim,
            "same_nik_different_face": same_nik_different_face,
            "blocked_hit": blocked_hit,
        });

        if face_hits > 0 {
            outcome_fail(
                CheckId::Dedup,
                top_sim,
                vec![ReasonCode::DuplicateFace],
                details,
                None,
                start,
            )
        } else if same_nik_different_face {
            outcome_inconclusive(
                CheckId::Dedup,
                top_sim,
                vec![ReasonCode::DuplicateFace],
                details,
                start,
            )
        } else {
            outcome_pass(
                CheckId::Dedup,
                Some(top_sim.unwrap_or(0.0)),
                details,
                None,
                start,
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::checks::evaluate_decision_from_state;
    use crate::context::{
        FaceEmbeddingHit, FaceEmbeddingStore, KtpFields, OcrOutput, PipelineEngines,
    };
    use ekyc_core::{CheckStatus, Embedding, ModelId, Redacted, SessionId, TenantId, Workflow};
    use ekyc_decision::{Outcome, Policy};
    use std::collections::HashMap;
    use std::sync::Arc;

    const FINANCIAL_YAML: &str = include_str!("../../../../policies/default-financial.yaml");

    struct StubEmbeddingStore {
        hits: Vec<FaceEmbeddingHit>,
        fail_with: Option<String>,
    }

    #[async_trait]
    impl FaceEmbeddingStore for StubEmbeddingStore {
        async fn find_nearest(
            &self,
            _tenant_id: &TenantId,
            _exclude_session_id: &SessionId,
            _model_id: &str,
            _embedding: &[f32],
            top_k: usize,
        ) -> Result<Vec<FaceEmbeddingHit>, String> {
            if let Some(err) = &self.fail_with {
                return Err(err.clone());
            }
            Ok(self.hits.iter().take(top_k).cloned().collect())
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn compute_nik_hash_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        let digest1 = compute_nik_hash(&[0x0b; 20], "Hi There");
        assert_eq!(
            hex_encode(&digest1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2
        let digest2 = compute_nik_hash(b"Jefe", "what do ya want for nothing?");
        assert_eq!(
            hex_encode(&digest2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    async fn build_ctx(
        nik: &str,
        key: Option<Vec<u8>>,
        store: Option<Arc<dyn FaceEmbeddingStore>>,
    ) -> CheckContext {
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        let engines = PipelineEngines {
            face_embeddings: store,
            ..PipelineEngines::default()
        };
        let mut ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        )
        .with_engines(engines);
        if let Some(k) = key {
            ctx = ctx.with_nik_hmac_key(k);
        }
        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.selfie_embedding = Some((
                ModelId {
                    name: "face_recognition_sface".to_owned(),
                    version: "2021dec".to_owned(),
                },
                Embedding(vec![1.0; 128]),
            ));
            artifacts.ocr_output = Some(OcrOutput {
                lines: Vec::new(),
                fields: KtpFields {
                    nik: Some(Redacted::new(nik.to_owned())),
                    ..KtpFields::default()
                },
                consistency: 0.99,
            });
        }
        ctx
    }

    #[tokio::test]
    async fn same_nik_same_face_rekyc_is_allowed() {
        let key = b"tenant-hmac-key".to_vec();
        let nik = "3171010101900001";
        let nik_hash = compute_nik_hash(&key, nik);

        let store = Arc::new(StubEmbeddingStore {
            hits: vec![FaceEmbeddingHit {
                session_id: SessionId::new(),
                similarity: 0.91,
                is_blocked: false,
                nik_hash: Some(nik_hash),
            }],
            fail_with: None,
        });

        let ctx = build_ctx(nik, Some(key), Some(store)).await;
        let outcome = DedupCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Pass);
        assert!(outcome.reason_codes.is_empty());
        assert_eq!(outcome.details["face_hits"], json!(0));
        assert_eq!(outcome.details["same_nik_different_face"], json!(false));
        assert_eq!(outcome.details["blocked_hit"], json!(false));
        assert_eq!(
            ctx.artifacts.read().await.dedup_hits_other_identity,
            Some(0)
        );
    }

    #[tokio::test]
    async fn different_nik_same_face_triggers_duplicate_face_and_manual_review() {
        let key = b"tenant-hmac-key".to_vec();
        let other_nik_hash = compute_nik_hash(&key, "3171010101900002");

        let store = Arc::new(StubEmbeddingStore {
            hits: vec![FaceEmbeddingHit {
                session_id: SessionId::new(),
                similarity: 0.85,
                is_blocked: false,
                nik_hash: Some(other_nik_hash),
            }],
            fail_with: None,
        });

        let ctx = build_ctx("3171010101900001", Some(key), Some(store)).await;
        let outcome = DedupCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Fail);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::DuplicateFace]);
        assert_eq!(outcome.details["face_hits"], json!(1));
        assert_eq!(
            ctx.artifacts.read().await.dedup_hits_other_identity,
            Some(1)
        );

        let artifacts = ctx.artifacts.read().await;
        let mut outcomes = HashMap::new();
        outcomes.insert(CheckId::Dedup, outcome);
        let (_signals, decision) =
            evaluate_decision_from_state(&ctx.policy, &artifacts, &outcomes, false);
        assert_eq!(decision.outcome, Outcome::ManualReview);
        assert!(decision.reason_codes.contains(&ReasonCode::DuplicateFace));
    }

    #[tokio::test]
    async fn blocked_face_same_nik_still_flags_duplicate_face() {
        let key = b"tenant-hmac-key".to_vec();
        let nik = "3171010101900001";
        let nik_hash = compute_nik_hash(&key, nik);

        let store = Arc::new(StubEmbeddingStore {
            hits: vec![FaceEmbeddingHit {
                session_id: SessionId::new(),
                similarity: 0.88,
                is_blocked: true,
                nik_hash: Some(nik_hash),
            }],
            fail_with: None,
        });

        let ctx = build_ctx(nik, Some(key), Some(store)).await;
        let outcome = DedupCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Fail);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::DuplicateFace]);
        assert_eq!(outcome.details["face_hits"], json!(1));
        assert_eq!(outcome.details["blocked_hit"], json!(true));
    }

    #[tokio::test]
    async fn same_nik_different_face_returns_inconclusive_with_duplicate_face() {
        let key = b"tenant-hmac-key".to_vec();
        let nik = "3171010101900001";
        let nik_hash = compute_nik_hash(&key, nik);

        let store = Arc::new(StubEmbeddingStore {
            hits: vec![FaceEmbeddingHit {
                session_id: SessionId::new(),
                similarity: 0.12,
                is_blocked: false,
                nik_hash: Some(nik_hash),
            }],
            fail_with: None,
        });

        let ctx = build_ctx(nik, Some(key), Some(store)).await;
        let outcome = DedupCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Inconclusive);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::DuplicateFace]);
        assert_eq!(outcome.details["face_hits"], json!(0));
        assert_eq!(outcome.details["same_nik_different_face"], json!(true));
    }

    #[tokio::test]
    async fn store_error_fails_closed_as_module_error() {
        let store = Arc::new(StubEmbeddingStore {
            hits: Vec::new(),
            fail_with: Some("pgvector unavailable".to_owned()),
        });
        let ctx = build_ctx("3171010101900001", None, Some(store)).await;
        let outcome = DedupCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Error);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::ModuleError]);
    }

    #[tokio::test]
    async fn missing_store_returns_inconclusive_without_error() {
        let ctx = build_ctx("3171010101900001", None, None).await;
        let outcome = DedupCheck.run(&ctx).await;

        assert_eq!(outcome.status, CheckStatus::Inconclusive);
        assert!(outcome.reason_codes.is_empty());
        assert_eq!(outcome.details["face_hits"], json!(0));
    }
}
