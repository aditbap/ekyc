//! Integrity check node: safe decoding, EXIF inspection, SHA-256, and 64-bit pHash.

use crate::checks::{outcome_error, outcome_fail, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_imaging::{DecodeLimits, DecodedImage, ImagingError, decode_safe, phash_64};
use serde_json::json;
use std::time::Instant;

/// Decodes raw document and selfie payloads safely and computes cryptographic + perceptual hashes.
pub struct IntegrityCheck;

const DEPS: &[CheckId] = &[];

struct DecodedBundle {
    doc: Option<(DecodedImage, u64)>,
    selfies: Vec<(DecodedImage, u64)>,
}

fn decode_all(
    doc_bytes: Option<Vec<u8>>,
    selfie_frames: Vec<Vec<u8>>,
    limits: DecodeLimits,
) -> Result<DecodedBundle, ImagingError> {
    let doc = match doc_bytes {
        Some(bytes) => {
            let decoded = decode_safe(&bytes, &limits)?;
            let phash = phash_64(&decoded.image)?;
            Some((decoded, phash))
        }
        None => None,
    };

    let mut selfies = Vec::with_capacity(selfie_frames.len());
    for frame in selfie_frames {
        let decoded = decode_safe(&frame, &limits)?;
        let phash = phash_64(&decoded.image)?;
        selfies.push((decoded, phash));
    }

    Ok(DecodedBundle { doc, selfies })
}

#[async_trait]
impl Check for IntegrityCheck {
    fn id(&self) -> CheckId {
        CheckId::Integrity
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        let requires_doc = !matches!(ctx.workflow, Workflow::SelfieOnly);
        if requires_doc && ctx.document_bytes.is_none() {
            return outcome_error(CheckId::Integrity, "missing document bytes", start);
        }

        let doc_bytes = ctx.document_bytes.clone();
        let selfie_frames = ctx.selfie_frames.clone();
        let limits = ctx.config.decode_limits;

        let join_res =
            tokio::task::spawn_blocking(move || decode_all(doc_bytes, selfie_frames, limits)).await;

        let bundle = match join_res {
            Ok(Ok(b)) => b,
            Ok(Err(img_err)) => {
                return outcome_fail(
                    CheckId::Integrity,
                    Some(0.0),
                    vec![ReasonCode::LowQuality],
                    json!({ "decode_error": img_err.to_string() }),
                    None,
                    start,
                );
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::Integrity,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let mut doc_sha256: Option<String> = None;
        let mut doc_phash_hex: Option<String> = None;
        let mut exif_software_present = false;
        let selfie_count = bundle.selfies.len();

        {
            let mut artifacts = ctx.artifacts.write().await;
            if let Some((decoded, phash)) = bundle.doc {
                doc_sha256 = Some(decoded.sha256.clone());
                doc_phash_hex = Some(format!("{phash:016x}"));
                exif_software_present = decoded.exif.software.is_some();
                artifacts.document_decoded = Some(decoded);
                artifacts.document_phash = Some(phash);
            }
            artifacts.selfie_decoded.clear();
            artifacts.selfie_phashes.clear();
            for (decoded, phash) in bundle.selfies {
                artifacts.selfie_decoded.push(decoded);
                artifacts.selfie_phashes.push(phash);
            }
        }

        outcome_pass(
            CheckId::Integrity,
            Some(1.0),
            json!({
                "doc_sha256": doc_sha256,
                "doc_phash": doc_phash_hex,
                "exif_software_present": exif_software_present,
                "selfie_frames_decoded": selfie_count,
            }),
            None,
            start,
        )
    }
}
