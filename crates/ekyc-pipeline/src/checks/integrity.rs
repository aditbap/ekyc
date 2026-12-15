//! Integrity check node: safe decoding, EXIF inspection, SHA-256, 64-bit pHash,
//! and cross-session document reuse detection.

use crate::checks::{outcome_error, outcome_fail, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_imaging::{DecodeLimits, DecodedImage, ExifMetadata, ImagingError, decode_safe, phash_64};
use serde_json::json;
use std::time::Instant;

/// Maximum Hamming distance between 64-bit document pHashes considered near-duplicate reuse.
pub const MAX_DOCUMENT_PHASH_HAMMING: u32 = 6;

const EDITOR_SOFTWARE_KEYWORDS: &[&str] = &[
    "photoshop",
    "gimp",
    "canva",
    "lightroom",
    "snapseed",
    "picsart",
    "pixelmator",
    "affinity",
    "corel",
    "paint.net",
    "illustrator",
    "figma",
];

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

/// Inspect extracted document EXIF metadata and emit non-PII forensic flags.
#[must_use]
pub fn inspect_doc_exif(exif: &ExifMetadata) -> Vec<&'static str> {
    let mut flags = Vec::new();
    if let Some(software) = exif.software.as_deref() {
        let lower = software.to_ascii_lowercase();
        if EDITOR_SOFTWARE_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
            flags.push("editor_software");
        }
    }
    if exif.camera_make.is_none() && exif.camera_model.is_none() {
        flags.push("no_camera_metadata");
    }
    flags
}

fn decode_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    let bytes = hex_str.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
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
        let mut doc_phash: Option<u64> = None;
        let mut doc_phash_hex: Option<String> = None;
        let mut exif_software_present = false;
        let mut exif_flags: Vec<&'static str> = Vec::new();
        let selfie_count = bundle.selfies.len();

        {
            let mut artifacts = ctx.artifacts.write().await;
            if let Some((decoded, phash)) = bundle.doc {
                doc_sha256 = Some(decoded.sha256.clone());
                doc_phash = Some(phash);
                doc_phash_hex = Some(format!("{phash:016x}"));
                exif_software_present = decoded.exif.software.is_some();
                exif_flags = inspect_doc_exif(&decoded.exif);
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

        let mut duplicate_hits = 0_usize;
        let mut exact_sha256_hit = false;
        let mut min_hamming_distance: Option<u32> = None;

        if let (Some(sha_hex), Some(store)) = (
            doc_sha256.as_deref(),
            ctx.engines.document_fingerprints.as_ref(),
        ) {
            let Some(sha256_bytes) = decode_hex_bytes(sha_hex).filter(|b| b.len() == 32) else {
                return outcome_error(CheckId::Integrity, "invalid document sha256 digest", start);
            };

            let hits = match store
                .find_matches(
                    &ctx.tenant_id,
                    &ctx.session_id,
                    &sha256_bytes,
                    doc_phash,
                    MAX_DOCUMENT_PHASH_HAMMING,
                )
                .await
            {
                Ok(h) => h,
                Err(err) => {
                    return outcome_error(
                        CheckId::Integrity,
                        &format!("document fingerprint lookup failed: {err}"),
                        start,
                    );
                }
            };

            duplicate_hits = hits.len();
            exact_sha256_hit = hits.iter().any(|h| h.exact_sha256);
            min_hamming_distance = hits.iter().filter_map(|h| h.hamming_distance).min();

            let mut artifacts = ctx.artifacts.write().await;
            artifacts.dedup_document_reuse = Some(!hits.is_empty());
        }

        let details = json!({
            "doc_sha256": doc_sha256,
            "doc_phash": doc_phash_hex,
            "exif_software_present": exif_software_present,
            "exif_flags": exif_flags,
            "selfie_frames_decoded": selfie_count,
            "duplicate_hits": duplicate_hits,
            "exact_sha256_hit": exact_sha256_hit,
            "min_hamming_distance": min_hamming_distance,
        });

        if duplicate_hits > 0 {
            return outcome_fail(
                CheckId::Integrity,
                Some(0.0),
                vec![ReasonCode::DuplicateDocument],
                details,
                None,
                start,
            );
        }

        outcome_pass(CheckId::Integrity, Some(1.0), details, None, start)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::context::{DocumentFingerprintHit, DocumentFingerprintStore, PipelineEngines};
    use ekyc_core::{CheckStatus, SessionId, TenantId, Workflow};
    use ekyc_decision::Policy;
    use ekyc_imaging::hamming_distance;
    use image::codecs::jpeg::JpegEncoder;
    use image::codecs::png::PngEncoder;
    use image::{ColorType, ImageEncoder};
    use std::sync::Arc;

    const FINANCIAL_YAML: &str = include_str!("../../../../policies/default-financial.yaml");

    fn make_test_png(seed: u8) -> Vec<u8> {
        let w = 64_u32;
        let h = 64_u32;
        let mut pixels = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                let r = (((x * 5 + y * 3 + u32::from(seed)) % 220) + 16) as u8;
                let g = (((x * 2 + y * 7 + u32::from(seed) * 3) % 220) + 16) as u8;
                let b = (((x + y * 11 + u32::from(seed) * 7) % 220) + 16) as u8;
                pixels.extend_from_slice(&[r, g, b]);
            }
        }
        let mut buf = Vec::new();
        PngEncoder::new(&mut buf)
            .write_image(&pixels, w, h, ColorType::Rgb8.into())
            .unwrap();
        buf
    }

    fn make_test_jpeg_with_exif(
        software: Option<&str>,
        make: Option<&str>,
        model: Option<&str>,
    ) -> Vec<u8> {
        let w = 32_u32;
        let h = 32_u32;
        let pixels = vec![110_u8; (w * h * 3) as usize];
        let mut jpg = Vec::new();
        JpegEncoder::new(&mut jpg)
            .write_image(&pixels, w, h, ColorType::Rgb8.into())
            .unwrap();

        // Build a minimal little-endian TIFF IFD0 inside a JPEG APP1 (EXIF) segment.
        let mut entries: Vec<(u16, &[u8])> = Vec::new();
        if let Some(m) = make {
            entries.push((0x010F, m.as_bytes()));
        }
        if let Some(m) = model {
            entries.push((0x0110, m.as_bytes()));
        }
        if let Some(s) = software {
            entries.push((0x0131, s.as_bytes()));
        }

        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II"); // little-endian
        tiff.extend_from_slice(&42_u16.to_le_bytes());
        tiff.extend_from_slice(&8_u32.to_le_bytes()); // offset of IFD0

        let count = u16::try_from(entries.len()).unwrap();
        tiff.extend_from_slice(&count.to_le_bytes());
        let data_start = 8 + 2 + usize::from(count) * 12 + 4;
        let mut data_buf = Vec::new();

        for (tag, raw) in &entries {
            let mut val = raw.to_vec();
            val.push(0); // NUL terminator
            let len = u32::try_from(val.len()).unwrap();
            tiff.extend_from_slice(&tag.to_le_bytes());
            tiff.extend_from_slice(&2_u16.to_le_bytes()); // ASCII
            tiff.extend_from_slice(&len.to_le_bytes());
            if val.len() <= 4 {
                let mut inline = [0_u8; 4];
                inline[..val.len()].copy_from_slice(&val);
                tiff.extend_from_slice(&inline);
            } else {
                let offset = u32::try_from(data_start + data_buf.len()).unwrap();
                tiff.extend_from_slice(&offset.to_le_bytes());
                data_buf.extend_from_slice(&val);
            }
        }
        tiff.extend_from_slice(&0_u32.to_le_bytes()); // next IFD = 0
        tiff.extend_from_slice(&data_buf);

        let mut app1_payload = b"Exif\0\0".to_vec();
        app1_payload.extend_from_slice(&tiff);
        let seg_len = u16::try_from(app1_payload.len() + 2).unwrap();

        let mut out = Vec::with_capacity(jpg.len() + app1_payload.len() + 4);
        out.extend_from_slice(&jpg[..2]); // SOI (FF D8)
        out.extend_from_slice(&[0xFF, 0xE1]); // APP1 marker
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.extend_from_slice(&app1_payload);
        out.extend_from_slice(&jpg[2..]);
        out
    }

    struct InMemoryFingerprintStore {
        entries: Vec<(TenantId, SessionId, Vec<u8>, u64)>,
        fail_with: Option<String>,
    }

    #[async_trait]
    impl DocumentFingerprintStore for InMemoryFingerprintStore {
        async fn find_matches(
            &self,
            tenant_id: &TenantId,
            exclude_session_id: &SessionId,
            sha256: &[u8],
            phash: Option<u64>,
            max_hamming: u32,
        ) -> Result<Vec<DocumentFingerprintHit>, String> {
            if let Some(err) = &self.fail_with {
                return Err(err.clone());
            }
            let mut hits = Vec::new();
            for (tid, sid, stored_sha, stored_phash) in &self.entries {
                if tid != tenant_id || sid == exclude_session_id {
                    continue;
                }
                let exact_sha256 = stored_sha.as_slice() == sha256;
                let dist = phash.map(|p| hamming_distance(p, *stored_phash));
                if exact_sha256 || dist.is_some_and(|d| d <= max_hamming) {
                    hits.push(DocumentFingerprintHit {
                        session_id: *sid,
                        exact_sha256,
                        hamming_distance: dist,
                    });
                }
            }
            Ok(hits)
        }
    }

    fn test_ctx(
        doc_bytes: Vec<u8>,
        store: Option<Arc<dyn DocumentFingerprintStore>>,
    ) -> CheckContext {
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        let engines = PipelineEngines {
            document_fingerprints: store,
            ..PipelineEngines::default()
        };
        CheckContext::new(SessionId::new(), TenantId::new(), Workflow::KtpOnly, policy)
            .with_document_bytes(doc_bytes)
            .with_engines(engines)
    }

    #[tokio::test]
    async fn exact_sha256_duplicate_triggers_duplicate_document() {
        let doc = make_test_png(1);
        let decoded = decode_safe(&doc, &DecodeLimits::default()).unwrap();
        let phash = phash_64(&decoded.image).unwrap();
        let sha_bytes = decode_hex_bytes(&decoded.sha256).unwrap();

        let prev_sid = SessionId::new();
        let ctx_template = test_ctx(doc.clone(), None);
        let store = Arc::new(InMemoryFingerprintStore {
            entries: vec![(ctx_template.tenant_id, prev_sid, sha_bytes, phash)],
            fail_with: None,
        });
        let ctx = CheckContext::new(
            SessionId::new(),
            ctx_template.tenant_id,
            Workflow::KtpOnly,
            ctx_template.policy,
        )
        .with_document_bytes(doc)
        .with_engines(PipelineEngines {
            document_fingerprints: Some(store),
            ..PipelineEngines::default()
        });

        let outcome = IntegrityCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Fail);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::DuplicateDocument]);
        assert_eq!(outcome.details["duplicate_hits"], json!(1));
        assert_eq!(outcome.details["exact_sha256_hit"], json!(true));
        assert_eq!(outcome.details["min_hamming_distance"], json!(0));
        assert_eq!(ctx.artifacts.read().await.dedup_document_reuse, Some(true));
    }

    #[tokio::test]
    async fn phash_within_hamming_6_triggers_near_duplicate() {
        let doc = make_test_png(2);
        let decoded = decode_safe(&doc, &DecodeLimits::default()).unwrap();
        let phash = phash_64(&decoded.image).unwrap();
        // Flip 4 bits (Hamming distance 4 <= 6) and use a different SHA-256.
        let near_phash = phash ^ 0b1010_0101;
        assert_eq!(hamming_distance(phash, near_phash), 4);

        let tid = TenantId::new();
        let store = Arc::new(InMemoryFingerprintStore {
            entries: vec![(tid, SessionId::new(), vec![0xAA; 32], near_phash)],
            fail_with: None,
        });
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        let ctx = CheckContext::new(SessionId::new(), tid, Workflow::KtpOnly, policy)
            .with_document_bytes(doc)
            .with_engines(PipelineEngines {
                document_fingerprints: Some(store),
                ..PipelineEngines::default()
            });

        let outcome = IntegrityCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Fail);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::DuplicateDocument]);
        assert_eq!(outcome.details["duplicate_hits"], json!(1));
        assert_eq!(outcome.details["exact_sha256_hit"], json!(false));
        assert_eq!(outcome.details["min_hamming_distance"], json!(4));
        assert_eq!(ctx.artifacts.read().await.dedup_document_reuse, Some(true));
    }

    #[tokio::test]
    async fn phash_above_hamming_6_does_not_trigger_duplicate() {
        let doc = make_test_png(3);
        let decoded = decode_safe(&doc, &DecodeLimits::default()).unwrap();
        let phash = phash_64(&decoded.image).unwrap();
        // Flip 7 bits (Hamming distance 7 > 6) and use a different SHA-256.
        let far_phash = phash ^ 0b0111_1111;
        assert_eq!(hamming_distance(phash, far_phash), 7);

        let tid = TenantId::new();
        let store = Arc::new(InMemoryFingerprintStore {
            entries: vec![(tid, SessionId::new(), vec![0xBB; 32], far_phash)],
            fail_with: None,
        });
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        let ctx = CheckContext::new(SessionId::new(), tid, Workflow::KtpOnly, policy)
            .with_document_bytes(doc)
            .with_engines(PipelineEngines {
                document_fingerprints: Some(store),
                ..PipelineEngines::default()
            });

        let outcome = IntegrityCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Pass);
        assert!(outcome.reason_codes.is_empty());
        assert_eq!(outcome.details["duplicate_hits"], json!(0));
        assert_eq!(outcome.details["exact_sha256_hit"], json!(false));
        assert_eq!(outcome.details["min_hamming_distance"], json!(null));
        assert_eq!(ctx.artifacts.read().await.dedup_document_reuse, Some(false));
    }

    #[tokio::test]
    async fn store_error_fails_closed_as_module_error() {
        let doc = make_test_png(4);
        let store = Arc::new(InMemoryFingerprintStore {
            entries: Vec::new(),
            fail_with: Some("db unavailable".to_owned()),
        });
        let ctx = test_ctx(doc, Some(store));

        let outcome = IntegrityCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Error);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::ModuleError]);
    }

    #[tokio::test]
    async fn exif_editor_software_and_missing_camera_metadata_flagged() {
        let edited_jpg = make_test_jpeg_with_exif(Some("Adobe Photoshop 25.0"), None, None);
        let ctx = test_ctx(edited_jpg, None);
        let outcome = IntegrityCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Pass);
        assert_eq!(outcome.details["exif_software_present"], json!(true));
        assert_eq!(
            outcome.details["exif_flags"],
            json!(["editor_software", "no_camera_metadata"])
        );

        let camera_jpg = make_test_jpeg_with_exif(
            Some("OneUI Camera 14.0"),
            Some("Samsung"),
            Some("Galaxy S24"),
        );
        let cam_ctx = test_ctx(camera_jpg, None);
        let cam_outcome = IntegrityCheck.run(&cam_ctx).await;
        assert_eq!(cam_outcome.status, CheckStatus::Pass);
        assert_eq!(cam_outcome.details["exif_software_present"], json!(true));
        assert_eq!(cam_outcome.details["exif_flags"], json!([]));
    }

    #[test]
    fn exif_editor_keywords_match_case_insensitively() {
        for kw in EDITOR_SOFTWARE_KEYWORDS {
            let meta = ExifMetadata {
                software: Some(format!("My {} Studio", kw.to_ascii_uppercase())),
                camera_make: Some("Canon".to_owned()),
                camera_model: Some("EOS".to_owned()),
                ..ExifMetadata::default()
            };
            assert_eq!(
                inspect_doc_exif(&meta),
                vec!["editor_software"],
                "expected keyword '{kw}' to match"
            );
        }
    }
}
