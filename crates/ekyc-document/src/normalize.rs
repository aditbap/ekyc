//! KTP document normalization pipeline (quality gate -> edge localization -> 856x540 warp).

use crate::error::DocumentError;
use crate::locate::locate_card;
use crate::quality::{DocQualityConfig, check_quality};
use ekyc_core::{NormalizedDocument, RgbImage};
use ekyc_imaging::perspective_warp;

/// Canonical normalized ID-1 KTP width in pixels (10 px/mm at 85.6 mm).
pub const KTP_CANONICAL_WIDTH: u32 = 856;
/// Canonical normalized ID-1 KTP height in pixels (10 px/mm at 53.98 mm).
pub const KTP_CANONICAL_HEIGHT: u32 = 540;

/// Validate document image quality, localize the ID-1 card boundary, and perspective-warp
/// the card into a canonical `856x540` [`NormalizedDocument`].
pub fn normalize_ktp(
    img: &RgbImage,
    cfg: &DocQualityConfig,
) -> Result<NormalizedDocument, DocumentError> {
    let report = check_quality(img, cfg)?;
    if !report.passed {
        return Err(DocumentError::LowQuality(report.reasons.join("; ")));
    }

    let quad = locate_card(img)?;
    let warped = perspective_warp(img, quad, KTP_CANONICAL_WIDTH, KTP_CANONICAL_HEIGHT)?;

    Ok(NormalizedDocument {
        image: warped,
        raw_bytes: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ekyc_imaging::{DecodeLimits, decode_safe};
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Debug, Deserialize)]
    struct FixtureManifest {
        fixtures: Vec<FixtureEntry>,
    }

    #[derive(Debug, Deserialize)]
    struct FixtureEntry {
        filename: String,
        should_locate: bool,
        kind: String,
        src_quad: Option<[[f32; 2]; 4]>,
    }

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests")
            .join("fixtures")
            .join("ktp_synthetic")
    }

    #[test]
    fn synthetic_ktp_fixtures_localization_and_negative_rejection() {
        let dir = fixtures_dir();
        let manifest_bytes = std::fs::read(dir.join("manifest.json")).unwrap();
        let manifest: FixtureManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert!(
            manifest.fixtures.len() >= 12,
            "expected >= 12 synthetic fixtures, got {}",
            manifest.fixtures.len()
        );

        let cfg = DocQualityConfig::default();
        let limits = DecodeLimits::default();

        let mut pos_total = 0_usize;
        let mut pos_ok = 0_usize;
        let mut neg_total = 0_usize;

        for entry in &manifest.fixtures {
            let bytes = std::fs::read(dir.join(&entry.filename)).unwrap();
            let decoded = decode_safe(&bytes, &limits).unwrap();
            let res = normalize_ktp(&decoded.image, &cfg);

            if entry.should_locate {
                pos_total += 1;
                if let Some(gt) = entry.src_quad
                    && let Ok(est) = locate_card(&decoded.image)
                {
                    let max_err = est
                        .iter()
                        .zip(gt.iter())
                        .map(|(e, g)| (e.0 - g[0]).hypot(e.1 - g[1]))
                        .fold(0.0_f32, f32::max);
                    assert!(
                        max_err < 35.0,
                        "fixture {} localized quad corner error {max_err:.1} px too high (est={est:?}, gt={gt:?})",
                        entry.filename
                    );
                }
                match res {
                    Ok(doc) => {
                        assert_eq!(doc.image.width, KTP_CANONICAL_WIDTH);
                        assert_eq!(doc.image.height, KTP_CANONICAL_HEIGHT);
                        pos_ok += 1;
                    }
                    Err(e) => {
                        panic!(
                            "positive fixture {} ({}) unexpectedly failed: {e}",
                            entry.filename, entry.kind
                        );
                    }
                }
            } else {
                neg_total += 1;
                assert!(
                    matches!(res, Err(DocumentError::LowQuality(_))),
                    "negative fixture {} ({}) should return LowQuality, got: {res:?}",
                    entry.filename,
                    entry.kind
                );
            }
        }

        assert!(pos_total >= 10, "expected >= 10 positive fixtures");
        assert!(neg_total >= 2, "expected >= 2 negative fixtures");
        let rate = pos_ok as f64 / pos_total as f64;
        assert!(
            rate >= 0.90,
            "positive localization rate {pos_ok}/{pos_total} ({:.1}%) < 90%",
            rate * 100.0
        );
    }
}
