//! Embedded Indonesian administrative region codes (Kepmendagri) for NIK validation.
//!
//! All province (2-digit), regency/city (4-digit), and district (6-digit) codes from the
//! latest and historical Kepmendagri releases are compiled into a static perfect hash map
//! (`phf::Map`) at build time — zero runtime I/O and WASM-compatible.

#![forbid(unsafe_code)]

use ekyc_core::nik::RegionLookup;

include!(concat!(env!("OUT_DIR"), "/wilayah_generated.rs"));

/// Zero-sized lookup handle backed by the compile-time embedded Kepmendagri region table.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedWilayah;

impl EmbeddedWilayah {
    /// Create a new [`EmbeddedWilayah`] handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Look up the administrative region name for a dotless code (`31`, `3171`, `317101`),
    /// preferring the latest release name when present across multiple versions.
    #[must_use]
    pub fn name(&self, code: &str) -> Option<&'static str> {
        WILAYAH_MAP.get(code).copied()
    }

    /// Number of level-3 districts in the `latest` embedded Kepmendagri release.
    #[must_use]
    pub const fn latest_district_count() -> usize {
        LATEST_DISTRICT_COUNT
    }

    /// Total unique region codes (levels 1–3) across current and historical versions.
    #[must_use]
    pub const fn total_code_count() -> usize {
        TOTAL_CODE_COUNT
    }
}

impl RegionLookup for EmbeddedWilayah {
    fn exists(&self, code: &str) -> bool {
        WILAYAH_MAP.contains_key(code)
    }
}

/// Number of level-3 districts in the `latest` embedded Kepmendagri release.
#[must_use]
pub const fn latest_district_count() -> usize {
    LATEST_DISTRICT_COUNT
}

#[cfg(test)]
mod tests {
    use super::*;
    use ekyc_core::nik::parse_nik;
    use std::collections::HashSet;

    #[test]
    fn known_jakarta_codes_exist_and_have_names() {
        let regions = EmbeddedWilayah::new();

        assert!(regions.exists("31"));
        assert!(regions.exists("3171"));
        assert!(regions.exists("317101"));

        let prov_name = regions.name("31").unwrap();
        assert!(
            prov_name.to_ascii_lowercase().contains("jakarta"),
            "unexpected province name for 31: {prov_name}"
        );
        assert!(regions.name("3171").is_some());
        assert_eq!(regions.name("317101"), Some("Gambir"));
    }

    #[test]
    fn unknown_codes_do_not_exist() {
        let regions = EmbeddedWilayah::new();

        assert!(!regions.exists("99"));
        assert!(!regions.exists("999999"));
        assert_eq!(regions.name("99"), None);
        assert_eq!(regions.name("999999"), None);
    }

    #[test]
    fn historical_and_current_pemekaran_codes_both_exist() {
        let regions = EmbeddedWilayah::new();

        // 9101 / 910101 was Merauke before Papua Selatan (9301 / 930101) split.
        assert!(regions.exists("91"));
        assert!(regions.exists("9101"));
        assert!(regions.exists("910101"));
        assert!(regions.exists("93"));
        assert!(regions.exists("9301"));
        assert!(regions.exists("930101"));

        assert!(parse_nik("9101011508900001", &regions).is_ok());
        assert!(parse_nik("9301015508900002", &regions).is_ok());
    }

    #[test]
    fn latest_district_count_matches_csv() {
        let csv = include_str!("../data/wilayah_regions.csv");
        let mut latest_level3 = HashSet::new();
        let mut all_codes = HashSet::new();

        for (idx, line) in csv.lines().enumerate() {
            if idx == 0 || line.trim().is_empty() {
                continue;
            }
            // Split from right for the trailing `,tingkat,versi` columns so commas inside
            // quoted `nama` values do not shift column indices.
            let mut parts = line.rsplitn(3, ',');
            let versi = parts.next().unwrap();
            let tingkat = parts.next().unwrap();
            let prefix = parts.next().unwrap();
            let kode = prefix.split(',').next().unwrap();

            all_codes.insert(kode);
            if versi == "latest" && tingkat == "3" {
                latest_level3.insert(kode);
            }
        }

        assert_eq!(latest_district_count(), latest_level3.len());
        assert_eq!(
            EmbeddedWilayah::latest_district_count(),
            latest_level3.len()
        );
        assert_eq!(EmbeddedWilayah::total_code_count(), all_codes.len());
        assert!(latest_district_count() > 7000);
    }

    #[test]
    fn nik_vectors_valid_cases_pass_against_embedded_wilayah() {
        #[derive(serde::Deserialize)]
        struct VectorFile {
            parse_cases: Vec<ParseCase>,
        }
        #[derive(serde::Deserialize)]
        struct ParseCase {
            name: String,
            nik: String,
            expected: Expected,
        }
        #[derive(serde::Deserialize)]
        struct Expected {
            status: String,
        }

        let raw = include_str!("../../../tests/vectors/nik.json");
        let parsed: VectorFile = serde_json::from_str(raw).unwrap();
        let regions = EmbeddedWilayah::new();

        for case in parsed.parse_cases {
            if case.expected.status == "ok" {
                assert!(
                    parse_nik(&case.nik, &regions).is_ok(),
                    "valid NIK vector '{}' failed against EmbeddedWilayah",
                    case.name
                );
            }
        }
    }
}
