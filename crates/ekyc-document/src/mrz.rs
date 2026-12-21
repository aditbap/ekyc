//! ICAO Doc 9303 TD3 (2x44) passport Machine Readable Zone (MRZ) parser and check-digit verifier.

use ekyc_core::{Redacted, TextLine};
use thiserror::Error;

const TD3_LINE_LEN: usize = 44;
const CHECK_WEIGHTS: [u32; 3] = [7, 3, 1];

/// Errors returned while extracting, parsing, or verifying a TD3 passport MRZ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MrzError {
    /// MRZ prefix, character set, sex code, or date format is invalid.
    #[error("invalid MRZ format")]
    InvalidFormat,
    /// MRZ line is not exactly 44 characters.
    #[error("invalid MRZ line length (expected 44)")]
    InvalidLength,
    /// ICAO Doc 9303 check-digit verification failed for the named field.
    #[error("MRZ check digit mismatch for {0}")]
    CheckDigitMismatch(&'static str),
    /// No valid 2-line TD3 MRZ candidate pair was found in OCR output.
    #[error("TD3 MRZ not found in OCR lines")]
    NotFound,
}

/// Parsed ICAO Doc 9303 TD3 passport MRZ fields with PII wrapped in [`Redacted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MrzData {
    /// Document code (e.g., `"P"` or `"PO"`).
    pub document_type: String,
    /// Three-letter ICAO issuing state or organization code.
    pub issuing_country: String,
    /// Primary identifier / surname.
    pub surname: Redacted<String>,
    /// Secondary identifier(s) / given names.
    pub given_names: Redacted<String>,
    /// Document number (trailing `<` filler trimmed).
    pub document_number: Redacted<String>,
    /// Three-letter ICAO nationality code.
    pub nationality: String,
    /// Date of birth in `YYMMDD` format.
    pub birth_date: Redacted<String>,
    /// Sex marker (`'M'`, `'F'`, or `'<'`).
    pub sex: char,
    /// Expiry date in `YYMMDD` format.
    pub expiry_date: String,
    /// Optional personal number / data (trailing `<` filler trimmed).
    pub optional_data: Redacted<String>,
    /// Whether the TD3 composite check digit passed verification.
    pub composite_valid: bool,
}

/// Compute the ICAO Doc 9303 weighted mod-10 check digit for an MRZ field.
///
/// Weights cycle `[7, 3, 1]` left-to-right. Digits `'0'..='9'` map to `0..=9`,
/// uppercase ASCII letters `'A'..='Z'` map to `10..=35`, and `'<'` maps to `0`.
pub fn mrz_check_digit(field: &str) -> Result<u8, MrzError> {
    let mut sum = 0_u32;
    for (idx, byte) in field.bytes().enumerate() {
        let value = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'A'..=b'Z' => u32::from(byte - b'A') + 10,
            b'<' => 0,
            _ => return Err(MrzError::InvalidFormat),
        };
        sum += value * CHECK_WEIGHTS[idx % CHECK_WEIGHTS.len()];
    }
    u8::try_from(sum % 10).map_err(|_| MrzError::InvalidFormat)
}

fn is_valid_mrz_char(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'<'
}

fn is_six_digits(s: &str) -> bool {
    s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit())
}

fn verify_check_digit(slice: &str, expected_byte: u8, field: &'static str) -> Result<(), MrzError> {
    if !expected_byte.is_ascii_digit() {
        return Err(MrzError::InvalidFormat);
    }
    let expected = expected_byte - b'0';
    let actual = mrz_check_digit(slice)?;
    if actual != expected {
        return Err(MrzError::CheckDigitMismatch(field));
    }
    Ok(())
}

fn clean_name_part(raw: &str) -> String {
    raw.split('<')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse and verify an ICAO Doc 9303 TD3 passport MRZ from two 44-character lines.
pub fn parse_td3_mrz(line1: &str, line2: &str) -> Result<MrzData, MrzError> {
    if line1.chars().count() != TD3_LINE_LEN || line2.chars().count() != TD3_LINE_LEN {
        return Err(MrzError::InvalidLength);
    }
    if !line1.is_ascii() || !line2.is_ascii() {
        return Err(MrzError::InvalidFormat);
    }
    let b1 = line1.as_bytes();
    let b2 = line2.as_bytes();
    if b1.iter().any(|&b| !is_valid_mrz_char(b)) || b2.iter().any(|&b| !is_valid_mrz_char(b)) {
        return Err(MrzError::InvalidFormat);
    }
    if b1[0] != b'P' {
        return Err(MrzError::InvalidFormat);
    }

    let document_number_raw = &line2[0..9];
    let birth_date_raw = &line2[13..19];
    let sex_byte = b2[20];
    let expiry_date_raw = &line2[21..27];
    let optional_raw = &line2[28..42];
    let optional_cd = b2[42];

    if !is_six_digits(birth_date_raw) || !is_six_digits(expiry_date_raw) {
        return Err(MrzError::InvalidFormat);
    }
    if !matches!(sex_byte, b'M' | b'F' | b'<') {
        return Err(MrzError::InvalidFormat);
    }

    verify_check_digit(document_number_raw, b2[9], "document_number")?;
    verify_check_digit(birth_date_raw, b2[19], "birth_date")?;
    verify_check_digit(expiry_date_raw, b2[27], "expiry_date")?;

    if optional_raw.bytes().any(|b| b != b'<') || optional_cd != b'<' {
        verify_check_digit(optional_raw, optional_cd, "optional_data")?;
    }

    let mut composite = String::with_capacity(39);
    composite.push_str(&line2[0..10]);
    composite.push_str(&line2[13..20]);
    composite.push_str(&line2[21..43]);
    verify_check_digit(&composite, b2[43], "composite")?;

    let document_type = line1[0..2].trim_end_matches('<').to_owned();
    let issuing_country = line1[2..5].trim_end_matches('<').to_owned();
    let name_field = &line1[5..44];
    let (surname_raw, given_raw) = name_field.split_once("<<").unwrap_or((name_field, ""));
    let nationality = line2[10..13].trim_end_matches('<').to_owned();

    Ok(MrzData {
        document_type,
        issuing_country,
        surname: Redacted::new(clean_name_part(surname_raw)),
        given_names: Redacted::new(clean_name_part(given_raw)),
        document_number: Redacted::new(document_number_raw.trim_end_matches('<').to_owned()),
        nationality,
        birth_date: Redacted::new(birth_date_raw.to_owned()),
        sex: char::from(sex_byte),
        expiry_date: expiry_date_raw.to_owned(),
        optional_data: Redacted::new(optional_raw.trim_end_matches('<').to_owned()),
        composite_valid: true,
    })
}

/// Extract and verify a TD3 passport MRZ pair from noisy OCR [`TextLine`] output.
///
/// Spaces inside OCR lines are stripped and ASCII letters are uppercased before filtering
/// for 44-character candidate lines (preferring lines containing `'<'`).
pub fn extract_td3_mrz_from_lines(lines: &[TextLine]) -> Result<MrzData, MrzError> {
    let candidates: Vec<(String, bool)> = lines
        .iter()
        .map(|line| {
            let normalized: String = line
                .text
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .map(|c| c.to_ascii_uppercase())
                .collect();
            let has_filler = normalized.contains('<');
            (normalized, has_filler)
        })
        .filter(|(s, _)| s.chars().count() == TD3_LINE_LEN)
        .collect();

    let mut first_candidate_err: Option<MrzError> = None;

    // Prefer adjacent candidate lines that both contain MRZ filler '<'.
    for pair in candidates.windows(2) {
        let (ref l1, f1) = pair[0];
        let (ref l2, f2) = pair[1];
        if f1 && f2 && l1.starts_with('P') {
            match parse_td3_mrz(l1, l2) {
                Ok(data) => return Ok(data),
                Err(err) => {
                    if first_candidate_err.is_none() {
                        first_candidate_err = Some(err);
                    }
                }
            }
        }
    }

    // Fallback: try ordered pairs preferring filler-bearing lines, then any 44-char lines.
    for require_filler in [true, false] {
        for i in 0..candidates.len() {
            let (ref l1, f1) = candidates[i];
            if !l1.starts_with('P') || (require_filler && !f1) {
                continue;
            }
            for (l2, f2) in &candidates[(i + 1)..] {
                if require_filler && !*f2 {
                    continue;
                }
                match parse_td3_mrz(l1, l2) {
                    Ok(data) => return Ok(data),
                    Err(err) => {
                        if first_candidate_err.is_none() {
                            first_candidate_err = Some(err);
                        }
                    }
                }
            }
        }
    }

    Err(first_candidate_err.unwrap_or(MrzError::NotFound))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECIMEN_L1: &str = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
    const SPECIMEN_L2: &str = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";

    fn line(text: &str) -> TextLine {
        TextLine {
            text: text.to_owned(),
            confidence: 0.99,
            quad: [(0.0, 0.0), (100.0, 0.0), (100.0, 20.0), (0.0, 20.0)],
        }
    }

    #[test]
    fn parses_official_icao_doc_9303_specimen() {
        let data = parse_td3_mrz(SPECIMEN_L1, SPECIMEN_L2).expect("official specimen must parse");
        assert_eq!(data.document_type, "P");
        assert_eq!(data.issuing_country, "UTO");
        assert_eq!(data.surname.expose(), "ERIKSSON");
        assert_eq!(data.given_names.expose(), "ANNA MARIA");
        assert_eq!(data.document_number.expose(), "L898902C3");
        assert_eq!(data.nationality, "UTO");
        assert_eq!(data.birth_date.expose(), "740812");
        assert_eq!(data.sex, 'F');
        assert_eq!(data.expiry_date, "120415");
        assert_eq!(data.optional_data.expose(), "ZE184226B");
        assert!(data.composite_valid);
    }

    #[test]
    fn check_digit_computation_and_invalid_char() {
        assert_eq!(mrz_check_digit("L898902C3"), Ok(6));
        assert_eq!(mrz_check_digit("740812"), Ok(2));
        assert_eq!(mrz_check_digit("120415"), Ok(9));
        assert_eq!(mrz_check_digit("ZE184226B<<<<<"), Ok(1));
        assert_eq!(mrz_check_digit("ab12"), Err(MrzError::InvalidFormat));
        assert_eq!(mrz_check_digit("12-3"), Err(MrzError::InvalidFormat));
    }

    #[test]
    fn rejects_tampered_check_digits() {
        let mut l2 = SPECIMEN_L2.to_owned().into_bytes();
        l2[9] = b'7';
        assert_eq!(
            parse_td3_mrz(SPECIMEN_L1, std::str::from_utf8(&l2).expect("ascii")),
            Err(MrzError::CheckDigitMismatch("document_number"))
        );

        let mut l2 = SPECIMEN_L2.to_owned().into_bytes();
        l2[19] = b'3';
        assert_eq!(
            parse_td3_mrz(SPECIMEN_L1, std::str::from_utf8(&l2).expect("ascii")),
            Err(MrzError::CheckDigitMismatch("birth_date"))
        );

        let mut l2 = SPECIMEN_L2.to_owned().into_bytes();
        l2[27] = b'0';
        assert_eq!(
            parse_td3_mrz(SPECIMEN_L1, std::str::from_utf8(&l2).expect("ascii")),
            Err(MrzError::CheckDigitMismatch("expiry_date"))
        );

        let mut l2 = SPECIMEN_L2.to_owned().into_bytes();
        l2[43] = b'9';
        assert_eq!(
            parse_td3_mrz(SPECIMEN_L1, std::str::from_utf8(&l2).expect("ascii")),
            Err(MrzError::CheckDigitMismatch("composite"))
        );
    }

    #[test]
    fn rejects_wrong_length_prefix_and_invalid_chars() {
        assert_eq!(
            parse_td3_mrz("P<UTO", SPECIMEN_L2),
            Err(MrzError::InvalidLength)
        );
        assert_eq!(
            parse_td3_mrz(SPECIMEN_L1, "SHORT"),
            Err(MrzError::InvalidLength)
        );
        assert_eq!(
            parse_td3_mrz(&SPECIMEN_L1.replacen('P', "I", 1), SPECIMEN_L2),
            Err(MrzError::InvalidFormat)
        );
        assert_eq!(
            parse_td3_mrz(&SPECIMEN_L1.to_lowercase(), SPECIMEN_L2),
            Err(MrzError::InvalidFormat)
        );
        let mut bad_date = SPECIMEN_L2.to_owned().into_bytes();
        bad_date[13] = b'A';
        assert_eq!(
            parse_td3_mrz(SPECIMEN_L1, std::str::from_utf8(&bad_date).expect("ascii")),
            Err(MrzError::InvalidFormat)
        );
    }

    #[test]
    fn allows_empty_optional_data_with_filler_check_digit() {
        let doc = "A12345678";
        let doc_cd = mrz_check_digit(doc).expect("valid");
        let dob = "900101";
        let dob_cd = mrz_check_digit(dob).expect("valid");
        let exp = "300101";
        let exp_cd = mrz_check_digit(exp).expect("valid");
        let opt = "<<<<<<<<<<<<<<";
        let opt_cd = '<';
        let composite_input = format!("{doc}{doc_cd}{dob}{dob_cd}{exp}{exp_cd}{opt}{opt_cd}");
        let comp_cd = mrz_check_digit(&composite_input).expect("valid");
        let l2 = format!("{doc}{doc_cd}IDN{dob}{dob_cd}M{exp}{exp_cd}{opt}{opt_cd}{comp_cd}");
        assert_eq!(l2.len(), 44);
        let parsed = parse_td3_mrz(SPECIMEN_L1, &l2).expect("empty optional data must be valid");
        assert_eq!(parsed.optional_data.expose(), "");
        assert!(parsed.composite_valid);
    }

    #[test]
    fn debug_output_redacts_pii() {
        let data = parse_td3_mrz(SPECIMEN_L1, SPECIMEN_L2).expect("official specimen must parse");
        let debug = format!("{data:?}");
        assert!(!debug.contains("ERIKSSON"));
        assert!(!debug.contains("ANNA"));
        assert!(!debug.contains("L898902C3"));
        assert!(!debug.contains("740812"));
        assert!(!debug.contains("ZE184226B"));
        assert!(debug.contains("UTO"));
        assert!(debug.contains("120415"));
    }

    #[test]
    fn extracts_mrz_from_noisy_ocr_lines() {
        let ocr = vec![
            line("PASSPORT / PASPOR"),
            line("SURNAME / NAMA KELUARGA"),
            line("ERIKSSON"),
            line("  p<uto eriksson<<anna<maria<<<<<<<<<<<<<<<<<<<  "),
            line("l898902c36 uto 7408122 f 1204159 ze184226b<<<<<10"),
        ];
        let parsed = extract_td3_mrz_from_lines(&ocr).expect("must extract noisy MRZ");
        assert_eq!(parsed.document_number.expose(), "L898902C3");
        assert_eq!(parsed.issuing_country, "UTO");
    }

    #[test]
    fn extract_returns_not_found_when_no_candidates_exist() {
        let ocr = vec![line("PASSPORT"), line("REPUBLIC OF INDONESIA")];
        assert_eq!(extract_td3_mrz_from_lines(&ocr), Err(MrzError::NotFound));
    }
}
