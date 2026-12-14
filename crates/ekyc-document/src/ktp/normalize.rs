//! Normalization and fuzzy canonicalization for KTP OCR strings.

use ekyc_core::Gender;
use time::{Date, Month};

/// Compute Unicode-scalar Levenshtein edit distance between two strings.
#[must_use]
pub fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0_usize; b_chars.len() + 1];

    for (i, ac) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[b_chars.len()]
}

/// Clean an OCR token by trimming whitespace, leading colons/punctuation, and uppercasing.
pub(crate) fn clean_field_text(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches([':', ';', '-', ',', '.'])
        .trim();
    trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase()
}

/// Normalize an OCR numeric string by fixing common digit lookalikes and stripping non-digits.
///
/// Lookalike mappings: `O/o/Q/D -> 0`, `I/i/l/| -> 1`, `Z/z -> 2`, `S/s -> 5`, `B -> 8`.
#[must_use]
pub fn normalize_numeric(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let mapped = match ch {
            '0'..='9' => ch,
            'O' | 'o' | 'Q' | 'D' => '0',
            'I' | 'i' | 'l' | '|' => '1',
            'Z' | 'z' => '2',
            'S' | 's' => '5',
            'B' => '8',
            _ => continue,
        };
        out.push(mapped);
    }
    out
}

/// Parse a KTP birth/expiry date (`DD-MM-YYYY`, `DD/MM/YYYY`, or `YYYY-MM-DD`)
/// after applying numeric lookalike normalization, returning `(canonical_dd_mm_yyyy, Date)`.
#[must_use]
pub fn parse_ktp_date(raw: &str) -> Option<(String, Date)> {
    let cleaned = raw
        .trim()
        .trim_start_matches([':', ',', ';'])
        .trim()
        .trim_end_matches(['.', ',', ';'])
        .trim();
    if cleaned.is_empty() {
        return None;
    }

    let parts: Vec<String> = cleaned
        .split(['-', '/', '.'])
        .map(normalize_numeric)
        .filter(|s| !s.is_empty())
        .collect();

    let (day, month_num, year) = if parts.len() == 3 {
        if parts[0].len() == 4 && parts[1].len() <= 2 && parts[2].len() <= 2 {
            // YYYY-MM-DD
            let y: i32 = parts[0].parse().ok()?;
            let m: u8 = parts[1].parse().ok()?;
            let d: u8 = parts[2].parse().ok()?;
            (d, m, y)
        } else if parts[0].len() <= 2 && parts[1].len() <= 2 && parts[2].len() == 4 {
            // DD-MM-YYYY or DD/MM/YYYY
            let d: u8 = parts[0].parse().ok()?;
            let m: u8 = parts[1].parse().ok()?;
            let y: i32 = parts[2].parse().ok()?;
            (d, m, y)
        } else {
            return None;
        }
    } else {
        // Fallback for dropped separators (e.g. "01-011990" or "01011990")
        let digits = normalize_numeric(cleaned);
        if digits.len() != 8 {
            return None;
        }
        let d: u8 = digits[0..2].parse().ok()?;
        let m: u8 = digits[2..4].parse().ok()?;
        let y: i32 = digits[4..8].parse().ok()?;
        (d, m, y)
    };

    if !(1900..=2100).contains(&year) {
        return None;
    }
    let month = Month::try_from(month_num).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    Some((format!("{day:02}-{month_num:02}-{year:04}"), date))
}

fn fuzzy_match_vocab<T: Copy>(
    cleaned: &str,
    candidates: &[(&str, T)],
    max_dist: usize,
) -> Option<T> {
    if cleaned.is_empty() {
        return None;
    }
    for &(label, val) in candidates {
        if cleaned == label {
            return Some(val);
        }
    }

    let mut best: Option<(usize, T)> = None;
    for &(label, val) in candidates {
        let d = levenshtein(cleaned, label);
        if d <= max_dist {
            match best {
                Some((bd, _)) if d >= bd => {}
                _ => best = Some((d, val)),
            }
        }
    }
    best.map(|(_, val)| val)
}

/// Canonicalize KTP `Jenis Kelamin` (`LAKI-LAKI` -> [`Gender::Male`], `PEREMPUAN` -> [`Gender::Female`]).
#[must_use]
pub fn normalize_gender(raw: &str) -> Option<Gender> {
    let cleaned = clean_field_text(raw);
    if cleaned.len() < 4 {
        return None;
    }
    const CANDIDATES: &[(&str, Gender)] = &[
        ("LAKI-LAKI", Gender::Male),
        ("LAKI LAKI", Gender::Male),
        ("LAKILAKI", Gender::Male),
        ("LAKI", Gender::Male),
        ("PEREMPUAN", Gender::Female),
    ];
    fuzzy_match_vocab(&cleaned, CANDIDATES, 2)
}

/// Canonicalize KTP `Gol. Darah` into `A`, `B`, `AB`, `O`, or `-`.
#[must_use]
pub fn normalize_blood_type(raw: &str) -> Option<&'static str> {
    let raw_trimmed = raw.trim().trim_start_matches([':', ';', ',', '.']).trim();
    if matches!(raw_trimmed, "-" | "--") {
        return Some("-");
    }
    let cleaned = clean_field_text(raw);
    if cleaned.is_empty() {
        return None;
    }
    match cleaned.as_str() {
        "A" | "4" => Some("A"),
        "B" | "8" => Some("B"),
        "AB" | "A B" => Some("AB"),
        "O" | "0" => Some("O"),
        "-" | "--" | "TIDAK TAHU" | "TIDAK" => Some("-"),
        _ => None,
    }
}

/// Canonicalize KTP `Agama` against the 7 official Indonesian religious/belief designations.
#[must_use]
pub fn normalize_religion(raw: &str) -> Option<&'static str> {
    let cleaned = clean_field_text(raw);
    if cleaned.len() < 3 {
        return None;
    }
    if cleaned.starts_with("KEPERCAYAAN") {
        return Some("KEPERCAYAAN TERHADAP TUHAN YME");
    }
    const CANDIDATES: &[(&str, &str)] = &[
        ("ISLAM", "ISLAM"),
        ("KRISTEN", "KRISTEN"),
        ("KATOLIK", "KATOLIK"),
        ("HINDU", "HINDU"),
        ("BUDDHA", "BUDDHA"),
        ("KHONGHUCU", "KHONGHUCU"),
        (
            "KEPERCAYAAN TERHADAP TUHAN YME",
            "KEPERCAYAAN TERHADAP TUHAN YME",
        ),
    ];
    fuzzy_match_vocab(&cleaned, CANDIDATES, 2)
}

/// Canonicalize KTP `Status Perkawinan` (`BELUM KAWIN`, `KAWIN`, `CERAI HIDUP`, `CERAI MATI`).
#[must_use]
pub fn normalize_marital_status(raw: &str) -> Option<&'static str> {
    let cleaned = clean_field_text(raw);
    if cleaned.len() < 4 {
        return None;
    }
    const CANDIDATES: &[(&str, &str)] = &[
        ("BELUM KAWIN", "BELUM KAWIN"),
        ("KAWIN", "KAWIN"),
        ("CERAI HIDUP", "CERAI HIDUP"),
        ("CERAI MATI", "CERAI MATI"),
    ];
    fuzzy_match_vocab(&cleaned, CANDIDATES, 2)
}

/// Canonicalize KTP `Kewarganegaraan` (`WNI` or `WNA`).
#[must_use]
pub fn normalize_citizenship(raw: &str) -> Option<&'static str> {
    let cleaned = clean_field_text(raw);
    match cleaned.as_str() {
        "WNI" | "WN1" | "WNL" | "WNI." => Some("WNI"),
        "WNA" | "WNA." => Some("WNA"),
        _ => {
            let d_wni = levenshtein(&cleaned, "WNI");
            let d_wna = levenshtein(&cleaned, "WNA");
            if d_wni <= 1 && d_wni < d_wna {
                Some("WNI")
            } else if d_wna <= 1 && d_wna < d_wni {
                Some("WNA")
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_normalization_fixes_ocr_lookalikes() {
        assert_eq!(normalize_numeric(": 3171O101Ol9000B1"), "3171010101900081");
        assert_eq!(normalize_numeric("Z5QD|"), "25001");
    }

    #[test]
    fn ktp_date_parser_supports_common_formats_and_lookalikes() {
        let (s1, d1) = parse_ktp_date(": 01-01-1990").unwrap();
        assert_eq!(s1, "01-01-1990");
        assert_eq!(d1.year(), 1990);
        assert_eq!(u8::from(d1.month()), 1);
        assert_eq!(d1.day(), 1);

        let (s2, d2) = parse_ktp_date("O5/O5/1995").unwrap();
        assert_eq!(s2, "05-05-1995");
        assert_eq!(d2.year(), 1995);

        let (s3, d3) = parse_ktp_date("1995-05-01").unwrap();
        assert_eq!(s3, "01-05-1995");
        assert_eq!(d3.day(), 1);

        assert!(parse_ktp_date("32-13-1990").is_none());
    }

    #[test]
    fn vocab_normalizers_handle_exact_and_fuzzy_matches() {
        assert_eq!(normalize_gender(": LAKI-LAKI"), Some(Gender::Male));
        assert_eq!(normalize_gender("LAK1-LAK1"), Some(Gender::Male));
        assert_eq!(normalize_gender(": PEREMPUAN"), Some(Gender::Female));
        assert_eq!(normalize_gender("PEREMPUAM"), Some(Gender::Female));

        assert_eq!(normalize_blood_type(": 0"), Some("O"));
        assert_eq!(normalize_blood_type("AB"), Some("AB"));
        assert_eq!(normalize_blood_type("-"), Some("-"));

        assert_eq!(normalize_religion(": ISLAM"), Some("ISLAM"));
        assert_eq!(normalize_religion("1SLAM"), Some("ISLAM"));
        assert_eq!(normalize_religion("KONGHUCU"), Some("KHONGHUCU"));

        assert_eq!(
            normalize_marital_status(": BELUM KAWIN"),
            Some("BELUM KAWIN")
        );
        assert_eq!(normalize_marital_status("BELUN KAWIN"), Some("BELUM KAWIN"));
        assert_eq!(normalize_marital_status(": KAWIN"), Some("KAWIN"));

        assert_eq!(normalize_citizenship(": WNI"), Some("WNI"));
        assert_eq!(normalize_citizenship("WN1"), Some("WNI"));
        assert_eq!(normalize_citizenship("WNA"), Some("WNA"));
    }
}
