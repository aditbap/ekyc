//! OCR text extraction and Indonesian KTP-el field parsing check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, KtpFields, OcrOutput};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, Gender, ReasonCode, Redacted, TextLine, Workflow};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Instant;
use time::{Date, Month};

/// Runs the injected [`ekyc_core::OcrEngine`] on the normalized document image and parses KTP fields.
pub struct OcrExtractCheck;

const DEPS: &[CheckId] = &[CheckId::DocClassify];

fn normalize_ocr_digits(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| match c {
            '0'..='9' => Some(c),
            'O' | 'o' | 'Q' | 'D' => Some('0'),
            'I' | 'i' | 'l' | '|' => Some('1'),
            'Z' | 'z' => Some('2'),
            'S' | 's' => Some('5'),
            'B' => Some('8'),
            _ => None,
        })
        .collect()
}

fn find_16_digit_nik(text: &str) -> Option<String> {
    // Prefer an exact 16-digit ASCII sequence first.
    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() == 16 && token.bytes().all(|b| b.is_ascii_digit()) {
            return Some(token.to_owned());
        }
    }

    // Fallback: normalize OCR lookalikes when the line is labeled NIK or dense in digits.
    let upper = text.to_ascii_uppercase();
    if upper.contains("NIK") || text.chars().filter(char::is_ascii_digit).count() >= 12 {
        let after_colon = text.split_once(':').map_or(text, |(_, rhs)| rhs);
        let digits = normalize_ocr_digits(after_colon);
        if digits.len() == 16 {
            return Some(digits);
        }
    }

    None
}

fn parse_date_token(text: &str) -> Option<(String, Date)> {
    for raw_token in text.split(|c: char| c.is_whitespace() || c == ',') {
        let token = raw_token.trim_matches(|c: char| !c.is_ascii_digit() && c != '-' && c != '/');
        let sep = if token.contains('-') {
            '-'
        } else if token.contains('/') {
            '/'
        } else {
            continue;
        };
        let parts: Vec<&str> = token.split(sep).collect();
        if parts.len() != 3 {
            continue;
        }
        if let (Ok(a), Ok(b), Ok(c)) = (
            parts[0].parse::<u16>(),
            parts[1].parse::<u8>(),
            parts[2].parse::<i32>(),
        ) {
            // DD-MM-YYYY
            if parts[0].len() <= 2
                && parts[2].len() == 4
                && let Ok(day) = u8::try_from(a)
                && let Ok(month) = Month::try_from(b)
                && let Ok(date) = Date::from_calendar_date(c, month, day)
            {
                return Some((format!("{day:02}-{b:02}-{c:04}"), date));
            }
            // YYYY-MM-DD
            if parts[0].len() == 4
                && parts[2].len() <= 2
                && let Ok(day) = u8::try_from(c)
                && let Ok(month) = Month::try_from(b)
                && let Ok(date) = Date::from_calendar_date(i32::from(a), month, day)
            {
                return Some((format!("{day:02}-{b:02}-{a:04}"), date));
            }
        }
    }
    None
}

fn value_after_label(line: &str, label: &str) -> Option<String> {
    let upper = line.to_ascii_uppercase();
    let idx = upper.find(label)?;
    let rest = line[idx + label.len()..].trim();
    let cleaned = rest.trim_start_matches(':').trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

/// Parse KTP fields from OCR text lines without storing any PII in diagnostics.
pub(crate) fn parse_ktp_lines(lines: &[TextLine]) -> KtpFields {
    let mut fields = KtpFields::default();
    let mut confidences = BTreeMap::new();

    for line in lines {
        let text = line.text.trim();
        if text.is_empty() {
            continue;
        }
        let upper = text.to_ascii_uppercase();
        let conf = line.confidence.clamp(0.0, 1.0);

        if fields.nik.is_none()
            && let Some(nik) = find_16_digit_nik(text)
        {
            fields.nik = Some(Redacted::new(nik));
            confidences.insert("nik".to_owned(), conf);
        }

        if fields.nama.is_none()
            && upper.contains("NAMA")
            && let Some(val) = value_after_label(text, "NAMA")
        {
            fields.nama = Some(Redacted::new(val));
            confidences.insert("nama".to_owned(), conf);
        }

        if fields.dob.is_none()
            && let Some((raw_dob, date)) = parse_date_token(text)
        {
            fields.tanggal_lahir = Some(Redacted::new(raw_dob));
            fields.dob = Some(Redacted::new(date));
            confidences.insert("tanggal_lahir".to_owned(), conf);
            if let Some(after_label) = value_after_label(text, "LAHIR")
                && let Some((place, _)) = after_label.split_once(',')
            {
                let trimmed = place.trim();
                if !trimmed.is_empty() {
                    fields.tempat_lahir = Some(Redacted::new(trimmed.to_owned()));
                }
            }
        }

        if fields.jenis_kelamin.is_none() {
            if upper.contains("LAKI") {
                fields.jenis_kelamin = Some(Gender::Male);
                confidences.insert("jenis_kelamin".to_owned(), conf);
            } else if upper.contains("PEREMPUAN") {
                fields.jenis_kelamin = Some(Gender::Female);
                confidences.insert("jenis_kelamin".to_owned(), conf);
            }
        }

        if fields.provinsi.is_none() && upper.starts_with("PROVINSI") {
            let val = text["PROVINSI".len()..].trim();
            if !val.is_empty() {
                fields.provinsi = Some(val.to_owned());
                confidences.insert("provinsi".to_owned(), conf);
            }
        }

        if fields.kabupaten_kota.is_none()
            && (upper.starts_with("KABUPATEN") || upper.starts_with("KOTA"))
        {
            fields.kabupaten_kota = Some(text.to_owned());
            confidences.insert("kabupaten_kota".to_owned(), conf);
        }
    }

    let mean_conf = if lines.is_empty() {
        0.0
    } else {
        let sum: f32 = lines.iter().map(|l| l.confidence.clamp(0.0, 1.0)).sum();
        sum / (lines.len() as f32)
    };

    let present_core = [
        fields.nik.is_some(),
        fields.nama.is_some(),
        fields.dob.is_some(),
        fields.jenis_kelamin.is_some(),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();
    let completeness = (present_core as f32) / 4.0;
    let consistency = if lines.is_empty() {
        0.0
    } else {
        (0.5 * completeness + 0.5 * mean_conf).clamp(0.0, 1.0)
    };

    fields.consistency = consistency;
    fields.field_confidences = confidences;
    fields
}

#[async_trait]
impl Check for OcrExtractCheck {
    fn id(&self) -> CheckId {
        CheckId::OcrExtract
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly) {
            return outcome_inconclusive(
                CheckId::OcrExtract,
                None,
                Vec::new(),
                json!({ "skipped": "selfie_only_workflow" }),
                start,
            );
        }

        let Some(engine) = ctx.engines.ocr_engine.clone() else {
            return outcome_error(CheckId::OcrExtract, "ocr_engine not configured", start);
        };

        let doc_img = {
            let artifacts = ctx.artifacts.read().await;
            artifacts
                .normalized_document
                .as_ref()
                .map(|d| d.image.clone())
        };

        let Some(img) = doc_img else {
            return outcome_inconclusive(
                CheckId::OcrExtract,
                None,
                Vec::new(),
                json!({ "skipped": "normalized document missing" }),
                start,
            );
        };

        let lines = match tokio::task::spawn_blocking(move || engine.recognize(&img)).await {
            Ok(Ok(lines)) => lines,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::OcrExtract, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::OcrExtract,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let fields = parse_ktp_lines(&lines);
        let consistency = fields.consistency;
        let line_count = lines.len();
        let nik_found = fields.nik.is_some();
        let dob_found = fields.dob.is_some();
        let gender_found = fields.jenis_kelamin.is_some();

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.ocr_output = Some(OcrOutput {
                lines,
                fields,
                consistency,
            });
        }

        let details = json!({
            "line_count": line_count,
            "consistency": consistency,
            "nik_found": nik_found,
            "dob_found": dob_found,
            "gender_found": gender_found,
        });

        if line_count == 0 {
            outcome_fail(
                CheckId::OcrExtract,
                Some(0.0),
                vec![ReasonCode::LowQuality],
                details,
                None,
                start,
            )
        } else {
            outcome_pass(CheckId::OcrExtract, Some(consistency), details, None, start)
        }
    }
}
