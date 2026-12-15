//! OCR text extraction and Indonesian KTP-el field parsing check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, KtpFields, OcrOutput};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Redacted, TextLine, Workflow};
use ekyc_document::parse_ktp;
use serde_json::json;
use std::time::Instant;

/// Runs the injected [`ekyc_core::OcrEngine`] on the normalized document image and parses KTP fields.
pub struct OcrExtractCheck;

const DEPS: &[CheckId] = &[CheckId::DocClassify];

/// Parse KTP fields from OCR text lines via [`ekyc_document::parse_ktp`] without storing PII in diagnostics.
pub(crate) fn parse_ktp_lines(lines: &[TextLine]) -> KtpFields {
    let parsed = parse_ktp(lines);
    KtpFields {
        nik: parsed.nik,
        nama: parsed.nama,
        tempat_lahir: parsed.tempat_lahir.map(Redacted::new),
        tanggal_lahir: parsed.tanggal_lahir,
        dob: parsed.dob,
        jenis_kelamin: parsed.jenis_kelamin,
        provinsi: parsed.provinsi,
        kabupaten_kota: parsed.kabupaten_kota,
        province_code: None,
        regency_code: None,
        consistency: parsed.consistency,
        field_confidences: parsed.field_confidences,
    }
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
