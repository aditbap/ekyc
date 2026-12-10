//! NIK structural validation, region lookup, and printed-field cross-check node.

use crate::checks::{outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, NikValidationOutput};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, NikError, ReasonCode, Workflow, cross_check, parse_nik};
use serde_json::json;
use std::time::Instant;

/// Validates the OCR-extracted NIK against [`ekyc_wilayah::EmbeddedWilayah`] and cross-checks
/// birth date, gender, and region against printed KTP fields.
pub struct NikValidateCheck;

const DEPS: &[CheckId] = &[CheckId::OcrExtract];

fn nik_error_kind(err: &NikError) -> &'static str {
    match err {
        NikError::Format => "format",
        NikError::BirthDate => "birth_date",
        NikError::Region(_) => "region",
        NikError::Serial => "serial",
    }
}

#[async_trait]
impl Check for NikValidateCheck {
    fn id(&self) -> CheckId {
        CheckId::NikValidate
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly) {
            return outcome_inconclusive(
                CheckId::NikValidate,
                None,
                Vec::new(),
                json!({ "skipped": "selfie_only_workflow" }),
                start,
            );
        }

        let fields = {
            let artifacts = ctx.artifacts.read().await;
            artifacts.ocr_output.as_ref().map(|o| o.fields.clone())
        };

        let Some(fields) = fields else {
            return outcome_inconclusive(
                CheckId::NikValidate,
                None,
                Vec::new(),
                json!({ "skipped": "ocr output missing" }),
                start,
            );
        };

        let Some(nik_redacted) = fields.nik.as_ref() else {
            let output = NikValidationOutput {
                valid: false,
                nik_info: None,
                cross_check: None,
                dob_match: false,
                gender_match: false,
                address_match: false,
                reason_codes: vec![ReasonCode::NikInvalid],
            };
            {
                let mut artifacts = ctx.artifacts.write().await;
                artifacts.nik_validation = Some(output);
            }
            return outcome_fail(
                CheckId::NikValidate,
                Some(0.0),
                vec![ReasonCode::NikInvalid],
                json!({ "valid": false, "error": "nik_missing" }),
                None,
                start,
            );
        };

        let info = match parse_nik(nik_redacted.expose(), &ctx.engines.wilayah) {
            Ok(info) => info,
            Err(err) => {
                let kind = nik_error_kind(&err);
                let output = NikValidationOutput {
                    valid: false,
                    nik_info: None,
                    cross_check: None,
                    dob_match: false,
                    gender_match: false,
                    address_match: false,
                    reason_codes: vec![ReasonCode::NikInvalid],
                };
                {
                    let mut artifacts = ctx.artifacts.write().await;
                    artifacts.nik_validation = Some(output);
                }
                return outcome_fail(
                    CheckId::NikValidate,
                    Some(0.0),
                    vec![ReasonCode::NikInvalid],
                    json!({ "valid": false, "error": kind }),
                    None,
                    start,
                );
            }
        };

        let printed_dob = fields.dob.as_ref().map(|d| *d.expose());
        let cc = cross_check(
            &info,
            printed_dob,
            fields.jenis_kelamin,
            fields.province_code.as_deref(),
            fields.regency_code.as_deref(),
        );

        let dob_match = cc.dob_matches.unwrap_or(true);
        let gender_match = cc.gender_matches.unwrap_or(true);
        let address_match = cc.address_matches.unwrap_or(true);
        let consistent = cc.is_consistent();
        let reasons = cc.reason_codes.clone();

        let output = NikValidationOutput {
            valid: true,
            nik_info: Some(info),
            cross_check: Some(cc),
            dob_match,
            gender_match,
            address_match,
            reason_codes: reasons.clone(),
        };

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.nik_validation = Some(output);
        }

        let details = json!({
            "valid": true,
            "consistent": consistent,
            "dob_match": dob_match,
            "gender_match": gender_match,
            "address_match": address_match,
        });

        if consistent {
            outcome_pass(CheckId::NikValidate, Some(1.0), details, None, start)
        } else {
            outcome_fail(
                CheckId::NikValidate,
                Some(0.5),
                reasons,
                details,
                None,
                start,
            )
        }
    }
}
