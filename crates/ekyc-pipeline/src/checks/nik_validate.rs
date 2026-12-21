//! NIK structural validation, region lookup, and printed-field cross-check node.

use crate::checks::{outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, NikValidationOutput};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, NikError, ReasonCode, Workflow, cross_check, parse_nik};
use ekyc_document::{MrzError, extract_td3_mrz_from_lines};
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

fn mrz_error_kind(err: &MrzError) -> &'static str {
    match err {
        MrzError::InvalidFormat => "invalid_format",
        MrzError::InvalidLength => "invalid_length",
        MrzError::CheckDigitMismatch(_) => "check_digit_mismatch",
        MrzError::NotFound => "not_found",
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

        if matches!(ctx.workflow, Workflow::PassportSelfie) {
            let lines = {
                let artifacts = ctx.artifacts.read().await;
                artifacts.ocr_output.as_ref().map(|o| o.lines.clone())
            };

            let Some(lines) = lines else {
                return outcome_inconclusive(
                    CheckId::NikValidate,
                    None,
                    Vec::new(),
                    json!({ "skipped": "ocr output missing" }),
                    start,
                );
            };

            return match extract_td3_mrz_from_lines(&lines) {
                Ok(mrz) => {
                    {
                        let mut artifacts = ctx.artifacts.write().await;
                        artifacts.mrz_valid = Some(true);
                    }
                    outcome_pass(
                        CheckId::NikValidate,
                        Some(1.0),
                        json!({
                            "valid": true,
                            "workflow": "passport_selfie",
                            "issuing_country": mrz.issuing_country,
                            "nationality": mrz.nationality,
                            "expiry_date": mrz.expiry_date,
                            "composite_valid": mrz.composite_valid,
                        }),
                        None,
                        start,
                    )
                }
                Err(err) => {
                    {
                        let mut artifacts = ctx.artifacts.write().await;
                        artifacts.mrz_valid = Some(false);
                    }
                    outcome_fail(
                        CheckId::NikValidate,
                        Some(0.0),
                        vec![ReasonCode::MrzInvalid],
                        json!({
                            "valid": false,
                            "workflow": "passport_selfie",
                            "error": mrz_error_kind(&err),
                        }),
                        None,
                        start,
                    )
                }
            };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::evaluate_decision_from_state;
    use crate::context::{KtpFields, OcrOutput};
    use ekyc_core::{CheckStatus, SessionId, TenantId, TextLine};
    use ekyc_decision::{Outcome, Policy};
    use std::sync::Arc;

    const SPECIMEN_L1: &str = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
    const SPECIMEN_L2: &str = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";

    fn passport_policy() -> Arc<Policy> {
        let yaml = include_str!("../../../../policies/default-passport.yaml");
        Arc::new(Policy::from_yaml_str(yaml).expect("default-passport.yaml must parse"))
    }

    fn text_line(text: &str) -> TextLine {
        TextLine {
            text: text.to_owned(),
            confidence: 0.99,
            quad: [(0.0, 0.0), (100.0, 0.0), (100.0, 20.0), (0.0, 20.0)],
        }
    }

    #[tokio::test]
    async fn passport_selfie_valid_mrz_passes_and_approves_without_pii() {
        let policy = passport_policy();
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::PassportSelfie,
            policy.clone(),
        );
        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.ocr_output = Some(OcrOutput {
                lines: vec![text_line(SPECIMEN_L1), text_line(SPECIMEN_L2)],
                fields: KtpFields::default(),
                consistency: 1.0,
            });
        }

        let outcome = NikValidateCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Pass);
        assert!(outcome.reason_codes.is_empty());

        let details_str = outcome.details.to_string();
        assert!(!details_str.contains("ERIKSSON"));
        assert!(!details_str.contains("ANNA"));
        assert!(!details_str.contains("L898902C3"));
        assert!(!details_str.contains("740812"));
        assert_eq!(outcome.details["issuing_country"], "UTO");
        assert_eq!(outcome.details["nationality"], "UTO");
        assert_eq!(outcome.details["expiry_date"], "120415");
        assert_eq!(outcome.details["composite_valid"], true);

        let mut artifacts = ctx.artifacts.write().await;
        assert_eq!(artifacts.mrz_valid, Some(true));
        artifacts.outcomes.insert(CheckId::NikValidate, outcome);

        let (_signals, decision) =
            evaluate_decision_from_state(&policy, &artifacts, &artifacts.outcomes, false);
        assert_eq!(decision.outcome, Outcome::Approved);
        assert!(decision.reason_codes.is_empty());
    }

    #[tokio::test]
    async fn passport_selfie_invalid_mrz_fails_and_rejects() {
        let policy = passport_policy();
        let ctx = CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::PassportSelfie,
            policy.clone(),
        );
        let mut bad_l2 = SPECIMEN_L2.to_owned().into_bytes();
        bad_l2[43] = b'9';
        let bad_l2_str = std::str::from_utf8(&bad_l2).expect("ascii");
        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.ocr_output = Some(OcrOutput {
                lines: vec![text_line(SPECIMEN_L1), text_line(bad_l2_str)],
                fields: KtpFields::default(),
                consistency: 1.0,
            });
        }

        let outcome = NikValidateCheck.run(&ctx).await;
        assert_eq!(outcome.status, CheckStatus::Fail);
        assert_eq!(outcome.reason_codes, vec![ReasonCode::MrzInvalid]);

        let mut artifacts = ctx.artifacts.write().await;
        assert_eq!(artifacts.mrz_valid, Some(false));
        artifacts.outcomes.insert(CheckId::NikValidate, outcome);

        let (_signals, decision) =
            evaluate_decision_from_state(&policy, &artifacts, &artifacts.outcomes, false);
        assert_eq!(decision.outcome, Outcome::Rejected);
        assert_eq!(decision.reason_codes, vec![ReasonCode::MrzInvalid]);
    }
}
