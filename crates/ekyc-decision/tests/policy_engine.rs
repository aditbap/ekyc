#![allow(clippy::unwrap_used)]

use ekyc_core::ReasonCode;
use ekyc_decision::{
    Decision, EvaluationSignals, FaceBand, Outcome, Policy, PolicyError, compute_risk_score,
};

const FINANCIAL_YAML: &str = include_str!("../../../policies/default-financial.yaml");
const FINANCIAL_V1_YAML: &str = include_str!("../../../policies/default-financial.v1.yaml");
const GENERAL_YAML: &str = include_str!("../../../policies/default-general.yaml");

fn financial_policy() -> Policy {
    Policy::from_yaml_str(FINANCIAL_YAML).expect("default-financial.yaml must be valid")
}

fn financial_v1_policy() -> Policy {
    Policy::from_yaml_str(FINANCIAL_V1_YAML).expect("default-financial.v1.yaml must be valid")
}

fn general_policy() -> Policy {
    Policy::from_yaml_str(GENERAL_YAML).expect("default-general.yaml must be valid")
}

/// Helper to construct signals with a specific target soft risk score under `default-financial.yaml`
/// (weights: face 0.40, liveness 0.30, forgery_invert 0.20, ocr 0.10).
/// Setting `face_match_similarity = x`, `liveness_score = x`, `ocr_consistency = x`,
/// `doc_forgery_score = 1.0 - x` gives exact risk = `(1.0 - x) * 100`.
fn signals_with_uniform_risk(target_risk_pct: f32) -> EvaluationSignals {
    let r = (target_risk_pct / 100.0).clamp(0.0, 1.0);
    let safe = 1.0 - r;
    EvaluationSignals {
        liveness_score: safe,
        face_match_similarity: safe,
        ocr_consistency: safe,
        doc_forgery_score: r,
        ..EvaluationSignals::clean_pass()
    }
}

#[test]
fn parses_default_policies_cleanly() {
    let fin = financial_policy();
    assert_eq!(fin.policy_id, "default-financial");
    assert_eq!(fin.version, 2);
    assert_eq!(fin.versioned_id(), "default-financial@2");
    assert_eq!(fin.hard_rules.len(), 10);
    assert_eq!(fin.soft_signals.len(), 4);

    let fin_v1 = financial_v1_policy();
    assert_eq!(fin_v1.policy_id, "default-financial");
    assert_eq!(fin_v1.version, 1);
    assert_eq!(fin_v1.versioned_id(), "default-financial@1");
    assert_eq!(fin_v1.hard_rules.len(), 8);
    assert_eq!(fin_v1.soft_signals.len(), 4);

    let general = general_policy();
    assert_eq!(general.policy_id, "default-general");
    assert_eq!(general.version, 1);
    assert_eq!(general.versioned_id(), "default-general@1");
    assert_eq!(general.hard_rules.len(), 9);
    assert_eq!(general.soft_signals.len(), 4);
}

#[test]
fn table_driven_decision_matrix() {
    struct Case {
        name: &'static str,
        policy: Policy,
        signals: EvaluationSignals,
        expected_outcome: Outcome,
        expected_reasons: Vec<ReasonCode>,
        expected_risk_range: (u8, u8),
    }

    let fin = financial_policy();
    let general = general_policy();

    let cases = vec![
        Case {
            name: "01_clean_pass_approved",
            policy: fin.clone(),
            signals: EvaluationSignals::clean_pass(),
            expected_outcome: Outcome::Approved,
            expected_reasons: vec![],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "02_zero_risk_perfect_pass",
            policy: fin.clone(),
            signals: signals_with_uniform_risk(0.0),
            expected_outcome: Outcome::Approved,
            expected_reasons: vec![],
            expected_risk_range: (0, 0),
        },
        Case {
            name: "03_just_below_approve_threshold_19",
            policy: fin.clone(),
            signals: signals_with_uniform_risk(19.0),
            expected_outcome: Outcome::Approved,
            expected_reasons: vec![],
            expected_risk_range: (19, 19),
        },
        Case {
            name: "04_at_approve_threshold_20_manual_review",
            policy: fin.clone(),
            signals: signals_with_uniform_risk(20.0),
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![],
            expected_risk_range: (20, 20),
        },
        Case {
            name: "05_mid_risk_manual_review",
            policy: fin.clone(),
            signals: signals_with_uniform_risk(45.0),
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![],
            expected_risk_range: (45, 45),
        },
        Case {
            name: "06_at_reject_threshold_70_manual_review",
            policy: fin.clone(),
            signals: signals_with_uniform_risk(70.0),
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![],
            expected_risk_range: (70, 70),
        },
        Case {
            name: "07_above_reject_threshold_71_rejected",
            policy: fin.clone(),
            signals: signals_with_uniform_risk(71.0),
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![],
            expected_risk_range: (71, 71),
        },
        Case {
            name: "08_high_soft_risk_without_forgery_hard_rule",
            policy: fin.clone(),
            signals: EvaluationSignals {
                liveness_score: 0.0,
                face_match_similarity: 0.0,
                ocr_consistency: 0.0,
                doc_forgery_score: 0.89,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![],
            expected_risk_range: (98, 98),
        },
        Case {
            name: "09_hard_rule_liveness_failed",
            policy: fin.clone(),
            signals: EvaluationSignals {
                liveness_passed: false,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::LivenessFailed],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "10_hard_rule_injection_detected",
            policy: fin.clone(),
            signals: EvaluationSignals {
                injection_detected: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::InjectionDetected],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "11_hard_rule_document_forged_at_boundary_0_90",
            policy: fin.clone(),
            signals: EvaluationSignals {
                doc_forgery_score: 0.90,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::DocumentForged],
            expected_risk_range: (20, 25),
        },
        Case {
            name: "12_forgery_below_0_90_does_not_trigger_hard_rule",
            policy: fin.clone(),
            signals: EvaluationSignals {
                doc_forgery_score: 0.89,
                liveness_score: 1.0,
                face_match_similarity: 1.0,
                ocr_consistency: 1.0,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Approved,
            expected_reasons: vec![],
            expected_risk_range: (18, 18),
        },
        Case {
            name: "13_hard_rule_document_recapture",
            policy: fin.clone(),
            signals: EvaluationSignals {
                doc_recapture: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::DocumentRecaptured],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "14_hard_rule_face_mismatch",
            policy: fin.clone(),
            signals: EvaluationSignals {
                face_match_band: FaceBand::Mismatch,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::FaceMismatch],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "15_hard_rule_nik_invalid",
            policy: fin.clone(),
            signals: EvaluationSignals {
                nik_valid: false,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::NikInvalid],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "16_hard_rule_dedup_hits_review",
            policy: fin.clone(),
            signals: EvaluationSignals {
                dedup_hits_other_identity: 1,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::DuplicateFace],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "17_hard_rule_module_error_fail_closed",
            policy: fin.clone(),
            signals: EvaluationSignals {
                module_error: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::ModuleError],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "18_precedence_reject_beats_module_error_review",
            policy: fin.clone(),
            signals: EvaluationSignals {
                liveness_passed: false,
                module_error: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::LivenessFailed, ReasonCode::ModuleError],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "19_precedence_reject_beats_dedup_review",
            policy: fin.clone(),
            signals: EvaluationSignals {
                nik_valid: false,
                dedup_hits_other_identity: 3,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![ReasonCode::NikInvalid, ReasonCode::DuplicateFace],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "20_multiple_reject_rules_preserve_rule_order",
            policy: fin.clone(),
            signals: EvaluationSignals {
                liveness_passed: false,
                injection_detected: true,
                doc_recapture: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::Rejected,
            expected_reasons: vec![
                ReasonCode::LivenessFailed,
                ReasonCode::InjectionDetected,
                ReasonCode::DocumentRecaptured,
            ],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "21_multiple_review_rules_manual_review",
            policy: fin.clone(),
            signals: EvaluationSignals {
                dedup_hits_other_identity: 2,
                module_error: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::DuplicateFace, ReasonCode::ModuleError],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "22_general_policy_borderline_face_manual_review",
            policy: general.clone(),
            signals: EvaluationSignals {
                face_match_band: FaceBand::Borderline,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::FaceBorderline],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "23_general_policy_moderate_risk_25_approved",
            policy: general.clone(),
            signals: signals_with_uniform_risk(25.0),
            expected_outcome: Outcome::Approved,
            expected_reasons: vec![],
            expected_risk_range: (25, 25),
        },
        Case {
            name: "24_general_policy_recapture_routes_to_review",
            policy: general,
            signals: EvaluationSignals {
                doc_recapture: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::DocumentRecaptured],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "25_financial_v2_borderline_face_manual_review",
            policy: fin.clone(),
            signals: EvaluationSignals {
                face_match_band: FaceBand::Borderline,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::FaceBorderline],
            expected_risk_range: (0, 10),
        },
        Case {
            name: "26_financial_v2_document_reuse_manual_review",
            policy: fin,
            signals: EvaluationSignals {
                dedup_document_reuse: true,
                ..EvaluationSignals::clean_pass()
            },
            expected_outcome: Outcome::ManualReview,
            expected_reasons: vec![ReasonCode::DuplicateDocument],
            expected_risk_range: (0, 10),
        },
    ];

    assert!(cases.len() >= 20, "table must contain >= 20 cases");

    for case in cases {
        let decision = case.policy.evaluate(&case.signals);
        assert_eq!(
            decision.outcome, case.expected_outcome,
            "case '{}' outcome mismatch: {:?}",
            case.name, decision
        );
        assert_eq!(
            decision.reason_codes, case.expected_reasons,
            "case '{}' reason_codes mismatch",
            case.name
        );
        assert!(
            decision.risk_score >= case.expected_risk_range.0
                && decision.risk_score <= case.expected_risk_range.1,
            "case '{}' risk_score {} not in {:?}",
            case.name,
            decision.risk_score,
            case.expected_risk_range
        );
    }
}

#[test]
fn deduplicates_repeated_reason_codes_and_covers_all_paths_and_ops() {
    let yaml = r#"
policy_id: all-paths-test
version: 2
hard_rules:
  - if: nik.dob_match != true
    then: review
    reason: NIK_DOB_MISMATCH
  - if: nik.gender_match == false
    then: review
    reason: NIK_GENDER_MISMATCH
  - if: nik.address_match == false
    then: review
    reason: NIK_ADDRESS_MISMATCH
  - if: dedup.document_reuse == true
    then: reject
    reason: DUPLICATE_DOCUMENT
  - if: dedup.hits_other_identity >= 5
    then: reject
    reason: DUPLICATE_FACE
  - if: dedup.hits_other_identity <= 2
    then: review
    reason: LOW_QUALITY
  - if: liveness.score < 0.50
    then: reject
    reason: LIVENESS_FAILED
  - if: face_match.similarity <= 0.40
    then: reject
    reason: FACE_MISMATCH
  - if: ocr.consistency < 0.30
    then: review
    reason: LOW_QUALITY
  - if: doc.forgery_score > 0.85
    then: reject
    reason: DOCUMENT_FORGED
  - if: face_match.band != "match"
    then: review
    reason: FACE_BORDERLINE
soft_signals:
  face_match.similarity: { weight: 0.5 }
  liveness.score: { weight: 0.5 }
thresholds:
  approve_if_risk_below: 15
  reject_if_risk_above: 80
"#;

    let policy = Policy::from_yaml_str(yaml).unwrap();
    let signals = EvaluationSignals {
        nik_dob_match: false,
        dedup_hits_other_identity: 1,
        ocr_consistency: 0.20, // also emits LOW_QUALITY (should be deduplicated!)
        face_match_band: FaceBand::Borderline,
        ..EvaluationSignals::clean_pass()
    };

    let decision = policy.evaluate(&signals);
    assert_eq!(decision.outcome, Outcome::ManualReview);
    assert_eq!(decision.policy, "all-paths-test@2");
    assert_eq!(
        decision.reason_codes,
        vec![
            ReasonCode::NikDobMismatch,
            ReasonCode::LowQuality,
            ReasonCode::FaceBorderline,
        ]
    );
}

#[test]
fn risk_score_clamping_and_nan_fail_closed() {
    let policy = financial_policy();

    let clamped_safe = EvaluationSignals {
        liveness_score: 1.5,
        face_match_similarity: 2.0,
        ocr_consistency: 1.2,
        doc_forgery_score: -0.5,
        ..EvaluationSignals::clean_pass()
    };
    assert_eq!(compute_risk_score(&policy, &clamped_safe), 0);

    let clamped_risky = EvaluationSignals {
        liveness_score: -0.2,
        face_match_similarity: -1.0,
        ocr_consistency: -0.1,
        doc_forgery_score: 1.8,
        ..EvaluationSignals::clean_pass()
    };
    assert_eq!(compute_risk_score(&policy, &clamped_risky), 100);

    let nan_signal = EvaluationSignals {
        liveness_score: f32::NAN,
        face_match_similarity: 1.0,
        ocr_consistency: 1.0,
        doc_forgery_score: 0.0,
        ..EvaluationSignals::clean_pass()
    };
    // NaN on liveness.score (weight 0.30) contributes 1.0 * 0.30 = 30 risk.
    assert_eq!(compute_risk_score(&policy, &nan_signal), 30);
}

#[test]
fn negative_tests_invalid_policies_rejected() {
    let invalid_yaml = "policy_id: [unclosed";
    assert!(matches!(
        Policy::from_yaml_str(invalid_yaml),
        Err(PolicyError::Yaml(_))
    ));

    let unknown_top_field = r#"
policy_id: test
version: 1
unknown_section: true
hard_rules: []
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(unknown_top_field),
        Err(PolicyError::Yaml(_))
    ));

    let unknown_signal_path = r#"
policy_id: test
version: 1
hard_rules:
  - if: secret.backdoor == true
    then: reject
    reason: MODULE_ERROR
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(unknown_signal_path),
        Err(PolicyError::UnknownField(ref p)) if p == "secret.backdoor"
    ));

    let unknown_soft_signal = r#"
policy_id: test
version: 1
hard_rules: []
soft_signals:
  bogus.metric: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(unknown_soft_signal),
        Err(PolicyError::UnknownField(ref p)) if p == "bogus.metric"
    ));

    let bad_operator = r#"
policy_id: test
version: 1
hard_rules:
  - if: liveness.passed ~= false
    then: reject
    reason: LIVENESS_FAILED
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(bad_operator),
        Err(PolicyError::InvalidOperator(_))
    ));

    let ordering_on_bool = r#"
policy_id: test
version: 1
hard_rules:
  - if: liveness.passed < true
    then: reject
    reason: LIVENESS_FAILED
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(ordering_on_bool),
        Err(PolicyError::InvalidOperator(_))
    ));

    let bad_value_type = r#"
policy_id: test
version: 1
hard_rules:
  - if: doc.forgery_score >= not_a_float
    then: reject
    reason: DOCUMENT_FORGED
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(bad_value_type),
        Err(PolicyError::InvalidValueType)
    ));

    let bad_face_band_value = r#"
policy_id: test
version: 1
hard_rules:
  - if: face_match.band == "unknown"
    then: reject
    reason: FACE_MISMATCH
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(bad_face_band_value),
        Err(PolicyError::InvalidValueType)
    ));

    let bad_outcome = r#"
policy_id: test
version: 1
hard_rules:
  - if: liveness.passed == false
    then: ignore
    reason: LIVENESS_FAILED
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(bad_outcome),
        Err(PolicyError::InvalidOutcome(ref o)) if o == "ignore"
    ));

    let negative_weight = r#"
policy_id: test
version: 1
hard_rules: []
soft_signals:
  liveness.score: { weight: -0.2 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(negative_weight),
        Err(PolicyError::InvalidWeight(_))
    ));

    let zero_sum_weights = r#"
policy_id: test
version: 1
hard_rules: []
soft_signals:
  liveness.score: { weight: 0.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(zero_sum_weights),
        Err(PolicyError::InvalidWeight(_))
    ));

    let bad_threshold_order = r#"
policy_id: test
version: 1
hard_rules: []
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 80
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(bad_threshold_order),
        Err(PolicyError::InvalidThreshold(_))
    ));

    let threshold_out_of_bounds = r#"
policy_id: test
version: 1
hard_rules: []
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 105
"#;
    assert!(matches!(
        Policy::from_yaml_str(threshold_out_of_bounds),
        Err(PolicyError::InvalidThreshold(_))
    ));

    let empty_policy_id = r#"
policy_id: "   "
version: 1
hard_rules: []
soft_signals:
  liveness.score: { weight: 1.0 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
"#;
    assert!(matches!(
        Policy::from_yaml_str(empty_policy_id),
        Err(PolicyError::InvalidMetadata(_))
    ));
}

#[test]
fn snapshot_default_policies_ast() {
    let fin = financial_policy();
    let general = general_policy();
    insta::assert_yaml_snapshot!("default_financial_policy", fin);
    insta::assert_yaml_snapshot!("default_general_policy", general);
}

#[test]
fn snapshot_decisions_json() {
    let fin = financial_policy();
    let general = general_policy();

    let scenarios: Vec<(&str, Decision)> = vec![
        (
            "clean_approve",
            fin.evaluate(&EvaluationSignals::clean_pass()),
        ),
        (
            "borderline_soft_review",
            fin.evaluate(&signals_with_uniform_risk(42.0)),
        ),
        (
            "multi_rule_reject",
            fin.evaluate(&EvaluationSignals {
                liveness_passed: false,
                doc_forgery_score: 0.92,
                dedup_hits_other_identity: 1,
                ..EvaluationSignals::clean_pass()
            }),
        ),
        (
            "fail_closed_module_error",
            fin.evaluate(&EvaluationSignals {
                module_error: true,
                ..EvaluationSignals::clean_pass()
            }),
        ),
        (
            "general_borderline_face",
            general.evaluate(&EvaluationSignals {
                face_match_band: FaceBand::Borderline,
                ..EvaluationSignals::clean_pass()
            }),
        ),
    ];

    insta::assert_json_snapshot!("decision_scenarios", scenarios);
}
