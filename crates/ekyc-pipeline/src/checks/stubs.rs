//! Phase 2 stub check nodes returning `inconclusive` with empty reason codes.
//!
//! Registered in the v1 DAG to keep the topology identical to the full architecture
//! without affecting v1 policy evaluation.

use crate::checks::outcome_inconclusive;
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome};
use serde_json::json;
use std::time::Instant;

/// Phase 2 stub for document type/side classification (`doc_classify`).
pub struct DocClassifyCheck;

const DOC_CLASSIFY_DEPS: &[CheckId] = &[CheckId::DocLocate];

#[async_trait]
impl Check for DocClassifyCheck {
    fn id(&self) -> CheckId {
        CheckId::DocClassify
    }

    fn depends_on(&self) -> &[CheckId] {
        DOC_CLASSIFY_DEPS
    }

    async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();
        outcome_inconclusive(
            CheckId::DocClassify,
            None,
            Vec::new(),
            json!({ "stub": true, "phase": 2 }),
            start,
        )
    }
}

/// Phase 2 stub for document forgery and recapture detection (`doc_forgery`).
pub struct DocForgeryCheck;

const DOC_FORGERY_DEPS: &[CheckId] = &[CheckId::DocClassify];

#[async_trait]
impl Check for DocForgeryCheck {
    fn id(&self) -> CheckId {
        CheckId::DocForgery
    }

    fn depends_on(&self) -> &[CheckId] {
        DOC_FORGERY_DEPS
    }

    async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();
        outcome_inconclusive(
            CheckId::DocForgery,
            None,
            Vec::new(),
            json!({ "stub": true, "phase": 2 }),
            start,
        )
    }
}

/// Phase 2 stub for active challenge-response liveness (`active_liveness`).
pub struct ActiveLivenessCheck;

const ACTIVE_LIVENESS_DEPS: &[CheckId] = &[CheckId::SelfieDetect];

#[async_trait]
impl Check for ActiveLivenessCheck {
    fn id(&self) -> CheckId {
        CheckId::ActiveLiveness
    }

    fn depends_on(&self) -> &[CheckId] {
        ACTIVE_LIVENESS_DEPS
    }

    async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();
        outcome_inconclusive(
            CheckId::ActiveLiveness,
            None,
            Vec::new(),
            json!({ "stub": true, "phase": 2 }),
            start,
        )
    }
}

/// Phase 2 stub for stream injection and virtual camera detection (`injection`).
pub struct InjectionCheck;

const INJECTION_DEPS: &[CheckId] = &[CheckId::Integrity];

#[async_trait]
impl Check for InjectionCheck {
    fn id(&self) -> CheckId {
        CheckId::Injection
    }

    fn depends_on(&self) -> &[CheckId] {
        INJECTION_DEPS
    }

    async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();
        outcome_inconclusive(
            CheckId::Injection,
            None,
            Vec::new(),
            json!({ "stub": true, "phase": 2 }),
            start,
        )
    }
}

/// Phase 2 stub for 1:N face and document deduplication (`dedup`).
pub struct DedupCheck;

const DEDUP_DEPS: &[CheckId] = &[CheckId::FaceMatch, CheckId::NikValidate];

#[async_trait]
impl Check for DedupCheck {
    fn id(&self) -> CheckId {
        CheckId::Dedup
    }

    fn depends_on(&self) -> &[CheckId] {
        DEDUP_DEPS
    }

    async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();
        outcome_inconclusive(
            CheckId::Dedup,
            None,
            Vec::new(),
            json!({ "stub": true, "phase": 2 }),
            start,
        )
    }
}
