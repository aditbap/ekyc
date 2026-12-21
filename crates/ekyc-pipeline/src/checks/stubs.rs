//! Phase 2 stub check node returning `inconclusive` with empty reason codes.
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
