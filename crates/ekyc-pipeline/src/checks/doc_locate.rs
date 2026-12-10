//! Document edge localization and perspective normalization check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_document::{DocumentError, normalize_ktp};
use serde_json::json;
use std::time::Instant;

/// Locates the ID-1 KTP card contour and warps it into a canonical `856x540` image.
pub struct DocLocateCheck;

const DEPS: &[CheckId] = &[CheckId::DocQuality];

#[async_trait]
impl Check for DocLocateCheck {
    fn id(&self) -> CheckId {
        CheckId::DocLocate
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly) {
            return outcome_inconclusive(
                CheckId::DocLocate,
                None,
                Vec::new(),
                json!({ "skipped": "selfie_only_workflow" }),
                start,
            );
        }

        let image = {
            let artifacts = ctx.artifacts.read().await;
            artifacts.document_decoded.as_ref().map(|d| d.image.clone())
        };

        let Some(img) = image else {
            return outcome_inconclusive(
                CheckId::DocLocate,
                None,
                Vec::new(),
                json!({ "skipped": "decoded document missing" }),
                start,
            );
        };

        let cfg = ctx.config.doc_quality.clone();
        let res = tokio::task::spawn_blocking(move || normalize_ktp(&img, &cfg)).await;

        let mut normalized = match res {
            Ok(Ok(doc)) => doc,
            Ok(Err(DocumentError::LowQuality(reason))) => {
                return outcome_fail(
                    CheckId::DocLocate,
                    Some(0.0),
                    vec![ReasonCode::LowQuality],
                    json!({ "reason": reason }),
                    None,
                    start,
                );
            }
            Ok(Err(err)) => {
                return outcome_error(CheckId::DocLocate, &err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::DocLocate,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        normalized.raw_bytes.clone_from(&ctx.document_bytes);
        let width = normalized.image.width;
        let height = normalized.image.height;

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.normalized_document = Some(normalized);
        }

        outcome_pass(
            CheckId::DocLocate,
            Some(1.0),
            json!({ "normalized_width": width, "normalized_height": height }),
            None,
            start,
        )
    }
}
