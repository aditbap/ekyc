//! Document quality check node (resolution, blur, glare, luminance).

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::CheckContext;
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_document::check_quality;
use serde_json::json;
use std::time::Instant;

/// Evaluates blur, glare, luminance, and minimum resolution on the decoded document image.
pub struct DocQualityCheck;

const DEPS: &[CheckId] = &[CheckId::Integrity];

#[async_trait]
impl Check for DocQualityCheck {
    fn id(&self) -> CheckId {
        CheckId::DocQuality
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly) {
            return outcome_inconclusive(
                CheckId::DocQuality,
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
            return outcome_fail(
                CheckId::DocQuality,
                Some(0.0),
                vec![ReasonCode::LowQuality],
                json!({ "error": "decoded document missing" }),
                None,
                start,
            );
        };

        let cfg = ctx.config.doc_quality.clone();
        let report = match tokio::task::spawn_blocking(move || check_quality(&img, &cfg)).await {
            Ok(Ok(r)) => r,
            Ok(Err(doc_err)) => {
                return outcome_error(CheckId::DocQuality, &doc_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::DocQuality,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let details = json!({
            "passed": report.passed,
            "blur_laplacian_var": report.blur_laplacian_var,
            "glare_ratio": report.glare_ratio,
            "mean_luminance": report.mean_luminance,
            "width": report.width,
            "height": report.height,
            "reasons": report.reasons,
        });

        let passed = report.passed;
        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.doc_quality_report = Some(report);
        }

        if passed {
            outcome_pass(CheckId::DocQuality, Some(1.0), details, None, start)
        } else {
            outcome_fail(
                CheckId::DocQuality,
                Some(0.0),
                vec![ReasonCode::LowQuality],
                details,
                None,
                start,
            )
        }
    }
}
