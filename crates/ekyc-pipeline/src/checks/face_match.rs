//! 1:1 document-to-selfie face embedding comparison check node.

use crate::checks::{outcome_error, outcome_fail, outcome_inconclusive, outcome_pass};
use crate::context::{CheckContext, FaceMatchOutput};
use crate::dag::Check;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, ReasonCode, Workflow};
use ekyc_decision::FaceBand;
use serde_json::json;
use std::time::Instant;

/// Extracts embeddings for the aligned document and selfie faces via [`ekyc_core::FaceEmbedder`]
/// and classifies their cosine similarity into [`FaceBand`].
pub struct FaceMatchCheck;

const DEPS: &[CheckId] = &[CheckId::SelfieQuality, CheckId::DocFaceQuality];

#[async_trait]
impl Check for FaceMatchCheck {
    fn id(&self) -> CheckId {
        CheckId::FaceMatch
    }

    fn depends_on(&self) -> &[CheckId] {
        DEPS
    }

    async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let start = Instant::now();

        if matches!(ctx.workflow, Workflow::SelfieOnly | Workflow::KtpOnly) {
            return outcome_inconclusive(
                CheckId::FaceMatch,
                None,
                Vec::new(),
                json!({ "skipped": ctx.workflow.as_str() }),
                start,
            );
        }

        let Some(embedder) = ctx.engines.face_embedder.clone() else {
            return outcome_error(CheckId::FaceMatch, "face_embedder not configured", start);
        };

        let crops = {
            let artifacts = ctx.artifacts.read().await;
            let doc_crop = artifacts.doc_face_crop.clone();
            let selfie_crop = artifacts
                .best_selfie_index
                .and_then(|idx| artifacts.selfie_faces.get(idx))
                .and_then(|sf| sf.aligned.clone());
            (doc_crop, selfie_crop)
        };

        let (Some(doc_crop), Some(selfie_crop)) = crops else {
            return outcome_inconclusive(
                CheckId::FaceMatch,
                None,
                Vec::new(),
                json!({ "skipped": "aligned face crops missing" }),
                start,
            );
        };

        let model_id = embedder.model_id().clone();
        let sim_res = tokio::task::spawn_blocking(move || {
            let doc_emb = embedder.embed(&doc_crop)?;
            let selfie_emb = embedder.embed(&selfie_crop)?;
            let similarity = doc_emb.cosine_similarity(&selfie_emb)?;
            Ok::<_, ekyc_core::ModuleError>((similarity, selfie_emb))
        })
        .await;

        let (similarity, selfie_emb) = match sim_res {
            Ok(Ok(res)) => res,
            Ok(Err(mod_err)) => {
                return outcome_error(CheckId::FaceMatch, &mod_err.to_string(), start);
            }
            Err(join_err) => {
                return outcome_error(
                    CheckId::FaceMatch,
                    &format!("blocking task failed: {join_err}"),
                    start,
                );
            }
        };

        let band = ctx.config.face_match.classify(similarity);
        let model_name = model_id.name.clone();
        let model_version = model_id.version.clone();

        {
            let mut artifacts = ctx.artifacts.write().await;
            artifacts.selfie_embedding = Some((model_id.clone(), selfie_emb));
            artifacts.face_match = Some(FaceMatchOutput {
                similarity,
                band,
                model_id,
            });
        }

        let details = json!({
            "similarity": similarity,
            "band": band.as_str(),
            "model": format!("{model_name}@{model_version}"),
            "accept_threshold": ctx.config.face_match.accept_similarity,
            "reject_threshold": ctx.config.face_match.reject_similarity,
        });

        match band {
            FaceBand::Match => {
                outcome_pass(CheckId::FaceMatch, Some(similarity), details, None, start)
            }
            FaceBand::Borderline => outcome_inconclusive(
                CheckId::FaceMatch,
                Some(similarity),
                vec![ReasonCode::FaceBorderline],
                details,
                start,
            ),
            FaceBand::Mismatch => outcome_fail(
                CheckId::FaceMatch,
                Some(similarity),
                vec![ReasonCode::FaceMismatch],
                details,
                None,
                start,
            ),
        }
    }
}
