//! Verification DAG orchestrator coordinating checks across document, face, decision, and storage crates.

pub mod checks;
pub mod context;
pub mod dag;
pub mod error;

pub use checks::default_v1_checks;
pub use context::{
    CheckContext, FaceMatchOutput, FaceMatchThresholds, KtpFields, NikValidationOutput, OcrOutput,
    PassiveLivenessOutput, PipelineArtifacts, PipelineConfig, PipelineEngines, SelfieFrameFace,
};
pub use dag::{Check, DagConfig, DagRunner, PipelineResult};
pub use error::PipelineError;
