//! Error types for the verification pipeline DAG orchestrator.

use ekyc_core::{CheckId, ModuleError};
use ekyc_decision::PolicyError;
use ekyc_document::DocumentError;
use ekyc_imaging::ImagingError;
use thiserror::Error;

/// Errors raised when constructing, validating, or configuring a verification DAG.
#[derive(Debug, Error)]
pub enum PipelineError {
    /// DAG contains zero registered check nodes.
    #[error("pipeline DAG contains no check nodes")]
    EmptyDag,

    /// Two check nodes were registered with the same [`CheckId`].
    #[error("duplicate check node registered: {}", .0.as_str())]
    DuplicateCheck(CheckId),

    /// A check node declared a dependency that is not registered in the DAG.
    #[error(
        "check '{}' depends on unregistered check '{}'",
        check.as_str(),
        dependency.as_str()
    )]
    MissingDependency {
        /// Check declaring the missing dependency.
        check: CheckId,
        /// Unregistered dependency identifier.
        dependency: CheckId,
    },

    /// DAG contains at least one dependency cycle.
    #[error("dependency cycle detected in pipeline DAG involving: {0:?}")]
    CycleDetected(Vec<CheckId>),

    /// Invalid DAG or pipeline configuration value.
    #[error("invalid pipeline configuration: {0}")]
    InvalidConfig(String),

    /// Required upstream artifact was absent when executing a check.
    #[error("missing required artifact: {0}")]
    MissingArtifact(String),

    /// Core domain/module error.
    #[error("module error: {0}")]
    Module(#[from] ModuleError),

    /// Image decoding or transform error.
    #[error("imaging error: {0}")]
    Imaging(#[from] ImagingError),

    /// Document quality or localization error.
    #[error("document error: {0}")]
    Document(#[from] DocumentError),

    /// Decision policy loading or validation error.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
}
