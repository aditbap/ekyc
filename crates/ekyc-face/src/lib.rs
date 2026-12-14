//! Face detection (YuNet), face quality (eDifFIQA), embedding (SFace), liveness, and matching.

pub mod detect;
pub mod embed;
pub mod error;
pub mod liveness;
pub mod matcher;
pub mod quality;

pub use detect::{YuNetConfig, YuNetDetector};
pub use embed::SFaceEmbedder;
pub use error::FaceError;
pub use liveness::{MiniFasNetLiveness, PassiveLivenessConfig, aggregate_median};
pub use matcher::{FaceMatcher, FaceMatcherConfig, MatchResult, MatchVerdict};
pub use quality::EdiffiqaQuality;
