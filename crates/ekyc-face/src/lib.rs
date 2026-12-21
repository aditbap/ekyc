//! Face detection (YuNet), face quality (eDifFIQA), embedding (SFace), liveness, injection detection, and matching.

pub mod detect;
pub mod embed;
pub mod error;
pub mod injection;
pub mod liveness;
pub mod matcher;
pub mod quality;

pub use detect::{YuNetConfig, YuNetDetector};
pub use embed::SFaceEmbedder;
pub use error::FaceError;
pub use injection::{
    AttestationSignals, CameraSignals, CaptureSignalsInput, InjectionConfig, InjectionDetector,
    InjectionInput, InjectionReport,
};
pub use liveness::{
    ActiveLivenessConfig, ActiveLivenessReport, ActiveLivenessVerifier, EyeOpenness, HeadPose,
    MiniFasNetLiveness, PassiveLivenessConfig, StepMatch, aggregate_median, estimate_head_pose,
    measure_eye_openness, project_mean_face,
};
pub use matcher::{FaceMatcher, FaceMatcherConfig, MatchResult, MatchVerdict};
pub use quality::EdiffiqaQuality;
