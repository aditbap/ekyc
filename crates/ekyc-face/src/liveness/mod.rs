//! Passive and active liveness detection engines.

pub mod active;
pub mod passive;

pub use active::{
    ActiveLivenessConfig, ActiveLivenessReport, ActiveLivenessVerifier, EyeOpenness, HeadPose,
    StepMatch, estimate_head_pose, measure_eye_openness, project_mean_face,
};
pub use passive::{
    MiniFasNetLiveness, PassiveLivenessConfig, aggregate_median, crop_expanded_square, reflect101,
    softmax_2,
};
