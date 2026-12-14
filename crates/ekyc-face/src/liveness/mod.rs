//! Passive and active liveness detection engines.

pub mod passive;

pub use passive::{
    MiniFasNetLiveness, PassiveLivenessConfig, aggregate_median, crop_expanded_square, reflect101,
    softmax_2,
};
