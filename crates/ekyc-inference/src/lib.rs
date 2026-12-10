//! ONNX Runtime wrapper, session pool, model manifest verification, and commercial license gate.

pub mod error;
pub mod gate;
pub mod manifest;
pub mod session_pool;
pub mod tensor;

pub use error::InferenceError;
pub use gate::{LicensePolicy, verify_model_bytes};
pub use manifest::{ModelEntry, ModelManifest};
pub use session_pool::{ExecutionProvider, PooledSession, SessionPool, init_ort};
pub use tensor::{
    ChannelOrder, image_to_nchw_f32, rgb_to_nchw_normalized, rgb_to_nchw_raw, rgb_to_nchw_unit,
};
