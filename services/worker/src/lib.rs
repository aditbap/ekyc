//! eKYC asynchronous verification pipeline worker library.

pub mod consumer;
pub mod engines;
pub mod metrics_server;
pub mod processor;
pub mod reaper;
pub mod sandbox;
pub mod settings;

pub use consumer::{WorkerApp, ensure_group};
pub use engines::load_pipeline_engines;
pub use metrics_server::{
    LiveWorkerReadiness, MetricsState, WorkerReadiness, build_metrics_router,
};
pub use processor::{JobProcessor, PipelineJob, WorkerError};
pub use reaper::{ReapReport, reap_once};
pub use settings::{SettingsError, WorkerSettings};
