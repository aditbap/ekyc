//! Core domain types, NIK validator, reason codes, and synchronous traits for eKYC.
#![forbid(unsafe_code)]

pub mod error;
pub mod geometry;
pub mod ids;
pub mod image;
pub mod nik;
pub mod reason;
pub mod redacted;
pub mod session;
pub mod traits;

pub use error::{IdError, ModuleError, TransitionError};
pub use geometry::{BBox, Landmarks5};
pub use ids::{ArtifactId, CheckResultId, CredentialId, DeliveryId, ReviewId, SessionId, TenantId};
pub use image::{AlignedFace, Embedding, ModelId, ModelRef, RgbImage};
pub use nik::{Gender, NikCrossCheck, NikError, NikInfo, RegionLookup, cross_check, parse_nik};
pub use reason::ReasonCode;
pub use redacted::Redacted;
pub use session::{SessionStatus, Workflow, transition};
pub use traits::{
    ActiveLiveness, ActiveLivenessFrame, ActiveLivenessOutcome, ChallengeStep, CheckId,
    CheckOutcome, CheckStatus, DetectedFace, FaceDetector, FaceEmbedder, FaceQuality,
    ForgerySignal, NormalizedDocument, OcrEngine, PassiveLiveness, SelfieFrameMeta, SignalResult,
    TextLine,
};
