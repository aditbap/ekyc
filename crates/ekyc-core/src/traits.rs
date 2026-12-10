//! Synchronous module trait contracts and pipeline check result types.

use crate::error::ModuleError;
use crate::geometry::{BBox, Landmarks5};
use crate::image::{AlignedFace, Embedding, ModelId, ModelRef, RgbImage};
use crate::reason::ReasonCode;
use serde::{Deserialize, Serialize};

/// Detected face bounding box, 5 facial landmarks, and confidence score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedFace {
    /// Face bounding box in source image pixel coordinates.
    pub bbox: BBox,
    /// Five facial landmarks in YuNet order.
    pub landmarks: Landmarks5,
    /// Detector confidence score in `[0.0, 1.0]`.
    pub score: f32,
}

/// Face detector contract (implemented by YuNet in `ekyc-face`).
pub trait FaceDetector: Send + Sync {
    /// Detect all faces in an RGB8 image.
    fn detect(&self, img: &RgbImage) -> Result<Vec<DetectedFace>, ModuleError>;
}

/// Face image quality assessor contract (implemented by eDifFIQA in `ekyc-face`).
pub trait FaceQuality: Send + Sync {
    /// Compute quality score for an aligned 112x112 face crop (higher is better).
    fn score(&self, aligned: &AlignedFace) -> Result<f32, ModuleError>;
}

/// Passive liveness / PAD detector contract (implemented by MiniFASNet in `ekyc-face`).
pub trait PassiveLiveness: Send + Sync {
    /// Estimate probability `P(real)` in `[0.0, 1.0]` for the detected face.
    fn score(&self, img: &RgbImage, face: &DetectedFace) -> Result<f32, ModuleError>;
}

/// Face embedding extractor contract (implemented by SFace in `ekyc-face`).
pub trait FaceEmbedder: Send + Sync {
    /// Extract an L2-normalized embedding vector from an aligned face crop.
    fn embed(&self, aligned: &AlignedFace) -> Result<Embedding, ModuleError>;

    /// Model identifier for tracking embedding provenance and vector index compatibility.
    fn model_id(&self) -> &ModelId;
}

/// Recognized OCR text line with bounding quadrilateral and confidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextLine {
    /// Decoded UTF-8 text string.
    pub text: String,
    /// Mean character confidence in `[0.0, 1.0]`.
    pub confidence: f32,
    /// Four corner points `(x, y)` in image coordinates.
    pub quad: [(f32, f32); 4],
}

/// OCR engine contract (implemented by PP-OCR in `ekyc-document`).
pub trait OcrEngine: Send + Sync {
    /// Detect and recognize text lines in a normalized document image.
    fn recognize(&self, img: &RgbImage) -> Result<Vec<TextLine>, ModuleError>;
}

/// Perspective-normalized document image passed to forgery signals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedDocument {
    /// Warped RGB8 image (e.g., 856x540 for ID-1 KTP).
    pub image: RgbImage,
    /// Optional raw file bytes for container/EXIF inspection.
    pub raw_bytes: Option<Vec<u8>>,
}

/// Output from an individual document forgery signal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalResult {
    /// Anomaly score in `[0.0, 1.0]` (higher means more suspicious).
    pub score: f32,
    /// Whether the signal crossed its suspicious threshold.
    pub flagged: bool,
    /// Optional reason code associated with this signal.
    pub reason: Option<ReasonCode>,
    /// Structured diagnostic details (must never contain PII).
    pub details: serde_json::Value,
}

/// Document forgery signal detector contract.
pub trait ForgerySignal: Send + Sync {
    /// Unique static name of the forgery signal.
    fn name(&self) -> &'static str;

    /// Evaluate the normalized document for tampering or recapture artifacts.
    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError>;
}

/// Identifier of a node in the verification pipeline DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckId {
    /// Integrity, decode safety, EXIF, and SHA-256/pHash checks.
    Integrity,
    /// Document blur, glare, and aspect ratio checks.
    DocQuality,
    /// Document edge localization and perspective normalization.
    DocLocate,
    /// Document type/side classification.
    DocClassify,
    /// OCR text extraction and KTP field parsing.
    OcrExtract,
    /// NIK structure, historical/current region, and field cross-checks.
    NikValidate,
    /// Document forgery and recapture detection.
    DocForgery,
    /// Crop and align face photo from document.
    DocFaceCrop,
    /// Document face quality assessment.
    DocFaceQuality,
    /// Selfie face detection and landmark extraction.
    SelfieDetect,
    /// Selfie face quality assessment.
    SelfieQuality,
    /// Passive presentation attack detection.
    PassiveLiveness,
    /// Active challenge-response liveness verification.
    ActiveLiveness,
    /// Injection attack and virtual camera detection.
    Injection,
    /// 1:1 selfie-to-document face comparison.
    FaceMatch,
    /// 1:N face and document deduplication check.
    Dedup,
    /// Final policy and risk score evaluation.
    Decision,
}

impl CheckId {
    /// Canonical lowercase snake_case module name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Integrity => "integrity",
            Self::DocQuality => "doc_quality",
            Self::DocLocate => "doc_locate",
            Self::DocClassify => "doc_classify",
            Self::OcrExtract => "ocr_extract",
            Self::NikValidate => "nik_validate",
            Self::DocForgery => "doc_forgery",
            Self::DocFaceCrop => "doc_face_crop",
            Self::DocFaceQuality => "doc_face_quality",
            Self::SelfieDetect => "selfie_detect",
            Self::SelfieQuality => "selfie_quality",
            Self::PassiveLiveness => "passive_liveness",
            Self::ActiveLiveness => "active_liveness",
            Self::Injection => "injection",
            Self::FaceMatch => "face_match",
            Self::Dedup => "dedup",
            Self::Decision => "decision",
        }
    }
}

/// Execution status of an individual pipeline check node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Check passed.
    Pass,
    /// Check failed.
    Fail,
    /// Check could not reach a definitive decision (or stubbed in v1).
    Inconclusive,
    /// Check errored or timed out (triggers fail-closed `MODULE_ERROR`).
    Error,
}

impl CheckStatus {
    /// Canonical lowercase snake_case status string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Inconclusive => "inconclusive",
            Self::Error => "error",
        }
    }
}

/// Outcome produced by each DAG node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckOutcome {
    /// Check node identifier.
    pub check_id: CheckId,
    /// Outcome status.
    pub status: CheckStatus,
    /// Optional normalized score.
    pub score: Option<f32>,
    /// Reason codes emitted by this check.
    pub reason_codes: Vec<ReasonCode>,
    /// Structured non-PII diagnostic details.
    pub details: serde_json::Value,
    /// Model reference used, if any.
    pub model: Option<ModelRef>,
    /// Execution latency in milliseconds.
    pub latency_ms: u64,
}
