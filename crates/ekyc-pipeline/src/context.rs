//! Shared execution context, injected ML trait engines, and concurrent artifact store.

use async_trait::async_trait;
use ekyc_core::{
    ActiveLiveness, AlignedFace, ChallengeStep, CheckId, CheckOutcome, DetectedFace, Embedding,
    FaceDetector, FaceEmbedder, FaceQuality, ForgerySignal, Gender, ModelId, NikCrossCheck,
    NikInfo, NormalizedDocument, OcrEngine, PassiveLiveness, ReasonCode, Redacted, SelfieFrameMeta,
    SessionId, TenantId, TextLine, Workflow,
};
use ekyc_decision::{Decision, FaceBand, Policy};
use ekyc_document::{DocQualityConfig, DocQualityReport, ForgeryConfig};
use ekyc_imaging::{DecodeLimits, DecodedImage};
use ekyc_wilayah::EmbeddedWilayah;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use time::Date;
use tokio::sync::RwLock;

/// Cosine similarity thresholds for classifying 1:1 face comparisons into [`FaceBand`].
///
/// Default SFace values follow OpenCV Zoo LFW reference numbers and remain
/// `UNCALIBRATED` for KTP-to-selfie until calibrated in Phase 4.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FaceMatchThresholds {
    /// Minimum cosine similarity for [`FaceBand::Match`].
    pub accept_similarity: f32,
    /// Minimum cosine similarity for [`FaceBand::Borderline`]; below is [`FaceBand::Mismatch`].
    pub reject_similarity: f32,
}

impl Default for FaceMatchThresholds {
    fn default() -> Self {
        Self {
            accept_similarity: 0.363,
            reject_similarity: 0.250,
        }
    }
}

impl FaceMatchThresholds {
    /// Classify a cosine similarity score into [`FaceBand`].
    ///
    /// Non-finite scores fail closed to [`FaceBand::Mismatch`].
    #[must_use]
    pub fn classify(&self, similarity: f32) -> FaceBand {
        if !similarity.is_finite() {
            return FaceBand::Mismatch;
        }
        if similarity >= self.accept_similarity {
            FaceBand::Match
        } else if similarity >= self.reject_similarity {
            FaceBand::Borderline
        } else {
            FaceBand::Mismatch
        }
    }
}

/// Configurable thresholds and limits used by pipeline check nodes.
#[derive(Debug, Clone, PartialEq)]
pub struct PipelineConfig {
    /// Safe image decoding limits (bytes, width, height, total pixels).
    pub decode_limits: DecodeLimits,
    /// Document image quality thresholds (blur, glare, luminance, dimensions).
    pub doc_quality: DocQualityConfig,
    /// 1:1 face similarity thresholds.
    pub face_match: FaceMatchThresholds,
    /// Minimum median `P(real)` score for passive liveness to pass.
    pub passive_liveness_threshold: f32,
    /// Minimum detector confidence for selfie face detection.
    pub min_selfie_face_score: f32,
    /// Minimum detector confidence for document portrait detection.
    pub min_doc_face_score: f32,
    /// Minimum face quality score for aligned selfie crops.
    pub min_selfie_quality: f32,
    /// Minimum face quality score for aligned document portrait crops.
    pub min_doc_face_quality: f32,
    /// Enforce stream/camera injection detection regardless of policy version.
    ///
    /// Note: the pipeline also enforces injection whenever `ctx.policy.version >= 2`.
    pub enforce_injection: bool,
    /// Classic document forgery and recapture analyzer thresholds.
    pub forgery_config: ForgeryConfig,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            decode_limits: DecodeLimits::default(),
            doc_quality: DocQualityConfig::default(),
            face_match: FaceMatchThresholds::default(),
            passive_liveness_threshold: 0.50,
            min_selfie_face_score: 0.50,
            min_doc_face_score: 0.50,
            min_selfie_quality: 0.20,
            min_doc_face_quality: 0.20,
            enforce_injection: false,
            forgery_config: ForgeryConfig::default(),
        }
    }
}

/// Parsed Indonesian KTP-el document fields produced by OCR extraction.
///
/// PII fields are wrapped in [`Redacted`] so accidental debug or log output
/// never exposes raw identity data.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KtpFields {
    /// 16-digit NIK extracted from OCR.
    pub nik: Option<Redacted<String>>,
    /// Cardholder full name.
    pub nama: Option<Redacted<String>>,
    /// Birth place.
    pub tempat_lahir: Option<Redacted<String>>,
    /// Raw birth date string (`DD-MM-YYYY`).
    pub tanggal_lahir: Option<Redacted<String>>,
    /// Parsed birth date.
    pub dob: Option<Redacted<Date>>,
    /// Printed gender (`LAKI-LAKI` or `PEREMPUAN`).
    pub jenis_kelamin: Option<Gender>,
    /// Province name header.
    pub provinsi: Option<String>,
    /// Regency or city name header.
    pub kabupaten_kota: Option<String>,
    /// Optional 2-digit province code if resolved.
    pub province_code: Option<String>,
    /// Optional 4-digit regency code if resolved.
    pub regency_code: Option<String>,
    /// Overall OCR field consistency/confidence score in `[0.0, 1.0]`.
    pub consistency: f32,
    /// Per-field confidence scores keyed by canonical field name.
    pub field_confidences: BTreeMap<String, f32>,
}

/// Combined OCR recognition lines and parsed KTP fields.
#[derive(Debug, Clone, PartialEq)]
pub struct OcrOutput {
    /// Raw OCR text lines from the normalized document image.
    pub lines: Vec<TextLine>,
    /// Structured KTP fields parsed from `lines`.
    pub fields: KtpFields,
    /// Overall consistency score in `[0.0, 1.0]`.
    pub consistency: f32,
}

/// Output produced by [`CheckId::NikValidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NikValidationOutput {
    /// Whether NIK structure, birth date, serial, and region lookup succeeded.
    pub valid: bool,
    /// Parsed NIK components when structurally valid.
    pub nik_info: Option<NikInfo>,
    /// Cross-check results against OCR-extracted printed fields.
    pub cross_check: Option<NikCrossCheck>,
    /// Whether printed birth date matched (defaults to `true` when omitted).
    pub dob_match: bool,
    /// Whether printed gender matched (defaults to `true` when omitted).
    pub gender_match: bool,
    /// Whether printed province/regency matched (defaults to `true` when omitted).
    pub address_match: bool,
    /// Standardized reason codes emitted by NIK validation.
    pub reason_codes: Vec<ReasonCode>,
}

/// Per-frame selfie face detection, alignment, and quality assessment state.
#[derive(Debug, Clone, PartialEq)]
pub struct SelfieFrameFace {
    /// Zero-based index into [`PipelineArtifacts::selfie_decoded`].
    pub frame_index: usize,
    /// Best detected face in this frame.
    pub face: DetectedFace,
    /// 112x112 similarity-aligned face crop populated by `selfie_quality`.
    pub aligned: Option<AlignedFace>,
    /// Quality score populated by `selfie_quality`.
    pub quality: Option<f32>,
}

/// Aggregated passive liveness inference output across selfie frames.
#[derive(Debug, Clone, PartialEq)]
pub struct PassiveLivenessOutput {
    /// Whether the median liveness score met the configured threshold.
    pub passed: bool,
    /// Aggregated median `P(real)` score in `[0.0, 1.0]`.
    pub score: f32,
    /// Individual per-frame `P(real)` scores.
    pub frame_scores: Vec<f32>,
}

/// Output produced by [`CheckId::FaceMatch`].
#[derive(Debug, Clone, PartialEq)]
pub struct FaceMatchOutput {
    /// Cosine similarity between document and selfie embeddings.
    pub similarity: f32,
    /// Policy similarity band classification.
    pub band: FaceBand,
    /// Embedding model identifier for provenance.
    pub model_id: ModelId,
}

/// Concurrent intermediate state shared across pipeline DAG nodes.
#[derive(Debug, Default)]
pub struct PipelineArtifacts {
    /// Safely decoded document image, EXIF metadata, and SHA-256 digest.
    pub document_decoded: Option<DecodedImage>,
    /// 64-bit perceptual hash of the document image.
    pub document_phash: Option<u64>,
    /// Safely decoded selfie frames.
    pub selfie_decoded: Vec<DecodedImage>,
    /// 64-bit perceptual hashes for each selfie frame.
    pub selfie_phashes: Vec<u64>,
    /// Document quality metrics and pass/fail report.
    pub doc_quality_report: Option<DocQualityReport>,
    /// Perspective-warped canonical 856x540 KTP document image.
    pub normalized_document: Option<NormalizedDocument>,
    /// Extracted OCR lines and parsed KTP fields.
    pub ocr_output: Option<OcrOutput>,
    /// NIK structural and cross-check validation result.
    pub nik_validation: Option<NikValidationOutput>,
    /// Passport TD3 MRZ check-digit verification result (`passport_selfie` workflow).
    pub mrz_valid: Option<bool>,
    /// Detected portrait face on the normalized document.
    pub doc_face_detected: Option<DetectedFace>,
    /// 112x112 aligned portrait crop from the document.
    pub doc_face_crop: Option<AlignedFace>,
    /// Quality score for [`Self::doc_face_crop`].
    pub doc_face_quality: Option<f32>,
    /// Detected selfie faces across uploaded frames.
    pub selfie_faces: Vec<SelfieFrameFace>,
    /// Index into [`Self::selfie_faces`] selected as highest quality.
    pub best_selfie_index: Option<usize>,
    /// Quality score of the selected best selfie crop.
    pub selfie_quality: Option<f32>,
    /// Passive liveness result across selfie frames.
    pub passive_liveness: Option<PassiveLivenessOutput>,
    /// 1:1 face comparison output.
    pub face_match: Option<FaceMatchOutput>,
    /// Extracted selfie embedding (`(model_id, embedding)`) cached for 1:N dedup and persistence.
    pub selfie_embedding: Option<(ModelId, Embedding)>,
    /// Document forgery anomaly score (Phase 2).
    pub doc_forgery_score: Option<f32>,
    /// Document recapture flag (Phase 2).
    pub doc_recapture: Option<bool>,
    /// Stream/camera injection flag (Phase 2).
    pub injection_detected: Option<bool>,
    /// Count of 1:N face dedup hits against other identities (Phase 2).
    pub dedup_hits_other_identity: Option<u32>,
    /// Whether the document image matched another session (Phase 2).
    pub dedup_document_reuse: Option<bool>,
    /// Final policy evaluation decision.
    pub decision: Option<Decision>,
    /// Completed check outcomes indexed by [`CheckId`].
    pub outcomes: HashMap<CheckId, CheckOutcome>,
}

/// Document fingerprint match returned by [`DocumentFingerprintStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentFingerprintHit {
    /// Matching earlier session ID within the same tenant.
    pub session_id: SessionId,
    /// Whether the SHA-256 digest matched byte-for-byte.
    pub exact_sha256: bool,
    /// Hamming distance between 64-bit perceptual hashes when both were present.
    pub hamming_distance: Option<u32>,
}

/// Tenant-scoped lookup interface for prior document fingerprints (SHA-256 and 64-bit pHash).
#[async_trait]
pub trait DocumentFingerprintStore: Send + Sync {
    /// Find prior document fingerprints in `tenant_id` (excluding `exclude_session_id`)
    /// matching `sha256` exactly or within `max_hamming` bits of `phash`.
    async fn find_matches(
        &self,
        tenant_id: &TenantId,
        exclude_session_id: &SessionId,
        sha256: &[u8],
        phash: Option<u64>,
        max_hamming: u32,
    ) -> Result<Vec<DocumentFingerprintHit>, String>;
}

/// Nearest-neighbor face embedding match returned by [`FaceEmbeddingStore`].
#[derive(Debug, Clone, PartialEq)]
pub struct FaceEmbeddingHit {
    /// Matching earlier session ID within the same tenant.
    pub session_id: SessionId,
    /// Cosine similarity (`1.0 - cosine_distance`) between query and stored embedding.
    pub similarity: f32,
    /// Whether the matching embedding belongs to a blocked/fraud-flagged session.
    pub is_blocked: bool,
    /// Optional tenant-scoped HMAC-SHA256 hashed NIK of the matching session.
    pub nik_hash: Option<Vec<u8>>,
}

/// Tenant-scoped kNN lookup interface for 1:N face deduplication.
#[async_trait]
pub trait FaceEmbeddingStore: Send + Sync {
    /// Find up to `top_k` nearest embeddings in `tenant_id` (excluding `exclude_session_id`)
    /// for `model_id` ordered by cosine similarity descending.
    async fn find_nearest(
        &self,
        tenant_id: &TenantId,
        exclude_session_id: &SessionId,
        model_id: &str,
        embedding: &[f32],
        top_k: usize,
    ) -> Result<Vec<FaceEmbeddingHit>, String>;
}

/// Optional ML engine trait implementations and static lookups injected into [`CheckContext`].
///
/// Production workers wire real ONNX-backed implementations; tests can inject mocks.
#[derive(Default, Clone)]
pub struct PipelineEngines {
    /// Face detector (`YuNet`).
    pub face_detector: Option<Arc<dyn FaceDetector>>,
    /// Face quality assessor (`eDifFIQA`).
    pub face_quality: Option<Arc<dyn FaceQuality>>,
    /// Passive liveness / PAD scorer (`MiniFASNet`).
    pub passive_liveness: Option<Arc<dyn PassiveLiveness>>,
    /// Active challenge-response liveness verifier.
    pub active_liveness: Option<Arc<dyn ActiveLiveness>>,
    /// Face embedding extractor (`SFace`).
    pub face_embedder: Option<Arc<dyn FaceEmbedder>>,
    /// Document OCR recognizer (`PP-OCR`).
    pub ocr_engine: Option<Arc<dyn OcrEngine>>,
    /// Optional ONNX document recapture CNN classifier (`doc_recapture_v1`).
    pub recapture_classifier: Option<Arc<dyn ForgerySignal>>,
    /// Cross-session document fingerprint store for reuse detection.
    pub document_fingerprints: Option<Arc<dyn DocumentFingerprintStore>>,
    /// Cross-session face embedding store for 1:N face deduplication.
    pub face_embeddings: Option<Arc<dyn FaceEmbeddingStore>>,
    /// Compile-time embedded Kepmendagri region table.
    pub wilayah: EmbeddedWilayah,
}

/// Execution context passed to every check node in a verification DAG run.
pub struct CheckContext {
    /// Session identifier.
    pub session_id: SessionId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Verification workflow type.
    pub workflow: Workflow,
    /// Tenant decision policy evaluated by the pipeline.
    pub policy: Arc<Policy>,
    /// Raw uploaded document image bytes (if applicable to workflow).
    pub document_bytes: Option<Vec<u8>>,
    /// Raw uploaded selfie frame bytes.
    pub selfie_frames: Vec<Vec<u8>>,
    /// Ordered challenge steps generated for this session.
    pub challenge_steps: Vec<ChallengeStep>,
    /// Client-supplied metadata (timestamps, indices) for each selfie frame.
    pub selfie_frame_meta: Vec<SelfieFrameMeta>,
    /// Optional untrusted client capture telemetry (`capture_signals`).
    pub capture_signals: Option<serde_json::Value>,
    /// Whether capture attestation was verified server-side.
    pub capture_attested: bool,
    /// Optional tenant-scoped HMAC key used to hash NIKs during 1:N face deduplication.
    pub nik_hmac_key: Option<Vec<u8>>,
    /// Pipeline thresholds and decoding limits.
    pub config: PipelineConfig,
    /// Injected ML trait engines and region lookup.
    pub engines: PipelineEngines,
    /// Shared concurrent intermediate artifact store.
    pub artifacts: Arc<RwLock<PipelineArtifacts>>,
}

impl CheckContext {
    /// Create a new [`CheckContext`] with default configuration and empty engines/artifacts.
    #[must_use]
    pub fn new(
        session_id: SessionId,
        tenant_id: TenantId,
        workflow: Workflow,
        policy: Arc<Policy>,
    ) -> Self {
        Self {
            session_id,
            tenant_id,
            workflow,
            policy,
            document_bytes: None,
            selfie_frames: Vec::new(),
            challenge_steps: Vec::new(),
            selfie_frame_meta: Vec::new(),
            capture_signals: None,
            capture_attested: false,
            nik_hmac_key: None,
            config: PipelineConfig::default(),
            engines: PipelineEngines::default(),
            artifacts: Arc::new(RwLock::new(PipelineArtifacts::default())),
        }
    }

    /// Attach raw document image bytes.
    #[must_use]
    pub fn with_document_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.document_bytes = Some(bytes);
        self
    }

    /// Attach raw selfie frame byte buffers.
    #[must_use]
    pub fn with_selfie_frames(mut self, frames: Vec<Vec<u8>>) -> Self {
        self.selfie_frames = frames;
        self
    }

    /// Attach expected active liveness challenge steps.
    #[must_use]
    pub fn with_challenge_steps(mut self, steps: Vec<ChallengeStep>) -> Self {
        self.challenge_steps = steps;
        self
    }

    /// Attach per-frame selfie metadata (`index`, `ts_ms`, `step`).
    #[must_use]
    pub fn with_selfie_frame_meta(mut self, meta: Vec<SelfieFrameMeta>) -> Self {
        self.selfie_frame_meta = meta;
        self
    }

    /// Override pipeline thresholds and limits.
    #[must_use]
    pub fn with_config(mut self, config: PipelineConfig) -> Self {
        self.config = config;
        self
    }

    /// Attach ML engine trait implementations.
    #[must_use]
    pub fn with_engines(mut self, engines: PipelineEngines) -> Self {
        self.engines = engines;
        self
    }

    /// Attach untrusted client capture telemetry (`capture_signals`).
    #[must_use]
    pub fn with_capture_signals(mut self, signals: serde_json::Value) -> Self {
        self.capture_signals = Some(signals);
        self
    }

    /// Set whether server-side platform/capture attestation was verified.
    #[must_use]
    pub fn with_capture_attested(mut self, attested: bool) -> Self {
        self.capture_attested = attested;
        self
    }

    /// Attach a tenant-scoped HMAC key for hashing NIKs in 1:N face deduplication.
    #[must_use]
    pub fn with_nik_hmac_key(mut self, key: Vec<u8>) -> Self {
        self.nik_hmac_key = Some(key);
        self
    }
}
