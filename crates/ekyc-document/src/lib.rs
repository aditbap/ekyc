//! Document quality, edge localization, PP-OCR text extraction, KTP field parsing, and forgery/recapture checks.

pub mod error;
pub mod forgery;
pub mod ktp;
pub mod locate;
pub mod mrz;
pub mod normalize;
pub mod ocr;
pub mod quality;

pub use error::DocumentError;
pub use forgery::{
    ElaConfig, ElaSignal, FftMoireConfig, FftMoireSignal, ForgeryAnalyzer, ForgeryConfig,
    ForgeryReport, LayoutConfig, LayoutConsistencySignal, NoiseConfig, NoiseResidualSignal,
    RECAPTURE_INPUT_SIZE, RECAPTURE_MODEL_NAME, RecaptureClass, RecaptureClassifier,
    RecaptureConfig, RecapturePrediction, SignalOutcome, evaluate_layout_consistency,
    evaluate_layout_consistency_with_config,
};
pub use ktp::{KtpFields, parse_ktp};
pub use locate::{ID1_ASPECT_RATIO, locate_card};
pub use mrz::{MrzData, MrzError, extract_td3_mrz_from_lines, mrz_check_digit, parse_td3_mrz};
pub use normalize::{KTP_CANONICAL_HEIGHT, KTP_CANONICAL_WIDTH, normalize_ktp};
pub use ocr::{
    DetectedTextBox, PPOCR_DET_MODEL_NAME, PPOCR_REC_MODEL_NAME, PpOcrDetConfig, PpOcrDetector,
    PpOcrEngine, PpOcrRecognizer,
};
pub use quality::{DocQualityConfig, DocQualityReport, check_quality};
