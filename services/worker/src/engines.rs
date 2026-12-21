//! ONNX model loading and warm-up for the verification pipeline worker.

use crate::processor::WorkerError;
use crate::settings::WorkerSettings;
use ekyc_document::PpOcrEngine;
use ekyc_face::liveness::passive::MINIFAS_MODEL_NAME;
use ekyc_face::{
    EdiffiqaQuality, MiniFasNetLiveness, PassiveLivenessConfig, SFaceEmbedder, YuNetConfig,
    YuNetDetector,
};
use ekyc_inference::{ExecutionProvider, LicensePolicy, ModelManifest};
use ekyc_pipeline::PipelineEngines;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

/// Load, license-verify, SHA-256-verify, and warm up the ONNX ML engines configured by `settings`.
///
/// Always loads the 4 commercial-OK v1 models (`face_detection_yunet`, `face_quality_ediffiqa`,
/// `face_recognition_sface`, `ocr_ppocr_det` + `ocr_ppocr_rec`). Loads `liveness_minifasnet`
/// only when its manifest entry is commercial-safe or `allow_noncommercial_models` is enabled
/// in a non-`prod` environment and the weights file exists on disk.
pub fn load_pipeline_engines(settings: &WorkerSettings) -> Result<PipelineEngines, WorkerError> {
    settings.validate()?;

    if settings.env.trim().eq_ignore_ascii_case("sandbox") {
        tracing::warn!(
            "EKYC_ENV=sandbox: using deterministic mock engines; DO NOT USE IN PRODUCTION"
        );
        return Ok(crate::sandbox::sandbox_pipeline_engines());
    }

    let ep = ExecutionProvider::from_str(&settings.ort_ep)?;
    let manifest_path = Path::new(&settings.models_manifest);
    let manifest = ModelManifest::from_file(manifest_path)?;
    let models_dir = Path::new(&settings.models_dir);
    let threads = settings.inference_threads.max(1);

    let policy = LicensePolicy {
        env: settings.env.clone(),
        allow_noncommercial_models: settings.allow_noncommercial_models,
    };

    let face_detector = YuNetDetector::from_manifest(
        &manifest,
        models_dir,
        &policy,
        threads,
        ep,
        YuNetConfig::default(),
    )?;
    face_detector.warm_up()?;

    let face_quality = EdiffiqaQuality::from_manifest(&manifest, models_dir, &policy, threads, ep)?;
    face_quality.warm_up()?;

    let face_embedder = SFaceEmbedder::from_manifest(&manifest, models_dir, &policy, threads, ep)?;
    face_embedder.warm_up()?;

    let ocr_engine = PpOcrEngine::from_manifest(&manifest, models_dir, &policy, threads, ep)?;
    ocr_engine.warm_up()?;

    let passive_liveness = if let Some(entry) = manifest.get(MINIFAS_MODEL_NAME) {
        let model_path = models_dir.join(&entry.file);
        if (entry.commercial_ok || settings.allow_noncommercial_models) && model_path.exists() {
            let liveness = MiniFasNetLiveness::from_manifest(
                &manifest,
                models_dir,
                &policy,
                threads,
                ep,
                PassiveLivenessConfig::default(),
            )?;
            liveness.warm_up()?;
            Some(Arc::new(liveness) as Arc<dyn ekyc_core::PassiveLiveness>)
        } else {
            tracing::warn!(
                model = MINIFAS_MODEL_NAME,
                commercial_ok = entry.commercial_ok,
                allow_noncommercial_models = settings.allow_noncommercial_models,
                exists = model_path.exists(),
                "skipping non-commercial or missing passive liveness model"
            );
            None
        }
    } else {
        None
    };

    Ok(PipelineEngines {
        face_detector: Some(Arc::new(face_detector)),
        face_quality: Some(Arc::new(face_quality)),
        passive_liveness,
        face_embedder: Some(Arc::new(face_embedder)),
        ocr_engine: Some(Arc::new(ocr_engine)),
        ..PipelineEngines::default()
    })
}
