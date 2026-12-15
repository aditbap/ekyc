# Passive Liveness Multi-Scale Evaluation Report (Task T2.2)

- **Model**: `liveness_minifasnet` (`minifasnet_v2se_98.20_fp32.onnx`, contract `minifas_v1`, `commercial_ok = false` — dev/eval only)
- **Configuration**: `PassiveLivenessConfig::default()` -> `PassiveLivenessConfig::multi_scale()` (`scales = [1.0, 2.7, 4.0]`); single-scale v1 baseline retained via `PassiveLivenessConfig::single_scale()` (`scales = [2.7]`)
- **Aggregation**: Arithmetic mean of `P(real)` across `config.scales` per frame (`score_face` / `PassiveLiveness::score`), with per-scale inspection via `score_face_per_scale` / `score_per_scale`
- **Fine-tune pipeline**: `ml/train/minifasnet_finetune.py` (subject- & device-disjoint `train/val/test` manifest enforcement, BCE/Focal loss, APCER/BPCER/ACER/ROC-AUC evaluation, ONNX opset 13 export + SHA-256)

---

## 1. Golden Parity Verification (`|Δ| <= 1e-3`)

Reference outputs generated via `ml/reference/minifas_ref.py` (`onnxruntime==1.32.0`, `opencv-python-headless==5.1.0.95`, `numpy==2.5.5`) and verified against Rust (`crates/ekyc-face/src/liveness/passive.rs`) via:

```bash
cargo test -p ekyc-face --test golden_liveness -- --ignored --nocapture
```

### 1.1 Per-Scale and Ensemble Mean Parity (Golden `input_bbox`)

| Case | Scale | Rust `P(real)` | Python Golden `P(real)` | `|Δ|` | Tolerance (`<= 1e-3`) |
|---|---|---|---|---|---|
| `001` | `1.0` | `0.999894` | `0.999894` | `2.38e-7` | PASS |
| `001` | `2.7` | `0.998832` | `0.998802` | `3.04e-5` | PASS |
| `001` | `4.0` | `0.094957` | `0.094956` | `6.85e-7` | PASS |
| `001` | `ensemble_mean` | `0.697894` | `0.697884` | `1.03e-5` | PASS |
| `002` | `1.0` | `0.597243` | `0.597242` | `5.36e-7` | PASS |
| `002` | `2.7` | `0.078174` | `0.078174` | `8.94e-8` | PASS |
| `002` | `4.0` | `0.103938` | `0.103938` | `2.46e-7` | PASS |
| `002` | `ensemble_mean` | `0.259785` | `0.259785` | `8.94e-8` | PASS |
| `003` | `1.0` | `0.208381` | `0.208822` | `4.41e-4` | PASS |
| `003` | `2.7` | `0.757149` | `0.757149` | `3.58e-7` | PASS |
| `003` | `4.0` | `0.858518` | `0.858518` | `2.38e-7` | PASS |
| `003` | `ensemble_mean` | `0.608016` | `0.608163` | `1.47e-4` | PASS |

### 1.2 Live YuNet End-to-End Smoke Check (`PassiveLiveness::score`)

| Case | Live YuNet `P(real)` | Golden `ensemble_mean` | `|Δ|` (`<= 0.05`) | Classification (`>= 0.5`) |
|---|---|---|---|---|
| `001` | `0.697894` | `0.697884` | `1.03e-5` | `true == true` (PASS) |
| `002` | `0.225884` | `0.259785` | `3.39e-2` | `false == false` (PASS) |
| `003` | `0.594229` | `0.608163` | `1.39e-2` | `true == true` (PASS) |

### 1.3 Implementation Note on Lanczos4 Upscaling Parity

During parity testing on case `003` at `scale = 1.0` (`83x83 -> 128x128` upscale path), floating-point Lanczos4 resampling exhibited a `2.03e-3` deviation from OpenCV `cv2.INTER_LANCZOS4`. Updating `compute_lanczos4_taps` and `resize_lanczos4_rgb` in `crates/ekyc-face/src/liveness/passive.rs` to match OpenCV's `INTER_RESIZE_COEF_BITS = 11` fixed-point `uint8` pipeline (`round(w * 2048)` taps, `(sum + 2^21) >> 22` rounding) reduced `003` `scale = 1.0` error to `4.41e-4` and `001` `scale = 1.0` error to `2.38e-7`.

---

## 2. Dataset Evaluation Status (APCER / BPCER / ACER / ROC-AUC)

- **Status**: **Pending dataset ingestion (Tasks T4.1 / T4.2)**.
- **Public / Internal PAD Evaluation**: No licensed public or internal PAD dataset is ingested in this repository yet (`models/manifest.toml` keeps `liveness_minifasnet` at `commercial_ok = false`, blocked in `prod`).
- Once the licensed public benchmark and consent-cleared internal dataset are ingested in T4.1/T4.2:
  1. Run `ml/train/minifasnet_finetune.py` on the subject- and device-disjoint `train/val/test` manifest to produce `minifas_ft_v1` ONNX weights + SHA-256.
  2. Record measured single-scale (`[2.7]`) vs multi-scale (`[1.0, 2.7, 4.0]`) `APCER`, `BPCER`, `ACER`, and `ROC-AUC` here and verify the multi-scale ensemble does not degrade `ROC-AUC` on the allowed test set before flipping `commercial_ok = true` in T4.7.
