# Golden Reference Fixtures

Golden reference inputs (`input.png`) and expected outputs (`expected.json`) for Python ↔ Rust inference parity tests.

## Fixture Provenance & Licensing

All fixtures are non-private, open-licensed, or procedurally synthesized images (zero real PII):

- `face_detection_yunet/001`, `face_recognition_sface/003`, `face_quality_ediffiqa/001`, `liveness_minifas/003`:
  `grace_hopper_227.png` (227×227) — Public Domain U.S. Navy portrait of Rear Admiral Grace Murray Hopper, sourced from `opencv/opencv_extra/testdata/dnn/grace_hopper_227.png`.
- `face_detection_yunet/002`, `face_quality_ediffiqa/002`, `liveness_minifas/002`:
  `gray_face.png` (256×256) — OpenCV face test fixture, sourced from `opencv/opencv_extra/testdata/dnn/gray_face.png` (`Apache-2.0`).
- `face_detection_yunet/003`, `face_recognition_sface/001`, `face_recognition_sface/002`, `face_quality_ediffiqa/003`, `liveness_minifas/001`:
  `david1.jpg` / `david2.jpg` (320×240, converted losslessly to PNG) — OpenCV face tracking test frames of the same synthetic test subject, sourced from `opencv/opencv_extra/testdata/cv/face/` (`Apache-2.0`).
- `face_detection_yunet/004`:
  640×320 synthetic multi-face composite combining `grace_hopper_227.png` and `david1.jpg` for multi-face NMS verification.
- `ocr_ppocr/001`, `ocr_ppocr/002`:
  856×540 procedurally generated synthetic KTP-layout PNGs containing fictional placeholder text (`3171010101900001` / `BUDI SANTOSO`, `3273014105950002` / `SITI RAHMAWATI`) and geometric silhouettes (zero real PII).
- `ocr_ppocr/003`:
  Copy of `tests/fixtures/ktp_synthetic/pos_01_centered.png` (geometric-only synthetic card without rendered text).

## Prerequisites

```bash
./scripts/fetch_models.sh --include-noncommercial
```

## Verification (`--check`)

Verify that all committed `expected.json` files match fresh CPU-only ONNX Runtime (`CPUExecutionProvider`) inference with zero diff:

```bash
ml/.venv/bin/python ml/reference/run_all.py --check
```

## Regeneration

Only regenerate golden files when a model version or verified I/O contract in `docs/MODELS.md` intentionally changes, and document the reason in the PR:

```bash
ml/.venv/bin/python ml/reference/run_all.py
ml/.venv/bin/python ml/reference/run_all.py --check
```

## Parity Tolerances (`docs/MODELS.md` §3)

- `face_detection_yunet`: bbox IoU ≥ 0.95, landmarks ≤ 2 px
- `face_recognition_sface`: cosine similarity ≥ 0.999
- `face_quality_ediffiqa`: `|Δ quality_score| ≤ 1e-3`
- `liveness_minifas`: `|Δ p_real| ≤ 1e-3` (note: non-commercial weights; Rust tests must be marked `#[ignore = "noncommercial"]`)
- `ocr_ppocr`: ≥ 98% character parity on recognized lines
