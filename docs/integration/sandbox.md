# Sandbox Mode

Sandbox mode (`EKYC_ENV=sandbox`) replaces ONNX Runtime models in the `worker` service with deterministic mock engines implemented in [`services/worker/src/sandbox.rs`](../../services/worker/src/sandbox.rs). Use it to exercise every verification outcome (`approved`, `rejected`, `manual_review`), webhook signature flow, and client error handler without GPU hardware or model weight files.

> **WARNING: Never enable `EKYC_ENV=sandbox` in production.** Sandbox engines do not perform real biometric verification, OCR, or liveness detection. When active, the worker logs:
> `EKYC_ENV=sandbox: using deterministic mock engines; DO NOT USE IN PRODUCTION`

## Running in Sandbox Mode

Start the services with `EKYC_ENV=sandbox`, which loads [`config/sandbox.toml`](../../config/sandbox.toml):

```bash
export EKYC_ENV=sandbox
cargo run -p api
cargo run -p worker
cargo run -p webhook
```

Ensure PostgreSQL, Redis, and MinIO are running locally (matching the URLs in `config/sandbox.toml`). No files in `models/bin/` are loaded when `EKYC_ENV=sandbox`.

## How Deterministic Triggers Work

For each input image, the sandbox engine computes the mean `(R, G, B)` channel intensity across all pixels (scale `0.0` to `255.0`):

| Trigger | Rule |
| --- | --- |
| `RedTrigger` | `r > 180.0 && g < 80.0 && b < 80.0` |
| `BlueTrigger` | `b > 180.0 && r < 80.0 && g < 80.0` |
| `YellowTrigger` | `r > 180.0 && g > 160.0 && b < 80.0` |
| `Default` | Everything else |

Important image quality note: `DocQualityCheck` still runs on uploaded document images and enforces minimum resolution (`320x200`), Laplacian blur variance (`>= 25.0`), glare ratio (`<= 0.15`), and mean luminance (`20.0` to `245.0`). A completely flat single-color PNG has zero blur variance and will fail with `LOW_QUALITY`. Add subtle high-frequency texture or noise around your chosen RGB color (for example +/-18 per channel) when generating synthetic document images.

## Scenario Matrix

| Document Image | Selfie Image | Engine Behavior | Expected Outcome | Reason Code |
| --- | --- | --- | --- | --- |
| `Default` (for example textured gray `128, 128, 128`) | `Default` | Valid NIK `3171011508900001`, DOB `15-08-1990`, gender `LAKI-LAKI`, liveness `0.95`, face similarity `1.0`, face quality `0.85` | `approved` | none |
| `RedTrigger` (for example textured `220, 30, 30`) | `Default` | OCR returns invalid NIK `9999999999999999` | `rejected` | `NIK_INVALID` |
| `Default` | `RedTrigger` (for example `220, 30, 30`) | Passive liveness returns `0.05` | `rejected` | `LIVENESS_FAILED` |
| `Default` | `BlueTrigger` (for example `30, 30, 220`) | Selfie embedder returns orthogonal unit vector (cosine similarity `0.0`) | `rejected` | `FACE_MISMATCH` |
| `Default` | `YellowTrigger` (for example `230, 210, 30`) | Selfie embedder returns vector with cosine similarity `0.30` (between `0.250` reject and `0.363` accept) | `manual_review` | `FACE_BORDERLINE` |

## Default Sandbox KTP Data

When the document image is not `RedTrigger`, `SandboxOcrEngine` emits KTP-el lines with confidence `0.98`:

- **NIK**: `3171011508900001` (valid Kepmendagri code `317101` = Gambir, Jakarta Pusat)
- **Name**: `SANDBOX USER`
- **Birth Place / Date**: `JAKARTA, 15-08-1990`
- **Gender**: `LAKI-LAKI`
- **Province / City**: `DKI JAKARTA` / `KOTA JAKARTA PUSAT`

All default mock engines are wired in `sandbox_pipeline_engines()`:

- `SandboxFaceDetector` (1 centered face with 5 ArcFace-proportioned landmarks, score `0.99`)
- `SandboxFaceQuality` (`0.85`)
- `SandboxPassiveLiveness` (`0.95` default, `0.05` red)
- `SandboxFaceEmbedder` (128-dim unit vector, model ID `sandbox_face_embedder@v1`)
- `SandboxOcrEngine` (structured KTP-el text lines)

## Verifying Sandbox Locally

Run the worker test suite (which executes the full 17-node DAG against every trigger):

```bash
SQLX_OFFLINE=true cargo nextest run -p worker
```
