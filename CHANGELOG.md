# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Planned and in-progress workstreams following the `0.1.0` baseline:

### Added
- Open-source governance files (`LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`)
- GitHub issue forms, pull request template, and release workflow for multi-arch GHCR images
- CI validation jobs for Web SDK, Hosted Flow, Review Console, Docker Compose, and Helm chart checks
- Deterministic sandbox environment and integration guides (in progress)
- Helm chart, observability dashboards, alerting rules, runbook, and k6 load-test suite (in progress)
- Evaluation harness CLI (`ekyc-cli eval`) (in progress)
- Passport TD3 MRZ workflow (in progress)

## [0.1.0] - 2026-12-21

Initial open-source release baseline covering Phases 0 through 3 (core backend, MVP pipeline, anti-fraud controls, Web SDK, Hosted Flow, and self-hosting deployment assets).

### Added

#### Phase 0: Foundation
- Rust 2024 workspace (pinned to `rustc 1.98.0`) with 10 library crates (`ekyc-core`, `ekyc-wilayah`, `ekyc-security`, `ekyc-imaging`, `ekyc-inference`, `ekyc-document`, `ekyc-face`, `ekyc-decision`, `ekyc-storage`, `ekyc-pipeline`), 3 backend services (`api`, `worker`, `webhook`), `tools/ekyc-cli`, and `tests/e2e`
- Local development infrastructure with Docker Compose (`pgvector/pgvector:pg16`, Redis 7, Chainguard MinIO, optional Jaeger `obs` profile)
- Forward-only SQLx PostgreSQL + pgvector migrations
- Domain types, typed ULID identifiers, session state machine, `ReasonCode`, and `Redacted<T>` PII wrapper in `ekyc-core`
- HMAC-SHA256 signing, PASETO `v4.public` session tokens, AES-256-GCM envelope encryption, `LocalKms`, and tamper-evident `audit_log` hash chain in `ekyc-security`
- Tenant-scoped PostgreSQL repositories and envelope-encrypted S3/MinIO blob storage in `ekyc-storage`
- Axum API gateway with request ID, tracing, rate limiting, idempotency, RFC 9457 error responses, Prometheus metrics, and OpenAPI generation (`docs/openapi.json`)
- Admin CLI (`ekyc-cli`) for tenant creation, API key management, KEK and PASETO key generation, audit verification, model checks, and wilayah import
- GitHub Actions CI workflow covering formatting, Clippy, `cargo-deny`, `cargo-audit`, unit/integration tests, and SQLx offline verification

#### Phase 1: MVP Pipeline
- ONNX Runtime wrapper (`ort` 2.0.0-rc.15 `load-dynamic` / `api-20`), `SessionPool`, SHA-256 manifest verification, and `commercial_ok` license gate in `ekyc-inference`
- Model download script (`scripts/fetch_models.sh`), `models/manifest.toml`, `third_party/NOTICES.md`, and Python golden reference scripts (`ml/reference/`)
- Embedded Kepmendagri administrative region lookup (`ekyc-wilayah`, 2025 snapshot with historical archives from 2016 through 2023)
- Structural NIK parser and cross-field validator (`ekyc-core::nik`) with shared test vectors (`tests/vectors/nik.json`)
- Safe image decoding, resizing, ID-1 perspective warp, 5-point landmark face alignment, quality metrics, and pHash (`ekyc-imaging`)
- YuNet face detection, eDifFIQA(T) face quality assessment, SFace embeddings, `FaceMatcher` (thresholds marked `UNCALIBRATED`), and MiniFASNetV2-SE passive liveness wrapper (`ekyc-face`; MiniFASNet marked `commercial_ok = false`)
- KTP contour locator, PP-OCRv4 text detection/recognition, and Indonesian KTP field parser (`ekyc-document`)
- YAML decision policy engine (`ekyc-decision`) with `default-financial` and `default-general` policies
- Async DAG pipeline orchestrator (`ekyc-pipeline`), Redis Streams worker with crash recovery reaper (`services/worker`), and HMAC-signed webhook dispatcher with retries (`services/webhook`)
- MVP end-to-end test suite (`tests/e2e`) and `scripts/demo_mvp.sh`

#### Phase 2: Anti-Fraud and Review Console
- Active challenge-response liveness using 5-point head pose estimation and eye-ROI blink detection (`ADR 0009`)
- Multi-scale passive liveness ensemble configuration (`[1.0, 2.7, 4.0]`) and fine-tuning script (`ml/train/minifasnet_finetune.py`)
- Document integrity EXIF inspection and cross-session SHA-256/pHash reuse detection (`document_fingerprints`)
- Classic document forgery signals: ELA, SRM noise residual, FFT moire detection, and OCR layout consistency (`ekyc-document::forgery`)
- Recapture CNN training/evaluation pipeline (`ml/train/recapture/`) and ONNX classifier wrapper (trained production weights pending PyTorch and physical/licensed dataset)
- Camera injection detection with `X-Capture-Mac` enforcement and capture signal persistence
- 1:N face deduplication backed by pgvector HNSW (`face_embeddings`)
- Internal review API (`/internal/*`) with claim locks, signed artifact URLs, reviewer authentication, audit logging, and zero-build-step UI (`apps/review-console`)
- Decision Policy v2 (`default-financial@2`) integrating active liveness, recapture, injection, and deduplication checks

#### Phase 3 & Self-Hosting Foundation
- Zero-dependency TypeScript Web SDK (`@ekyc/web-sdk` in `sdk/web/`) with Shadow DOM UI, KTP and face capture overlays, local quality checks, WASM hook, capture MAC signing, camera signals, i18n (`id-ID`/`en-US`), and vanilla browser demo
- Hosted end-user verification flow (`@ekyc/hosted-flow` in `apps/hosted/`) with `#token=` URL scrubbing and strict redirect validation
- Production container images (`deploy/docker/Dockerfile.backend`, `deploy/docker/Dockerfile.web` with `hosted` and `review-console` targets)
- Docker Compose `app` profile, reverse-proxy `Caddyfile` enforcing surface separation, and `deploy/SELF_HOSTING.md`
- `VaultTransitKms` backend (`vault:<base_url>`) and fail-closed `EKYC_ENV=prod` startup validation in `api`, `worker`, and `webhook`
