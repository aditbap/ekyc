# eKYC (Rust)

Electronic identity verification service for Indonesian **KTP-el** + selfie: OCR and NIK validation, document forgery/recapture checks, face detection, passive and active liveness, camera injection detection, 1:N deduplication, and 1:1 face matching. Built in **Rust** (ONNX Runtime inference) with REST API, webhooks, a manual review console, and a TypeScript Web SDK.

## Status

| Phase | Scope | Status |
|---|---|---|
| **0 — Foundation** | Workspace, CI, Compose infra, DB migrations, core/security/storage, API skeleton, CLI | Complete (9/9) |
| **1 — MVP** | ONNX Runtime, model catalog, golden parity, wilayah/NIK, imaging, face/OCR, DAG pipeline, worker, webhook, E2E | Complete (17/17) |
| **2 — Anti-fraud** | Active liveness, multi-scale passive liveness, integrity/reuse, forgery signals, injection, 1:N dedup, review console, Policy v2 | Complete (8/9; `T2.5` Recapture CNN weights pending PyTorch + physical/licensed dataset) |
| **3 — SDK & Hosted Flow** | Web SDK (`@ekyc/web-sdk`), hosted flow, WASM/UniFFI, Android/iOS/Flutter/RN, sandbox & integration docs | In progress (`T3.1` Web SDK, `T3.2` Hosted flow, `T3.7` Sandbox & integration docs complete; `T3.3`–`T3.6` mobile/FFI upcoming) |
| **4 — Evaluation & Hardening** | Internal dataset, eval harness, bake-off/calibration, bias audit, pentest, load test | In progress (`T4.2` Eval harness CLI & `T4.6` k6 load scripts ready; real dataset/calibration/bias/pentest/live runs pending) |
| **5 — Production** | Docker/Vault self-hosting, Helm/HPA, dashboards/alerts, shadow mode, canary → GA, Passport (MRZ) | In progress (Dockerfiles, Compose `app` profile, Caddyfile, Helm chart, Prometheus/Grafana alerts, Runbook, `VaultTransitKms`, prod validation & Passport TD3 MRZ complete; live staging/shadow/canary runs & commercial weights pending) |

See the live task tracker in [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md#9-status-tracker).

## Project Structure

This repository uses an idiomatic Rust monorepo layout: runnable binaries live in `services/` and `tools/`, shared libraries live in `crates/`, browser UIs/SDKs live in `apps/` and `sdk/`, and ML/evaluation scripts live in `ml/` and `eval/`.

```text
ekyc/
├── services/                 Runnable backend binaries (api, worker, webhook)
│   ├── api/                  HTTP API gateway, /v1/* + /internal/* routes, Swagger UI (/docs)
│   ├── worker/               Async verification DAG executor + ONNX inference
│   └── webhook/              Signed outbound webhook dispatcher with retries
├── crates/                   10 reusable Rust libraries (ekyc-*)
│   ├── ekyc-core/            Domain types, NIK validator, reason codes (no I/O, WASM-ready)
│   ├── ekyc-wilayah/         Embedded Kepmendagri region code lookup table
│   ├── ekyc-security/        HMAC signing, PASETO v4, AES-256-GCM envelope crypto, audit chain
│   ├── ekyc-imaging/         Safe decode, resize, warp/align, quality metrics, pHash
│   ├── ekyc-inference/       ONNX Runtime wrapper, SessionPool, manifest & license gate
│   ├── ekyc-document/        KTP locator, PP-OCRv4 det/rec, parser, forgery/recapture checks
│   ├── ekyc-face/            YuNet, eDifFIQA, SFace, passive/active liveness, injection
│   ├── ekyc-decision/        YAML policy parser, hard rules, soft risk scoring
│   ├── ekyc-storage/         PostgreSQL/pgvector repositories + encrypted S3/MinIO blob store
│   └── ekyc-pipeline/        Async DAG orchestrator connecting all check nodes
├── tools/                    Admin CLI binary
│   └── ekyc-cli/             Tenant/API key creation, KEK/PASETO keys, audit/model/wilayah checks
├── apps/                     Standalone web applications
│   ├── hosted/               End-user hosted verification flow (verify.<domain>/s/{id})
│   └── review-console/       Internal manual review web UI (zero build step)
├── sdk/                      Client capture SDKs
│   └── web/                  @ekyc/web-sdk (TypeScript) + standalone vanilla browser demo
├── policies/                 Versioned YAML decision policies (default-financial@2, v1, general)
├── models/                   model manifest.toml + PP-OCR dict (weights in gitignored models/bin/)
├── migrations/               Forward-only SQLx PostgreSQL + pgvector migrations
├── config/                   Layered Figment configs (dev.toml + EKYC_* env overrides)
├── deploy/                   Dockerfiles, Compose (infra + app), Caddyfile, Helm chart, observability, self-hosting guide
├── scripts/                  Helper scripts (demo_mvp.sh, fetch_models.sh, update_wilayah.sh)
├── ml/                       Python scripts for golden references, synthetic data, training/export
├── eval/                     Evaluation reports (committed only from real runs)
├── tests/                    E2E suite, synthetic fixtures, golden references, shared vectors
├── docs/                     Architecture, API spec, integration guides, runbook, models, setup, testing, OpenAPI, ADRs
└── third_party/              Third-party license attributions (NOTICES.md)
```

Each major directory has its own short guide: [services/](services/README.md) · [crates/](crates/README.md) · [apps/](apps/README.md) · [sdk/](sdk/README.md) · [tools/](tools/README.md) · [policies/](policies/README.md) · [deploy/](deploy/README.md) · [ml/](ml/README.md) · [tests/](tests/README.md).

## Where to Start

| Role | Start here |
|---|---|
| **Backend engineer** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) → [services/README.md](services/README.md) → [crates/README.md](crates/README.md) |
| **API integrator** | [docs/integration/README.md](docs/integration/README.md) · [docs/API_SPEC.md](docs/API_SPEC.md) · [docs/openapi.json](docs/openapi.json) · Swagger UI at `http://localhost:8080/docs` |
| **Frontend / SDK engineer** | [sdk/web/README.md](sdk/web/README.md) · [apps/hosted/README.md](apps/hosted/README.md) · [docs/integration/sdk-web.md](docs/integration/sdk-web.md) |
| **Reviewer / Ops** | [deploy/SELF_HOSTING.md](deploy/SELF_HOSTING.md) · [docs/RUNBOOK.md](docs/RUNBOOK.md) · [deploy/helm/ekyc/README.md](deploy/helm/ekyc/README.md) · [deploy/observability/README.md](deploy/observability/README.md) · [apps/review-console/README.md](apps/review-console/README.md) |
| **ML / Evaluation** | [docs/MODELS.md](docs/MODELS.md) · [eval/datasets/README.md](eval/datasets/README.md) · [ml/README.md](ml/README.md) · [tests/golden/README.md](tests/golden/README.md) |

## Quick Start

### 1. Infrastructure, migrations, and models

```bash
just up          # Start Postgres (pgvector), Redis 7, MinIO (+ bucket init)
just migrate     # Run SQLx database migrations
just models      # Download and SHA-256-verify ONNX models into models/bin/
```

### 2. Generate local dev keys (first time only)

```bash
cargo run -p ekyc-cli -- kek generate --out .secrets/kek-dev
cargo run -p ekyc-cli -- paseto-key generate --out .secrets/paseto-dev.ed25519
```

### 3. Run backend services

```bash
just run-api       # Terminal 1: http://localhost:8080 (Swagger UI: /docs, metrics: :9090)
just run-worker    # Terminal 2: consumes jobs:pipeline (metrics: :9091)
just run-webhook   # Terminal 3: consumes jobs:webhook (metrics: :9092)
```

### 4. Create a tenant + API key and run the demo flow

```bash
TENANT=$(cargo run -q -p ekyc-cli -- tenant create --name demo --policy default-financial@1)
cargo run -q -p ekyc-cli -- apikey create --tenant "$TENANT" --scopes sessions:write,sessions:read
# Save printed API_KEY and SECRET, then run:
API_KEY=... SECRET=... scripts/demo_mvp.sh tests/fixtures/ktp_synthetic/pos_01_centered.png /path/to/selfie.jpg
```

### 5. Run Review Console UI & Web SDK

```bash
# Review Console (open http://localhost:3001, dev token: rev_dev_token)
python3 -m http.server 3001 -d apps/review-console

# Web SDK tests, build, and bundle size check
cd sdk/web && pnpm install && pnpm test && pnpm build && pnpm size
```

### 6. Verification & CI commands

```bash
just ci          # fmt-check + clippy (-D warnings) + nextest + cargo deny
just test-int    # Integration tests (requires `just up` and `just migrate`)
just e2e         # Full E2E suite (requires `just up` and `just migrate`)
just openapi     # Regenerate docs/openapi.json
```

See [docs/DEV_SETUP.md](docs/DEV_SETUP.md) for prerequisites, Apple Silicon notes, and troubleshooting. For deploying the full containerized stack with TLS and Vault Transit KMS, see [deploy/SELF_HOSTING.md](deploy/SELF_HOSTING.md).

## Documentation

| Document | Contents | When to read |
|---|---|---|
| [EKYC_SYSTEM_DESIGN.md](EKYC_SYSTEM_DESIGN.md) | System design, trade-offs, open-source research, risks | Understanding *why* |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Baseline decisions, containers, crates, traits, DAG, security, config | Before writing code |
| [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | Phased tasks, DoD, verification commands, status tracker | Starting any task |
| [docs/API_SPEC.md](docs/API_SPEC.md) | HTTP contracts, auth, webhooks, error format | API / client integration |
| [docs/MODELS.md](docs/MODELS.md) | Model catalog, licenses, I/O contracts, manifest schema | Touching ML inference |
| [docs/DEV_SETUP.md](docs/DEV_SETUP.md) | Local setup, commands, troubleshooting | Day one |
| [docs/TESTING.md](docs/TESTING.md) | Test strategy, E2E scenarios, evaluation metrics | Writing tests / releasing models |
| [docs/adr/](docs/adr/) | Architecture Decision Records | Changing architectural choices |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Deployment, key rotation, model rollback, incidents, backups | Operating in staging/production |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, built-in controls, production disclaimer | Security review / disclosures |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow, SQLx cache, license gate, commit format | Contributing code |
| [CHANGELOG.md](CHANGELOG.md) | Release notes and change history | Tracking versions |

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) and [third_party/NOTICES.md](third_party/NOTICES.md) for model and dataset attributions.

## System Boundaries

- Does **not** verify NIK against the Dukcapil registry. Validation is structural (format, region code, cross-field consistency with printed KTP text). API responses always return `registry_verified: false`.
- Does **not** verify handwritten signatures.
- Models marked `commercial_ok = false` (for example AdaFace, InsightFace, TruFor, and CelebA-Spoof-trained MiniFASNetV2-SE) are restricted to evaluation/dev and rejected at startup in production.
