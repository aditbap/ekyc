# Contributing

Contributions to eKYC are welcome. Follow the setup, verification, and licensing rules below before opening a pull request.

## Prerequisites

- **Rust:** `1.98.0` (pinned in `rust-toolchain.toml`, edition 2024)
- **Cargo tools:** `cargo-nextest`, `cargo-deny`, `cargo-audit`, `sqlx-cli` (with `rustls,postgres` features)
- **Task runner:** `just`
- **Docker:** Docker Engine with Compose v2 (`docker compose version`)
- **Node.js & pnpm:** Node 22 and pnpm 9 (for `sdk/web` and `apps/hosted`)
- **Python 3.11+:** Optional, used by `scripts/fetch_models.sh` and `ml/` golden references

Install the Rust tools:

```sh
cargo install just cargo-nextest cargo-deny cargo-audit
cargo install sqlx-cli --no-default-features --features rustls,postgres
```

## Local Development Setup

```sh
cp deploy/compose/.env.example deploy/compose/.env
just up        # Start Postgres (pgvector), Redis 7, and MinIO (+ bucket init)
just migrate   # Apply SQLx migrations from migrations/
just models    # Download and SHA-256-verify commercial-safe ONNX models
```

Generate local development keys (first time only):

```sh
cargo run -p ekyc-cli -- kek generate --out .secrets/kek-dev
cargo run -p ekyc-cli -- paseto-key generate --out .secrets/paseto-dev.ed25519
```

Run the backend services in separate terminals:

```sh
just run-api       # http://localhost:8080 (Swagger UI at /docs, metrics :9090)
just run-worker    # Consumes jobs:pipeline (metrics :9091)
just run-webhook   # Consumes jobs:webhook (metrics :9092)
```

Do not commit `.env`, `.secrets/`, `models/bin/`, or real personal data. Test fixtures in `tests/fixtures/` must contain only synthetic or explicitly licensed images.

## Code Quality and Testing

### Rust

```sh
just ci          # cargo fmt --check, clippy -D warnings, nextest, cargo deny
just test-int    # Integration tests (requires `just up` and `just migrate`)
just e2e         # Full end-to-end suite (requires `just up` and `just migrate`)
```

Workspace conventions enforced by lints and reviews:

- `unsafe_code` is forbidden across the workspace (overridden only in `ekyc-inference` where FFI requires it).
- `clippy::unwrap_used`, `clippy::dbg_macro`, and `clippy::print_stdout` are denied. Use `?`, typed errors (`thiserror` in libraries, `anyhow` only in binaries), or document invariants clearly.
- Wrap PII in `Redacted<T>` and never log NIK values, full names, or raw images.
- Update `docs/openapi.json` with `just openapi` whenever HTTP endpoints or schemas change.

### Web SDK, Hosted Flow, and Review Console

```sh
# Web SDK (@ekyc/web-sdk)
pnpm --dir sdk/web install --frozen-lockfile
pnpm --dir sdk/web test
pnpm --dir sdk/web build
pnpm --dir sdk/web size

# Hosted verification flow (build sdk/web first)
pnpm --dir apps/hosted install --frozen-lockfile
pnpm --dir apps/hosted test
pnpm --dir apps/hosted typecheck
pnpm --dir apps/hosted build

# Review console syntax check (zero build step)
node --check apps/review-console/app.js
```

### SQLx Offline Cache

CI verifies prepared SQLx queries without running the full Rust workspace against a live database. If you add or modify any `sqlx::query*` macro, regenerate `.sqlx/` against a migrated Postgres instance and commit the updated files:

```sh
just up && just migrate
cargo sqlx prepare --workspace
```

Or run `just sqlx-prepare`.

## Model Manifest and License Gate

Every model loaded by `ekyc-inference` must be declared in `models/manifest.toml` with:

- Official source URL and SHA-256 digest
- Code license, weights license, and training data summary
- Attribution text matching `third_party/NOTICES.md`
- `commercial_ok` boolean reflecting both weights and training dataset terms

Rules:

- Do not commit model weights (`.onnx` binaries belong in gitignored `models/bin/`).
- Set `commercial_ok = false` for any model with non-commercial weights or training data (such as CelebA-Spoof-trained `liveness_minifasnet`).
- Keep non-commercial tests tagged `#[ignore = "noncommercial"]`.
- Update `docs/MODELS.md` and `third_party/NOTICES.md` whenever you add or change a model entry.

## Commit Conventions

Use [Conventional Commits](https://www.conventionalcommits.org/) with a `Task:` trailer referencing the implementation plan ID (for example `T3.2`, `T5.1`, or `docs`):

```text
feat(api): reject expired capture timestamps

Validate X-Capture-Timestamp against the configured skew window.

Task: T2.6
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`, `perf`.

## Pull Requests

1. Keep pull requests focused on a single concern.
2. Run the relevant Rust, Web, and deployment checks before requesting review.
3. Complete the checklist in `.github/pull_request_template.md`.
4. Never commit real PII, secrets, or non-commercial model weights.
5. By submitting a contribution, you agree that your contribution is licensed under the Apache License, Version 2.0.
