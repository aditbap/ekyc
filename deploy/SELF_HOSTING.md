# Self-Hosting Guide

This guide covers deploying the eKYC backend (`api`, `worker`, `webhook`), web apps (`hosted`, `review-console`), and backing infrastructure (`postgres`, `redis`, `minio`) with Docker Compose and Caddy.

For local development infrastructure only (`just up`), see [compose/docker-compose.yml](compose/docker-compose.yml) and [../docs/DEV_SETUP.md](../docs/DEV_SETUP.md).

## Prerequisites

- Docker Engine with Docker Compose v2 (`docker compose version`)
- A base domain (referred to below as `ekyc.example.com`) with DNS records for:
  - `api.ekyc.example.com` (public API gateway)
  - `verify.ekyc.example.com` (public hosted capture flow)
  - `review.ekyc.example.com` (internal/VPN-only manual review console)
- `sqlx-cli` (or Cargo with `sqlx-cli`) to apply database migrations from `migrations/`
- Python 3.11+ (used by `scripts/fetch_models.sh` to parse `models/manifest.toml` and verify SHA-256 checksums)
- Optional: HashiCorp Vault with the Transit secrets engine enabled for external KEK management

## 1. Generate Keys and Secrets

Create a `.secrets/` directory at the repository root (already excluded from Git and mounted read-only into `api` and `worker` at `/app/.secrets`).

### Local KEK and PASETO Signing Key

Using `ekyc-cli` (after building locally or from the backend container image):

```sh
mkdir -p .secrets
chmod 700 .secrets

cargo run -p ekyc-cli -- kek generate --out .secrets/kek-prod
cargo run -p ekyc-cli -- paseto-key generate --out .secrets/paseto-prod.ed25519
```

Alternatively, generate strong random secrets for `.env` using `openssl`:

```sh
# EKYC_SIGNED_URL_SECRET (minimum 32 chars in prod)
openssl rand -hex 32

# EKYC_REVIEWER_TOKENS entry (minimum 16 chars in prod)
openssl rand -hex 24

# POSTGRES_PASSWORD / EKYC_S3_SECRET_KEY
openssl rand -base64 32
```

For `local:<path>` keys, keep `.secrets/kek-prod` and `.secrets/paseto-prod.ed25519` readable by container UID/GID `10001` (`ekyc`), with minimal permissions (`0600` owned by UID `10001` on Linux hosts).

### Optional: HashiCorp Vault Transit KMS

Both `api` and `worker` support Vault Transit via `EKYC_KMS=vault:<base_url>`:

```env
EKYC_KMS=vault:https://vault.internal:8200
VAULT_TOKEN=replace-with-scoped-vault-token
VAULT_NAMESPACE=
VAULT_TRANSIT_MOUNT=transit
```

Create a transit encryption key per tenant (for example `tenant-alpha`) and pass `--kek-ref vault:tenant-alpha` when running `ekyc-cli tenant create`. The Vault token should be scoped strictly to `transit/encrypt/*` and `transit/decrypt/*` on the configured mount.

## 2. Download and Verify ML Models

Fetch commercial-safe models declared in `models/manifest.toml` and verify SHA-256 digests:

```sh
just models
```

This runs `./scripts/fetch_models.sh` and `ekyc-cli models check`.

Important licensing rules:

- `scripts/fetch_models.sh` skips any model where `commercial_ok = false` unless `--include-noncommercial` is passed.
- Currently `liveness_minifasnet` (`minifasnet_v2se_98.20_fp32.onnx`) has `commercial_ok = false` because its weights were trained on CelebA-Spoof (non-commercial research dataset).
- Keep `EKYC_ALLOW_NONCOMMERCIAL_MODELS=false` in production. The `worker` service refuses to start if `EKYC_ENV=prod` and `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true`.
- When `liveness_minifasnet` is absent or disallowed, `worker` logs a warning and starts without passive liveness scoring. Replace it with commercially cleared weights before relying on automated passive liveness in production.
- `models/bin/` is mounted read-only into `worker` at `/app/models/bin` and is intentionally excluded from `Dockerfile.backend`.

## 3. Configure `.env`

Copy the example environment file and replace all placeholder values:

```sh
cp deploy/compose/.env.example deploy/compose/.env
```

Review every variable in `deploy/compose/.env`. When `EKYC_ENV=prod`, startup validation enforces the following invariants:

- `api` (`Settings::validate()`):
  - `EKYC_REVIEW_LOCK_TTL_SECONDS` and `EKYC_SIGNED_URL_TTL_SECONDS` must be `> 0`.
  - `EKYC_SIGNED_URL_SECRET` must be at least 32 characters and must not equal `dev-signed-url-secret-change-in-prod`.
  - `EKYC_REVIEWER_TOKENS` must be non-empty; every token must be at least 16 characters and must not equal `rev_dev_token`.
  - `EKYC_S3_ACCESS_KEY` and `EKYC_S3_SECRET_KEY` must be non-empty and must not equal `minioadmin`.
  - `EKYC_HOSTED_BASE_URL` must start with `https://`.
  - `EKYC_CORS_ORIGINS` must not contain `*`, `http://localhost`, or `http://127.0.0.1` origins.
- `worker` (`WorkerSettings::validate()`):
  - `EKYC_ALLOW_NONCOMMERCIAL_MODELS` must be `false`.
  - `EKYC_MAX_ATTEMPTS` and DAG timeouts must be `> 0`.
- `webhook` (`WebhookSettings::validate()`):
  - `EKYC_ALLOW_PRIVATE_TARGETS` must be `false` (blocks loopback/private/link-local SSRF targets).
  - `EKYC_HTTP_TIMEOUT_MS` and `EKYC_POLL_INTERVAL_MS` must be `> 0`.

Array settings (`EKYC_CORS_ORIGINS`, `EKYC_REVIEWER_TOKENS`) use JSON/TOML array syntax, for example `["https://verify.ekyc.example.com"]`.

If you enable reviewer TOTP (`EKYC_REVIEWER_TOTP_SECRET`), uncomment it in `.env`. Leave it commented out rather than setting it to an empty string.

## 4. Start the Stack

Start infrastructure and all application services under the `app` profile:

```sh
docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env --profile app up -d --build
```

Verify container health:

```sh
docker compose -f deploy/compose/docker-compose.yml --profile app ps
```

Note on local development: running `just up` (without `--profile app`) still starts only `postgres`, `redis`, `minio`, and `minio-init`.

## 5. Run Migrations and Create the First Tenant

`ekyc-cli` does not include a migration subcommand. Apply SQLx migrations against the running Postgres instance using `sqlx-cli` (adjust the host/port if Postgres is not bound locally):

```sh
DATABASE_URL="postgres://ekyc:<password>@127.0.0.1:5432/ekyc" cargo sqlx migrate run
```

Create a tenant and its first API key (the API key and HMAC secret are printed once and are not stored in plaintext):

```sh
docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env --profile app exec api \
  ekyc-cli tenant create --name "Acme Corp" --policy default-financial --retention-days 30 \
  --kek-ref "local:/app/.secrets/kek-prod"

# Use the printed tenant ID (ten_...) below.
# For Vault Transit, pass --kek-ref "vault:<transit-key-name>".
docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env --profile app exec api \
  ekyc-cli apikey create --tenant ten_... --scopes "sessions:write,sessions:read" --env live
```

Verify the tamper-evident audit chain at any time:

```sh
docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env --profile app exec api \
  ekyc-cli audit verify
```

## 6. Reverse Proxy and TLS with Caddy

Use [compose/Caddyfile](compose/Caddyfile) to terminate TLS and enforce surface separation:

- `api.<domain>` proxies to `api:8080` and explicitly returns `403` for `/internal`, `/internal/*`, `/metrics`, and `/metrics/*`.
- `verify.<domain>` proxies to `hosted:80`.
- `review.<domain>` restricts access to internal IP ranges (`@internal_clients`), proxies `/internal/*` to `api:8080`, and serves `review-console:80` for everything else.

Before exposing `review.<domain>`, replace the RFC 1918 CIDRs in `deploy/compose/Caddyfile` with your exact VPN egress or office subnets, and enforce matching firewall or Zero-Trust ingress rules upstream. Keep host ports `8080`, `3001`, `3002`, `5432`, `6379`, and `9000` unexposed to the public internet (bind them to localhost or a private Docker network behind Caddy).

Validate the Caddyfile after setting `EKYC_DOMAIN`:

```sh
EKYC_DOMAIN=ekyc.example.com caddy validate --config deploy/compose/Caddyfile
```

## 7. Backup and Data Retention

- **PostgreSQL (`pgdata`)**: Take scheduled logical backups (`pg_dump`) or WAL archives to encrypted off-host storage. Losing the database loses session records, audit logs, and pgvector face deduplication embeddings.
- **Object storage (`miniodata` / S3)**: Raw capture artifacts are envelope-encrypted with per-artifact DEKs before upload. Back up the bucket with versioning and object lock where supported.
- **KEK / Vault Transit**: Encrypted blobs cannot be decrypted without the wrapping key.
  - For `local:` KEKs, store an offline encrypted backup of `.secrets/kek-prod` separately from database and object storage backups.
  - For Vault Transit, back up Vault integrated storage (Raft) or backend storage together with unseal/recovery keys and transit key rotation policies.
- **Retention**: Configure tenant `retention_days` to match your legal basis and privacy notice. Periodically test restoring PostgreSQL, object storage, and the KEK into an isolated environment.

## 8. Before Regulated Production

Self-hosting the current stack is suitable for internal pilots, integration testing, and staging environments. The following work remains open in [../docs/IMPLEMENTATION_PLAN.md](../docs/IMPLEMENTATION_PLAN.md) before regulated production use:

- **Phase 4 evaluation and hardening (`T4.1`-`T4.6`)**:
  - `T4.1`: Consented internal evaluation dataset covering diverse demographics, devices, and spoofing attacks.
  - `T4.2`: Evaluation harness reporting FMR/FNMR, APCER/BPCER, OCR CER/field accuracy, and forgery recall.
  - `T4.3`: Model bake-off and threshold calibration (current face matching thresholds are marked `UNCALIBRATED`).
  - `T4.4`: Demographic bias analysis verifying error-rate parity.
  - `T4.5`: Red-team testing (presentation, injection, forgery) and external penetration test with High/Critical findings closed.
  - `T4.6`: Load testing (`k6`) and latency/throughput tuning against NFR targets.
- **Model readiness**:
  - `T4.7`: Final license audit and complete `third_party/NOTICES.md`.
  - Commercial passive liveness replacement for `liveness_minifasnet` (`commercial_ok = false`, CelebA-Spoof weights).
  - `T2.5`: Trained `doc_recapture_v1.onnx` weights evaluated on physical multi-device/multi-screen recapture data.
- **Kubernetes and operations**:
  - `T5.1`: Helm charts, Vault secret injection, and HPA autoscaling driven by Redis stream length.
  - `T5.2`: Production observability dashboards and fault-injected alerting.
- **Client SDKs and compliance**:
  - `T3.3`: `ekyc-core` WASM and UniFFI bindings.
  - `T3.4`: Android SDK (CameraX + Play Integrity).
  - `T3.5`: iOS SDK (AVFoundation + App Attest).
  - Formal UU PDP compliance review and legal sign-off (lawful basis, consent notices, retention enforcement, DSAR deletion workflow, and breach notification runbook).
