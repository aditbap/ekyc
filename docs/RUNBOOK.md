# eKYC Operational Runbook

Day-2 operational procedures for deploying, migrating, rotating secrets, updating ML models, rolling out releases, handling incidents, and restoring backups for the self-hosted eKYC platform.

Never paste API secrets, KEK material, PASETO keys, or unmasked PII (such as NIK or raw identity photos) into tickets, chat, or logs.

---

## 1. Deployment

### Docker Compose (single-node / staging)

```bash
cd deploy/compose
cp .env.example .env
# Edit .env with strong credentials, HTTPS hosted URL, and EKYC_ENV=prod.

# Start infrastructure first
docker compose up -d postgres redis minio minio-init

# Run database migrations (see Section 2)

# Verify ML model manifest and SHA-256 digests
docker compose --profile app run --rm worker \
  ekyc-cli models check --manifest /app/models/manifest.toml --dir /app/models/bin

# Start application services
docker compose --profile app up -d api worker webhook hosted review-console
```

Check health endpoints:

- `GET http://127.0.0.1:8080/healthz` and `/readyz` (`api`)
- `GET http://127.0.0.1:9091/healthz` and `/readyz` (`worker`)
- `GET http://127.0.0.1:9092/healthz` and `/readyz` (`webhook`)
- `GET http://127.0.0.1:3002/healthz` (`hosted`)
- `GET http://127.0.0.1:3001/healthz` (`review-console`)

### Kubernetes (Helm)

See [`deploy/helm/ekyc/README.md`](../deploy/helm/ekyc/README.md) and [`values-prod.yaml.example`](../deploy/helm/ekyc/values-prod.yaml.example).

```bash
# Dry-run render and lint before applying
helm lint deploy/helm/ekyc -f values-prod.yaml
helm template ekyc deploy/helm/ekyc -n ekyc -f values-prod.yaml

# Deploy or upgrade (runs pre-install/pre-upgrade migration hook if migrationHook.enabled=true)
helm upgrade --install ekyc deploy/helm/ekyc \
  --namespace ekyc --create-namespace \
  -f values-prod.yaml --atomic --timeout 5m

# Verify rollout
kubectl rollout status deploy/ekyc-api -n ekyc
kubectl rollout status deploy/ekyc-worker -n ekyc
kubectl rollout status deploy/ekyc-webhook -n ekyc
```

Both `api`, `worker`, and `webhook` enforce strict startup validation when `EKYC_ENV=prod` (rejecting default `minioadmin` S3 creds, short `EKYC_SIGNED_URL_SECRET`, weak `EKYC_REVIEWER_TOKENS`, non-HTTPS `EKYC_HOSTED_BASE_URL`, wildcard/localhost `EKYC_CORS_ORIGINS`, `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true`, and `EKYC_ALLOW_PRIVATE_TARGETS=true`).

---

## 2. Zero-Downtime Forward-Only Database Migrations

Migrations live in `migrations/` and use `sqlx-cli` with PostgreSQL + `pgvector`. Follow an expand-and-contract discipline so old and new pods can coexist during rolling updates:

1. **Expand**: Add nullable columns, new tables, or concurrent indexes (`CREATE INDEX CONCURRENTLY`) in a forward-only migration. Never drop or rename columns still read by running pods.
2. **Backup / snapshot**: Confirm automated PostgreSQL backup or take a manual snapshot before applying schema changes in production.
3. **Apply migration**:
   ```bash
   sqlx migrate info --database-url "$EKYC_DATABASE_URL"
   sqlx migrate run --database-url "$EKYC_DATABASE_URL"
   ```
   In Kubernetes with `migrationHook.enabled=true`, Helm executes `sqlx migrate run` automatically as a `pre-install,pre-upgrade` Job before rolling deployments.
4. **Deploy new application version** and verify `/readyz` and metrics.
5. **Contract**: Remove deprecated columns or legacy tables only in a subsequent release after all pods have moved off them.

Rollback rule: Database migrations are forward-only. If a release fails after a migration, roll back the application image first (compatible because of the expand step), then ship a corrective forward migration if schema repair is required.

---

## 3. Secret and Key Rotation

### Tenant API Keys

API keys follow `sk_{env}_{prefix8}_{secret32}` and store only `argon2id(secret)`.

1. Generate a replacement key for the tenant (prints key and secret once):
   ```bash
   ekyc-cli --database-url "$EKYC_DATABASE_URL" apikey create \
     --tenant ten_... --scopes "sessions:write,sessions:read" --env live
   ```
2. Deliver the new key to the tenant via a secure channel and wait for traffic to migrate.
3. Revoke the old credential ID (`crd_...`):
   ```bash
   ekyc-cli --database-url "$EKYC_DATABASE_URL" apikey revoke \
     --tenant ten_... --id crd_...
   ```

### PASETO v4.public Ed25519 Session Signing Key

1. Generate a new Ed25519 key pair:
   ```bash
   ekyc-cli paseto-key generate --out /secure/path/paseto-prod-next.ed25519
   ```
2. Stage the new key in Vault / Kubernetes Secret and update `EKYC_PASETO_KEY`.
3. Roll `api` pods (`kubectl rollout restart deploy/ekyc-api -n ekyc`). Existing session tokens expire within `<= 15m` (`ttl_seconds` bounded; challenge tokens `5m`).

Note: Coordinate rotation during low traffic or verify whether active capture sessions can tolerate token invalidation if only a single active `kid` is loaded at startup.

### Local KEK vs HashiCorp Vault Transit KMS

- **Vault Transit KMS (recommended for production)**:
  1. Rotate the Transit key inside Vault: `vault write -f transit/keys/<key-name>/rotate`.
  2. Vault continues to decrypt historical DEKs wrapped with earlier key versions (`vault:v1:...`) while wrapping new DEKs with the latest version.
  3. Optionally configure `min_decryption_version` only after re-wrapping or expiring older artifacts.
- **Local KEK (`local:<path>`)**:
  1. Generate a new key file: `ekyc-cli kek generate --out /secure/path/kek-next`.
  2. Because `LocalKms` reads a single active KEK file per process, migrate tenants by assigning a new `kek_ref` to new tenants/sessions while keeping the previous KEK accessible until retention deletes old artifacts, or migrate in a planned maintenance window by re-wrapping `artifacts.wrapped_dek` and `sessions.capture_key_wrapped`.

### `EKYC_SIGNED_URL_SECRET`

1. Generate a random >= 32 character value and update the Secret / ExternalSecret.
2. Roll `api` pods. Existing `/internal/artifacts/{id}` signed URLs (default TTL `300s`) expire immediately and reviewers simply refresh the review detail view to obtain fresh URLs.

### `EKYC_REVIEWER_TOKENS` and `EKYC_REVIEWER_TOTP_SECRET`

1. `EKYC_REVIEWER_TOKENS` accepts a JSON array of tokens (minimum 16 characters each in `prod`). Append the new token alongside the old token during transition, roll `api`, distribute the new token, then remove the old token and roll `api` again.
2. `EKYC_REVIEWER_TOTP_SECRET` is optional. Omit the env var entirely when disabling TOTP; when rotating, update the Secret, re-enroll reviewers' authenticator apps, and roll `api`.

---

## 4. Model Manifest Updates, License Gate, and Rollback

Every ONNX model loaded by `worker` must be declared in `models/manifest.toml` with a pinned SHA-256 digest and license metadata.

### Updating a Model

1. Place the new `.onnx` artifact in your model store / PVC (mounted at `/app/models/bin`).
2. Compute its SHA-256 digest and update `models/manifest.toml` (`version`, `file`, `url`, `sha256`, `code_license`, `weights_license`, `training_data`, `attribution`, `commercial_ok`, `reviewed_by`, `reviewed_at`).
3. Validate manifest integrity and checksums before deploying:
   ```bash
   ekyc-cli models check --manifest models/manifest.toml --dir models/bin
   ```
4. **License gate behavior in `prod`**:
   - If a manifest entry has `commercial_ok = false`, `worker` refuses to load it when `EKYC_ENV=prod`.
   - Setting `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true` with `EKYC_ENV=prod` causes `worker` to abort at startup (`SettingsError::NonCommercialInProd`).
   - Only commercially cleared models (`commercial_ok = true`, with `reviewed_by` and `reviewed_at` populated) may run in production.

### Rolling Back a Model

1. Keep the previous `.onnx` binary on the versioned PVC or object store.
2. Revert `models/manifest.toml` (and image tag if embedded) to the prior pinned digest and version.
3. Roll `worker` pods and monitor `worker_job_duration_seconds`, `worker_jobs_total{outcome=...}`, and `worker_reaper_fail_closed_total`.
4. Confirm previously processed sessions remain auditable because `check_results` records `model_name`, `model_version`, and `model_sha256` per check.

---

## 5. Shadow Mode (T5.3) and Canary Rollout per Tenant (T5.4)

### Shadow Mode (T5.3)

Run automated eKYC alongside a pilot tenant's existing manual verification process for at least 2 weeks before automating decisions:

1. Provision the pilot tenant with a conservative policy that routes all non-obvious cases to manual review while capturing full `check_results` and engine `risk_score`.
2. Do not wire automated approval to customer onboarding actions during shadow mode; consume webhook events only for comparison logging.
3. Track decision agreement matrix (engine `approved`/`rejected`/`manual_review` vs human verdict), false acceptance rate, false rejection rate, and latency p95 (`worker_job_duration_seconds{quantile="0.95"}`).
4. Adjust policy thresholds in a new versioned policy YAML (e.g. `default-financial.v3.yaml`) before graduating to canary.

### Canary Rollout per Tenant (T5.4)

1. Assign the new policy version (e.g. `default-financial@3`) or route a single internal/pilot tenant first via per-tenant `default_policy` in PostgreSQL (or explicit `policy` field on `POST /v1/sessions`).
2. Compare `worker_jobs_total{outcome=...}`, `worker_job_errors_total`, and `worker_reaper_fail_closed_total` against baseline tenants for 24 to 72 hours.
3. Expand gradually: internal tenant -> pilot tenant -> 10% -> 50% -> 100% of tenants.
4. **Immediate rollback**: Revert the tenant's `default_policy` back to the prior pinned version (`@2`) or roll back the Helm release (`helm rollback ekyc <revision> -n ekyc`).

---

## 6. Incident Playbooks

### Redis Queue Lag

**Symptoms**: Rising `jobs:pipeline` stream length, delayed terminal statuses, `EkycWorkerPipelineLatencyHigh` or `EkycWorkerReaperReclaimChurn`.

1. Inspect Redis Streams lag:
   ```bash
   redis-cli -u "$EKYC_REDIS_URL" XINFO GROUPS jobs:pipeline
   redis-cli -u "$EKYC_REDIS_URL" XPENDING jobs:pipeline workers
   ```
2. Check worker pod health, CPU throttling, and restarts (`kubectl get pods -l app.kubernetes.io/component=worker -n ekyc`).
3. Verify KEDA `ScaledObject` or HPA status (`kubectl get scaledobject,hpa -n ekyc`). Manually scale workers if urgent:
   ```bash
   kubectl scale deploy/ekyc-worker --replicas=8 -n ekyc
   ```
4. Remember Redis is not the source of truth: sessions stay in Postgres (`submitted`/`processing`). If Redis loses data, re-enqueue stale `submitted`/`processing` sessions from Postgres after restoring Redis.

### `MODULE_ERROR` Spike

**Symptoms**: `EkycWorkerModuleErrorFailClosedSpike` (critical) or `EkycWorkerJobErrorSpike`, rising `manual_review` share.

1. Inspect structured JSON logs from `worker` pods (filter by `error`, `stream_id`, `session_id`; zero PII is logged):
   ```bash
   kubectl logs -l app.kubernetes.io/component=worker -n ekyc --tail=200
   ```
2. Check common root causes:
   - Corrupt or missing ONNX model file / mismatched `ORT_DYLIB_PATH`
   - S3/MinIO or KMS/Vault Transit errors preventing artifact decryption
   - OOM kills (`kubectl describe pod`) or CPU starvation triggering `per_node_timeout_ms` (10s) / `session_timeout_ms` (60s)
3. Affected sessions fail closed to `manual_review` with `MODULE_ERROR` after `EKYC_MAX_ATTEMPTS` (default `3`), so no fraudulent identity is auto-approved during an outage.
4. Remediate root cause, roll workers if needed, and inform manual review operators about the temporary queue spike.

### Webhook DLQ Buildup

**Symptoms**: `EkycWebhookDlqSpike` (critical), `EkycWebhookFailureRateHigh`, or `EkycWebhookSsrfBlockedSpike`.

1. Check `webhook` logs and Prometheus `webhook_deliveries_total` by `result` (`retry_scheduled`, `failed_dlq`, `ssrf_blocked`, `missing_secret`).
2. Query failed deliveries in PostgreSQL (without printing secrets):
   ```sql
   SELECT id, tenant_id, session_id, event, status, attempts, last_status, last_error, updated_at
   FROM webhook_deliveries
   WHERE status = 'failed'
   ORDER BY updated_at DESC
   LIMIT 50;
   ```
3. Classify cause:
   - `ssrf_blocked`: Tenant URL resolved to a loopback, private, or link-local IP. Tenant must fix DNS/URL (`EKYC_ALLOW_PRIVATE_TARGETS` stays `false` in `prod`).
   - `missing_secret`: Tenant is missing `webhook_secret`.
   - HTTP 4xx/5xx / timeout: Coordinate with the tenant endpoint owner.
4. After the tenant restores their endpoint, reset affected deliveries to pending (`next_attempt_at = now()`) so the `webhook` DB poller redelivers them with the same `delivery_id`.

### Database or S3/MinIO Degradation

1. Check `/readyz` on `api`, `worker`, and `webhook` to isolate which dependency (PostgreSQL, Redis, S3/MinIO) is failing.
2. For PostgreSQL: check connection saturation, disk space, replication lag, and long-running queries (`pg_stat_activity`).
3. For S3/MinIO: verify bucket reachability, IAM/access key validity, TLS certificate validity, and KMS/Vault Transit unseal status (`vault status`).
4. Verify audit log integrity after recovery:
   ```bash
   ekyc-cli --database-url "$EKYC_DATABASE_URL" audit verify
   ```

---

## 7. Backup and Restore

### PostgreSQL (with `pgvector`)

- Schedule daily encrypted full backups plus continuous WAL archiving (PITR).
- Manual logical backup:
  ```bash
  pg_dump --format=custom --no-owner "$EKYC_DATABASE_URL" -f ekyc-$(date -u +%Y%m%dT%H%M%SZ).dump
  ```
- Restore into a clean PostgreSQL 16 instance with `pgvector` installed:
  ```bash
  pg_restore --no-owner --clean --if-exists -d "$RESTORE_DATABASE_URL" ekyc-backup.dump
  ekyc-cli --database-url "$RESTORE_DATABASE_URL" audit verify
  ```

### Encrypted S3 / MinIO Blobs

- Enable bucket versioning and server-side replication (cross-region or immutable backup bucket) for `EKYC_S3_BUCKET`.
- All objects are envelope-encrypted with per-artifact DEKs before upload, so object backups alone cannot decrypt PII without KMS access.
- Test quarterly restore drills by decrypting a synthetic staging artifact against the restored DB and KMS.

### Vault Transit Recovery

- Back up Vault integrated storage (Raft snapshot: `vault operator raft snapshot save vault.snap`) or Consul backend on the same cadence as PostgreSQL.
- Protect unseal/recovery keys via quorum Shamir shares or cloud auto-unseal KMS.
- Never destroy a Vault Transit key version while PostgreSQL still holds `artifacts.wrapped_dek` or `sessions.capture_key_wrapped` referencing that key version.
