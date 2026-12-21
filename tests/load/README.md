# eKYC Load Tests (k6)

k6 load test scripts measuring the non-functional targets in [`docs/ARCHITECTURE.md` §13](../../docs/ARCHITECTURE.md#13-non-functional-targets):

- Synchronous API p95 latency: `< 150ms` (`api_sync.js`)
- End-to-end pipeline completion p95 latency: `< 5000ms` (`session_flow.js`)
- Error rate: `< 0.5%` (`0.005`)

## Prerequisites

1. Install [k6](https://grafana.com/docs/k6/latest/set-up/install-k6/).
2. Run the target environment with `EKYC_ENV=sandbox` (or `staging`) so non-commercial evaluation models are not used in production and test traffic stays isolated from real tenant data.
3. Provision a dedicated load-test tenant and API key with `sessions:write,sessions:read` scopes:
   ```bash
   ekyc-cli --database-url "$EKYC_DATABASE_URL" tenant create --name "k6-loadtest"
   ekyc-cli --database-url "$EKYC_DATABASE_URL" apikey create \
     --tenant ten_... --scopes "sessions:write,sessions:read" --env sandbox
   ```
4. Note default tenant rate limits (`POST /v1/sessions` = 60/min, upload = 20/min/session, `GET` = 600/min). Configure test pacing or load-test rate limits accordingly if testing peak throughput above those defaults.

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `EKYC_BASE_URL` | `http://localhost:8080` | Base URL of the `api` service (no trailing slash) |
| `EKYC_API_KEY` | required | Full API key (`sk_<env>_<prefix8>_<secret32>`) |
| `EKYC_API_SECRET` | parsed from `EKYC_API_KEY` | Optional explicit HMAC-SHA256 secret override |
| `EKYC_WORKFLOW` | `ktp_selfie` | Workflow used by `api_sync.js` |
| `EKYC_DOC_IMAGE` | built-in 1x1 JPEG | Path to synthetic front KTP JPEG fixture (`session_flow.js`) |
| `EKYC_SELFIE_IMAGE` | built-in 1x1 JPEG | Path to synthetic selfie JPEG fixture (`session_flow.js`) |
| `VUS` | `10` (`api_sync`), `4` (`session_flow`) | Peak virtual users |
| `RAMP_UP` / `STEADY` / `RAMP_DOWN` | `30s` / `1m` (or `2m`) / `15s` | Ramping stage durations |
| `POLL_INTERVAL_SECS` | `0.25` | Status polling interval in `session_flow.js` |
| `POLL_TIMEOUT_SECS` | `30` | Max wait for terminal status in `session_flow.js` |

Do not commit real identity images into the repository. Supply synthetic test fixtures via `EKYC_DOC_IMAGE` and `EKYC_SELFIE_IMAGE` when benchmarking realistic ONNX inference latency.

## Running the Tests

```bash
# Synchronous API latency & error rate (p95 < 150ms, err < 0.5%)
k6 run \
  -e EKYC_BASE_URL=http://localhost:8080 \
  -e EKYC_API_KEY="sk_sandbox_ab12cd34_<secret>" \
  -e VUS=10 \
  tests/load/api_sync.js

# Full session flow & worker pipeline latency (p95 < 5000ms, err < 0.5%)
k6 run \
  -e EKYC_BASE_URL=http://localhost:8080 \
  -e EKYC_API_KEY="sk_sandbox_ab12cd34_<secret>" \
  -e EKYC_DOC_IMAGE=./synthetic-ktp.jpg \
  -e EKYC_SELFIE_IMAGE=./synthetic-selfie.jpg \
  -e VUS=4 \
  tests/load/session_flow.js
```

## Notes on `X-Capture-Mac` Signing

- `api_sync.js` signs every request with `HMAC-SHA256(secret, METHOD\nPATH_WITH_QUERY\nX-Timestamp\nhex(SHA256(body)))` matching `crates/ekyc-security/src/hmac_sig.rs`.
- `session_flow.js` decodes the `URL_SAFE_NO_PAD` `nonce` and `capture_key` returned by `GET /v1/sessions/{id}/challenge` and computes `X-Capture-Mac = hex(HMAC-SHA256(capture_key, nonce || hex(sha256(bytes)) || X-Timestamp))` for both document and selfie uploads (using the single-header concatenated-frames path verified by `upload_selfie` in `services/api/src/routes/sessions.rs`).
