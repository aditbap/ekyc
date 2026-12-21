# `services/` — Runnable Backend Binaries

Contains the three stateless Rust services that run the eKYC platform:

| Service | Port(s) | Responsibility | Run |
|---|---|---|---|
| [api/](api/) | `:8080` HTTP, `:9090` metrics | Public `/v1/*` session & capture API, internal `/internal/*` review API, Swagger UI (`/docs` in non-prod) | `just run-api` |
| [worker/](worker/) | `:9091` metrics | Consumes `jobs:pipeline` from Redis Streams, decrypts blobs, executes the DAG with ONNX Runtime, persists results & enqueues webhooks | `just run-worker` |
| [webhook/](webhook/) | `:9092` metrics | Consumes `jobs:webhook` from Redis Streams, sends HMAC-signed webhooks with SSRF protection and exponential retry backoff | `just run-webhook` |

## Configuration

Each service loads settings via `figment` in this order:
1. Compiled defaults
2. `config/{EKYC_ENV}.toml` (defaults to [config/dev.toml](../config/dev.toml))
3. Optional `config/{service}.{EKYC_ENV}.toml`
4. `EKYC_*` environment variables (for example `EKYC_METRICS_ADDR`, `EKYC_ALLOW_NONCOMMERCIAL_MODELS`)

See [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md#10-konfigurasi) and [docs/DEV_SETUP.md](../docs/DEV_SETUP.md).
