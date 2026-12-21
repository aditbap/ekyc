# `tests/` — Test Suites, Fixtures, Golden Outputs & Vectors

| Subdirectory | Purpose |
|---|---|
| [e2e/](e2e/) | Rust end-to-end tests exercising the full stack (`api` + `worker` + `webhook` + Postgres + Redis + MinIO) |
| [fixtures/](fixtures/) | Synthetic KTP card images and `identity.onnx` test model (no real-person PII or photos) |
| [golden/](golden/README.md) | Python ↔ Rust parity reference inputs and expected outputs for ONNX models |
| [load/](load/README.md) | k6 load-testing scripts (`api_sync.js`, `session_flow.js`) enforcing latency and error-rate NFRs |
| [vectors/](vectors/) | Language-agnostic JSON test vectors (`hmac.json`, `nik.json`) shared by Rust and client SDKs |

## Commands

```bash
just test       # Unit tests across all Rust crates (offline, SQLX_OFFLINE=true)
just test-int   # Integration tests against live Postgres/Redis/MinIO (`just up && just migrate`)
just e2e        # End-to-end scenarios in tests/e2e/ (`just up && just migrate`)
```

See [docs/TESTING.md](../docs/TESTING.md) for the full test strategy and accuracy evaluation methodology.
