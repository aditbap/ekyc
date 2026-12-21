# `tools/` — Administrative CLI

Contains [ekyc-cli/](ekyc-cli/), the operator CLI for bootstrapping and auditing an eKYC environment.

## Common Commands

```bash
# Generate local dev encryption keys (stored in gitignored .secrets/)
cargo run -p ekyc-cli -- kek generate --out .secrets/kek-dev
cargo run -p ekyc-cli -- paseto-key generate --out .secrets/paseto-dev.ed25519

# Create a tenant and issue an API key (API_KEY and SECRET are printed once)
TENANT=$(cargo run -q -p ekyc-cli -- tenant create --name demo --policy default-financial@1)
cargo run -q -p ekyc-cli -- apikey create --tenant "$TENANT" --scopes sessions:write,sessions:read

# Revoke an API key
cargo run -p ekyc-cli -- apikey revoke --tenant "$TENANT" --id crd_...

# Verify hash-chained audit logs, ONNX model manifest, or import wilayah CSVs
cargo run -p ekyc-cli -- audit verify
cargo run -p ekyc-cli -- models check
cargo run -p ekyc-cli -- wilayah import --help

# Run offline evaluation suites (see eval/datasets/README.md)
cargo run -p ekyc-cli -- eval run --suite face --dataset path/to/face.jsonl --report eval/reports/face_eval.md --synthetic
```

Pass `--database-url` or set `EKYC_DATABASE_URL` when connecting to a non-default PostgreSQL instance.
