set dotenv-load := false

db_url := env("EKYC_DATABASE_URL", "postgres://ekyc:ekyc@localhost:5432/ekyc")

# Format all code
fmt:
    cargo fmt --all

# Check formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Run clippy across workspace with warnings denied
lint:
    SQLX_OFFLINE=true cargo clippy --workspace --all-targets -- -D warnings

# Run unit and doc tests
test:
    SQLX_OFFLINE=true cargo nextest run --workspace

# Run integration tests (requires `just up` and `just migrate`)
test-int:
    cargo nextest run --workspace --features integration

# Check dependency licenses, bans, advisories, and sources
deny:
    cargo deny check

# Full CI gate
ci: fmt-check lint test deny

# Start local Postgres, Redis, and MinIO
up:
    docker compose -f deploy/compose/docker-compose.yml up -d --wait postgres redis minio
    docker compose -f deploy/compose/docker-compose.yml up --no-deps --exit-code-from minio-init minio-init

# Start local infra including observability stack
up-obs:
    docker compose -f deploy/compose/docker-compose.yml --profile obs up -d --wait

# Stop and clean local infra
down:
    docker compose -f deploy/compose/docker-compose.yml down -v

# Run database migrations
migrate:
    DATABASE_URL={{db_url}} cargo sqlx migrate run

# Prepare offline SQLx query cache
sqlx-prepare:
    DATABASE_URL={{db_url}} cargo sqlx prepare --workspace

# Download and verify ML models
models:
    ./scripts/fetch_models.sh
    cargo run -p ekyc-cli -- models check

# Run API server
run-api:
    cargo run -p api

# Run inference worker
run-worker:
    cargo run -p worker

# Run webhook dispatcher
run-webhook:
    cargo run -p webhook

# Dump OpenAPI specification
openapi:
    cargo run -q -p api -- openapi > docs/openapi.json

# Run end-to-end tests
e2e:
    cargo nextest run --workspace --features e2e

# Regenerate golden reference fixtures
golden:
    python3 ml/reference/run_all.py

# Run fuzz target for N seconds
fuzz target seconds="300":
    cargo +nightly fuzz run {{target}} -- -max_total_time={{seconds}}
