# `deploy/` — Local Infrastructure & Deployment

Currently holds the Docker Compose setup for local development in [compose/docker-compose.yml](compose/docker-compose.yml).

## Local Services (`deploy/compose/`)

| Service | Image | Port(s) | Purpose |
|---|---|---|---|
| `postgres` | `pgvector/pgvector:pg16` | `5432` | Relational DB + HNSW `vector(128)` face deduplication |
| `redis` | `redis:7-alpine` | `6379` | Redis Streams job queues (`jobs:pipeline`, `jobs:webhook`) + rate limiting |
| `minio` | `cgr.dev/chainguard/minio:latest-dev` | `9000` (S3), `9001` (console) | Local S3-compatible store for envelope-encrypted artifacts |
| `minio-init` | `cgr.dev/chainguard/minio-client:latest-dev` | — | One-shot job creating the `ekyc-artifacts` bucket |
| `jaeger` | `jaegertracing/all-in-one:latest` | `16686`, `4317` | Optional observability profile (`obs`) |

## Commands

```bash
just up        # Start Postgres, Redis, MinIO and create bucket
just up-obs    # Start infra including Jaeger
just migrate   # Apply SQLx migrations from migrations/
just down      # Stop and remove containers + volumes
```

Default local credentials are listed in [compose/.env.example](compose/.env.example). Never commit `.env`.
