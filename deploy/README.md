# `deploy/` — Local Infrastructure & Self-Hosting

Contains local Docker Compose infrastructure in [compose/docker-compose.yml](compose/docker-compose.yml), production multi-stage Dockerfiles in `docker/`, a TLS reverse-proxy config in [compose/Caddyfile](compose/Caddyfile), the Kubernetes chart in [helm/ekyc/](helm/ekyc/README.md), monitoring configs in [observability/](observability/README.md), and the step-by-step [SELF_HOSTING.md](SELF_HOSTING.md) guide.

## Local Services (`deploy/compose/`)

| Service | Image / Build | Port(s) | Profile | Purpose |
|---|---|---|---|---|
| `postgres` | `pgvector/pgvector:pg16` | `5432` | default | Relational DB + HNSW `vector(128)` face deduplication |
| `redis` | `redis:7-alpine` | `6379` | default | Redis Streams job queues (`jobs:pipeline`, `jobs:webhook`) + rate limiting |
| `minio` | `cgr.dev/chainguard/minio:latest-dev` | `9000` (S3), `9001` (console) | default | Local S3-compatible store for envelope-encrypted artifacts |
| `minio-init` | `cgr.dev/chainguard/minio-client:latest-dev` | — | default | One-shot job creating the `ekyc-artifacts` bucket |
| `jaeger` | `jaegertracing/all-in-one:latest` | `16686`, `4317` | `obs` | Optional OpenTelemetry tracing UI |
| `api` | `docker/Dockerfile.backend` | `8080` (`9090` internal) | `app` | HTTP API gateway (`/v1/*`, `/internal/*`, `/docs`) |
| `worker` | `docker/Dockerfile.backend` | `9091` internal | `app` | Async verification DAG executor + ONNX Runtime |
| `webhook` | `docker/Dockerfile.backend` | `9092` internal | `app` | Signed outbound webhook dispatcher |
| `hosted` | `docker/Dockerfile.web` (`hosted`) | `3002` | `app` | Hosted verification flow (`apps/hosted/dist`) via Nginx |
| `review-console` | `docker/Dockerfile.web` (`review-console`) | `3001` | `app` | Manual review console (`apps/review-console`) via Nginx |

## Commands

```bash
just up        # Start Postgres, Redis, MinIO and create bucket
just up-obs    # Start infra including Jaeger
just migrate   # Apply SQLx migrations from migrations/
just down      # Stop and remove containers + volumes

# Full self-hosted stack (infra + api/worker/webhook/hosted/review-console)
docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env --profile app up -d --build
```

Default environment variables and self-hosting settings are documented in [compose/.env.example](compose/.env.example) and [SELF_HOSTING.md](SELF_HOSTING.md). Never commit `.env` or `.secrets/`.
