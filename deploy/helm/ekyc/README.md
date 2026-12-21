# eKYC Helm Chart

Deploys the self-hosted eKYC platform on Kubernetes:

- `api` (HTTP `:8080`, Prometheus metrics `:9090`)
- `worker` (Redis Streams consumer running ONNX DAG, metrics `:9091`)
- `webhook` (outbound webhook dispatcher, metrics `:9092`)
- `hosted` (static end-user verification web app on `:80`)
- `review-console` (internal manual review console on `:80`)

## Install, Upgrade, Uninstall

```bash
# Install (using a pre-created Secret or ExternalSecret)
helm upgrade --install ekyc deploy/helm/ekyc \
  --namespace ekyc --create-namespace \
  -f values-prod.yaml

# Render templates locally before deploying
helm template ekyc deploy/helm/ekyc -n ekyc -f values-prod.yaml

# Lint chart
helm lint deploy/helm/ekyc -f values-prod.yaml

# Uninstall
helm uninstall ekyc -n ekyc
```

## Secrets Management: Vault Injector vs Existing Secret

- **Existing Secret / External Secrets Operator**: Set `existingSecret` to the Secret name containing `EKYC_DATABASE_URL`, `EKYC_REDIS_URL`, `EKYC_S3_ACCESS_KEY`, `EKYC_S3_SECRET_KEY`, `EKYC_SIGNED_URL_SECRET`, `EKYC_REVIEWER_TOKENS`, and optional `EKYC_REVIEWER_TOTP_SECRET` and `VAULT_TOKEN`. Set `externalSecrets.enabled: true` to ensure `templates/secret.yaml` is not rendered.
- **Vault Agent Injector**: Enable `vaultInjector.enabled: true` and provide `vaultInjector.annotations` to inject key files (such as `paseto-prod.ed25519`) into `/vault/secrets/`. Configure `config.kms` with `vault:https://<vault-host>:8200` to use HashiCorp Vault Transit KMS for envelope DEK wrapping without placing the KEK on pod disk.
- **Chart-managed Secret**: Only when both `existingSecret` is empty and `externalSecrets.enabled` is `false` does the chart render `templates/secret.yaml` from `.Values.secrets`. Do not commit plaintext secrets into `values.yaml`.

Note: `EKYC_REVIEWER_TOTP_SECRET` is omitted from pod environment variables when empty so optional TOTP verification stays cleanly disabled instead of passing an empty secret string.

## Public vs Internal Ingress Separation

The chart creates two separate `Ingress` resources:

1. **Public Ingress** (`ingress.public`):
   - `apiHost` routes to `api:8080` and blocks `/internal` and `/metrics` with HTTP 403 at the edge.
   - `verifyHost` routes to `hosted:80`.
2. **Internal Ingress** (`ingress.internal`):
   - `reviewHost` routes `/internal/*` to `api:8080` and `/` to `review-console:80`.
   - Enforces `nginx.ingress.kubernetes.io/whitelist-source-range` from `ingress.internal.allowlistCidrs`. Pair this with a private Ingress controller class and `networkPolicy.enabled: true`.

## Autoscaling and KEDA Stream-Lag Scaling

- Set `autoscaling.api.enabled: true` for CPU-based `autoscaling/v2` scaling on `api`.
- Set `autoscaling.worker.enabled: true` for CPU-based scaling on `worker`, or preferably enable `keda.enabled: true` to scale `worker` using Redis Streams lag on `jobs:pipeline` (consumer group `workers`).
- Do not enable both `autoscaling.worker.enabled` and `keda.enabled` simultaneously, as KEDA manages its own HPA targeting the `worker` Deployment.
- When `keda.enabled: true`, supply `keda.redisAddress` and (if Redis requires auth) `keda.redisAuthSecretName` + `keda.redisAuthSecretKey`.

## Security Contexts

- All backend deployments (`api`, `worker`, `webhook`) and the migration hook run as non-root (`runAsUser: 10001`, `fsGroup: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`) with a writable `emptyDir` mounted at `/tmp`.
- The `hosted` and `review-console` deployments use the repository's `nginx:1.27-alpine` image listening on port `80`, which requires `NET_BIND_SERVICE` and writable cache/pid paths. To run those pods with `runAsNonRoot: true`, switch `Dockerfile.web` to `nginxinc/nginx-unprivileged` (uid `101`, port `8080`) and update `hosted.port` / `reviewConsole.port` and their security contexts accordingly.
