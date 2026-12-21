# eKYC Observability Assets

Prometheus alerting rules and Grafana dashboard matching the real metrics emitted by `services/worker` and `services/webhook`.

## Verified Metrics in Codebase

| Metric | Type | Labels | Source |
|---|---|---|---|
| `http_requests_total` | counter | `method`, `path` (route template), `status` | `services/api/src/middleware/metrics.rs` |
| `http_request_duration_seconds` | summary (from `metrics::histogram!`) | `method`, `path` (route template), `quantile` (`0.5`, `0.95`, `0.99`) | `services/api/src/middleware/metrics.rs` |
| `worker_jobs_total` | counter | `outcome` (`approved`, `rejected`, `manual_review`) | `services/worker/src/processor.rs` |
| `worker_job_duration_seconds` | summary (from `metrics::histogram!`) | `quantile` (`0.5`, `0.95`, `0.99`) | `services/worker/src/processor.rs` |
| `worker_job_errors_total` | counter | none | `services/worker/src/consumer.rs` |
| `worker_reaper_fail_closed_total` | counter | none | `services/worker/src/reaper.rs` |
| `worker_reaper_reclaimed_total` | counter | none | `services/worker/src/reaper.rs` |
| `webhook_deliveries_total` | counter | `result` (`succeeded`, `retry_scheduled`, `failed_dlq`, `ssrf_blocked`, `missing_secret`) | `services/webhook/src/dispatcher.rs` |

Notes on metric behavior:
- `metrics-exporter-prometheus` 0.16.2 defaults to Summary output for `metrics::histogram!`. If explicit histogram buckets are configured later, update `ApiHighLatencyP95`, `EkycWorkerPipelineLatencyHigh`, and panels 103/201 to use `histogram_quantile(0.95, ...)`.
- `http_requests_total` and `http_request_duration_seconds` use Axum `MatchedPath` route templates (e.g. `/v1/sessions/{id}`) or `"unmatched"` to keep label cardinality bounded.
- Per-check fraud reason codes are persisted in PostgreSQL (`decisions.reason_codes` and `check_results`) rather than Prometheus labels to avoid high cardinality.

## Loading Prometheus Alerts

Validate syntax with `promtool` (if installed):

```bash
promtool check rules deploy/observability/prometheus/alerts.yml
```

Standalone Prometheus (`prometheus.yml`):

```yaml
scrape_configs:
  - job_name: ekyc-api
    static_configs:
      - targets: ["api:9090"]
  - job_name: ekyc-worker
    static_configs:
      - targets: ["worker:9091"]
  - job_name: ekyc-webhook
    static_configs:
      - targets: ["webhook:9092"]

rule_files:
  - /etc/prometheus/rules/alerts.yml
```

For Prometheus Operator (`kube-prometheus-stack`), wrap the contents of `alerts.yml` under `spec:` of a `monitoring.coreos.com/v1` `PrometheusRule` manifest and enable `serviceMonitor.enabled: true` in `deploy/helm/ekyc/values.yaml`.

## Importing the Grafana Dashboard

1. Open Grafana and navigate to **Dashboards -> New -> Import**.
2. Upload `deploy/observability/grafana/ekyc-overview.json`.
3. Select your Prometheus datasource for the `DS_PROMETHEUS` input variable.
4. Confirm panels populate for `up`, `worker_*`, and `webhook_*` metrics.

## Fault-Injection Verification Guide (T5.2)

Verify alerts fire end-to-end in staging before production cutover:

1. **Scrape target down (`EkycScrapeTargetDown`)**:
   - Scale `webhook` to 0 replicas for 3 minutes (`kubectl scale deploy/ekyc-webhook --replicas=0 -n ekyc`).
   - Confirm `up{job="ekyc-webhook"} == 0` triggers `EkycScrapeTargetDown` after 2m.
   - Restore replicas and confirm alert resolves.
2. **Webhook retry/DLQ spike (`EkycWebhookFailureRateHigh` / `EkycWebhookDlqSpike`)**:
   - Point a staging tenant's `webhook_url` to an endpoint returning HTTP `500` (with fast retry overrides in staging only, e.g. `EKYC_RETRY_DELAYS_MS=[1000,1000,1000]`).
   - Submit a session and confirm `webhook_deliveries_total{result="retry_scheduled"}` and `result="failed_dlq"` increment and trigger alerts.
3. **SSRF block (`EkycWebhookSsrfBlockedSpike`)**:
   - With `EKYC_ALLOW_PRIVATE_TARGETS=false`, attempt webhook delivery to a private IP target across 3 staging sessions and confirm `result="ssrf_blocked"` increments.
4. **Worker `MODULE_ERROR` / error spike (`EkycWorkerJobErrorSpike` / `EkycWorkerModuleErrorFailClosedSpike`)**:
   - In staging, temporarily deny S3/MinIO access or corrupt a test artifact object so `worker` raises processing errors.
   - Confirm `worker_job_errors_total` rises, jobs stay pending until `EKYC_CLAIM_IDLE_MS`, and after `EKYC_MAX_ATTEMPTS` `worker_reaper_fail_closed_total` increments and sessions transition to `manual_review` with `MODULE_ERROR`.
   - Restore access and verify queue drains cleanly.
