# `apps/` — Standalone Web Applications

Browser-facing applications built on top of the eKYC API and SDK:

| App | Status | Description |
|---|---|---|
| [review-console/](review-console/README.md) | Live | Zero-dependency internal web UI for manual review queues, claim locks, PII-redacted case inspection, time-limited decrypted artifact viewing, decisions, and blocklisting |
| [hosted/](hosted/README.md) | Complete (`T3.2`) | End-user hosted verification flow (`verify.<domain>/s/{id}`) wrapping `@ekyc/web-sdk` with fragment token scrubbing and strict redirect validation |

## Running the Review Console Locally

```bash
python3 -m http.server 3001 -d apps/review-console
```

Open `http://localhost:3001` with API Base `http://localhost:8080` and dev reviewer token `rev_dev_token`. See [review-console/README.md](review-console/README.md) for proxy and CORS details.
