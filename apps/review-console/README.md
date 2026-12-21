# eKYC Internal Review Console

Minimal, self-contained vanilla HTML/CSS/ES module web UI for internal eKYC manual verification (`GET/POST /internal/reviews/*` and `POST /internal/blocklist`).

## Features

- **Zero external dependencies**: No CDNs, external fonts, or build step required.
- **PII-safe inspection**:
  - Displays OCR extraction **confidence percentages only** and omits raw document field values.
  - Keeps 5-minute artifact signed URLs in memory only with a live countdown timer and **Refresh Signed URLs** action.
  - Never persists Bearer tokens or signed URLs in `localStorage`; session auth state lives in memory / `sessionStorage` and is cleared on **Sign Out**.
- **Queue & Case Operations**:
  - Filter queue by status (`open`, `claimed`, `done`) and optional `tenant`.
  - Claim (15-minute lock) and release locks, handling `409` lock conflicts via RFC 9457 `application/problem+json` error banners.
  - Side-by-side KTP document and selfie artifact viewer (with multi-frame selector when multiple selfie frames are returned).
  - Submit manual `approved` / `rejected` decisions with canonical `ReasonCode` checkboxes and required reviewer note.
  - Flag confirmed fraud sessions to `POST /internal/blocklist` (`face`, `document`, or `both`).

## Local Usage

Serve the static assets locally on port `3001`:

```sh
python3 -m http.server 3001 -d apps/review-console
```

Then open <http://localhost:3001> in your browser.

### Connecting to the Internal Review API

- **Same-origin reverse proxy (recommended)**: Leave **API Base** blank so requests go to `/internal/reviews` on the same origin.
- **Direct API origin**: Enter the API origin in **API Base** (for example `http://localhost:8080`) and supply a valid reviewer Bearer token (plus optional 6-digit `X-Reviewer-Totp`).

## CORS & Reverse-Proxy Notes

Per `docs/API_SPEC.md` §6, `/internal/*` endpoints are intended for internal ingress / VPN behind reviewer authentication (OIDC / local account + TOTP).

- **Reverse proxy (recommended)**: Route both `/` (static `apps/review-console`) and `/internal/*` (to `ekyc-api`) through a single internal reverse proxy (Nginx, Caddy, Envoy, or Ingress) so the browser makes same-origin requests without needing permissive CORS headers.
- **Cross-origin local dev**: If serving `apps/review-console` on `http://localhost:3001` against an API on another origin (e.g., `http://localhost:8080`), ensure the API or dev proxy allows:
  - `Access-Control-Allow-Origin: http://localhost:3001`
  - `Access-Control-Allow-Methods: GET, POST, OPTIONS`
  - `Access-Control-Allow-Headers: Authorization, Content-Type, Accept, X-Reviewer-Totp`
- **Object storage signed URLs**: Signed artifact URLs (`artifacts[].signed_url`) are loaded directly via `<img referrerpolicy="no-referrer">`; ensure the object storage bucket allows `GET` image loads from the review console origin if any CORS checks apply.
