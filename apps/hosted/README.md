# Hosted Verification Flow (`@ekyc/hosted-flow`)

Standalone browser application wrapping `@ekyc/web-sdk` for end-user verification links (`verify.<domain>/s/{id}#token=...`).

## Local Setup, Test, and Build

Install dependencies, run unit tests, typecheck, and build the self-contained `dist/` bundle:

```bash
pnpm --dir sdk/web build
pnpm --dir apps/hosted install
pnpm --dir apps/hosted test
pnpm --dir apps/hosted typecheck
pnpm --dir apps/hosted build
```

Build output in `apps/hosted/dist/`:

- `index.html` (references absolute `/styles.css` and `/main.js` so SPA routes like `/s/ses_123` resolve assets correctly)
- `main.js` (minified ESM browser bundle with sourcemap `main.js.map`)
- `styles.css`

## Runtime Configuration

The hosted app resolves the eKYC API base URL in this order:

1. Query parameter override (`?api_base_url=` or `?apiBaseUrl=`) for local development.
2. Runtime global injected before `main.js`:
   ```html
   <script>
     window.__EKYC_CONFIG__ = { apiBaseUrl: "https://api.example.com" };
   </script>
   ```
3. HTML meta tag:
   ```html
   <meta name="ekyc-api-base-url" content="https://api.example.com" />
   ```
4. Same-origin fallback (`window.location.origin`).

Outside `localhost`, `127.0.0.1`, and `[::1]`, only `https://` API base URLs and redirect URLs are accepted.

## Session URL Format and `#token=` Security

Expected format:

```text
https://verify.example.com/s/{session_id}?redirect_url={https_url}&workflow=ktp_selfie&locale=id#token={session_token}
```

Why `#token=` is preferred over `?token=`:

- URL fragments (`#...`) are not sent to the static web server in HTTP requests, so session tokens do not appear in reverse proxy or CDN access logs.
- Combined with `<meta name="referrer" content="no-referrer" />`, tokens are not exposed via the `Referer` header.
- On startup, `scrubSensitiveUrl` removes `token` from both `#token=` and `?token=` using `history.replaceState` before mounting the SDK.
- `?session_id=` and `?token=` remain supported only as backwards-compatible fallbacks.

Redirect safety:

- `redirect_url` / `redirectUrl` is validated strictly: only `https://` URLs are allowed in production (`http://localhost`, `http://127.0.0.1`, and `http://[::1]` are allowed only when the hosted page itself runs on localhost).
- Schemes such as `javascript:`, `data:`, `vbscript:`, protocol-relative URLs (`//evil.com`), and plain `http://` external hosts are rejected.
- If a redirect URL is rejected, the hosted app displays a warning and shows the completion screen without redirecting.

## SPA Rewrite Configuration

Serve `dist/` with SPA fallback so `/s/{id}` returns `index.html`.

### Nginx

```nginx
server {
  listen 443 ssl http2;
  server_name verify.example.com;

  root /var/www/ekyc-hosted;
  index index.html;

  location / {
    try_files $uri $uri/ /index.html;
  }
}
```

### Caddy

```caddyfile
verify.example.com {
  root * /var/www/ekyc-hosted
  try_files {path} /index.html
  file_server
}
```

## Mobile WebView Notes

- Layout uses `min-height: 100dvh` and `env(safe-area-inset-*)` padding for notched screens and dynamic mobile browser bars.
- Viewport meta keeps pinch-to-zoom enabled (no `user-scalable=no` or `maximum-scale=1`).
- Interactive controls meet a minimum `44px` tap target height and width with visible `:focus-visible` outlines.
- Host applications embedding this flow inside an Android WebView or iOS `WKWebView` must enable JavaScript and camera permissions (`getUserMedia` over HTTPS).
