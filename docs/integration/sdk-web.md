# Web SDK (`@ekyc/web-sdk`)

Embed the KTP-el document and selfie capture UI directly inside your web application using `mountEkyc` from `@ekyc/web-sdk`.

## Install and Build

From the monorepo root:

```bash
pnpm --dir sdk/web install
pnpm --dir sdk/web build
```

Artifacts are emitted to `sdk/web/dist/` (ESM, CJS, global IIFE, and TypeScript declarations).

## Mounting the Widget

```ts
import { mountEkyc } from "@ekyc/web-sdk";

const container = document.getElementById("ekyc-container");
if (!container) {
  throw new Error("Missing #ekyc-container element");
}

const handle = mountEkyc({
  container,
  apiBaseUrl: "https://api.example.com",
  sessionId: "ses_01JF3K8Z9QX7",
  sessionToken: "v4.public.eyJ...",
  workflow: "ktp_selfie",
  locale: "id-ID",
  allowLocaleSwitch: true,
  useShadowDom: true,
  onEvent(event) {
    console.log(event.type, event.step, event.data);
  },
  onComplete(result) {
    console.log("submitted", result.sessionId, result.status);
  },
  onCancel() {
    console.log("user cancelled");
  },
  onError(error) {
    console.error("capture error", error.message);
  },
});

// Later, to tear down DOM nodes, timers, and camera streams:
handle.destroy();
```

## `mountEkyc` Options

Exact options matching `EkycWidgetOptions` in [`sdk/web/src/types.ts`](../../sdk/web/src/types.ts):

| Option | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `container` | `HTMLElement` | yes | - | Target DOM element where the widget mounts |
| `apiBaseUrl` | `string` | yes | - | Base URL of the eKYC API (for example `https://api.example.com`) |
| `sessionId` | `string` | yes | - | Session ID (`ses_...`) returned by `POST /v1/sessions` |
| `sessionToken` | `string` | yes | - | Short-lived PASETO v4 session token bound to this session |
| `workflow` | `"ktp_selfie" \| "ktp_only" \| "selfie_only"` | no | `"ktp_selfie"` | Verification workflow matching the created session |
| `locale` | `"id-ID" \| "en-US"` | no | `"id-ID"` | Initial UI locale |
| `allowLocaleSwitch` | `boolean` | no | `true` | Show the inline language switcher |
| `redirectUrl` | `string` | no | - | Optional URL navigated to after submission completes |
| `useShadowDom` | `boolean` | no | `true` | Render inside an open Shadow DOM for style isolation |
| `wasmQuality` | `WasmQualityModule` | no | - | Optional WASM quality module; falls back to pure TypeScript checks |
| `documentQualityThresholds` | `Partial<QualityThresholds>` | no | SDK defaults | Override local document quality thresholds |
| `selfieQualityThresholds` | `Partial<QualityThresholds>` | no | SDK defaults | Override local selfie quality thresholds |
| `fetchFn` | `typeof fetch` | no | `window.fetch` | Custom `fetch` implementation for testing or proxying |
| `onEvent` | `(event: EkycEvent) => void` | no | - | Lifecycle callback (never contains raw images or session tokens) |
| `onComplete` | `(result: EkycCompleteResult) => void` | no | - | Called after `POST /v1/sessions/{id}/submit` succeeds |
| `onCancel` | `() => void` | no | - | Called when the user confirms cancellation |
| `onError` | `(error: Error) => void` | no | - | Called on recoverable or fatal errors |

### Returned Handle (`EkycWidgetHandle`)

- `getStep(): WidgetStep` returns the active step (`intro`, `document`, `document_preview`, `selfie`, `submitting`, `complete`, `error`).
- `setLocale(locale: Locale)` switches between `id-ID` and `en-US` at runtime.
- `destroy()` stops camera streams, clears timers, and unmounts the widget.

## Events (`EkycEvent`)

Every event passed to `onEvent` has `{ type, step, data? }`:

| `type` | Trigger |
| --- | --- |
| `step_change` | Widget transitioned to a new `WidgetStep` |
| `challenge_loaded` | Active liveness challenge fetched from `/challenge` |
| `document_uploaded` | KTP image uploaded via `POST /document` |
| `selfie_uploaded` | Selfie frames uploaded via `POST /selfie` |
| `submitted` | Session submitted for backend verification |
| `error` | Recoverable or fatal error occurred |
| `cancelled` | User confirmed cancellation |

`onComplete` receives `{ sessionId, status, documentArtifactId?, selfieArtifactIds?, faceFound? }`.

## `#token=` Security

Never pass `sessionToken` in a query string (`?token=`) on public pages.

- URL fragments (`#token=...`) are never transmitted to your web server in HTTP request lines, preventing tokens from leaking into reverse proxy or CDN access logs.
- Pair fragment delivery with `<meta name="referrer" content="no-referrer" />` (or `Referrer-Policy: no-referrer`) so the token is never leaked in `Referer` headers.
- Read the token from `window.location.hash` on startup and strip it immediately using `history.replaceState` before mounting the widget.
- Never place tenant API keys (`sk_live_...`) or webhook secrets in browser code. Only short-lived PASETO session tokens belong client-side.

The standalone hosted app (`apps/hosted`) implements these rules by default. See [`apps/hosted/README.md`](../../apps/hosted/README.md).

## Content Security Policy (CSP) Requirements

If your site enforces a strict CSP, allow the following directives for `@ekyc/web-sdk`:

```text
default-src 'self';
script-src 'self';
style-src 'self' 'unsafe-inline';
img-src 'self' blob: data:;
media-src 'self' blob:;
connect-src 'self' https://api.example.com;
frame-ancestors 'none';
```

Notes:

- `style-src 'unsafe-inline'` is needed because the widget injects its stylesheet into the Shadow DOM via a `<style>` element (set `useShadowDom: false` and self-host styles only if you need to drop `'unsafe-inline'`).
- `img-src blob:` is required for the local document preview rendered with `URL.createObjectURL`.
- `media-src blob:` supports camera stream playback across browsers.
- `connect-src` must include the exact `apiBaseUrl` origin.
- Camera capture (`navigator.mediaDevices.getUserMedia`) requires a secure context (`https://` or `http://localhost`).
- If you embed inside an iframe, add `allow="camera"` on the `<iframe>` tag.

## Runtime Features

- Zero runtime dependencies (uses Web Crypto API, Canvas, and `getUserMedia`).
- Signs each uploaded file with `X-Capture-Mac` (`HMAC-SHA256(capture_key, nonce || hex(sha256(file)) || X-Timestamp)`).
- Performs local Rec. 601 luminance, glare ratio, and 3x3 Laplacian variance checks before upload.
- Sends untrusted `capture_signals` telemetry (`channel: "web"`, camera label, settings, capabilities, virtual-camera checks).
- Supports keyboard navigation, Escape-to-close on the cancel dialog, and `aria-live="polite"` status announcements.
