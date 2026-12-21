# @ekyc/web-sdk

TypeScript Web SDK for Indonesian KTP-el and selfie verification capture (`T3.1`).

## Features

- Zero runtime dependencies (uses browser Web Crypto, Canvas, and `getUserMedia`).
- Shadow DOM encapsulation by default (`useShadowDom: true`).
- Guided SVG overlays for KTP-el (`856:540`) and selfie active liveness steps (`turn_left`, `turn_right`, `look_up`, `blink`).
- Local image quality checks matching `crates/ekyc-imaging/src/quality.rs` (Rec. 601 luminance, glare ratio, 3x3 Laplacian variance), with an optional `wasmQuality` hook for the upcoming WASM module (`T3.3`).
- Per-file `X-Capture-Mac` HMAC-SHA256 signing matching `crates/ekyc-security/src/hmac_sig.rs`.
- Untrusted `capture_signals` telemetry collection (`channel: "web"`, camera label, settings, capabilities, virtual-camera detection).
- Full `id-ID` and `en-US` localization with live `aria-live="polite"` announcements, keyboard navigation, and mobile-first responsive layout.

## Scripts

```bash
cd sdk/web
pnpm install
pnpm test       # Vitest unit & DOM tests
pnpm typecheck  # Strict TypeScript check
pnpm build      # ESM, CJS, global IIFE, and .d.ts into dist/
pnpm size       # Verifies gzip bundle size < 250 KB
```

## Example

See [examples/vanilla/README.md](examples/vanilla/README.md) for the standalone vanilla browser demo.
