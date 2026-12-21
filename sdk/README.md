# `sdk/` — Client Capture SDKs

Client-side SDKs for camera guidance, local quality checks, active liveness prompts, capture telemetry, and `X-Capture-Mac` request signing:

| SDK | Status | Description |
|---|---|---|
| [web/](web/README.md) | Complete (`T3.1`) | `@ekyc/web-sdk` zero-dependency TypeScript SDK (ESM, CJS, global IIFE, Shadow DOM UI, `id-ID`/`en-US`) + [vanilla example](web/examples/vanilla/README.md) |
| `android/` | Planned (`T3.4`) | Native Kotlin + CameraX + Play Integrity SDK |
| `ios/` | Planned (`T3.5`) | Native Swift + AVFoundation + App Attest SDK |

## Quick Commands (Web SDK)

```bash
cd sdk/web
pnpm install
pnpm test      # Vitest unit & DOM tests
pnpm build     # Outputs dist/index.js, dist/index.cjs, dist/ekyc-web-sdk.global.js, dist/*.d.ts
pnpm size      # Checks gzip bundle size < 250 KB
```
