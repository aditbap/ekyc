# eKYC Integration Documentation

Guides for integrating backend services, browser clients, and automated test suites with the eKYC v1 API.

## Guides

- [Quickstart](quickstart.md): End-to-end integration flow from API key signing through session creation, hosted capture, webhook handling, and result retrieval.
- [Webhooks](webhooks.md): Event payloads, headers, retry schedule, idempotency, and HMAC-SHA256 verification examples in TypeScript/Node, Python, Go, and Rust.
- [Web SDK](sdk-web.md): Embedding `@ekyc/web-sdk`, `mountEkyc` options, lifecycle events, `#token=` security, and Content Security Policy (CSP) requirements.
- [Errors and Reason Codes](errors.md): RFC 9457 `application/problem+json` response format, HTTP status code catalog, and all pipeline `ReasonCode` values.
- [Sandbox Mode](sandbox.md): Running `EKYC_ENV=sandbox` with deterministic mock engines and RGB image trigger rules.

## Related References

- [API Specification](../API_SPEC.md): Full HTTP contract for `/v1/*` and `/internal/*`.
- [OpenAPI Schema](../openapi.json): Machine-readable API schema generated from code.
- [Hosted Verification Flow](../../apps/hosted/README.md): Standalone capture app wrapping `@ekyc/web-sdk`.
- [Shared HMAC Test Vectors](../../tests/vectors/hmac.json): Canonical test vectors for request signing and webhook signature verification.
