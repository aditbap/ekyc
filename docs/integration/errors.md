# Errors and Reason Codes

This reference documents both HTTP API errors (RFC 9457) and verification decision reason codes emitted by the pipeline DAG.

## HTTP Error Format (RFC 9457)

All error responses from the `api` service use `Content-Type: application/problem+json` and follow `ProblemDetails` in [`services/api/src/error.rs`](../../services/api/src/error.rs):

```json
{
  "type": "https://docs.ekyc.local/errors/validation",
  "title": "Validation failed",
  "status": 422,
  "detail": "One or more fields failed validation",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "errors": [
    {
      "field": "workflow",
      "code": "enum"
    }
  ]
}
```

Include `trace_id` when contacting support or inspecting service logs. The `errors` array is present only for `422` validation errors.

## HTTP Status and Problem Slug Catalog

| HTTP Status | `type` Slug | Title | When Returned | Retry Guidance |
| --- | --- | --- | --- | --- |
| `400` | `bad-request` | Bad request | Malformed JSON or unreadable request syntax | Fix request payload; do not retry unchanged |
| `401` | `unauthorized` | Unauthorized | Missing or invalid API key, HMAC signature, timestamp skew (> 300 s), PASETO token, or `X-Capture-Mac` | Fix credentials or clock skew |
| `403` | `forbidden` | Forbidden | Missing scope or attempting to access another tenant's session | Check API key scopes and tenant ownership |
| `404` | `not-found` | Not found | Session or resource ID does not exist | Verify the resource ID |
| `409` | `invalid-state` | Conflict | Action is invalid for the current session status (for example cancelling an approved session) | Check session status before retrying |
| `409` | `idempotency-mismatch` | Conflict | Reused `Idempotency-Key` with a different request body | Generate a new `Idempotency-Key` for a new request |
| `409` | `incomplete-capture` | Conflict | `POST /submit` called before required document or selfie uploads exist | Complete missing uploads first |
| `410` | `session-expired` | Session expired | Session TTL elapsed | Create a new session |
| `413` | `payload-too-large` | Payload too large | Uploaded file exceeds limit (10 MB document, 2 MB per selfie frame) | Compress or resize the image |
| `415` | `unsupported-media` | Unsupported media type | File magic bytes are not JPEG, PNG, or WebP | Convert image to JPEG, PNG, or WebP |
| `422` | `validation` | Validation failed | One or more fields failed validation (`errors[]` lists `{ field, code }`) | Fix reported fields |
| `429` | `rate-limited` | Rate limit exceeded | Tenant or session rate limit hit (includes `Retry-After` header) | Wait for `Retry-After` seconds and retry |
| `500` | `internal` | Internal server error | Unexpected server error (details logged server-side only) | Retry with backoff; escalate with `trace_id` |
| `503` | `unavailable` | Service unavailable | Downstream dependency unavailable | Retry with exponential backoff |

## Pipeline Decision `ReasonCode` Values

Every `ReasonCode` defined in [`crates/ekyc-core/src/reason.rs`](../../crates/ekyc-core/src/reason.rs) serialized as `SCREAMING_SNAKE_CASE`. Default actions below reflect [`policies/default-financial.yaml`](../../policies/default-financial.yaml) (policy v2); custom tenant policies may override them.

| Reason Code | Meaning | Default Policy Action |
| --- | --- | --- |
| `LIVENESS_FAILED` | Passive or active presentation attack detection failed | `rejected` |
| `INJECTION_DETECTED` | Stream replay, timing anomaly, or virtual camera injection detected | `rejected` |
| `FACE_MISMATCH` | Selfie face embedding does not match the document portrait | `rejected` |
| `FACE_BORDERLINE` | Face similarity falls between reject and accept thresholds | `manual_review` |
| `DOCUMENT_FORGED` | Document shows strong signs of digital forgery or tampering | `rejected` |
| `DOCUMENT_RECAPTURED` | Document was photographed from a screen or printed copy | `rejected` |
| `NIK_INVALID` | NIK failed structural, birth date, serial, or Kepmendagri region validation | `rejected` |
| `NIK_DOB_MISMATCH` | NIK-encoded birth date does not match printed KTP birth date | Check-level fail (policy-dependent) |
| `NIK_GENDER_MISMATCH` | NIK-encoded gender does not match printed KTP gender | Check-level fail (policy-dependent) |
| `NIK_ADDRESS_MISMATCH` | NIK region code does not match printed address/province/city | Check-level fail (policy-dependent) |
| `MRZ_INVALID` | Passport TD3 MRZ lines missing, malformed, or failed ICAO Doc 9303 check-digit verification (`passport_selfie` workflow) | `rejected` |
| `DUPLICATE_FACE` | Face matches an already-verified different identity or blocked session in 1:N index | `manual_review` |
| `DUPLICATE_DOCUMENT` | Document SHA-256 or perceptual hash matches another session | `manual_review` |
| `LOW_QUALITY` | Image blur, glare, luminance, framing, or face quality is insufficient | `rejected` |
| `MODULE_ERROR` | Internal check module errored or timed out (fails closed) | `manual_review` |

Notes:

- Clients must ignore unknown `reason_codes` and error slugs so additive updates remain backwards-compatible.
- `MODULE_ERROR` always fails closed to `manual_review` so transient ML or database errors never auto-approve a session.
