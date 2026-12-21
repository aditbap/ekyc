# Integration Quickstart

This guide walks through a complete `ktp_selfie` verification flow:

1. Provision a tenant API key and webhook secret.
2. Sign and send `POST /v1/sessions` from your backend.
3. Redirect the end user to the hosted capture URL (or mount `@ekyc/web-sdk`).
4. Receive and verify the completion webhook.
5. Fetch the verification result from `GET /v1/sessions/{id}/result`.

Base URL examples use local development (`http://localhost:8080`). Replace with your HTTPS API origin in staging and production.

## 1. Prerequisites

Your backend needs:

- A tenant API key (`sk_live_<prefix>_<secret>` or dev/sandbox equivalent) with scopes `sessions:write` and `sessions:read`.
- The signing secret portion of the API key to compute `X-Signature`.
- A webhook signing secret configured on the tenant for verifying `X-Ekyc-Signature`.
- An HTTPS endpoint for `redirect_url` and `webhook_url` (outside localhost dev/sandbox).

## 2. Sign Server-to-Server Requests

Every server-to-server call to `/v1/*` requires HMAC-SHA256 authentication:

| Header | Value |
| --- | --- |
| `Authorization` | `Bearer <api_key>` |
| `X-Timestamp` | Current Unix timestamp in seconds (rejected if clock skew exceeds 300 s) |
| `X-Signature` | Lowercase hex `HMAC-SHA256(secret, canonical)` |
| `Idempotency-Key` | Required on all `POST` requests (UUID or ULID, valid for 24 h) |

Canonical string format:

```text
METHOD + "\n" + PATH_WITH_QUERY + "\n" + X-Timestamp + "\n" + hex(SHA256(body))
```

For requests with an empty body (such as `GET`), use the SHA-256 digest of empty bytes `""`:

```text
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Test your signing implementation against [`tests/vectors/hmac.json`](../../tests/vectors/hmac.json).

## 3. Create a Verification Session

```bash
API_KEY="sk_live_ab12cd34_your_secret"
SECRET="your_secret"
TS=$(date +%s)
BODY='{"reference_id":"user-12345","workflow":"ktp_selfie","redirect_url":"https://app.example.com/ekyc/done","locale":"id-ID"}'
BODY_HASH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | awk '{print $2}')
SIG=$(printf 'POST\n/v1/sessions\n%s\n%s' "$TS" "$BODY_HASH" \
  | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')

curl -sS -X POST http://localhost:8080/v1/sessions \
  -H "Authorization: Bearer $API_KEY" \
  -H "X-Timestamp: $TS" \
  -H "X-Signature: $SIG" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d "$BODY"
```

Response (`201 Created`):

```json
{
  "id": "ses_01JF3K8Z9QX7",
  "status": "created",
  "session_token": "v4.public.eyJ...",
  "hosted_url": "https://verify.example.com/s/ses_01JF3K8Z9QX7",
  "expires_at": "2026-12-10T10:15:00Z"
}
```

Do not put PII in `metadata`. It is echoed verbatim and capped at 4 KB.

## 4. Launch the Capture Flow

### Option A: Hosted Verification Flow

Redirect the user's browser to `hosted_url` with the short-lived `session_token` placed in the URL fragment (`#token=`):

```text
https://verify.example.com/s/ses_01JF3K8Z9QX7?redirect_url=https%3A%2F%2Fapp.example.com%2Fekyc%2Fdone&workflow=ktp_selfie&locale=id-ID#token=<session_token>
```

Putting the token in `#token=` prevents reverse proxies, CDNs, and `Referer` headers from logging it. The hosted app scrubs `#token=` from the URL bar immediately via `history.replaceState`.

### Option B: Embedded Web SDK

Mount `@ekyc/web-sdk` directly inside your own page using `sessionId` and `sessionToken`. See [Web SDK](sdk-web.md).

## 5. Handle the Completion Webhook

Once the user submits capture, the worker processes the verification DAG asynchronously and enqueues an outbound webhook event (such as `session.completed` or `session.manual_review`).

Verify `X-Ekyc-Signature` against the raw request body before parsing JSON, and deduplicate deliveries by `X-Ekyc-Delivery` (`delivery_id`). See [Webhooks](webhooks.md) for verification code in TypeScript/Node, Python, Go, and Rust.

## 6. Fetch the Final Result

Call `GET /v1/sessions/{id}/result` with a signed server-to-server request (scope `sessions:read`):

```bash
SESSION_ID="ses_01JF3K8Z9QX7"
PATH_AND_QUERY="/v1/sessions/${SESSION_ID}/result"
TS=$(date +%s)
EMPTY_HASH="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SIG=$(printf 'GET\n%s\n%s\n%s' "$PATH_AND_QUERY" "$TS" "$EMPTY_HASH" \
  | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')

curl -sS "http://localhost:8080${PATH_AND_QUERY}" \
  -H "Authorization: Bearer $API_KEY" \
  -H "X-Timestamp: $TS" \
  -H "X-Signature: $SIG"
```

Before processing completes, the endpoint returns `200` with `"decision": null`. Once completed, inspect `decision.outcome` (`approved`, `rejected`, or `manual_review`), `decision.risk_score`, and `decision.reason_codes`. See [Errors and Reason Codes](errors.md) for every reason code.

By default, `nik` is masked (for example `3171********0001`). Requesting `?unmask=nik` requires both tenant permission and the `pii:read` scope.

## 7. Next Steps

- Test approved, rejected, and manual-review paths without ML hardware using [Sandbox Mode](sandbox.md).
- Review error handling and retry policies in [Errors and Reason Codes](errors.md) and [Webhooks](webhooks.md).
