# Webhooks

The `webhook` dispatcher sends signed HTTP `POST` requests to the session's `webhook_url` (or the tenant default) when session lifecycle events occur.

## Headers

Every webhook request includes:

| Header | Description |
| --- | --- |
| `Content-Type` | `application/json` |
| `X-Ekyc-Event` | Event name (for example `session.completed`) |
| `X-Ekyc-Delivery` | Unique delivery ID (`whd_...`), unchanged across retries |
| `X-Ekyc-Timestamp` | Unix timestamp in seconds when this attempt was signed |
| `X-Ekyc-Signature` | `v1=<lowercase_hex_hmac_sha256>` |

## Events

| Event | Trigger |
| --- | --- |
| `session.submitted` | User completed capture and submitted the session |
| `session.completed` | Engine reached a final `approved` or `rejected` decision |
| `session.manual_review` | Engine routed the session to manual review |
| `session.reviewed` | Reviewer issued a manual `approved` or `rejected` decision |
| `session.expired` | Session TTL elapsed without submission |

## Payload Example

```json
{
  "event": "session.completed",
  "delivery_id": "whd_01JF3K9A2BC4",
  "session_id": "ses_01JF3K8Z9QX7",
  "reference_id": "user-12345",
  "status": "approved",
  "occurred_at": "2026-12-10T10:03:41Z"
}
```

## Delivery, Retries, and Idempotency

- Your endpoint must respond with any `2xx` status code within 10 seconds.
- Redirects are not followed.
- Non-`2xx` responses and timeouts trigger retries using the default schedule: 1 minute, 5 minutes, 30 minutes, 2 hours, and 12 hours.
- After exhausting retries, the delivery is marked failed (DLQ).
- Treat deliveries as at-least-once and deduplicate using `X-Ekyc-Delivery` (or `delivery_id` in the body).
- Reject timestamps older or newer than 300 seconds from your server clock.
- Always compute the HMAC over the **raw** request body bytes before JSON parsing or re-serialization.

## Signature Formula

```text
signed_payload = X-Ekyc-Timestamp + "." + raw_body_bytes
expected       = "v1=" + lowercase_hex(HMAC-SHA256(webhook_secret, signed_payload))
```

Compare signatures with a constant-time equality function. Shared test vector: [`tests/vectors/hmac.json`](../../tests/vectors/hmac.json) (`webhook_signing`).

## Verification Examples

### TypeScript / Node.js

```ts
import crypto from "node:crypto";

const MAX_SKEW_SECS = 300;

export function verifyWebhookSignature(
  rawBody: Buffer,
  timestampHeader: string,
  signatureHeader: string,
  secret: string,
  nowUnixSecs: number = Math.floor(Date.now() / 1000),
): boolean {
  const ts = Number(timestampHeader);
  if (!Number.isInteger(ts) || Math.abs(nowUnixSecs - ts) > MAX_SKEW_SECS) {
    return false;
  }
  if (!signatureHeader.startsWith("v1=")) {
    return false;
  }

  const mac = crypto.createHmac("sha256", secret);
  mac.update(`${timestampHeader}.`);
  mac.update(rawBody);
  const expected = Buffer.from(`v1=${mac.digest("hex")}`, "utf8");
  const provided = Buffer.from(signatureHeader, "utf8");

  return (
    expected.length === provided.length &&
    crypto.timingSafeEqual(expected, provided)
  );
}
```

### Python

```python
import hashlib
import hmac
import time

MAX_SKEW_SECS = 300


def verify_webhook_signature(
    raw_body: bytes,
    timestamp_header: str,
    signature_header: str,
    secret: str,
    now_unix: int | None = None,
) -> bool:
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False

    current = int(time.time()) if now_unix is None else now_unix
    if abs(current - ts) > MAX_SKEW_SECS:
        return False

    if not signature_header.startswith("v1="):
        return False

    payload = timestamp_header.encode("utf-8") + b"." + raw_body
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    expected = f"v1={digest}"
    return hmac.compare_digest(expected, signature_header)
```

### Go

```go
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"time"
)

const maxSkewSecs = 300

func VerifyWebhookSignature(
	rawBody []byte,
	timestampHeader string,
	signatureHeader string,
	secret string,
	now time.Time,
) bool {
	ts, err := strconv.ParseInt(timestampHeader, 10, 64)
	if err != nil {
		return false
	}
	if math.Abs(float64(now.Unix()-ts)) > maxSkewSecs {
		return false
	}
	if !strings.HasPrefix(signatureHeader, "v1=") {
		return false
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestampHeader))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expected := "v1=" + hex.EncodeToString(mac.Sum(nil))

	return hmac.Equal([]byte(expected), []byte(signatureHeader))
}
```

### Rust

If your service depends on the workspace `ekyc-security` crate, call `ekyc_security::hmac_sig::verify_webhook` directly. Otherwise:

```rust
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

const MAX_SKEW_SECS: u64 = 300;

pub fn verify_webhook_signature(
    raw_body: &[u8],
    timestamp: i64,
    now_unix: i64,
    signature_header: &str,
    secret: &str,
) -> bool {
    if timestamp.abs_diff(now_unix) > MAX_SKEW_SECS {
        return false;
    }
    let Some(provided_hex) = signature_header.strip_prefix("v1=") else {
        return false;
    };
    let Ok(provided) = hex::decode(provided_hex) else {
        return false;
    };

    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let expected = mac.finalize().into_bytes();

    expected.len() == provided.len() && bool::from(expected.as_slice().ct_eq(&provided))
}
```

## SSRF Policy

In production (`env = "prod"`), the webhook service refuses private, loopback, link-local, and non-HTTPS target URLs (`allow_private_targets = false` is enforced at startup). For local integration testing, `config/sandbox.toml` enables `allow_private_targets = true`.
