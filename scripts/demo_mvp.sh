#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  cat >&2 <<'EOF'
Usage:
  API_KEY=sk_dev_... SECRET=... [WEBHOOK_SECRET=...] [API_BASE=http://localhost:8080] [WEBHOOK_PORT=8099] \
    scripts/demo_mvp.sh <ktp_image> <selfie_dir_or_jpg>
EOF
  exit 2
fi

KTP_IMAGE="$1"
SELFIE_INPUT="$2"
API_BASE="${API_BASE:-http://localhost:8080}"
WEBHOOK_PORT="${WEBHOOK_PORT:-8099}"
WEBHOOK_URL="http://127.0.0.1:${WEBHOOK_PORT}/webhook"

if [[ -z "${API_KEY:-}" || -z "${SECRET:-}" ]]; then
  echo "ERROR: API_KEY and SECRET environment variables must be set." >&2
  exit 2
fi

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found." >&2
    exit 2
  fi
done

if [[ ! -f "$KTP_IMAGE" ]]; then
  echo "ERROR: KTP image not found: $KTP_IMAGE" >&2
  exit 2
fi

SELFIE_FILES=()
if [[ -d "$SELFIE_INPUT" ]]; then
  while IFS= read -r f; do
    SELFIE_FILES+=("$f")
  done < <(find "$SELFIE_INPUT" -maxdepth 1 -type f \( -iname '*.jpg' -o -iname '*.jpeg' \) | sort | head -n 3)
  if [[ ${#SELFIE_FILES[@]} -eq 0 ]]; then
    echo "ERROR: no .jpg/.jpeg files found in directory: $SELFIE_INPUT" >&2
    exit 2
  fi
elif [[ -f "$SELFIE_INPUT" ]]; then
  SELFIE_FILES=("$SELFIE_INPUT")
else
  echo "ERROR: selfie path not found: $SELFIE_INPUT" >&2
  exit 2
fi

# Ensure 3 frames (minimum required by POST /v1/sessions/{id}/selfie)
while [[ ${#SELFIE_FILES[@]} -lt 3 ]]; do
  SELFIE_FILES+=("${SELFIE_FILES[0]}")
done

TMP_DIR="$(mktemp -d)"
WEBHOOK_LOG="$TMP_DIR/webhook.json"
RECEIVER_PID=""

cleanup() {
  if [[ -n "$RECEIVER_PID" ]] && kill -0 "$RECEIVER_PID" >/dev/null 2>&1; then
    kill "$RECEIVER_PID" >/dev/null 2>&1 || true
    wait "$RECEIVER_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Start local webhook receiver on 127.0.0.1:${WEBHOOK_PORT}/webhook
python3 - "$WEBHOOK_PORT" "$WEBHOOK_LOG" "${WEBHOOK_SECRET:-}" <<'PY' &
import hashlib, hmac, http.server, json, sys, time

port = int(sys.argv[1])
out_path = sys.argv[2]
secret = sys.argv[3]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        ts = self.headers.get("X-Ekyc-Timestamp", "")
        sig = self.headers.get("X-Ekyc-Signature", "")
        verified = None
        if secret:
            msg = f"{ts}.".encode("utf-8") + raw
            expected = "v1=" + hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            verified = hmac.compare_digest(expected, sig)
        record = {
            "event": self.headers.get("X-Ekyc-Event"),
            "delivery_id": self.headers.get("X-Ekyc-Delivery"),
            "timestamp": ts,
            "signature": sig,
            "signature_verified": verified,
            "payload": json.loads(raw.decode("utf-8")),
        }
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, fmt, *args):
        pass

http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
RECEIVER_PID=$!

# Wait briefly for webhook receiver to bind
for _ in $(seq 1 20); do
  if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); s.connect(('127.0.0.1', int(sys.argv[1]))); s.close()" "$WEBHOOK_PORT" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

sign_api() {
  local method="$1"
  local path="$2"
  local body="$3"
  local ts="$4"
  python3 - "$SECRET" "$method" "$path" "$ts" "$body" <<'PY'
import hashlib, hmac, sys
secret, method, path, ts, body = sys.argv[1:]
body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
canonical = f"{method}\n{path}\n{ts}\n{body_hash}".encode("utf-8")
print(hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest())
PY
}

capture_mac() {
  local key_b64="$1"
  local nonce_b64="$2"
  local ts="$3"
  shift 3
  python3 - "$key_b64" "$nonce_b64" "$ts" "$@" <<'PY'
import base64, hashlib, hmac, sys

def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)

key = b64url_decode(sys.argv[1])
nonce = b64url_decode(sys.argv[2])
ts = sys.argv[3].encode("utf-8")
macs = []
for path in sys.argv[4:]:
    with open(path, "rb") as f:
        file_hex = hashlib.sha256(f.read()).hexdigest().encode("utf-8")
    macs.append(hmac.new(key, nonce + file_hex + ts, hashlib.sha256).hexdigest())
print(",".join(macs))
PY
}

echo "[1/6] Creating session..."
TS="$(date +%s)"
IDEM_KEY="$(python3 -c 'import uuid; print(uuid.uuid4())')"
CREATE_BODY="$(python3 -c 'import json,sys; print(json.dumps({"reference_id":"demo-mvp-user","workflow":"ktp_selfie","webhook_url":sys.argv[1],"ttl_seconds":900}))' "$WEBHOOK_URL")"
SIG="$(sign_api "POST" "/v1/sessions" "$CREATE_BODY" "$TS")"

CREATE_RESP="$(curl -sfS -X POST "${API_BASE}/v1/sessions" \
  -H "Authorization: Bearer ${API_KEY}" \
  -H "X-Timestamp: ${TS}" \
  -H "X-Signature: ${SIG}" \
  -H "Idempotency-Key: ${IDEM_KEY}" \
  -H "Content-Type: application/json" \
  -d "$CREATE_BODY")"

SESSION_ID="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["id"])' <<<"$CREATE_RESP")"
SESSION_TOKEN="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["session_token"])' <<<"$CREATE_RESP")"
echo "    session_id=${SESSION_ID}"

echo "[2/6] Fetching liveness challenge..."
CHALLENGE_RESP="$(curl -sfS "${API_BASE}/v1/sessions/${SESSION_ID}/challenge" \
  -H "Authorization: Bearer ${SESSION_TOKEN}")"
NONCE_B64="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["nonce"])' <<<"$CHALLENGE_RESP")"
CAPTURE_KEY_B64="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["capture_key"])' <<<"$CHALLENGE_RESP")"

echo "[3/6] Uploading KTP document (${KTP_IMAGE})..."
TS="$(date +%s)"
DOC_MAC="$(capture_mac "$CAPTURE_KEY_B64" "$NONCE_B64" "$TS" "$KTP_IMAGE")"
DOC_RESP="$(curl -sfS -X POST "${API_BASE}/v1/sessions/${SESSION_ID}/document" \
  -H "Authorization: Bearer ${SESSION_TOKEN}" \
  -H "X-Timestamp: ${TS}" \
  -H "X-Capture-Mac: ${DOC_MAC}" \
  -F "side=front" \
  -F "image=@${KTP_IMAGE}")"
echo "    ${DOC_RESP}"

echo "[4/6] Uploading 3 selfie frames..."
TS="$(date +%s)"
SELFIE_MACS="$(capture_mac "$CAPTURE_KEY_B64" "$NONCE_B64" "$TS" "${SELFIE_FILES[@]}")"
FRAME_META='[{"index":0,"ts_ms":0,"step":"neutral"},{"index":1,"ts_ms":150,"step":"neutral"},{"index":2,"ts_ms":300,"step":"neutral"}]'
SELFIE_RESP="$(curl -sfS -X POST "${API_BASE}/v1/sessions/${SESSION_ID}/selfie" \
  -H "Authorization: Bearer ${SESSION_TOKEN}" \
  -H "X-Timestamp: ${TS}" \
  -H "X-Capture-Mac: ${SELFIE_MACS}" \
  -F "frames[]=@${SELFIE_FILES[0]};type=image/jpeg" \
  -F "frames[]=@${SELFIE_FILES[1]};type=image/jpeg" \
  -F "frames[]=@${SELFIE_FILES[2]};type=image/jpeg" \
  -F "frame_meta=${FRAME_META}")"
echo "    ${SELFIE_RESP}"

echo "[5/6] Submitting session..."
SUBMIT_RESP="$(curl -sfS -X POST "${API_BASE}/v1/sessions/${SESSION_ID}/submit" \
  -H "Authorization: Bearer ${SESSION_TOKEN}")"
echo "    ${SUBMIT_RESP}"

echo "[6/6] Polling /v1/sessions/${SESSION_ID}/result..."
RESULT_JSON=""
for _ in $(seq 1 60); do
  TS="$(date +%s)"
  RESULT_PATH="/v1/sessions/${SESSION_ID}/result"
  SIG="$(sign_api "GET" "$RESULT_PATH" "" "$TS")"
  RESP="$(curl -sfS "${API_BASE}${RESULT_PATH}" \
    -H "Authorization: Bearer ${API_KEY}" \
    -H "X-Timestamp: ${TS}" \
    -H "X-Signature: ${SIG}")"
  HAS_DECISION="$(python3 -c 'import json,sys; print("1" if json.loads(sys.stdin.read()).get("decision") is not None else "0")' <<<"$RESP")"
  if [[ "$HAS_DECISION" == "1" ]]; then
    RESULT_JSON="$RESP"
    break
  fi
  sleep 1
done

if [[ -z "$RESULT_JSON" ]]; then
  echo "ERROR: timed out waiting for verification decision." >&2
  exit 1
fi

echo ""
echo "=== Result ==="
python3 -m json.tool <<<"$RESULT_JSON"

# Wait briefly for webhook delivery
for _ in $(seq 1 30); do
  if [[ -f "$WEBHOOK_LOG" ]]; then
    break
  fi
  sleep 0.2
done

echo ""
echo "=== Webhook Received ==="
if [[ -f "$WEBHOOK_LOG" ]]; then
  cat "$WEBHOOK_LOG"
  echo ""
else
  echo "(no webhook received within timeout)"
fi
