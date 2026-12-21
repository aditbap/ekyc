import http from "k6/http";
import crypto from "k6/crypto";
import encoding from "k6/encoding";
import { check, sleep } from "k6";
import { Rate, Trend } from "k6/metrics";

// End-to-end session flow load test:
//   1. POST /v1/sessions (API key + HMAC-SHA256)
//   2. GET  /v1/sessions/{id}/challenge (PASETO session token)
//   3. POST /v1/sessions/{id}/document (multipart + X-Capture-Mac)
//   4. POST /v1/sessions/{id}/selfie (multipart 3 JPEG frames + X-Capture-Mac)
//   5. POST /v1/sessions/{id}/submit
//   6. Poll GET /v1/sessions/{id} until terminal status
//
// Enforces ARCHITECTURE.md §13 NFR targets:
//   - Pipeline completion p95 < 5000ms
//   - Flow error rate < 0.5% (0.005)

const BASE_URL = (__ENV.EKYC_BASE_URL || "http://localhost:8080").replace(/\/+$/, "");
const API_KEY = __ENV.EKYC_API_KEY || "";
const API_SECRET = __ENV.EKYC_API_SECRET || extractSecretFromApiKey(API_KEY);
const POLL_INTERVAL_SECS = Number(__ENV.POLL_INTERVAL_SECS || 0.25);
const POLL_TIMEOUT_SECS = Number(__ENV.POLL_TIMEOUT_SECS || 30);

const TERMINAL_STATUSES = {
  approved: true,
  rejected: true,
  manual_review: true,
  expired: true,
  cancelled: true,
};

// Optional fixture files loaded in init context; falls back to minimal valid 1x1 JPEG.
const DEFAULT_JPEG_B64 =
  "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q==";

const DOC_BYTES = __ENV.EKYC_DOC_IMAGE
  ? open(__ENV.EKYC_DOC_IMAGE, "b")
  : encoding.b64decode(DEFAULT_JPEG_B64, "std");

const SELFIE_BYTES = __ENV.EKYC_SELFIE_IMAGE
  ? open(__ENV.EKYC_SELFIE_IMAGE, "b")
  : encoding.b64decode(DEFAULT_JPEG_B64, "std");

const flowErrors = new Rate("session_flow_errors");
const pipelineDurationMs = new Trend("pipeline_completion_ms", true);

export const options = {
  scenarios: {
    session_flow: {
      executor: "ramping-vus",
      startVUs: 1,
      stages: [
        { duration: __ENV.RAMP_UP || "30s", target: Number(__ENV.VUS || 4) },
        { duration: __ENV.STEADY || "2m", target: Number(__ENV.VUS || 4) },
        { duration: __ENV.RAMP_DOWN || "15s", target: 0 },
      ],
      gracefulRampDown: "30s",
    },
  },
  thresholds: {
    pipeline_completion_ms: ["p(95)<5000"],
    http_req_failed: ["rate<0.005"],
    session_flow_errors: ["rate<0.005"],
  },
};

function extractSecretFromApiKey(rawKey) {
  if (!rawKey.startsWith("sk_")) return "";
  const rest = rawKey.slice(3);
  const firstSep = rest.indexOf("_");
  if (firstSep < 0) return "";
  const secondSep = rest.indexOf("_", firstSep + 1);
  if (secondSep < 0) return "";
  return rest.slice(secondSep + 1);
}

function signRequest(method, pathWithQuery, timestamp, bodyStr) {
  const bodyHash = crypto.sha256(bodyStr, "hex");
  const canonical = `${method}\n${pathWithQuery}\n${timestamp}\n${bodyHash}`;
  return crypto.hmac("sha256", API_SECRET, canonical, "hex");
}

function signCaptureMac(captureKeyBuf, nonceBuf, fileBytesBuf, timestamp) {
  // Matches crates/ekyc-security/src/hmac_sig.rs:
  //   hex(HMAC-SHA256(capture_key, nonce || hex(sha256(file)) || ts))
  const fileHashHex = crypto.sha256(fileBytesBuf, "hex");
  const hasher = crypto.createHMAC("sha256", captureKeyBuf);
  hasher.update(nonceBuf);
  hasher.update(fileHashHex);
  hasher.update(timestamp.toString());
  return hasher.digest("hex");
}

function concatBuffers(buffers) {
  let total = 0;
  for (let i = 0; i < buffers.length; i += 1) {
    total += buffers[i].byteLength;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < buffers.length; i += 1) {
    const view = new Uint8Array(buffers[i]);
    merged.set(view, offset);
    offset += view.byteLength;
  }
  return merged.buffer;
}

function uuidv4() {
  const hex = crypto.randomBytes(16, "hex");
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    "4" + hex.slice(13, 16),
    ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16) + hex.slice(17, 20),
    hex.slice(20, 32),
  ].join("-");
}

function apiAuthHeaders(method, pathWithQuery, bodyStr, includeIdempotency) {
  const ts = Math.floor(Date.now() / 1000).toString();
  const sig = signRequest(method, pathWithQuery, ts, bodyStr);
  const headers = {
    Authorization: `Bearer ${API_KEY}`,
    "X-Timestamp": ts,
    "X-Signature": sig,
    "Content-Type": "application/json",
  };
  if (includeIdempotency) {
    headers["Idempotency-Key"] = uuidv4();
  }
  return headers;
}

export function setup() {
  if (!API_KEY || !API_SECRET) {
    throw new Error(
      "Missing EKYC_API_KEY (format sk_<env>_<prefix8>_<secret32>) or EKYC_API_SECRET"
    );
  }
}

export default function () {
  // 1. Create session
  const createPath = "/v1/sessions";
  const createBody = JSON.stringify({
    reference_id: `k6-flow-${__VU}-${__ITER}`,
    workflow: "ktp_selfie",
    ttl_seconds: 900,
  });

  const createRes = http.post(`${BASE_URL}${createPath}`, createBody, {
    headers: apiAuthHeaders("POST", createPath, createBody, true),
    tags: { step: "create_session" },
  });

  let sessionId = "";
  let sessionToken = "";
  const createdOk = check(createRes, {
    "create status 201": (r) => r.status === 201,
    "create returned session_token": (r) => {
      try {
        const body = r.json();
        sessionId = body.id || "";
        sessionToken = body.session_token || "";
        return sessionId.startsWith("ses_") && sessionToken.startsWith("v4.public.");
      } catch (_err) {
        return false;
      }
    },
  });
  if (!createdOk) {
    flowErrors.add(1);
    return;
  }

  // 2. Fetch liveness challenge
  const challengeRes = http.get(`${BASE_URL}/v1/sessions/${sessionId}/challenge`, {
    headers: { Authorization: `Bearer ${sessionToken}` },
    tags: { step: "challenge" },
  });

  let nonceBuf = null;
  let captureKeyBuf = null;
  let steps = [];
  const challengeOk = check(challengeRes, {
    "challenge status 200": (r) => r.status === 200,
    "challenge returned keys": (r) => {
      try {
        const body = r.json();
        nonceBuf = encoding.b64decode(body.nonce, "rawurl");
        captureKeyBuf = encoding.b64decode(body.capture_key, "rawurl");
        steps = Array.isArray(body.steps) ? body.steps : [];
        return nonceBuf.byteLength > 0 && captureKeyBuf.byteLength === 32;
      } catch (_err) {
        return false;
      }
    },
  });
  if (!challengeOk) {
    flowErrors.add(1);
    return;
  }

  // 3. Upload document front image with X-Capture-Mac
  const docTs = Math.floor(Date.now() / 1000);
  const docMac = signCaptureMac(captureKeyBuf, nonceBuf, DOC_BYTES, docTs);
  const docRes = http.post(
    `${BASE_URL}/v1/sessions/${sessionId}/document`,
    {
      side: "front",
      image: http.file(DOC_BYTES, "ktp_front.jpg", "image/jpeg"),
    },
    {
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        "X-Timestamp": docTs.toString(),
        "X-Capture-Mac": docMac,
      },
      tags: { step: "upload_document" },
    }
  );
  const docOk = check(docRes, {
    "document upload status 201": (r) => r.status === 201,
  });
  if (!docOk) {
    flowErrors.add(1);
    return;
  }

  // 4. Upload 3 selfie frames with a single X-Capture-Mac over concatenated frame bytes
  // (supported by services/api/src/routes/sessions.rs upload_selfie).
  const frames = [SELFIE_BYTES, SELFIE_BYTES, SELFIE_BYTES];
  const frameMeta = JSON.stringify([
    { index: 0, ts_ms: 0, step: "neutral" },
    { index: 1, ts_ms: 400, step: steps[0] || "blink" },
    { index: 2, ts_ms: 800, step: steps[1] || "turn_left" },
  ]);
  const selfieTs = Math.floor(Date.now() / 1000);
  const selfieMac = signCaptureMac(
    captureKeyBuf,
    nonceBuf,
    concatBuffers(frames),
    selfieTs
  );
  const selfieRes = http.post(
    `${BASE_URL}/v1/sessions/${sessionId}/selfie`,
    {
      "frames[]": [
        http.file(frames[0], "frame_0.jpg", "image/jpeg"),
        http.file(frames[1], "frame_1.jpg", "image/jpeg"),
        http.file(frames[2], "frame_2.jpg", "image/jpeg"),
      ],
      frame_meta: frameMeta,
    },
    {
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        "X-Timestamp": selfieTs.toString(),
        "X-Capture-Mac": selfieMac,
      },
      tags: { step: "upload_selfie" },
    }
  );
  const selfieOk = check(selfieRes, {
    "selfie upload status 201": (r) => r.status === 201,
  });
  if (!selfieOk) {
    flowErrors.add(1);
    return;
  }

  // 5. Submit session for asynchronous pipeline processing
  const submitStartedAt = Date.now();
  const submitRes = http.post(
    `${BASE_URL}/v1/sessions/${sessionId}/submit`,
    null,
    {
      headers: { Authorization: `Bearer ${sessionToken}` },
      tags: { step: "submit" },
    }
  );
  const submitOk = check(submitRes, {
    "submit status 202": (r) => r.status === 202,
  });
  if (!submitOk) {
    flowErrors.add(1);
    return;
  }

  // 6. Poll GET /v1/sessions/{id} until terminal status
  const statusPath = `/v1/sessions/${sessionId}`;
  const deadline = submitStartedAt + POLL_TIMEOUT_SECS * 1000;
  let terminalStatus = "";
  while (Date.now() < deadline) {
    sleep(POLL_INTERVAL_SECS);
    const pollRes = http.get(`${BASE_URL}${statusPath}`, {
      headers: apiAuthHeaders("GET", statusPath, "", false),
      tags: { step: "poll_status" },
    });
    if (pollRes.status !== 200) {
      continue;
    }
    try {
      const st = pollRes.json("status");
      if (TERMINAL_STATUSES[st]) {
        terminalStatus = st;
        break;
      }
    } catch (_err) {
      // retry until timeout
    }
  }

  const elapsedMs = Date.now() - submitStartedAt;
  const completedOk = check(terminalStatus, {
    "reached terminal status before timeout": (s) => s.length > 0,
  });
  if (completedOk) {
    pipelineDurationMs.add(elapsedMs);
  }
  flowErrors.add(!completedOk);
}
