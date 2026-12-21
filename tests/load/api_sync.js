import http from "k6/http";
import crypto from "k6/crypto";
import { check, sleep } from "k6";
import { Rate } from "k6/metrics";

// Load test for authenticated synchronous API endpoints:
//   POST /v1/sessions
//   GET  /v1/sessions/{id}
//
// Enforces ARCHITECTURE.md §13 NFR targets:
//   - API synchronous p95 latency < 150ms
//   - Error rate < 0.5% (0.005)

const BASE_URL = (__ENV.EKYC_BASE_URL || "http://localhost:8080").replace(/\/+$/, "");
const API_KEY = __ENV.EKYC_API_KEY || "";
const API_SECRET = __ENV.EKYC_API_SECRET || extractSecretFromApiKey(API_KEY);
const WORKFLOW = __ENV.EKYC_WORKFLOW || "ktp_selfie";

const syncErrors = new Rate("sync_api_errors");

export const options = {
  scenarios: {
    sync_api: {
      executor: "ramping-vus",
      startVUs: 1,
      stages: [
        { duration: __ENV.RAMP_UP || "30s", target: Number(__ENV.VUS || 10) },
        { duration: __ENV.STEADY || "1m", target: Number(__ENV.VUS || 10) },
        { duration: __ENV.RAMP_DOWN || "15s", target: 0 },
      ],
      gracefulRampDown: "10s",
    },
  },
  thresholds: {
    http_req_duration: ["p(95)<150"],
    http_req_failed: ["rate<0.005"],
    sync_api_errors: ["rate<0.005"],
  },
};

function extractSecretFromApiKey(rawKey) {
  // Format: sk_{env}_{prefix8}_{secret32}
  if (!rawKey.startsWith("sk_")) {
    return "";
  }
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

function authHeaders(method, pathWithQuery, bodyStr, includeIdempotency) {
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
  const createPath = "/v1/sessions";
  const createBody = JSON.stringify({
    reference_id: `k6-sync-${__VU}-${__ITER}`,
    workflow: WORKFLOW,
    ttl_seconds: 600,
  });

  const createRes = http.post(`${BASE_URL}${createPath}`, createBody, {
    headers: authHeaders("POST", createPath, createBody, true),
    tags: { endpoint: "create_session" },
  });

  let sessionId = "";
  let createOk = check(createRes, {
    "create session status is 201": (r) => r.status === 201,
    "create session returns id": (r) => {
      try {
        const parsed = r.json();
        sessionId = parsed && parsed.id ? parsed.id : "";
        return sessionId.startsWith("ses_");
      } catch (_err) {
        return false;
      }
    },
  });
  syncErrors.add(!createOk);

  if (sessionId) {
    const getPath = `/v1/sessions/${sessionId}`;
    const getRes = http.get(`${BASE_URL}${getPath}`, {
      headers: authHeaders("GET", getPath, "", false),
      tags: { endpoint: "get_session" },
    });

    const getOk = check(getRes, {
      "get session status is 200": (r) => r.status === 200,
      "get session matches id": (r) => {
        try {
          return r.json("id") === sessionId;
        } catch (_err) {
          return false;
        }
      },
    });
    syncErrors.add(!getOk);
  }

  sleep(Number(__ENV.SLEEP_SECS || 0.2));
}
