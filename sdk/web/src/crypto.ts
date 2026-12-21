const textEncoder = new TextEncoder();

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "Web Crypto API (crypto.subtle) is unavailable in this environment. Serve over HTTPS or localhost.",
    );
  }
  return subtle;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i] ?? 0;
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64UrlDecode(input: string): Uint8Array {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return new Uint8Array(0);
  }
  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);

  if (typeof globalThis.atob === "function") {
    const binary = globalThis.atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  // Fallback for non-DOM runtimes without global atob
  const chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < padded.length; i += 1) {
    const ch = padded[i];
    if (ch === "=" || ch === undefined) {
      break;
    }
    const idx = chars.indexOf(ch);
    if (idx < 0) {
      throw new Error("Invalid base64url character");
    }
    buffer = (buffer << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
  const digest = await getSubtle().digest("SHA-256", toArrayBuffer(bytes));
  return bytesToHex(new Uint8Array(digest));
}

export async function hmacSha256Hex(
  keyBytes: Uint8Array,
  message: Uint8Array,
): Promise<string> {
  const subtle = getSubtle();
  const key = await subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await subtle.sign("HMAC", key, toArrayBuffer(message));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Compute `X-Capture-Mac` matching `crates/ekyc-security/src/hmac_sig.rs::sign_capture_mac`:
 * `hex(HMAC-SHA256(capture_key, nonce || utf8(hex(sha256(file))) || utf8(timestamp)))`.
 */
export async function signCaptureMac(
  captureKeyB64Url: string,
  nonceB64Url: string,
  fileBytes: Uint8Array,
  timestampSec: number,
): Promise<string> {
  const keyBytes = base64UrlDecode(captureKeyB64Url);
  if (keyBytes.length !== 32) {
    throw new Error(`Expected 32-byte capture_key, got ${keyBytes.length} bytes`);
  }
  const nonceBytes = base64UrlDecode(nonceB64Url);
  const fileHashHexBytes = textEncoder.encode(await sha256Hex(fileBytes));
  const tsBytes = textEncoder.encode(String(Math.trunc(timestampSec)));

  const msg = new Uint8Array(
    nonceBytes.length + fileHashHexBytes.length + tsBytes.length,
  );
  msg.set(nonceBytes, 0);
  msg.set(fileHashHexBytes, nonceBytes.length);
  msg.set(tsBytes, nonceBytes.length + fileHashHexBytes.length);

  return hmacSha256Hex(keyBytes, msg);
}

/**
 * Compute server-to-server request signature matching `tests/vectors/hmac.json`:
 * `hex(HMAC-SHA256(secret, METHOD + "\n" + PATH_WITH_QUERY + "\n" + timestamp + "\n" + hex(SHA256(body))))`.
 */
export async function signRequest(
  secret: string,
  method: string,
  pathWithQuery: string,
  timestampSec: number,
  body: Uint8Array | string = "",
): Promise<string> {
  const bodyHash = await sha256Hex(body);
  const canonical = `${method}\n${pathWithQuery}\n${Math.trunc(timestampSec)}\n${bodyHash}`;
  return hmacSha256Hex(textEncoder.encode(secret), textEncoder.encode(canonical));
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Verify a webhook signature header (`v1=hex(HMAC-SHA256(secret, "${timestamp}.${rawBody}"))`).
 */
export async function verifyWebhookSignature(
  secret: string,
  timestampSec: number,
  rawBody: Uint8Array | string,
  signatureHeader: string,
  nowUnixSec?: number,
  maxSkewSec = 300,
): Promise<boolean> {
  if (
    nowUnixSec !== undefined &&
    Math.abs(Math.trunc(timestampSec) - Math.trunc(nowUnixSec)) > maxSkewSec
  ) {
    return false;
  }
  if (!signatureHeader.startsWith("v1=")) {
    return false;
  }
  const provided = signatureHeader.slice(3).toLowerCase();
  const bodyBytes =
    typeof rawBody === "string" ? textEncoder.encode(rawBody) : rawBody;
  const prefix = textEncoder.encode(`${Math.trunc(timestampSec)}.`);
  const msg = new Uint8Array(prefix.length + bodyBytes.length);
  msg.set(prefix, 0);
  msg.set(bodyBytes, prefix.length);

  const expected = await hmacSha256Hex(textEncoder.encode(secret), msg);
  return constantTimeEqualHex(expected, provided);
}
