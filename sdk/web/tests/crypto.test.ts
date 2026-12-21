import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  base64UrlDecode,
  bytesToHex,
  hmacSha256Hex,
  sha256Hex,
  signCaptureMac,
  signRequest,
  verifyWebhookSignature,
} from "../src/crypto.js";

const hmacVectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../../tests/vectors/hmac.json"), "utf8"),
) as {
  request_signing: {
    secret: string;
    method: string;
    path_with_query: string;
    timestamp: number;
    body: string;
    body_sha256: string;
    signature: string;
  };
  webhook_signing: {
    secret: string;
    timestamp: number;
    body: string;
    signature: string;
  };
};

describe("crypto", () => {
  it("matches tests/vectors/hmac.json request_signing", async () => {
    const v = hmacVectors.request_signing;
    expect(await sha256Hex(v.body)).toBe(v.body_sha256);
    const sig = await signRequest(
      v.secret,
      v.method,
      v.path_with_query,
      v.timestamp,
      v.body,
    );
    expect(sig).toBe(v.signature);
  });

  it("matches tests/vectors/hmac.json webhook_signing and rejects stale/bad sig", async () => {
    const v = hmacVectors.webhook_signing;
    expect(
      await verifyWebhookSignature(v.secret, v.timestamp, v.body, v.signature, v.timestamp + 10),
    ).toBe(true);
    expect(
      await verifyWebhookSignature(v.secret, v.timestamp, v.body, v.signature, v.timestamp + 301),
    ).toBe(false);
    expect(
      await verifyWebhookSignature(
        v.secret,
        v.timestamp,
        v.body,
        "v1=0000000000000000000000000000000000000000000000000000000000000000",
        v.timestamp,
      ),
    ).toBe(false);
  });

  it("computes X-Capture-Mac identically to Rust ekyc_security::hmac_sig::sign_capture_mac", async () => {
    const keyBytes = new Uint8Array(32).fill(0x2a);
    const nonceBytes = new Uint8Array(16).fill(0x07);
    const fileBytes = new TextEncoder().encode("synthetic-ktp-image-bytes");
    const ts = 1765330000;

    // Encode raw base64url without padding
    const b64url = (bytes: Uint8Array): string =>
      Buffer.from(bytes).toString("base64url");

    const actual = await signCaptureMac(b64url(keyBytes), b64url(nonceBytes), fileBytes, ts);

    const fileHexBytes = new TextEncoder().encode(await sha256Hex(fileBytes));
    const tsBytes = new TextEncoder().encode(String(ts));
    const canonical = new Uint8Array(
      nonceBytes.length + fileHexBytes.length + tsBytes.length,
    );
    canonical.set(nonceBytes, 0);
    canonical.set(fileHexBytes, nonceBytes.length);
    canonical.set(tsBytes, nonceBytes.length + fileHexBytes.length);
    const expected = await hmacSha256Hex(keyBytes, canonical);

    expect(actual).toBe(expected);
    expect(bytesToHex(base64UrlDecode(b64url(nonceBytes)))).toBe("07".repeat(16));
  });

  it("rejects capture_key with wrong length", async () => {
    const badKey = Buffer.from(new Uint8Array(16)).toString("base64url");
    const nonce = Buffer.from(new Uint8Array(16)).toString("base64url");
    await expect(
      signCaptureMac(badKey, nonce, new Uint8Array([1, 2, 3]), 1700000000),
    ).rejects.toThrow("Expected 32-byte capture_key");
  });
});
