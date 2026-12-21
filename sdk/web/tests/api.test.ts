import { describe, expect, it, vi } from "vitest";
import { EkycApiError, EkycClient } from "../src/api.js";
import { signCaptureMac } from "../src/crypto.js";
import type { ChallengeResponse } from "../src/types.js";

const CHALLENGE: ChallengeResponse = {
  nonce: Buffer.from(new Uint8Array(16).fill(1)).toString("base64url"),
  capture_key: Buffer.from(new Uint8Array(32).fill(2)).toString("base64url"),
  steps: ["turn_left", "blink", "turn_right"],
  flash_sequence: null,
  expires_at: "2099-01-01T00:00:00Z",
};

describe("EkycClient", () => {
  it("sends signed document upload, comma-joined selfie MACs, and submit", async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchMock: typeof fetch = vi.fn(async (input, init = {}) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.endsWith("/challenge")) {
        return new Response(JSON.stringify(CHALLENGE), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/document")) {
        return new Response(
          JSON.stringify({ artifact_id: "art_doc_1", quality: { ok: true, issues: [] } }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/selfie")) {
        return new Response(
          JSON.stringify({
            artifact_ids: ["art_s1", "art_s2", "art_s3"],
            face_found: true,
          }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ status: "submitted" }), {
        status: 202,
        headers: { "content-type": "application/json" },
      });
    });

    const client = new EkycClient({
      apiBaseUrl: "http://localhost:8080/",
      sessionId: "ses_123",
      sessionToken: "v4.public.test",
      fetchFn: fetchMock,
    });

    const ch = await client.getChallenge();
    expect(ch.steps).toEqual(["turn_left", "blink", "turn_right"]);

    const docBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);
    const ts = 1765330000;
    const signals = { channel: "web" as const, sdk_version: "0.1.0", env_flags: [] };
    const docRes = await client.uploadDocument(ch, docBytes, "image/jpeg", signals, ts);
    expect(docRes.artifact_id).toBe("art_doc_1");

    const docCall = calls[1]!;
    const docHeaders = docCall.init.headers as Record<string, string>;
    expect(docHeaders.Authorization).toBe("Bearer v4.public.test");
    expect(docHeaders["X-Timestamp"]).toBe(String(ts));
    expect(docHeaders["X-Capture-Mac"]).toBe(
      await signCaptureMac(ch.capture_key, ch.nonce, docBytes, ts),
    );
    const docBody = docCall.init.body as FormData;
    expect(docBody.get("side")).toBe("front");
    expect(docBody.get("capture_signals")).toBe(JSON.stringify(signals));

    const frames = [0, 1, 2].map((i) => ({
      bytes: new Uint8Array([0xff, 0xd8, 0xff, i]),
      meta: { index: i, ts_ms: i * 180, step: "neutral" as const },
    }));
    const selfieRes = await client.uploadSelfie(ch, frames, signals, ts);
    expect(selfieRes.face_found).toBe(true);

    const selfieCall = calls[2]!;
    const selfieHeaders = selfieCall.init.headers as Record<string, string>;
    const macParts = selfieHeaders["X-Capture-Mac"]!.split(",");
    expect(macParts).toHaveLength(3);
    for (let i = 0; i < 3; i += 1) {
      expect(macParts[i]).toBe(
        await signCaptureMac(ch.capture_key, ch.nonce, frames[i]!.bytes, ts),
      );
    }

    const submitRes = await client.submitSession();
    expect(submitRes.status).toBe("submitted");
  });

  it("parses RFC 9457 ProblemDetails into EkycApiError", async () => {
    const fetchMock: typeof fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          type: "https://docs.example.com/errors/unauthorized",
          title: "Unauthorized",
          status: 401,
          detail: "invalid X-Capture-Mac",
          trace_id: "trace-abc",
        }),
        {
          status: 401,
          headers: { "content-type": "application/problem+json" },
        },
      );
    });

    const client = new EkycClient({
      apiBaseUrl: "http://localhost:8080",
      sessionId: "ses_123",
      sessionToken: "v4.public.test",
      fetchFn: fetchMock,
    });

    try {
      await client.submitSession();
      expect.unreachable("expected EkycApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(EkycApiError);
      const apiErr = err as EkycApiError;
      expect(apiErr.status).toBe(401);
      expect(apiErr.message).toBe("invalid X-Capture-Mac");
      expect(apiErr.problem.trace_id).toBe("trace-abc");
    }
  });
});
