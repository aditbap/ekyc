import { signCaptureMac } from "./crypto.js";
import type {
  CapturedSelfieFrame,
  CaptureSignals,
  ChallengeResponse,
  ProblemDetails,
  SubmitSessionResponse,
  UploadDocumentResponse,
  UploadSelfieResponse,
} from "./types.js";

export class EkycApiError extends Error {
  public readonly status: number;
  public readonly problem: ProblemDetails;

  constructor(problem: ProblemDetails) {
    super(problem.detail ?? problem.title ?? `HTTP ${problem.status}`);
    this.name = "EkycApiError";
    this.status = problem.status;
    this.problem = problem;
  }
}

export interface EkycClientOptions {
  apiBaseUrl: string;
  sessionId: string;
  sessionToken: string;
  fetchFn?: typeof fetch;
}

function nowUnixSec(): number {
  return Math.floor(Date.now() / 1000);
}

function toBlobPart(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function parseErrorResponse(resp: Response): Promise<EkycApiError> {
  const fallback: ProblemDetails = {
    status: resp.status,
    title: resp.statusText || "Request failed",
  };
  try {
    const contentType = resp.headers.get("content-type") ?? "";
    if (contentType.includes("json")) {
      const body = (await resp.json()) as Partial<ProblemDetails>;
      return new EkycApiError({
        status: typeof body.status === "number" ? body.status : resp.status,
        type: body.type,
        title: body.title ?? fallback.title,
        detail: body.detail,
        trace_id: body.trace_id,
        errors: body.errors,
      });
    }
    const text = await resp.text();
    return new EkycApiError({
      ...fallback,
      detail: text.slice(0, 300) || undefined,
    });
  } catch {
    return new EkycApiError(fallback);
  }
}

export class EkycClient {
  private readonly baseUrl: string;
  private readonly sessionId: string;
  private readonly sessionToken: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: EkycClientOptions) {
    this.baseUrl = options.apiBaseUrl.trim().replace(/\/+$/, "");
    this.sessionId = options.sessionId.trim();
    this.sessionToken = options.sessionToken.trim();
    this.fetchImpl = options.fetchFn ?? globalThis.fetch.bind(globalThis);

    if (!this.baseUrl) {
      throw new Error("apiBaseUrl is required");
    }
    if (!this.sessionId) {
      throw new Error("sessionId is required");
    }
    if (!this.sessionToken) {
      throw new Error("sessionToken is required");
    }
  }

  private endpoint(suffix: string): string {
    return `${this.baseUrl}/v1/sessions/${encodeURIComponent(this.sessionId)}${suffix}`;
  }

  public async getChallenge(): Promise<ChallengeResponse> {
    const resp = await this.fetchImpl(this.endpoint("/challenge"), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${this.sessionToken}`,
        Accept: "application/json",
      },
    });
    if (!resp.ok) {
      throw await parseErrorResponse(resp);
    }
    return (await resp.json()) as ChallengeResponse;
  }

  public async uploadDocument(
    challenge: ChallengeResponse,
    fileBytes: Uint8Array,
    contentType: "image/jpeg" | "image/png" | "image/webp",
    signals: CaptureSignals,
    timestampSec = nowUnixSec(),
  ): Promise<UploadDocumentResponse> {
    const mac = await signCaptureMac(
      challenge.capture_key,
      challenge.nonce,
      fileBytes,
      timestampSec,
    );

    const ext =
      contentType === "image/png"
        ? "png"
        : contentType === "image/webp"
          ? "webp"
          : "jpg";
    const form = new FormData();
    form.append("side", "front");
    form.append(
      "image",
      new Blob([toBlobPart(fileBytes)], { type: contentType }),
      `ktp-front.${ext}`,
    );
    form.append("capture_signals", JSON.stringify(signals));

    const resp = await this.fetchImpl(this.endpoint("/document"), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.sessionToken}`,
        "X-Timestamp": String(Math.trunc(timestampSec)),
        "X-Capture-Mac": mac,
        Accept: "application/json",
      },
      body: form,
    });
    if (!resp.ok) {
      throw await parseErrorResponse(resp);
    }
    return (await resp.json()) as UploadDocumentResponse;
  }

  public async uploadSelfie(
    challenge: ChallengeResponse,
    frames: readonly CapturedSelfieFrame[],
    signals: CaptureSignals,
    timestampSec = nowUnixSec(),
  ): Promise<UploadSelfieResponse> {
    if (frames.length < 3 || frames.length > 30) {
      throw new Error(`Selfie upload requires 3 to 30 frames, got ${frames.length}`);
    }

    const macs: string[] = [];
    const form = new FormData();
    for (let i = 0; i < frames.length; i += 1) {
      const frame = frames[i];
      if (!frame) continue;
      const mac = await signCaptureMac(
        challenge.capture_key,
        challenge.nonce,
        frame.bytes,
        timestampSec,
      );
      macs.push(mac);
      form.append(
        "frames[]",
        new Blob([toBlobPart(frame.bytes)], { type: "image/jpeg" }),
        `frame-${i}.jpg`,
      );
    }
    form.append(
      "frame_meta",
      JSON.stringify(frames.map((f) => f.meta)),
    );
    form.append("capture_signals", JSON.stringify(signals));

    const resp = await this.fetchImpl(this.endpoint("/selfie"), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.sessionToken}`,
        "X-Timestamp": String(Math.trunc(timestampSec)),
        "X-Capture-Mac": macs.join(","),
        Accept: "application/json",
      },
      body: form,
    });
    if (!resp.ok) {
      throw await parseErrorResponse(resp);
    }
    return (await resp.json()) as UploadSelfieResponse;
  }

  public async submitSession(): Promise<SubmitSessionResponse> {
    const resp = await this.fetchImpl(this.endpoint("/submit"), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.sessionToken}`,
        Accept: "application/json",
      },
    });
    if (!resp.ok) {
      throw await parseErrorResponse(resp);
    }
    return (await resp.json()) as SubmitSessionResponse;
  }
}
