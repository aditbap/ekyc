import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mountEkyc } from "../src/widget.js";

const CHALLENGE = {
  nonce: Buffer.from(new Uint8Array(16).fill(3)).toString("base64url"),
  capture_key: Buffer.from(new Uint8Array(32).fill(4)).toString("base64url"),
  steps: ["turn_left", "blink", "turn_right"],
  flash_sequence: null,
  expires_at: "2099-01-01T00:00:00Z",
};

function makeFetchMock(): typeof fetch {
  return vi.fn(async (input) => {
    const url = String(input);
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
        JSON.stringify({ artifact_ids: ["art_1", "art_2", "art_3"], face_found: true }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ status: "submitted" }), {
      status: 202,
      headers: { "content-type": "application/json" },
    });
  });
}

async function flushAsync(ticks = 6): Promise<void> {
  for (let i = 0; i < ticks; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

describe("mountEkyc widget", () => {
  const stopSpy = vi.fn();

  beforeEach(() => {
    stopSpy.mockReset();

    Object.defineProperty(globalThis.navigator, "mediaDevices", {
      configurable: true,
      value: {
        getUserMedia: vi.fn(async () => ({
          getTracks: () => [{ stop: stopSpy, label: "FaceTime HD Camera" }],
          getVideoTracks: () => [
            {
              stop: stopSpy,
              label: "FaceTime HD Camera",
              getSettings: () => ({ width: 1280, height: 720, facingMode: "user" }),
              getCapabilities: () => ({}),
            },
          ],
        })),
        enumerateDevices: vi.fn(async () => [
          { kind: "videoinput", deviceId: "cam-1", label: "FaceTime HD Camera" },
        ]),
      },
    });

    Object.defineProperty(HTMLMediaElement.prototype, "srcObject", {
      configurable: true,
      get() {
        return (this as { _mockSrcObj?: unknown })._mockSrcObj ?? null;
      },
      set(val: unknown) {
        (this as { _mockSrcObj?: unknown })._mockSrcObj = val;
      },
    });
    vi.spyOn(HTMLMediaElement.prototype, "play").mockResolvedValue(undefined);
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
      drawImage: vi.fn(),
      getImageData: (_x: number, _y: number, w: number, h: number) => ({
        data: new Uint8ClampedArray(w * h * 4).fill(120),
      }),
    } as unknown as CanvasRenderingContext2D);
    vi.spyOn(HTMLCanvasElement.prototype, "toBlob").mockImplementation((cb) => {
      cb(new Blob([new Uint8Array([0xff, 0xd8, 0xff, 0xe0])], { type: "image/jpeg" }));
    });
    if (!URL.createObjectURL) {
      URL.createObjectURL = vi.fn(() => "blob:mock");
    } else {
      vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock");
    }
    if (!URL.revokeObjectURL) {
      URL.revokeObjectURL = vi.fn();
    } else {
      vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    }
  });

  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("completes ktp_only flow and switches locale cleanly", async () => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const onComplete = vi.fn();

    const handle = mountEkyc({
      container,
      apiBaseUrl: "http://localhost:8080",
      sessionId: "ses_ktp_only",
      sessionToken: "v4.public.tok",
      workflow: "ktp_only",
      locale: "id-ID",
      useShadowDom: false,
      fetchFn: makeFetchMock(),
      onComplete,
    });

    expect(handle.getStep()).toBe("intro");
    expect(container.querySelector("[aria-live='polite']")).not.toBeNull();

    // Switch locale ID -> EN
    const langBtn = Array.from(container.querySelectorAll("button")).find(
      (b) => b.textContent === "EN",
    )!;
    langBtn.click();
    expect(container.querySelector(".ekyc-title")?.textContent).toBe("Identity Verification");

    // Start -> document capture
    const startBtn = container.querySelector(".ekyc-btn-primary") as HTMLButtonElement;
    startBtn.click();
    await flushAsync();
    expect(handle.getStep()).toBe("document");

    // Capture -> preview
    const capBtn = container.querySelector(".ekyc-btn-primary") as HTMLButtonElement;
    expect(capBtn.disabled).toBe(false);
    capBtn.click();
    await flushAsync();
    expect(handle.getStep()).toBe("document_preview");

    // Use photo -> upload -> submit -> complete
    const useBtn = container.querySelector(".ekyc-btn-primary") as HTMLButtonElement;
    useBtn.click();
    await flushAsync(10);
    expect(handle.getStep()).toBe("complete");
    expect(onComplete).toHaveBeenCalledWith(
      expect.objectContaining({
        sessionId: "ses_ktp_only",
        status: "submitted",
        documentArtifactId: "art_doc_1",
      }),
    );

    handle.destroy();
    expect(stopSpy).toHaveBeenCalled();
  });

  it("handles camera permission denied with accessible error alert and cancel dialog Escape", async () => {
    const err = Object.assign(new Error("denied"), { name: "NotAllowedError" });
    (globalThis.navigator.mediaDevices.getUserMedia as ReturnType<typeof vi.fn>).mockRejectedValueOnce(err);

    const container = document.createElement("div");
    document.body.appendChild(container);
    const handle = mountEkyc({
      container,
      apiBaseUrl: "http://localhost:8080",
      sessionId: "ses_perm",
      sessionToken: "v4.public.tok",
      workflow: "ktp_selfie",
      useShadowDom: false,
      fetchFn: makeFetchMock(),
    });

    (container.querySelector(".ekyc-btn-primary") as HTMLButtonElement).click();
    await flushAsync();
    expect(handle.getStep()).toBe("error");
    expect(container.querySelector("[role='alert']")?.textContent).toContain("Izin kamera ditolak");

    // Cancel dialog opens and closes with Escape
    const cancelBtn = Array.from(container.querySelectorAll("button")).find(
      (b) => b.textContent === "Batal",
    )!;
    cancelBtn.click();
    expect(container.querySelector("[role='dialog']")).not.toBeNull();
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    expect(container.querySelector("[role='dialog']")).toBeNull();

    handle.destroy();
  });

  it("stops active camera tracks on destroy()", async () => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const handle = mountEkyc({
      container,
      apiBaseUrl: "http://localhost:8080",
      sessionId: "ses_destroy",
      sessionToken: "v4.public.tok",
      workflow: "selfie_only",
      useShadowDom: false,
      fetchFn: makeFetchMock(),
    });

    (container.querySelector(".ekyc-btn-primary") as HTMLButtonElement).click();
    await flushAsync();
    expect(handle.getStep()).toBe("selfie");

    handle.destroy();
    expect(stopSpy).toHaveBeenCalled();
    expect(container.innerHTML).toBe("");
  });
});
