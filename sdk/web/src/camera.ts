export type CameraErrorCode =
  | "not_supported"
  | "permission_denied"
  | "not_found"
  | "in_use"
  | "unknown";

export class CameraError extends Error {
  public readonly code: CameraErrorCode;

  constructor(code: CameraErrorCode, message: string) {
    super(message);
    this.name = "CameraError";
    this.code = code;
  }
}

export interface CapturedFrameSample {
  bytes: Uint8Array;
  width: number;
  height: number;
}

export interface PixelSample {
  pixels: Uint8ClampedArray;
  width: number;
  height: number;
  sourceWidth: number;
  sourceHeight: number;
}

function classifyMediaError(err: unknown): CameraError {
  if (err instanceof CameraError) {
    return err;
  }
  const name =
    err && typeof err === "object" && "name" in err
      ? String((err as { name: unknown }).name)
      : "";
  const msg = err instanceof Error ? err.message : String(err);

  if (name === "NotAllowedError" || name === "PermissionDeniedError") {
    return new CameraError("permission_denied", msg || "Camera permission denied");
  }
  if (name === "NotFoundError" || name === "DevicesNotFoundError") {
    return new CameraError("not_found", msg || "No camera device found");
  }
  if (name === "NotReadableError" || name === "TrackStartError") {
    return new CameraError("in_use", msg || "Camera is already in use");
  }
  return new CameraError("unknown", msg || "Failed to start camera");
}

function blobToUint8Array(blob: Blob): Promise<Uint8Array> {
  return blob.arrayBuffer().then((buf) => new Uint8Array(buf));
}

export class CameraController {
  private stream: MediaStream | null = null;
  private videoEl: HTMLVideoElement | null = null;
  private currentFacing: "user" | "environment" = "user";

  public async listVideoDevices(): Promise<MediaDeviceInfo[]> {
    const md = globalThis.navigator?.mediaDevices;
    if (!md || typeof md.enumerateDevices !== "function") {
      return [];
    }
    try {
      const all = await md.enumerateDevices();
      return all.filter((d) => d.kind === "videoinput");
    } catch {
      return [];
    }
  }

  public getActiveTrack(): MediaStreamTrack | null {
    if (!this.stream) {
      return null;
    }
    return this.stream.getVideoTracks()[0] ?? null;
  }

  public async start(
    videoEl: HTMLVideoElement,
    facingMode: "user" | "environment",
    deviceId?: string,
  ): Promise<MediaStreamTrack> {
    const md = globalThis.navigator?.mediaDevices;
    if (!md || typeof md.getUserMedia !== "function") {
      throw new CameraError(
        "not_supported",
        "navigator.mediaDevices.getUserMedia is not available",
      );
    }

    this.stop();
    this.videoEl = videoEl;
    this.currentFacing = facingMode;

    // Required for inline autoplay on iOS Safari.
    videoEl.setAttribute("playsinline", "");
    videoEl.setAttribute("autoplay", "");
    videoEl.muted = true;
    videoEl.playsInline = true;

    const baseVideo: MediaTrackConstraints = {
      width: { ideal: 1280 },
      height: { ideal: 720 },
    };
    if (deviceId) {
      baseVideo.deviceId = { exact: deviceId };
    } else {
      baseVideo.facingMode = { ideal: facingMode };
    }

    let stream: MediaStream;
    try {
      stream = await md.getUserMedia({ audio: false, video: baseVideo });
    } catch (err) {
      const errName =
        err && typeof err === "object" && "name" in err
          ? String((err as { name: unknown }).name)
          : "";
      if (errName === "OverconstrainedError" && !deviceId) {
        try {
          stream = await md.getUserMedia({ audio: false, video: true });
        } catch (fallbackErr) {
          throw classifyMediaError(fallbackErr);
        }
      } else {
        throw classifyMediaError(err);
      }
    }

    this.stream = stream;
    videoEl.srcObject = stream;
    try {
      await videoEl.play();
    } catch {
      // Some browsers resolve srcObject immediately or delay play() until user gesture.
    }

    const track = stream.getVideoTracks()[0];
    if (!track) {
      this.stop();
      throw new CameraError("not_found", "Stream returned no video track");
    }
    return track;
  }

  public async switchCamera(deviceId: string): Promise<MediaStreamTrack> {
    if (!this.videoEl) {
      throw new CameraError("unknown", "Camera has not been started");
    }
    return this.start(this.videoEl, this.currentFacing, deviceId);
  }

  public samplePixels(maxWidth = 320): PixelSample | null {
    const video = this.videoEl;
    if (!video) {
      return null;
    }
    const sourceWidth = video.videoWidth || 640;
    const sourceHeight = video.videoHeight || 480;
    if (sourceWidth <= 0 || sourceHeight <= 0) {
      return null;
    }

    const scale = Math.min(1, maxWidth / sourceWidth);
    const width = Math.max(16, Math.round(sourceWidth * scale));
    const height = Math.max(16, Math.round(sourceHeight * scale));

    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) {
      return null;
    }
    ctx.drawImage(video, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);
    return {
      pixels: imageData.data,
      width,
      height,
      sourceWidth,
      sourceHeight,
    };
  }

  public async captureJpeg(
    maxBytes: number,
    initialQuality = 0.88,
    maxDimension = 1280,
  ): Promise<CapturedFrameSample> {
    const video = this.videoEl;
    if (!video) {
      throw new CameraError("unknown", "Camera is not active");
    }
    const sourceWidth = video.videoWidth || 640;
    const sourceHeight = video.videoHeight || 480;

    const scale = Math.min(1, maxDimension / Math.max(sourceWidth, sourceHeight));
    const width = Math.max(16, Math.round(sourceWidth * scale));
    const height = Math.max(16, Math.round(sourceHeight * scale));

    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Could not acquire 2D canvas context");
    }
    ctx.drawImage(video, 0, 0, width, height);

    let quality = initialQuality;
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const blob = await new Promise<Blob>((resolve, reject) => {
        canvas.toBlob(
          (b) => {
            if (b) {
              resolve(b);
            } else {
              reject(new Error("Canvas failed to encode JPEG frame"));
            }
          },
          "image/jpeg",
          quality,
        );
      });
      const bytes = await blobToUint8Array(blob);
      if (bytes.byteLength <= maxBytes || attempt === 3) {
        return { bytes, width, height };
      }
      quality = Math.max(0.45, quality - 0.14);
    }

    throw new Error("Failed to capture frame within size limit");
  }

  public stop(): void {
    if (this.stream) {
      for (const track of this.stream.getTracks()) {
        try {
          track.stop();
        } catch {
          // Ignore stop errors during teardown.
        }
      }
      this.stream = null;
    }
    if (this.videoEl) {
      this.videoEl.srcObject = null;
    }
  }
}
