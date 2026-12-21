import type { CameraSignals, CaptureSignals } from "./types.js";

export const SDK_VERSION = "0.1.0";

/**
 * Virtual camera label keywords matching `crates/ekyc-face/src/injection.rs`.
 */
const VIRTUAL_CAMERA_KEYWORDS: readonly string[] = [
  "obs",
  "virtual",
  "manycam",
  "snap camera",
  "droidcam",
  "iriun",
  "epoccam",
  "camtwist",
  "splitcam",
  "xsplit",
  "youcam",
  "mmhmm",
  "loom",
  "v4l2loopback",
];

export function isVirtualCameraLabel(label: string): boolean {
  const lower = label.toLowerCase();
  return VIRTUAL_CAMERA_KEYWORDS.some((kw) => lower.includes(kw));
}

function detectPlatformSummary(): { os: string; model?: string } {
  const nav = globalThis.navigator;
  if (!nav) {
    return { os: "unknown" };
  }
  const ua = nav.userAgent ?? "";
  let os = "unknown";
  if (/Android/i.test(ua)) {
    os = "android";
  } else if (/iPhone|iPad|iPod/i.test(ua)) {
    os = "ios";
  } else if (/Mac OS X|Macintosh/i.test(ua)) {
    os = "macos";
  } else if (/Windows/i.test(ua)) {
    os = "windows";
  } else if (/Linux/i.test(ua)) {
    os = "linux";
  }
  return { os };
}

function extractCameraSignals(track?: MediaStreamTrack | null): CameraSignals | undefined {
  if (!track) {
    return undefined;
  }
  const label = typeof track.label === "string" && track.label.trim().length > 0
    ? track.label.trim()
    : undefined;

  let settings: Record<string, unknown> | undefined;
  if (typeof track.getSettings === "function") {
    const rawSettings = track.getSettings();
    if (rawSettings && typeof rawSettings === "object") {
      settings = { ...rawSettings } as Record<string, unknown>;
    }
  }

  let capabilities: Record<string, unknown> | undefined;
  if (typeof track.getCapabilities === "function") {
    try {
      const rawCaps = track.getCapabilities();
      if (rawCaps && typeof rawCaps === "object") {
        capabilities = { ...rawCaps } as Record<string, unknown>;
      }
    } catch {
      // Safari/older browsers may throw if track is ended.
    }
  }

  const facing =
    typeof settings?.facingMode === "string" ? settings.facingMode : undefined;

  const out: CameraSignals = {};
  if (label !== undefined) out.label = label;
  if (facing !== undefined) out.facing = facing;
  if (settings !== undefined) out.settings = settings;
  if (capabilities !== undefined) out.capabilities = capabilities;
  return out;
}

/**
 * Collect untrusted client capture telemetry sent alongside document/selfie uploads.
 * The server treats these signals as risk-increasing hints only.
 */
export function collectCaptureSignals(
  track?: MediaStreamTrack | null,
  extraEnvFlags: readonly string[] = [],
): CaptureSignals {
  const camera = extractCameraSignals(track);
  const envFlags: string[] = [];

  if (camera?.label && isVirtualCameraLabel(camera.label)) {
    envFlags.push("virtual_camera_suspected");
  }
  if (globalThis.navigator?.webdriver === true) {
    envFlags.push("virtual_camera_suspected");
  }
  for (const flag of extraEnvFlags) {
    const normalized = flag.trim().toLowerCase();
    if (normalized.length > 0 && !envFlags.includes(normalized)) {
      envFlags.push(normalized);
    }
  }

  const dedupedFlags = Array.from(new Set(envFlags));

  const signals: CaptureSignals = {
    channel: "web",
    sdk_version: SDK_VERSION,
    device: detectPlatformSummary(),
    attestation: { type: "none" },
    env_flags: dedupedFlags,
  };
  if (camera) {
    signals.camera = camera;
  }
  return signals;
}
