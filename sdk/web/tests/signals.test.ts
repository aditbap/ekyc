import { describe, expect, it } from "vitest";
import {
  SDK_VERSION,
  collectCaptureSignals,
  isVirtualCameraLabel,
} from "../src/signals.js";

function makeFakeTrack(label: string): MediaStreamTrack {
  return {
    label,
    getSettings: () => ({ width: 1280, height: 720, facingMode: "user" }),
    getCapabilities: () => ({ width: { min: 320, max: 1920 } }),
  } as unknown as MediaStreamTrack;
}

describe("signals", () => {
  it("flags known virtual camera labels", () => {
    expect(isVirtualCameraLabel("OBS Virtual Camera")).toBe(true);
    expect(isVirtualCameraLabel("ManyCam Video Source")).toBe(true);
    expect(isVirtualCameraLabel("v4l2loopback device")).toBe(true);
    expect(isVirtualCameraLabel("FaceTime HD Camera")).toBe(false);
  });

  it("collects clean web camera telemetry", () => {
    Object.defineProperty(globalThis.navigator, "webdriver", {
      configurable: true,
      value: false,
    });
    const signals = collectCaptureSignals(makeFakeTrack("FaceTime HD Camera"));
    expect(signals.channel).toBe("web");
    expect(signals.sdk_version).toBe(SDK_VERSION);
    expect(signals.camera?.label).toBe("FaceTime HD Camera");
    expect(signals.camera?.facing).toBe("user");
    expect(signals.camera?.settings).toEqual({
      width: 1280,
      height: 720,
      facingMode: "user",
    });
    expect(signals.attestation).toEqual({ type: "none" });
    expect(signals.env_flags).not.toContain("virtual_camera_suspected");
  });

  it("flags webdriver automation as virtual_camera_suspected", () => {
    Object.defineProperty(globalThis.navigator, "webdriver", {
      configurable: true,
      value: true,
    });
    const signals = collectCaptureSignals(makeFakeTrack("FaceTime HD Camera"));
    expect(signals.env_flags).toContain("virtual_camera_suspected");
  });

  it("adds virtual_camera_suspected for OBS camera label", () => {
    const signals = collectCaptureSignals(makeFakeTrack("OBS Virtual Camera"));
    expect(signals.env_flags).toContain("virtual_camera_suspected");
  });
});
