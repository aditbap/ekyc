import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_DOCUMENT_THRESHOLDS,
  computeQualityMetrics,
  evaluateFrameQuality,
  validateNikStructure,
} from "../src/quality.js";
import type { WasmQualityModule } from "../src/types.js";

const nikVectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../../tests/vectors/nik.json"), "utf8"),
) as {
  parse_cases: Array<{
    name: string;
    nik: string;
    expected: {
      status: "ok" | "err";
      error?: string;
      gender?: "male" | "female";
      day?: number;
      month?: number;
      yy?: number;
    };
  }>;
};

describe("quality", () => {
  it("matches Rust ekyc-imaging flat and checkerboard Laplacian metrics", () => {
    const w = 32;
    const h = 32;
    const flat = new Uint8Array(w * h * 3).fill(128);
    const flatQ = computeQualityMetrics(flat, w, h, 3);
    expect(Math.abs(flatQ.blurLaplacianVar)).toBeLessThan(1e-6);
    expect(Math.abs(flatQ.meanLuminance - 128)).toBeLessThan(1e-4);
    expect(Math.abs(flatQ.glareRatio)).toBeLessThan(1e-6);

    const checkerRgba = new Uint8Array(w * h * 4);
    for (let y = 0; y < h; y += 1) {
      for (let x = 0; x < w; x += 1) {
        const v = (x + y) % 2 === 0 ? 200 : 40;
        const idx = (y * w + x) * 4;
        checkerRgba[idx] = v;
        checkerRgba[idx + 1] = v;
        checkerRgba[idx + 2] = v;
        checkerRgba[idx + 3] = 255;
      }
    }
    const sharpQ = computeQualityMetrics(checkerRgba, w, h, 4);
    expect(sharpQ.blurLaplacianVar).toBeGreaterThan(1000);
  });

  it("detects glare ratio, darkness, brightness, and small dimensions", () => {
    const w = 10;
    const h = 10;
    const data = new Uint8Array(w * h * 3).fill(100);
    for (let i = 0; i < 20; i += 1) {
      data[i * 3] = 255;
      data[i * 3 + 1] = 255;
      data[i * 3 + 2] = 255;
    }
    const q = computeQualityMetrics(data, w, h, 3);
    expect(Math.abs(q.glareRatio - 0.2)).toBeLessThan(1e-5);

    const assessment = evaluateFrameQuality(
      data,
      w,
      h,
      DEFAULT_DOCUMENT_THRESHOLDS,
      3,
    );
    expect(assessment.ok).toBe(false);
    expect(assessment.source).toBe("js");
    expect(assessment.issues).toContain("too_small");
    expect(assessment.issues).toContain("glare");
  });

  it("delegates to optional WASM module when supplied", () => {
    const wasmModule: WasmQualityModule = {
      compute_quality_metrics: vi.fn(() => ({
        blur_laplacian_var: 150,
        glare_ratio: 0.01,
        mean_luminance: 130,
      })),
    };
    const buf = new Uint8ClampedArray(64 * 64 * 4).fill(120);
    const res = evaluateFrameQuality(
      buf,
      64,
      64,
      DEFAULT_DOCUMENT_THRESHOLDS,
      4,
      wasmModule,
      1280,
      720,
    );
    expect(wasmModule.compute_quality_metrics).toHaveBeenCalledTimes(1);
    expect(res.source).toBe("wasm");
    expect(res.ok).toBe(true);
    expect(res.issues).toEqual([]);
  });

  it("agrees with tests/vectors/nik.json structural cases (excluding region lookup)", () => {
    let checked = 0;
    for (const tc of nikVectors.parse_cases) {
      if (tc.expected.error === "region") {
        // Region code table membership is checked server-side or via WASM in T3.3.
        continue;
      }
      checked += 1;
      const res = validateNikStructure(tc.nik);
      if (tc.expected.status === "ok") {
        expect(res.valid, tc.name).toBe(true);
        expect(res.gender, tc.name).toBe(tc.expected.gender);
        expect(res.day, tc.name).toBe(tc.expected.day);
        expect(res.month, tc.name).toBe(tc.expected.month);
        expect(res.yy, tc.name).toBe(tc.expected.yy);
      } else {
        expect(res.valid, tc.name).toBe(false);
        expect(res.reason, tc.name).toBe(tc.expected.error);
      }
    }
    expect(checked).toBeGreaterThan(10);
  });
});
