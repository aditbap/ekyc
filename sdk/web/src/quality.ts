import type {
  LocalQualityIssue,
  NikStructureResult,
  QualityAssessment,
  QualityMetrics,
  QualityThresholds,
  WasmQualityModule,
} from "./types.js";

const GLARE_LUMA_THRESHOLD = 250.0;

export const DEFAULT_DOCUMENT_THRESHOLDS: QualityThresholds = {
  minBlurLaplacianVar: 60,
  maxGlareRatio: 0.15,
  minMeanLuminance: 45,
  maxMeanLuminance: 225,
  minWidth: 480,
  minHeight: 300,
};

export const DEFAULT_SELFIE_THRESHOLDS: QualityThresholds = {
  minBlurLaplacianVar: 40,
  maxGlareRatio: 0.2,
  minMeanLuminance: 45,
  maxMeanLuminance: 225,
  minWidth: 240,
  minHeight: 240,
};

/**
 * Compute pixel-level quality metrics matching `crates/ekyc-imaging/src/quality.rs`:
 * Rec. 601 luminance, glare pixel ratio (`>= 250.0`), mean luminance, and 3x3 discrete Laplacian variance.
 */
export function computeQualityMetrics(
  pixels: Uint8Array | Uint8ClampedArray,
  width: number,
  height: number,
  channels: 3 | 4 = 4,
): QualityMetrics {
  if (width <= 0 || height <= 0) {
    throw new Error(`Invalid image dimensions: ${width}x${height}`);
  }
  const totalPixels = width * height;
  const expectedLen = totalPixels * channels;
  if (pixels.length < expectedLen) {
    throw new Error(
      `Pixel buffer too small: expected ${expectedLen} bytes, got ${pixels.length}`,
    );
  }

  const luma = new Float32Array(totalPixels);
  let lumaSum = 0;
  let glareCount = 0;

  for (let i = 0; i < totalPixels; i += 1) {
    const offset = i * channels;
    const r = pixels[offset] ?? 0;
    const g = pixels[offset + 1] ?? 0;
    const b = pixels[offset + 2] ?? 0;
    const y = 0.299 * r + 0.587 * g + 0.114 * b;
    luma[i] = y;
    lumaSum += y;
    if (y >= GLARE_LUMA_THRESHOLD) {
      glareCount += 1;
    }
  }

  const meanLuminance = lumaSum / totalPixels;
  const glareRatio = glareCount / totalPixels;

  if (width < 3 || height < 3) {
    return {
      blurLaplacianVar: 0,
      glareRatio,
      meanLuminance,
    };
  }

  const interiorCount = (width - 2) * (height - 2);
  let lapSum = 0;
  let lapSqSum = 0;

  for (let row = 1; row < height - 1; row += 1) {
    const rowAbove = (row - 1) * width;
    const rowCur = row * width;
    const rowBelow = (row + 1) * width;
    for (let col = 1; col < width - 1; col += 1) {
      const center = luma[rowCur + col] ?? 0;
      const up = luma[rowAbove + col] ?? 0;
      const down = luma[rowBelow + col] ?? 0;
      const left = luma[rowCur + col - 1] ?? 0;
      const right = luma[rowCur + col + 1] ?? 0;
      const resp = up + down + left + right - 4 * center;
      lapSum += resp;
      lapSqSum += resp * resp;
    }
  }

  const lapMean = lapSum / interiorCount;
  const variance = Math.max(0, lapSqSum / interiorCount - lapMean * lapMean);

  return {
    blurLaplacianVar: variance,
    glareRatio,
    meanLuminance,
  };
}

/**
 * Evaluate a frame against quality thresholds, delegating metric computation to an
 * optional WASM module (T3.3) when provided.
 */
export function evaluateFrameQuality(
  pixels: Uint8Array | Uint8ClampedArray,
  width: number,
  height: number,
  thresholds: QualityThresholds = DEFAULT_DOCUMENT_THRESHOLDS,
  channels: 3 | 4 = 4,
  wasmModule?: WasmQualityModule,
  sourceWidth = width,
  sourceHeight = height,
): QualityAssessment {
  let metrics: QualityMetrics;
  let source: "wasm" | "js" = "js";

  if (wasmModule) {
    const input =
      pixels instanceof Uint8Array
        ? pixels
        : new Uint8Array(pixels.buffer, pixels.byteOffset, pixels.byteLength);
    const out = wasmModule.compute_quality_metrics(input, width, height, channels);
    metrics = {
      blurLaplacianVar: out.blur_laplacian_var,
      glareRatio: out.glare_ratio,
      meanLuminance: out.mean_luminance,
    };
    source = "wasm";
  } else {
    metrics = computeQualityMetrics(pixels, width, height, channels);
  }

  const issues: LocalQualityIssue[] = [];
  if (sourceWidth < thresholds.minWidth || sourceHeight < thresholds.minHeight) {
    issues.push("too_small");
  }
  if (metrics.meanLuminance < thresholds.minMeanLuminance) {
    issues.push("too_dark");
  } else if (metrics.meanLuminance > thresholds.maxMeanLuminance) {
    issues.push("too_bright");
  }
  if (metrics.glareRatio > thresholds.maxGlareRatio) {
    issues.push("glare");
  }
  if (metrics.blurLaplacianVar < thresholds.minBlurLaplacianVar) {
    issues.push("blur");
  }

  return {
    ok: issues.length === 0,
    metrics,
    issues,
    source,
  };
}

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

/**
 * Pure client-side Indonesian NIK structural validator matching `ekyc-core::nik` rules
 * (region table membership is validated authoritatively server-side or via WASM in T3.3).
 */
export function validateNikStructure(rawNik: string): NikStructureResult {
  const nik = rawNik.trim();
  if (!/^\d{16}$/.test(nik)) {
    return { valid: false, reason: "format" };
  }

  const province = nik.slice(0, 2);
  const regency = nik.slice(0, 4);
  const district = nik.slice(0, 6);
  const rawDay = Number.parseInt(nik.slice(6, 8), 10);
  const month = Number.parseInt(nik.slice(8, 10), 10);
  const yy = Number.parseInt(nik.slice(10, 12), 10);
  const serial = nik.slice(12, 16);

  const isFemale = rawDay > 40;
  const day = isFemale ? rawDay - 40 : rawDay;

  if (rawDay >= 32 && rawDay <= 40) {
    return { valid: false, reason: "birth_date" };
  }
  if (day < 1 || day > 31 || month < 1 || month > 12) {
    return { valid: false, reason: "birth_date" };
  }

  const valid1900 = isValidCalendarDate(1900 + yy, month, day);
  const valid2000 = isValidCalendarDate(2000 + yy, month, day);
  if (!valid1900 && !valid2000) {
    return { valid: false, reason: "birth_date" };
  }

  if (serial === "0000") {
    return { valid: false, reason: "serial" };
  }

  return {
    valid: true,
    province,
    regency,
    district,
    day,
    month,
    yy,
    isFemale,
    gender: isFemale ? "female" : "male",
    serial,
  };
}
