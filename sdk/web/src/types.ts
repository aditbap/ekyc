export type Workflow = "ktp_selfie" | "ktp_only" | "selfie_only";

export type Locale = "id-ID" | "en-US";

export type ChallengeStep = "turn_left" | "turn_right" | "look_up" | "blink";

export type FrameStep = "neutral" | ChallengeStep;

export type CaptureChannel = "web" | "android_native" | "ios_native" | "api";

export interface ChallengeResponse {
  nonce: string;
  capture_key: string;
  steps: ChallengeStep[];
  flash_sequence: string[] | null;
  expires_at: string;
}

export type DocumentQualityIssue = "blur" | "glare" | "not_found" | "too_small";

export interface UploadDocumentResponse {
  artifact_id: string;
  quality: {
    ok: boolean;
    issues: DocumentQualityIssue[];
  };
}

export interface UploadSelfieResponse {
  artifact_ids: string[];
  face_found: boolean;
}

export interface SubmitSessionResponse {
  status: string;
}

export interface FrameMetaItem {
  index: number;
  ts_ms: number;
  step: FrameStep;
}

export interface CapturedSelfieFrame {
  bytes: Uint8Array;
  meta: FrameMetaItem;
}

export interface CameraSignals {
  label?: string;
  facing?: string;
  settings?: Record<string, unknown>;
  capabilities?: Record<string, unknown>;
}

export interface AttestationSignals {
  type: "play_integrity" | "app_attest" | "none";
  token?: string;
}

export interface CaptureSignals {
  channel: CaptureChannel;
  sdk_version: string;
  device?: {
    model?: string;
    os?: string;
  };
  camera?: CameraSignals;
  attestation?: AttestationSignals;
  env_flags: string[];
}

export interface QualityMetrics {
  blurLaplacianVar: number;
  glareRatio: number;
  meanLuminance: number;
}

export interface QualityThresholds {
  minBlurLaplacianVar: number;
  maxGlareRatio: number;
  minMeanLuminance: number;
  maxMeanLuminance: number;
  minWidth: number;
  minHeight: number;
}

export type LocalQualityIssue =
  | "blur"
  | "glare"
  | "too_dark"
  | "too_bright"
  | "too_small";

export interface QualityAssessment {
  ok: boolean;
  metrics: QualityMetrics;
  issues: LocalQualityIssue[];
  source: "wasm" | "js";
}

/**
 * Optional WASM adapter matching the planned `ekyc-core` / `ekyc-imaging` WASM exports (T3.3).
 */
export interface WasmQualityModule {
  compute_quality_metrics(
    pixels: Uint8Array,
    width: number,
    height: number,
    channels: number,
  ): {
    blur_laplacian_var: number;
    glare_ratio: number;
    mean_luminance: number;
  };
}

export interface NikStructureResult {
  valid: boolean;
  reason?: "format" | "birth_date" | "serial";
  province?: string;
  regency?: string;
  district?: string;
  day?: number;
  month?: number;
  yy?: number;
  isFemale?: boolean;
  gender?: "male" | "female";
  serial?: string;
}

export interface ProblemFieldError {
  field: string;
  code: string;
}

export interface ProblemDetails {
  type?: string;
  title?: string;
  status: number;
  detail?: string;
  trace_id?: string;
  errors?: ProblemFieldError[];
}

export type WidgetStep =
  | "intro"
  | "document"
  | "document_preview"
  | "selfie"
  | "submitting"
  | "complete"
  | "error";

export interface EkycEvent {
  type:
    | "step_change"
    | "challenge_loaded"
    | "document_uploaded"
    | "selfie_uploaded"
    | "submitted"
    | "error"
    | "cancelled";
  step: WidgetStep;
  data?: Record<string, unknown>;
}

export interface EkycCompleteResult {
  sessionId: string;
  status: string;
  documentArtifactId?: string;
  selfieArtifactIds?: string[];
  faceFound?: boolean;
}

export interface EkycWidgetOptions {
  /** Target container element where the SDK UI will mount. */
  container: HTMLElement;
  /** Base URL of the eKYC API (for example `http://localhost:8080`). */
  apiBaseUrl: string;
  /** Session identifier (`ses_...`). */
  sessionId: string;
  /** Short-lived PASETO v4 session token bound to this session. */
  sessionToken: string;
  /** Verification workflow matching the created session. */
  workflow?: Workflow;
  /** Initial UI locale (`id-ID` or `en-US`). */
  locale?: Locale;
  /** Show an inline language switcher (`id-ID` / `en-US`). Default: `true`. */
  allowLocaleSwitch?: boolean;
  /** Optional redirect URL navigated to after submission completes. */
  redirectUrl?: string;
  /** Render inside Shadow DOM to isolate styles. Default: `true`. */
  useShadowDom?: boolean;
  /** Optional WASM quality module (T3.3). Falls back to pure TS implementation. */
  wasmQuality?: WasmQualityModule;
  /** Override document quality thresholds. */
  documentQualityThresholds?: Partial<QualityThresholds>;
  /** Override selfie quality thresholds. */
  selfieQualityThresholds?: Partial<QualityThresholds>;
  /** Optional custom `fetch` implementation for testing or proxying. */
  fetchFn?: typeof fetch;
  /** Called on lifecycle transitions (never includes raw images or session tokens). */
  onEvent?: (event: EkycEvent) => void;
  /** Called when the session has been submitted successfully. */
  onComplete?: (result: EkycCompleteResult) => void;
  /** Called when the user confirms cancellation. */
  onCancel?: () => void;
  /** Called on fatal or recoverable errors. */
  onError?: (error: Error) => void;
}

export interface EkycWidgetHandle {
  /** Current widget step. */
  getStep(): WidgetStep;
  /** Update the active UI locale. */
  setLocale(locale: Locale): void;
  /** Tear down DOM, timers, and camera streams. */
  destroy(): void;
}
