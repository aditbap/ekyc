import { EkycApiError, EkycClient } from "./api.js";
import { CameraController, CameraError } from "./camera.js";
import { ChallengeRunner, isChallengeExpired } from "./challenge.js";
import { formatProgress, getMessages } from "./i18n.js";
import {
  DEFAULT_DOCUMENT_THRESHOLDS,
  DEFAULT_SELFIE_THRESHOLDS,
  evaluateFrameQuality,
} from "./quality.js";
import { collectCaptureSignals } from "./signals.js";
import type {
  ChallengeResponse,
  EkycWidgetHandle,
  EkycWidgetOptions,
  FrameStep,
  Locale,
  QualityThresholds,
  WidgetStep,
  Workflow,
} from "./types.js";
import { createFaceOverlaySvg, createKtpOverlaySvg } from "./ui/overlays.js";
import { SDK_STYLES } from "./ui/styles.js";

const MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;
const MAX_SELFIE_FRAME_BYTES = 2 * 1024 * 1024;

function toBlobUrl(bytes: Uint8Array, mime: string): string {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return URL.createObjectURL(new Blob([copy.buffer], { type: mime }));
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

export class EkycWidget implements EkycWidgetHandle {
  private readonly options: EkycWidgetOptions;
  private readonly workflow: Workflow;
  private readonly client: EkycClient;
  private readonly camera = new CameraController();
  private readonly docThresholds: QualityThresholds;
  private readonly selfieThresholds: QualityThresholds;
  private readonly root: HTMLElement;
  private readonly card: HTMLElement;
  private readonly body: HTMLElement;
  private readonly liveRegion: HTMLElement;
  private readonly mountRoot: ShadowRoot | HTMLElement;
  private readonly cancelButton: HTMLButtonElement;
  private readonly localeButton: HTMLButtonElement | null;

  private locale: Locale;
  private step: WidgetStep = "intro";
  private challenge: ChallengeResponse | null = null;
  private documentBytes: Uint8Array | null = null;
  private documentPreviewUrl: string | null = null;
  private documentArtifactId: string | undefined;
  private selfieArtifactIds: string[] | undefined;
  private faceFound: boolean | undefined;
  private qualityTimer: ReturnType<typeof setInterval> | null = null;
  private challengeRunner: ChallengeRunner | null = null;
  private videoDevices: MediaDeviceInfo[] = [];
  private currentDeviceIndex = 0;
  private busy = false;
  private destroyed = false;
  private lastError: { message: string; retryStep: WidgetStep } | null = null;
  private confirmDialog: HTMLElement | null = null;

  private readonly onKeyDown = (ev: KeyboardEvent): void => {
    if (ev.key === "Escape" && this.confirmDialog) {
      ev.preventDefault();
      this.closeCancelDialog();
    }
  };

  constructor(options: EkycWidgetOptions) {
    this.options = options;
    this.workflow = options.workflow ?? "ktp_selfie";
    this.locale = options.locale ?? "id-ID";
    this.client = new EkycClient({
      apiBaseUrl: options.apiBaseUrl,
      sessionId: options.sessionId,
      sessionToken: options.sessionToken,
      fetchFn: options.fetchFn,
    });
    this.docThresholds = {
      ...DEFAULT_DOCUMENT_THRESHOLDS,
      ...options.documentQualityThresholds,
    };
    this.selfieThresholds = {
      ...DEFAULT_SELFIE_THRESHOLDS,
      ...options.selfieQualityThresholds,
    };

    if (options.useShadowDom !== false && typeof options.container.attachShadow === "function") {
      this.mountRoot =
        options.container.shadowRoot ?? options.container.attachShadow({ mode: "open" });
      this.mountRoot.innerHTML = "";
    } else {
      this.mountRoot = options.container;
      this.mountRoot.innerHTML = "";
    }

    const style = document.createElement("style");
    style.textContent = SDK_STYLES;
    this.mountRoot.appendChild(style);

    this.root = el("div", "ekyc-root");
    this.card = el("section", "ekyc-card");
    this.card.setAttribute("aria-label", getMessages(this.locale).introTitle);

    const topbar = el("header", "ekyc-topbar");
    const brand = el("p", "ekyc-brand", getMessages(this.locale).introTitle);
    const actions = el("div", "ekyc-topbar-actions");

    if (options.allowLocaleSwitch !== false) {
      const locBtn = el("button", "ekyc-btn ekyc-btn-ghost ekyc-btn-compact");
      locBtn.type = "button";
      locBtn.addEventListener("click", () => {
        this.setLocale(this.locale === "id-ID" ? "en-US" : "id-ID");
      });
      this.localeButton = locBtn;
      actions.appendChild(locBtn);
    } else {
      this.localeButton = null;
    }

    const cancelBtn = el("button", "ekyc-btn ekyc-btn-ghost ekyc-btn-compact");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", () => this.openCancelDialog());
    this.cancelButton = cancelBtn;
    actions.appendChild(cancelBtn);

    topbar.appendChild(brand);
    topbar.appendChild(actions);

    this.body = el("div", "ekyc-body");
    this.liveRegion = el("div", "ekyc-sr-only");
    this.liveRegion.setAttribute("aria-live", "polite");
    this.liveRegion.setAttribute("aria-atomic", "true");

    this.card.appendChild(topbar);
    this.card.appendChild(this.body);
    this.card.appendChild(this.liveRegion);
    this.root.appendChild(this.card);
    this.mountRoot.appendChild(this.root);

    document.addEventListener("keydown", this.onKeyDown);
    this.syncChrome();
    this.renderStep();
  }

  public getStep(): WidgetStep {
    return this.step;
  }

  public setLocale(locale: Locale): void {
    if (this.destroyed || this.locale === locale) {
      return;
    }
    this.locale = locale;
    this.syncChrome();
    if (!this.busy) {
      this.renderStep();
    }
  }

  public destroy(): void {
    if (this.destroyed) {
      return;
    }
    this.destroyed = true;
    this.stopQualityLoop();
    this.challengeRunner?.cancel();
    this.challengeRunner = null;
    this.camera.stop();
    this.revokePreviewUrl();
    document.removeEventListener("keydown", this.onKeyDown);
    this.mountRoot.innerHTML = "";
  }

  private syncChrome(): void {
    const t = getMessages(this.locale);
    this.card.setAttribute("aria-label", t.introTitle);
    const brand = this.card.querySelector(".ekyc-brand");
    if (brand) {
      brand.textContent = t.introTitle;
    }
    if (this.localeButton) {
      this.localeButton.textContent = t.switchLocale;
      this.localeButton.setAttribute("aria-label", `${t.localeLabel}: ${t.switchLocale}`);
    }
    this.cancelButton.textContent = t.cancelButton;
    this.cancelButton.hidden = this.step === "complete";
  }

  private announce(message: string): void {
    this.liveRegion.textContent = "";
    this.liveRegion.textContent = message;
  }

  private emit(type: Parameters<NonNullable<EkycWidgetOptions["onEvent"]>>[0]["type"], data?: Record<string, unknown>): void {
    this.options.onEvent?.({
      type,
      step: this.step,
      ...(data ? { data } : {}),
    });
  }

  private setStep(next: WidgetStep, data?: Record<string, unknown>): void {
    if (this.destroyed) {
      return;
    }
    this.stopQualityLoop();
    this.challengeRunner?.cancel();
    this.challengeRunner = null;
    if (next !== "document" && next !== "selfie") {
      this.camera.stop();
    }
    this.step = next;
    this.syncChrome();
    this.emit("step_change", data);
    this.renderStep();
  }

  private stopQualityLoop(): void {
    if (this.qualityTimer !== null) {
      clearInterval(this.qualityTimer);
      this.qualityTimer = null;
    }
  }

  private revokePreviewUrl(): void {
    if (this.documentPreviewUrl) {
      URL.revokeObjectURL(this.documentPreviewUrl);
      this.documentPreviewUrl = null;
    }
  }

  private openCancelDialog(): void {
    if (this.confirmDialog || this.step === "complete") {
      return;
    }
    const t = getMessages(this.locale);
    const backdrop = el("div", "ekyc-dialog-backdrop");
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-labelledby", "ekyc-cancel-title");

    const dialog = el("div", "ekyc-dialog");
    const title = el("h2", "ekyc-dialog-title", t.cancelConfirmTitle);
    title.id = "ekyc-cancel-title";
    const desc = el("p", "ekyc-dialog-body", t.cancelConfirmBody);
    const btnRow = el("div", "ekyc-actions");

    const stayBtn = el("button", "ekyc-btn ekyc-btn-primary", t.cancelConfirmNo);
    stayBtn.type = "button";
    stayBtn.addEventListener("click", () => this.closeCancelDialog());

    const yesBtn = el("button", "ekyc-btn ekyc-btn-secondary", t.cancelConfirmYes);
    yesBtn.type = "button";
    yesBtn.addEventListener("click", () => {
      this.closeCancelDialog();
      this.emit("cancelled");
      this.options.onCancel?.();
      this.destroy();
    });

    btnRow.appendChild(stayBtn);
    btnRow.appendChild(yesBtn);
    dialog.appendChild(title);
    dialog.appendChild(desc);
    dialog.appendChild(btnRow);
    backdrop.appendChild(dialog);
    this.card.appendChild(backdrop);
    this.confirmDialog = backdrop;
    stayBtn.focus();
  }

  private closeCancelDialog(): void {
    if (!this.confirmDialog) {
      return;
    }
    this.confirmDialog.remove();
    this.confirmDialog = null;
    this.cancelButton.focus();
  }

  private formatCameraError(err: CameraError): string {
    const t = getMessages(this.locale);
    switch (err.code) {
      case "not_supported":
        return t.cameraUnavailable;
      case "permission_denied":
        return t.cameraPermissionDenied;
      case "not_found":
        return t.cameraNotFound;
      case "in_use":
        return t.cameraInUse;
      default:
        return t.cameraGenericError;
    }
  }

  private handleError(err: unknown, retryStep: WidgetStep): void {
    const t = getMessages(this.locale);
    let message = t.errorNetwork;
    if (err instanceof CameraError) {
      message = this.formatCameraError(err);
    } else if (err instanceof EkycApiError) {
      message = err.problem.detail ?? err.problem.title ?? err.message;
    } else if (err instanceof Error && err.message) {
      message = err.message;
    }
    const normalizedError = err instanceof Error ? err : new Error(message);
    this.lastError = { message, retryStep };
    this.emit("error", { message, retryStep });
    this.options.onError?.(normalizedError);
    this.setStep("error");
  }

  private async ensureChallenge(forceRefresh = false): Promise<ChallengeResponse> {
    if (!forceRefresh && this.challenge && !isChallengeExpired(this.challenge)) {
      return this.challenge;
    }
    const ch = await this.client.getChallenge();
    this.challenge = ch;
    this.emit("challenge_loaded", { steps: ch.steps, expiresAt: ch.expires_at });
    return ch;
  }

  private renderStep(): void {
    this.body.innerHTML = "";
    switch (this.step) {
      case "intro":
        this.renderIntro();
        break;
      case "document":
        void this.renderDocumentCapture();
        break;
      case "document_preview":
        this.renderDocumentPreview();
        break;
      case "selfie":
        void this.renderSelfieCapture();
        break;
      case "submitting":
        this.renderSubmitting();
        break;
      case "complete":
        this.renderComplete();
        break;
      case "error":
        this.renderError();
        break;
    }
  }

  private renderIntro(): void {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.introTitle);
    const desc = el("p", "ekyc-lead", t.introDescription);
    const list = el("ul", "ekyc-checklist");

    if (this.workflow !== "selfie_only") {
      list.appendChild(el("li", undefined, t.introStepDocument));
    }
    if (this.workflow !== "ktp_only") {
      list.appendChild(el("li", undefined, t.introStepSelfie));
    }

    const notice = el("p", "ekyc-note", t.introCameraNotice);
    const startBtn = el("button", "ekyc-btn ekyc-btn-primary", t.introStartButton);
    startBtn.type = "button";
    startBtn.addEventListener("click", () => {
      void this.startFlow();
    });

    this.body.appendChild(title);
    this.body.appendChild(desc);
    this.body.appendChild(list);
    this.body.appendChild(notice);
    this.body.appendChild(startBtn);
    this.announce(t.introTitle);
  }

  private async startFlow(): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    try {
      await this.ensureChallenge(false);
      this.busy = false;
      this.setStep(this.workflow === "selfie_only" ? "selfie" : "document");
    } catch (err) {
      this.busy = false;
      this.handleError(err, "intro");
    }
  }

  private async renderDocumentCapture(): Promise<void> {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.documentTitle);
    const inst = el("p", "ekyc-lead", t.documentInstruction);

    const stage = el("div", "ekyc-stage");
    const video = el("video", "ekyc-video");
    video.setAttribute("aria-label", t.documentTitle);
    const overlay = el("div", "ekyc-overlay-layer");
    overlay.innerHTML = createKtpOverlaySvg();
    stage.appendChild(video);
    stage.appendChild(overlay);

    const status = el("p", "ekyc-status", t.cameraStarting);
    status.setAttribute("role", "status");

    const actions = el("div", "ekyc-actions");
    const captureBtn = el("button", "ekyc-btn ekyc-btn-primary", t.documentCaptureButton);
    captureBtn.type = "button";
    captureBtn.disabled = true;

    const switchBtn = el("button", "ekyc-btn ekyc-btn-secondary", t.documentSwitchCamera);
    switchBtn.type = "button";
    switchBtn.hidden = true;

    actions.appendChild(captureBtn);
    actions.appendChild(switchBtn);

    this.body.appendChild(title);
    this.body.appendChild(inst);
    this.body.appendChild(stage);
    this.body.appendChild(status);
    this.body.appendChild(actions);

    try {
      await this.camera.start(video, "environment");
      if (this.destroyed || this.step !== "document") {
        this.camera.stop();
        return;
      }
      captureBtn.disabled = false;
      status.textContent = t.qualityGood;
      status.className = "ekyc-status ekyc-status-ok";
      this.announce(t.documentInstruction);

      this.videoDevices = await this.camera.listVideoDevices();
      if (this.videoDevices.length > 1) {
        switchBtn.hidden = false;
        switchBtn.addEventListener("click", () => {
          void this.cycleCamera(status);
        });
      }

      this.startQualityLoop(status, this.docThresholds);
    } catch (err) {
      if (!this.destroyed && this.step === "document") {
        this.handleError(err, "document");
      }
      return;
    }

    captureBtn.addEventListener("click", () => {
      void this.captureDocumentFrame(captureBtn, status);
    });
  }

  private async cycleCamera(statusEl: HTMLElement): Promise<void> {
    if (this.videoDevices.length < 2) {
      return;
    }
    this.currentDeviceIndex = (this.currentDeviceIndex + 1) % this.videoDevices.length;
    const next = this.videoDevices[this.currentDeviceIndex];
    if (!next) {
      return;
    }
    try {
      await this.camera.switchCamera(next.deviceId);
    } catch (err) {
      if (err instanceof CameraError) {
        statusEl.textContent = this.formatCameraError(err);
        statusEl.className = "ekyc-status ekyc-status-error";
      }
    }
  }

  private startQualityLoop(statusEl: HTMLElement, thresholds: QualityThresholds): void {
    this.stopQualityLoop();
    let lastMsg = "";
    this.qualityTimer = setInterval(() => {
      if (this.destroyed) {
        this.stopQualityLoop();
        return;
      }
      const sample = this.camera.samplePixels(320);
      if (!sample) {
        return;
      }
      const assessment = evaluateFrameQuality(
        sample.pixels,
        sample.width,
        sample.height,
        thresholds,
        4,
        this.options.wasmQuality,
        sample.sourceWidth,
        sample.sourceHeight,
      );
      const t = getMessages(this.locale);
      const firstIssue = assessment.issues[0];
      const msg = firstIssue ? t.qualityIssues[firstIssue] : t.qualityGood;
      statusEl.textContent = msg;
      statusEl.className = assessment.ok
        ? "ekyc-status ekyc-status-ok"
        : "ekyc-status ekyc-status-warn";
      if (msg !== lastMsg) {
        lastMsg = msg;
        this.announce(msg);
      }
    }, 500);
  }

  private async captureDocumentFrame(
    captureBtn: HTMLButtonElement,
    statusEl: HTMLElement,
  ): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    captureBtn.disabled = true;
    try {
      const sample = await this.camera.captureJpeg(MAX_DOCUMENT_BYTES, 0.9, 1280);
      this.documentBytes = sample.bytes;
      this.revokePreviewUrl();
      this.documentPreviewUrl = toBlobUrl(sample.bytes, "image/jpeg");
      this.busy = false;
      this.setStep("document_preview");
    } catch (err) {
      this.busy = false;
      captureBtn.disabled = false;
      statusEl.textContent = err instanceof Error ? err.message : getMessages(this.locale).cameraGenericError;
      statusEl.className = "ekyc-status ekyc-status-error";
    }
  }

  private renderDocumentPreview(): void {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.documentPreviewTitle);
    const hint = el("p", "ekyc-lead", t.documentPreviewHint);

    const stage = el("div", "ekyc-stage");
    const img = el("img", "ekyc-preview-img");
    img.alt = t.documentPreviewTitle;
    img.width = 856;
    img.height = 540;
    if (this.documentPreviewUrl) {
      img.src = this.documentPreviewUrl;
    }
    stage.appendChild(img);

    const status = el("p", "ekyc-status", t.documentPreviewHint);
    status.setAttribute("role", "status");
    status.hidden = true;

    const actions = el("div", "ekyc-actions");
    const retakeBtn = el("button", "ekyc-btn ekyc-btn-secondary", t.documentRetakeButton);
    retakeBtn.type = "button";
    const useBtn = el("button", "ekyc-btn ekyc-btn-primary", t.documentUseButton);
    useBtn.type = "button";

    retakeBtn.addEventListener("click", () => {
      this.documentBytes = null;
      this.revokePreviewUrl();
      this.setStep("document");
    });

    useBtn.addEventListener("click", () => {
      void this.uploadDocumentAndContinue(useBtn, retakeBtn, status);
    });

    actions.appendChild(retakeBtn);
    actions.appendChild(useBtn);

    this.body.appendChild(title);
    this.body.appendChild(hint);
    this.body.appendChild(stage);
    this.body.appendChild(status);
    this.body.appendChild(actions);
    this.announce(t.documentPreviewTitle);
  }

  private async uploadDocumentAndContinue(
    useBtn: HTMLButtonElement,
    retakeBtn: HTMLButtonElement,
    statusEl: HTMLElement,
  ): Promise<void> {
    if (this.busy || !this.documentBytes) {
      return;
    }
    const t = getMessages(this.locale);
    this.busy = true;
    useBtn.disabled = true;
    retakeBtn.disabled = true;
    statusEl.hidden = false;
    statusEl.className = "ekyc-status";
    statusEl.textContent = t.documentUploading;
    this.announce(t.documentUploading);

    try {
      const challenge = await this.ensureChallenge(false);
      const signals = collectCaptureSignals(this.camera.getActiveTrack());
      const res = await this.client.uploadDocument(
        challenge,
        this.documentBytes,
        "image/jpeg",
        signals,
      );
      this.documentArtifactId = res.artifact_id;
      this.emit("document_uploaded", {
        artifactId: res.artifact_id,
        qualityOk: res.quality.ok,
        issues: res.quality.issues,
      });

      if (!res.quality.ok) {
        this.busy = false;
        useBtn.disabled = true;
        retakeBtn.disabled = false;
        statusEl.className = "ekyc-status ekyc-status-warn";
        statusEl.textContent = t.errorDocumentServerQuality;
        this.announce(t.errorDocumentServerQuality);
        return;
      }

      this.busy = false;
      if (this.workflow === "ktp_only") {
        await this.submitAndFinish();
      } else {
        this.setStep("selfie");
      }
    } catch (err) {
      this.busy = false;
      useBtn.disabled = false;
      retakeBtn.disabled = false;
      this.handleError(err, "document_preview");
    }
  }

  private async renderSelfieCapture(): Promise<void> {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.selfieTitle);
    const inst = el("p", "ekyc-lead", t.selfieInstruction);

    const stage = el("div", "ekyc-stage ekyc-stage-portrait");
    const video = el("video", "ekyc-video ekyc-video-mirrored");
    video.setAttribute("aria-label", t.selfieTitle);
    const overlay = el("div", "ekyc-overlay-layer");
    overlay.innerHTML = createFaceOverlaySvg("neutral");
    const progressEl = el("div", "ekyc-stage-progress", "");
    progressEl.hidden = true;
    const promptBanner = el("div", "ekyc-stage-banner", t.selfieNeutralPrompt);

    stage.appendChild(video);
    stage.appendChild(overlay);
    stage.appendChild(progressEl);
    stage.appendChild(promptBanner);

    const status = el("p", "ekyc-status", t.cameraStarting);
    status.setAttribute("role", "status");

    const startBtn = el("button", "ekyc-btn ekyc-btn-primary", t.selfieStartButton);
    startBtn.type = "button";
    startBtn.disabled = true;

    this.body.appendChild(title);
    this.body.appendChild(inst);
    this.body.appendChild(stage);
    this.body.appendChild(status);
    this.body.appendChild(startBtn);

    try {
      await this.ensureChallenge(false);
      await this.camera.start(video, "user");
      if (this.destroyed || this.step !== "selfie") {
        this.camera.stop();
        return;
      }
      startBtn.disabled = false;
      status.textContent = t.qualityGood;
      status.className = "ekyc-status ekyc-status-ok";
      this.announce(t.selfieInstruction);
      this.startQualityLoop(status, this.selfieThresholds);
    } catch (err) {
      if (!this.destroyed && this.step === "selfie") {
        this.handleError(err, "selfie");
      }
      return;
    }

    startBtn.addEventListener("click", () => {
      void this.runSelfieChallenge(startBtn, overlay, progressEl, promptBanner, status);
    });
  }

  private promptTextForStep(step: FrameStep): string {
    const t = getMessages(this.locale);
    return step === "neutral" ? t.selfieNeutralPrompt : t.challengePrompts[step];
  }

  private async runSelfieChallenge(
    startBtn: HTMLButtonElement,
    overlayEl: HTMLElement,
    progressEl: HTMLElement,
    promptBanner: HTMLElement,
    statusEl: HTMLElement,
  ): Promise<void> {
    if (this.busy) {
      return;
    }
    const t = getMessages(this.locale);
    this.busy = true;
    startBtn.disabled = true;
    this.stopQualityLoop();

    try {
      const challenge = await this.ensureChallenge(false);
      progressEl.hidden = false;

      const runner = new ChallengeRunner({
        framesPerPhase: 2,
        intervalMs: 180,
        onPhaseChange: (step, current, total) => {
          const prompt = this.promptTextForStep(step);
          overlayEl.innerHTML = createFaceOverlaySvg(step);
          progressEl.textContent = formatProgress(t.selfieCaptureProgress, current, total);
          promptBanner.textContent = prompt;
          this.announce(prompt);
        },
      });
      this.challengeRunner = runner;

      const frames = await runner.run(challenge, async () => {
        const sample = await this.camera.captureJpeg(MAX_SELFIE_FRAME_BYTES, 0.85, 960);
        return sample.bytes;
      });

      this.challengeRunner = null;
      statusEl.className = "ekyc-status";
      statusEl.textContent = t.selfieUploading;
      this.announce(t.selfieUploading);

      const signals = collectCaptureSignals(this.camera.getActiveTrack());
      const res = await this.client.uploadSelfie(challenge, frames, signals);
      this.selfieArtifactIds = res.artifact_ids;
      this.faceFound = res.face_found;
      this.emit("selfie_uploaded", {
        artifactCount: res.artifact_ids.length,
        faceFound: res.face_found,
      });

      this.busy = false;
      await this.submitAndFinish();
    } catch (err) {
      this.busy = false;
      this.challengeRunner = null;
      if (!this.destroyed) {
        this.handleError(err, "selfie");
      }
    }
  }

  private async submitAndFinish(): Promise<void> {
    this.setStep("submitting");
    try {
      const res = await this.client.submitSession();
      this.emit("submitted", { status: res.status });
      this.setStep("complete");
      this.options.onComplete?.({
        sessionId: this.options.sessionId,
        status: res.status,
        ...(this.documentArtifactId ? { documentArtifactId: this.documentArtifactId } : {}),
        ...(this.selfieArtifactIds ? { selfieArtifactIds: this.selfieArtifactIds } : {}),
        ...(this.faceFound !== undefined ? { faceFound: this.faceFound } : {}),
      });
      if (this.options.redirectUrl) {
        const url = new URL(this.options.redirectUrl, window.location.href);
        url.searchParams.set("session_id", this.options.sessionId);
        url.searchParams.set("status", res.status);
        window.location.assign(url.toString());
      }
    } catch (err) {
      this.handleError(err, this.workflow === "ktp_only" ? "document_preview" : "selfie");
    }
  }

  private renderSubmitting(): void {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.submittingTitle);
    const body = el("p", "ekyc-lead", t.submittingBody);
    const status = el("p", "ekyc-status", t.submittingBody);
    status.setAttribute("role", "status");
    this.body.appendChild(title);
    this.body.appendChild(body);
    this.body.appendChild(status);
    this.announce(t.submittingTitle);
  }

  private renderComplete(): void {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.completeTitle);
    const body = el("p", "ekyc-status ekyc-status-ok", t.completeBody);
    body.setAttribute("role", "status");

    const kv = el("div", "ekyc-kv");
    kv.appendChild(el("span", "ekyc-kv-label", t.completeSessionLabel));
    kv.appendChild(el("p", "ekyc-kv-value", this.options.sessionId));

    this.body.appendChild(title);
    this.body.appendChild(body);
    this.body.appendChild(kv);
    this.announce(t.completeTitle);
  }

  private renderError(): void {
    const t = getMessages(this.locale);
    const title = el("h2", "ekyc-title", t.errorTitle);
    const errText = this.lastError?.message ?? t.errorNetwork;
    const retryStep = this.lastError?.retryStep ?? "intro";

    const box = el("p", "ekyc-status ekyc-status-error", errText);
    box.setAttribute("role", "alert");

    const actions = el("div", "ekyc-actions");
    const retryBtn = el("button", "ekyc-btn ekyc-btn-primary", t.errorRetryButton);
    retryBtn.type = "button";
    retryBtn.addEventListener("click", () => {
      this.setStep(retryStep);
    });

    const restartBtn = el("button", "ekyc-btn ekyc-btn-secondary", t.errorRestartButton);
    restartBtn.type = "button";
    restartBtn.addEventListener("click", () => {
      this.challenge = null;
      this.documentBytes = null;
      this.revokePreviewUrl();
      this.setStep("intro");
    });

    actions.appendChild(retryBtn);
    actions.appendChild(restartBtn);
    this.body.appendChild(title);
    this.body.appendChild(box);
    this.body.appendChild(actions);
    this.announce(`${t.errorTitle}: ${errText}`);
  }
}

export function mountEkyc(options: EkycWidgetOptions): EkycWidgetHandle {
  return new EkycWidget(options);
}
