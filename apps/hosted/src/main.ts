import { mountEkyc } from "@ekyc/web-sdk";
import type { EkycCompleteResult, EkycWidgetHandle, EkycWidgetOptions } from "@ekyc/web-sdk";

import {
  buildCompletionRedirect,
  isLocalhostLocation,
  parseHostedParams,
  scrubSensitiveUrl,
  toSdkLocale,
  validateRedirectUrl,
} from "./router.js";
import type { HostedLocale } from "./router.js";

export interface EkycRuntimeConfig {
  apiBaseUrl?: string;
}

declare global {
  interface Window {
    __EKYC_CONFIG__?: EkycRuntimeConfig;
  }
}

interface CopyBundle {
  documentTitle: string;
  pageTitle: string;
  switchLocaleButton: string;
  switchLocaleAriaLabel: string;
  loadingTitle: string;
  loadingText: string;
  errorTitle: string;
  missingSessionAndToken: string;
  missingSession: string;
  missingToken: string;
  invalidApiBaseUrl: string;
  invalidRedirectWarning: string;
  completeTitle: string;
  completeBody: string;
  completeRedirecting: string;
  completeSessionLabel: string;
  completeStatusLabel: string;
  returnButton: string;
  cancelledTitle: string;
  cancelledText: string;
  restartButton: string;
  footerText: string;
}

const COPY: Record<HostedLocale, CopyBundle> = {
  id: {
    documentTitle: "Verifikasi Identitas - eKYC",
    pageTitle: "Verifikasi Identitas",
    switchLocaleButton: "EN",
    switchLocaleAriaLabel: "Bahasa: EN",
    loadingTitle: "Memuat sesi verifikasi",
    loadingText: "Mohon tunggu, halaman sedang menyiapkan komponen verifikasi.",
    errorTitle: "Sesi tidak dapat dibuka",
    missingSessionAndToken:
      "ID sesi dan token tidak ditemukan pada tautan. Buka kembali tautan verifikasi terbaru dari aplikasi asal.",
    missingSession:
      "ID sesi tidak ditemukan pada tautan. Gunakan format /s/{id} atau parameter session_id.",
    missingToken:
      "Token sesi tidak ditemukan pada tautan. Pastikan tautan menyertakan fragmen #token=.",
    invalidApiBaseUrl:
      "Alamat API tidak valid. Gunakan URL HTTPS (atau localhost saat pengembangan lokal).",
    invalidRedirectWarning:
      "Tautan kembali tidak aman dan diabaikan. Pengalihan otomatis dinonaktifkan demi keamanan Anda.",
    completeTitle: "Verifikasi terkirim",
    completeBody:
      "Terima kasih. Data verifikasi Anda telah dikirim dan sedang menunggu pemeriksaan.",
    completeRedirecting:
      "Data verifikasi telah dikirim. Anda akan dialihkan kembali ke aplikasi asal.",
    completeSessionLabel: "ID Sesi",
    completeStatusLabel: "Status",
    returnButton: "Kembali ke aplikasi",
    cancelledTitle: "Verifikasi dibatalkan",
    cancelledText: "Proses verifikasi dihentikan sebelum dikirim. Anda dapat memulai ulang jika siap.",
    restartButton: "Mulai ulang",
    footerText: "Layanan verifikasi identitas eKYC.",
  },
  en: {
    documentTitle: "Identity Verification - eKYC",
    pageTitle: "Identity Verification",
    switchLocaleButton: "ID",
    switchLocaleAriaLabel: "Language: ID",
    loadingTitle: "Loading verification session",
    loadingText: "Please wait while the verification component initializes.",
    errorTitle: "Unable to open session",
    missingSessionAndToken:
      "Session ID and token are missing from this link. Open the latest verification link from the source app.",
    missingSession:
      "Session ID is missing from this link. Use /s/{id} or the session_id query parameter.",
    missingToken:
      "Session token is missing from this link. Make sure the link includes the #token= fragment.",
    invalidApiBaseUrl:
      "API base URL is invalid. Use an HTTPS URL (or localhost during local development).",
    invalidRedirectWarning:
      "The return link is unsafe and was ignored. Automatic redirect has been disabled for your safety.",
    completeTitle: "Verification submitted",
    completeBody:
      "Thank you. Your verification data has been submitted and is queued for review.",
    completeRedirecting:
      "Your verification data has been submitted. Returning you to the source application.",
    completeSessionLabel: "Session ID",
    completeStatusLabel: "Status",
    returnButton: "Return to application",
    cancelledTitle: "Verification cancelled",
    cancelledText: "Verification stopped before submission. You can restart whenever you are ready.",
    restartButton: "Start again",
    footerText: "eKYC identity verification service.",
  },
};

export interface BootstrapOptions {
  windowObj?: Window;
  documentObj?: Document;
  mountFn?: (options: EkycWidgetOptions) => EkycWidgetHandle;
  defaultApiBaseUrl?: string;
}

export interface HostedAppHandle {
  destroy(): void;
  getLocale(): HostedLocale;
  setLocale(locale: HostedLocale): void;
  getValidatedRedirectUrl(): string | null;
}

function getRequiredElement<T extends HTMLElement>(doc: Document, id: string): T {
  const el = doc.getElementById(id);
  if (!el) {
    throw new Error(`Missing required hosted shell element: #${id}`);
  }
  return el as T;
}

function resolveApiBaseUrl(
  queryOverride: string | null,
  win: Window,
  doc: Document,
  defaultOverride?: string,
): string {
  if (queryOverride) {
    return queryOverride;
  }
  const runtimeUrl = win.__EKYC_CONFIG__?.apiBaseUrl?.trim();
  if (runtimeUrl) {
    return runtimeUrl;
  }
  const metaContent = doc
    .querySelector('meta[name="ekyc-api-base-url"]')
    ?.getAttribute("content")
    ?.trim();
  if (metaContent) {
    return metaContent;
  }
  if (defaultOverride?.trim()) {
    return defaultOverride.trim();
  }
  return win.location.origin;
}

function normalizeBaseUrl(raw: string, allowLocalhost: boolean): string | null {
  const validated = validateRedirectUrl(raw, { allowLocalhost });
  if (!validated) {
    return null;
  }
  return validated.replace(/\/+$/, "");
}

export function bootstrapHostedApp(options: BootstrapOptions = {}): HostedAppHandle {
  const win = options.windowObj ?? window;
  const doc = options.documentObj ?? document;
  const mountFn = options.mountFn ?? mountEkyc;

  const parsed = parseHostedParams(win.location);
  const allowLocalhost = isLocalhostLocation(win.location);
  const hasInvalidRedirect = parsed.redirectUrlRaw !== null;
  const validatedRedirectUrl = parsed.redirectUrlRaw
    ? validateRedirectUrl(parsed.redirectUrlRaw, { allowLocalhost })
    : null;
  const redirectWasRejected = hasInvalidRedirect && validatedRedirectUrl === null;

  const rawApiBaseUrl = resolveApiBaseUrl(
    parsed.apiBaseUrl,
    win,
    doc,
    options.defaultApiBaseUrl,
  );
  const apiBaseUrl = normalizeBaseUrl(rawApiBaseUrl, allowLocalhost);

  scrubSensitiveUrl(win);

  const titleEl = getRequiredElement<HTMLElement>(doc, "hosted-title");
  const localeBtn = getRequiredElement<HTMLButtonElement>(doc, "hosted-locale-toggle");
  const loadingSection = getRequiredElement<HTMLElement>(doc, "hosted-state-loading");
  const loadingTitleEl = getRequiredElement<HTMLElement>(doc, "hosted-loading-title");
  const loadingTextEl = getRequiredElement<HTMLElement>(doc, "hosted-loading-text");
  const errorSection = getRequiredElement<HTMLElement>(doc, "hosted-state-error");
  const errorTitleEl = getRequiredElement<HTMLElement>(doc, "hosted-error-title");
  const errorTextEl = getRequiredElement<HTMLElement>(doc, "hosted-error-text");
  const redirectWarningEl = getRequiredElement<HTMLElement>(doc, "hosted-redirect-warning");
  const sdkErrorEl = getRequiredElement<HTMLElement>(doc, "hosted-sdk-error");
  const mountEl = getRequiredElement<HTMLElement>(doc, "ekyc-widget-mount");
  const completeSection = getRequiredElement<HTMLElement>(doc, "hosted-state-complete");
  const completeTitleEl = getRequiredElement<HTMLElement>(doc, "hosted-complete-title");
  const completeTextEl = getRequiredElement<HTMLElement>(doc, "hosted-complete-text");
  const completeSessionLabelEl = getRequiredElement<HTMLElement>(
    doc,
    "hosted-complete-session-label",
  );
  const completeSessionValueEl = getRequiredElement<HTMLElement>(
    doc,
    "hosted-complete-session-value",
  );
  const completeStatusLabelEl = getRequiredElement<HTMLElement>(
    doc,
    "hosted-complete-status-label",
  );
  const completeStatusValueEl = getRequiredElement<HTMLElement>(
    doc,
    "hosted-complete-status-value",
  );
  const completeActionsEl = getRequiredElement<HTMLElement>(doc, "hosted-complete-actions");
  const returnLinkEl = getRequiredElement<HTMLAnchorElement>(doc, "hosted-return-link");
  const cancelledSection = getRequiredElement<HTMLElement>(doc, "hosted-state-cancelled");
  const cancelledTitleEl = getRequiredElement<HTMLElement>(doc, "hosted-cancelled-title");
  const cancelledTextEl = getRequiredElement<HTMLElement>(doc, "hosted-cancelled-text");
  const restartBtn = getRequiredElement<HTMLButtonElement>(doc, "hosted-restart-btn");
  const footerTextEl = getRequiredElement<HTMLElement>(doc, "hosted-footer-text");

  let locale: HostedLocale = parsed.locale;
  let widgetHandle: EkycWidgetHandle | null = null;
  let completedResult: EkycCompleteResult | null = null;
  let fatalErrorKey:
    | "missingSessionAndToken"
    | "missingSession"
    | "missingToken"
    | "invalidApiBaseUrl"
    | null = null;

  function applyLocaleCopy(): void {
    const copy = COPY[locale];
    doc.documentElement.lang = locale;
    doc.title = copy.documentTitle;
    titleEl.textContent = copy.pageTitle;
    localeBtn.textContent = copy.switchLocaleButton;
    localeBtn.setAttribute("aria-label", copy.switchLocaleAriaLabel);
    loadingTitleEl.textContent = copy.loadingTitle;
    loadingTextEl.textContent = copy.loadingText;
    errorTitleEl.textContent = copy.errorTitle;
    completeTitleEl.textContent = copy.completeTitle;
    completeSessionLabelEl.textContent = copy.completeSessionLabel;
    completeStatusLabelEl.textContent = copy.completeStatusLabel;
    returnLinkEl.textContent = copy.returnButton;
    cancelledTitleEl.textContent = copy.cancelledTitle;
    cancelledTextEl.textContent = copy.cancelledText;
    restartBtn.textContent = copy.restartButton;
    footerTextEl.textContent = copy.footerText;

    if (redirectWasRejected) {
      redirectWarningEl.textContent = copy.invalidRedirectWarning;
      redirectWarningEl.hidden = false;
    } else {
      redirectWarningEl.hidden = true;
      redirectWarningEl.textContent = "";
    }

    if (fatalErrorKey) {
      errorTextEl.textContent = copy[fatalErrorKey];
    }

    if (completedResult) {
      completeTextEl.textContent = validatedRedirectUrl ? copy.completeRedirecting : copy.completeBody;
    }
  }

  function hideAllStates(): void {
    loadingSection.hidden = true;
    errorSection.hidden = true;
    mountEl.hidden = true;
    completeSection.hidden = true;
    cancelledSection.hidden = true;
  }

  function showFatalError(
    key: "missingSessionAndToken" | "missingSession" | "missingToken" | "invalidApiBaseUrl",
  ): void {
    fatalErrorKey = key;
    hideAllStates();
    sdkErrorEl.hidden = true;
    errorTextEl.textContent = COPY[locale][key];
    errorSection.hidden = false;
  }

  function showCompletion(result: EkycCompleteResult): void {
    completedResult = result;
    hideAllStates();
    sdkErrorEl.hidden = true;

    const copy = COPY[locale];
    completeSessionValueEl.textContent = result.sessionId;
    completeStatusValueEl.textContent = result.status;

    if (validatedRedirectUrl) {
      const target = buildCompletionRedirect(
        validatedRedirectUrl,
        result.sessionId,
        result.status,
      );
      completeTextEl.textContent = copy.completeRedirecting;
      returnLinkEl.href = target;
      completeActionsEl.hidden = false;
      completeSection.hidden = false;
      win.location.assign(target);
      return;
    }

    completeTextEl.textContent = copy.completeBody;
    completeActionsEl.hidden = true;
    returnLinkEl.removeAttribute("href");
    completeSection.hidden = false;
  }

  function mountWidget(): void {
    if (!parsed.sessionId || !parsed.sessionToken || !apiBaseUrl) {
      return;
    }
    hideAllStates();
    sdkErrorEl.hidden = true;
    sdkErrorEl.textContent = "";
    mountEl.hidden = false;

    try {
      widgetHandle = mountFn({
        container: mountEl,
        apiBaseUrl,
        sessionId: parsed.sessionId,
        sessionToken: parsed.sessionToken,
        workflow: parsed.workflow,
        locale: toSdkLocale(locale),
        allowLocaleSwitch: false,
        onComplete: (result) => {
          showCompletion(result);
        },
        onCancel: () => {
          widgetHandle = null;
          hideAllStates();
          sdkErrorEl.hidden = true;
          cancelledSection.hidden = false;
        },
        onError: (err) => {
          sdkErrorEl.textContent = err.message;
          sdkErrorEl.hidden = false;
        },
        onEvent: (event) => {
          if (event.type === "step_change" && event.step !== "error") {
            sdkErrorEl.hidden = true;
            sdkErrorEl.textContent = "";
          }
        },
      });
    } catch (err) {
      hideAllStates();
      errorTextEl.textContent =
        err instanceof Error && err.message ? err.message : COPY[locale].errorTitle;
      errorSection.hidden = false;
    }
  }

  function setLocale(next: HostedLocale): void {
    if (locale === next) {
      return;
    }
    locale = next;
    applyLocaleCopy();
    widgetHandle?.setLocale(toSdkLocale(next));
  }

  const onLocaleClick = (): void => {
    setLocale(locale === "id" ? "en" : "id");
  };

  const onRestartClick = (): void => {
    completedResult = null;
    mountWidget();
  };

  localeBtn.addEventListener("click", onLocaleClick);
  restartBtn.addEventListener("click", onRestartClick);

  applyLocaleCopy();

  if (!parsed.sessionId && !parsed.sessionToken) {
    showFatalError("missingSessionAndToken");
  } else if (!parsed.sessionId) {
    showFatalError("missingSession");
  } else if (!parsed.sessionToken) {
    showFatalError("missingToken");
  } else if (!apiBaseUrl) {
    showFatalError("invalidApiBaseUrl");
  } else {
    mountWidget();
  }

  return {
    destroy(): void {
      localeBtn.removeEventListener("click", onLocaleClick);
      restartBtn.removeEventListener("click", onRestartClick);
      widgetHandle?.destroy();
      widgetHandle = null;
    },
    getLocale(): HostedLocale {
      return locale;
    },
    setLocale,
    getValidatedRedirectUrl(): string | null {
      return validatedRedirectUrl;
    },
  };
}

if (
  typeof document !== "undefined" &&
  document.body?.dataset.ekycAutoMount === "true" &&
  document.getElementById("ekyc-hosted-root")
) {
  bootstrapHostedApp();
}
