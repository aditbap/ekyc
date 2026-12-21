const REASON_CODES = Object.freeze([
  "LIVENESS_FAILED",
  "INJECTION_DETECTED",
  "FACE_MISMATCH",
  "FACE_BORDERLINE",
  "DOCUMENT_FORGED",
  "DOCUMENT_RECAPTURED",
  "NIK_INVALID",
  "NIK_DOB_MISMATCH",
  "NIK_GENDER_MISMATCH",
  "NIK_ADDRESS_MISMATCH",
  "DUPLICATE_FACE",
  "DUPLICATE_DOCUMENT",
  "LOW_QUALITY",
  "MODULE_ERROR",
]);

const AUTH_STORAGE_KEY = "ekyc_review_console_session";
const DEFAULT_SIGNED_URL_TTL_MS = 5 * 60 * 1000;

const state = {
  apiBase: "",
  token: "",
  statusFilter: "open",
  tenantFilter: "",
  queueItems: [],
  selectedReviewId: null,
  activeCase: null,
  selfieArtifacts: [],
  selectedSelfieIndex: 0,
  signedUrlExpiresAtMs: null,
  countdownTimerId: null,
  isBusy: false,
};

const els = {
  authForm: document.getElementById("auth-form"),
  apiBaseInput: document.getElementById("api-base-input"),
  bearerTokenInput: document.getElementById("bearer-token-input"),
  totpInput: document.getElementById("totp-input"),
  connectBtn: document.getElementById("connect-btn"),
  signOutBtn: document.getElementById("sign-out-btn"),
  authStatusBadge: document.getElementById("auth-status-badge"),

  bannerRegion: document.getElementById("banner-region"),
  bannerTitle: document.getElementById("banner-title"),
  bannerDetail: document.getElementById("banner-detail"),
  bannerMeta: document.getElementById("banner-meta"),
  bannerDismissBtn: document.getElementById("banner-dismiss-btn"),

  queueCount: document.getElementById("queue-count"),
  refreshQueueBtn: document.getElementById("refresh-queue-btn"),
  statusTabs: Array.from(document.querySelectorAll(".tab-btn")),
  queueFilterForm: document.getElementById("queue-filter-form"),
  tenantFilterInput: document.getElementById("tenant-filter-input"),
  clearTenantBtn: document.getElementById("clear-tenant-btn"),
  queueList: document.getElementById("queue-list"),

  detailEmpty: document.getElementById("detail-empty"),
  detailContent: document.getElementById("detail-content"),
  caseStatusBadge: document.getElementById("case-status-badge"),
  caseOutcomeBadge: document.getElementById("case-outcome-badge"),
  caseRiskBadge: document.getElementById("case-risk-badge"),
  caseReviewId: document.getElementById("case-review-id"),
  caseSessionId: document.getElementById("case-session-id"),
  caseTenantId: document.getElementById("case-tenant-id"),
  caseClaimedBy: document.getElementById("case-claimed-by"),
  caseSessionStatus: document.getElementById("case-session-status"),
  caseUpdatedAt: document.getElementById("case-updated-at"),
  casePolicy: document.getElementById("case-policy"),
  caseReasonChips: document.getElementById("case-reason-chips"),

  signedUrlTimerBadge: document.getElementById("signed-url-timer-badge"),
  signedUrlCountdown: document.getElementById("signed-url-countdown"),
  caseClaimBtn: document.getElementById("case-claim-btn"),
  caseReleaseBtn: document.getElementById("case-release-btn"),
  refreshUrlsBtn: document.getElementById("refresh-urls-btn"),
  openBlocklistBtn: document.getElementById("open-blocklist-btn"),

  selfieFrameControls: document.getElementById("selfie-frame-controls"),
  selfieFrameSelect: document.getElementById("selfie-frame-select"),
  docArtifactMeta: document.getElementById("doc-artifact-meta"),
  docArtifactImg: document.getElementById("doc-artifact-img"),
  docArtifactPlaceholder: document.getElementById("doc-artifact-placeholder"),
  selfieArtifactMeta: document.getElementById("selfie-artifact-meta"),
  selfieArtifactImg: document.getElementById("selfie-artifact-img"),
  selfieArtifactPlaceholder: document.getElementById("selfie-artifact-placeholder"),

  checksTbody: document.getElementById("checks-tbody"),
  ocrTbody: document.getElementById("ocr-tbody"),

  decisionLockHint: document.getElementById("decision-lock-hint"),
  decisionForm: document.getElementById("decision-form"),
  reasonCodesGrid: document.getElementById("reason-codes-grid"),
  decisionNoteInput: document.getElementById("decision-note-input"),
  decisionSubmitBtn: document.getElementById("decision-submit-btn"),
  decisionResetBtn: document.getElementById("decision-reset-btn"),

  blocklistDialog: document.getElementById("blocklist-dialog"),
  blocklistForm: document.getElementById("blocklist-form"),
  blocklistCloseBtn: document.getElementById("blocklist-close-btn"),
  blocklistCancelBtn: document.getElementById("blocklist-cancel-btn"),
  blocklistSessionId: document.getElementById("blocklist-session-id"),
  blocklistTarget: document.getElementById("blocklist-target"),
  blocklistReason: document.getElementById("blocklist-reason"),
  blocklistSubmitBtn: document.getElementById("blocklist-submit-btn"),
};

function clearElement(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function normalizeApiBase(rawValue) {
  const trimmed = String(rawValue || "").trim();
  if (!trimmed) {
    return "";
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("API Base URL must use http:// or https://");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

function validateSafeMediaUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return null;
  }
  try {
    const base = state.apiBase ? `${state.apiBase}/` : window.location.origin;
    const parsed = new URL(rawUrl, base);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

function saveSessionAuth() {
  if (!state.token) {
    sessionStorage.removeItem(AUTH_STORAGE_KEY);
    return;
  }
  // Store only reviewer session token and API base in sessionStorage; never persist signed URLs or TOTP.
  sessionStorage.setItem(
    AUTH_STORAGE_KEY,
    JSON.stringify({
      apiBase: state.apiBase,
      token: state.token,
    }),
  );
}

function loadSessionAuth() {
  try {
    const raw = sessionStorage.getItem(AUTH_STORAGE_KEY);
    if (!raw) {
      return;
    }
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.token === "string" && parsed.token.trim()) {
      state.token = parsed.token.trim();
      state.apiBase = typeof parsed.apiBase === "string" ? parsed.apiBase : "";
      els.apiBaseInput.value = state.apiBase;
      els.bearerTokenInput.value = state.token;
    }
  } catch {
    sessionStorage.removeItem(AUTH_STORAGE_KEY);
  }
}

function showBanner(kind, title, detail, meta = "") {
  els.bannerRegion.className = `banner-region banner-${kind}`;
  els.bannerTitle.textContent = title || "";
  els.bannerDetail.textContent = detail || "";
  els.bannerMeta.textContent = meta || "";
  els.bannerMeta.hidden = !meta;
  els.bannerRegion.hidden = false;
}

function hideBanner() {
  els.bannerRegion.hidden = true;
  els.bannerTitle.textContent = "";
  els.bannerDetail.textContent = "";
  els.bannerMeta.textContent = "";
}

function updateAuthUI() {
  const signedIn = Boolean(state.token);
  els.signOutBtn.hidden = !signedIn;
  els.connectBtn.textContent = signedIn ? "Update Session" : "Connect";
  els.authStatusBadge.textContent = signedIn ? "Session active" : "Signed out";
  els.authStatusBadge.className = `status-pill ${signedIn ? "status-approved" : "status-neutral"}`;
  els.refreshQueueBtn.disabled = !signedIn;
}

function formatTimestamp(isoString) {
  if (!isoString) {
    return "—";
  }
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return String(isoString);
  }
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

function statusPillClass(statusValue) {
  const normalized = String(statusValue || "").toLowerCase();
  if (["open", "submitted", "processing"].includes(normalized)) {
    return "status-open";
  }
  if (["claimed", "manual_review", "borderline", "inconclusive", "warning"].includes(normalized)) {
    return "status-claimed";
  }
  if (["approved", "done", "pass", "passed", "match", "genuine", "ok"].includes(normalized)) {
    return "status-approved";
  }
  if (["rejected", "fail", "failed", "mismatch", "forged", "screen", "print", "error"].includes(normalized)) {
    return "status-rejected";
  }
  return "status-neutral";
}

function createStatusPill(label, variantOverride = null) {
  const span = document.createElement("span");
  const cls = variantOverride || statusPillClass(label);
  span.className = `status-pill ${cls}`;
  span.textContent = label || "unknown";
  return span;
}

function renderReasonChips(container, codes) {
  clearElement(container);
  if (!Array.isArray(codes) || codes.length === 0) {
    return;
  }
  for (const code of codes) {
    const chip = document.createElement("span");
    chip.className = "code-chip";
    chip.textContent = String(code);
    container.appendChild(chip);
  }
}

function readTotpHeader() {
  const raw = els.totpInput.value.trim();
  if (!raw) {
    return null;
  }
  if (!/^\d{6}$/.test(raw)) {
    throw new Error("TOTP code must be exactly 6 digits when provided.");
  }
  return raw;
}

async function apiRequest(path, options = {}) {
  if (!state.token) {
    throw new Error("Please connect with a reviewer Bearer token first.");
  }

  const headers = new Headers(options.headers || {});
  headers.set("Authorization", `Bearer ${state.token}`);
  headers.set("Accept", "application/json, application/problem+json");

  const totp = readTotpHeader();
  if (totp) {
    headers.set("X-Reviewer-Totp", totp);
  }

  let body = options.body;
  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(options.json);
  }

  const url = `${state.apiBase}${path}`;
  const response = await fetch(url, {
    method: options.method || "GET",
    headers,
    body,
    credentials: "omit",
  });

  const contentType = response.headers.get("content-type") || "";
  const isJson =
    contentType.includes("application/json") ||
    contentType.includes("application/problem+json");

  let payload = null;
  if (response.status !== 204) {
    if (isJson) {
      payload = await response.json().catch(() => null);
    } else {
      const text = await response.text().catch(() => "");
      payload = text ? { detail: text } : null;
    }
  }

  if (!response.ok) {
    const problem = payload && typeof payload === "object" ? payload : {};
    const status = problem.status || response.status;
    const title = problem.title || response.statusText || "Request failed";
    const fieldErrors = Array.isArray(problem.errors)
      ? problem.errors
          .map((item) => `${item.field || "field"}: ${item.code || "invalid"}`)
          .join("; ")
      : "";
    const detailParts = [problem.detail, fieldErrors].filter(Boolean);
    const err = new Error(detailParts.join(" — ") || `HTTP ${status}`);
    err.problem = {
      status,
      title,
      detail: err.message,
      traceId: problem.trace_id || "",
    };
    throw err;
  }

  return payload;
}

function handleApiError(err, fallbackTitle) {
  if (err && err.problem) {
    const meta = err.problem.traceId ? `trace_id: ${err.problem.traceId}` : "";
    showBanner(
      "error",
      `${err.problem.status} ${err.problem.title}`,
      err.problem.detail,
      meta,
    );
    return;
  }
  showBanner("error", fallbackTitle, err instanceof Error ? err.message : "Unexpected error");
}

function stopSignedUrlCountdown() {
  if (state.countdownTimerId !== null) {
    window.clearInterval(state.countdownTimerId);
    state.countdownTimerId = null;
  }
}

function clearArtifactImages(message) {
  els.docArtifactImg.removeAttribute("src");
  els.docArtifactImg.hidden = true;
  els.docArtifactPlaceholder.textContent = message;
  els.docArtifactPlaceholder.hidden = false;

  els.selfieArtifactImg.removeAttribute("src");
  els.selfieArtifactImg.hidden = true;
  els.selfieArtifactPlaceholder.textContent = message;
  els.selfieArtifactPlaceholder.hidden = false;
}

function updateSignedUrlCountdown() {
  if (!state.signedUrlExpiresAtMs) {
    els.signedUrlCountdown.textContent = "--:--";
    els.signedUrlTimerBadge.className = "timer-badge";
    return;
  }

  const remainingMs = state.signedUrlExpiresAtMs - Date.now();
  if (remainingMs <= 0) {
    els.signedUrlCountdown.textContent = "Expired (00:00)";
    els.signedUrlTimerBadge.className = "timer-badge is-expired";
    stopSignedUrlCountdown();
    clearArtifactImages("Signed URLs expired after 5 minutes. Click 'Refresh Signed URLs' to reload.");
    return;
  }

  const totalSec = Math.ceil(remainingMs / 1000);
  const mins = String(Math.floor(totalSec / 60)).padStart(2, "0");
  const secs = String(totalSec % 60).padStart(2, "0");
  els.signedUrlCountdown.textContent = `${mins}:${secs}`;
  els.signedUrlTimerBadge.className =
    totalSec <= 60 ? "timer-badge is-expiring" : "timer-badge";
}

function startSignedUrlCountdown(artifacts) {
  stopSignedUrlCountdown();
  const timestamps = (Array.isArray(artifacts) ? artifacts : [])
    .map((item) => (item && item.expires_at ? Date.parse(item.expires_at) : NaN))
    .filter((ms) => Number.isFinite(ms));

  state.signedUrlExpiresAtMs =
    timestamps.length > 0
      ? Math.min(...timestamps)
      : Date.now() + DEFAULT_SIGNED_URL_TTL_MS;

  updateSignedUrlCountdown();
  state.countdownTimerId = window.setInterval(updateSignedUrlCountdown, 1000);
}

function clearCaseView() {
  stopSignedUrlCountdown();
  state.selectedReviewId = null;
  state.activeCase = null;
  state.selfieArtifacts = [];
  state.selectedSelfieIndex = 0;
  state.signedUrlExpiresAtMs = null;
  clearArtifactImages("No artifact loaded.");
  clearElement(els.checksTbody);
  clearElement(els.ocrTbody);
  clearElement(els.caseReasonChips);
  clearElement(els.selfieFrameSelect);
  els.selfieFrameControls.hidden = true;
  els.detailContent.hidden = true;
  els.detailEmpty.hidden = false;
  els.decisionForm.reset();
}

function signOut() {
  state.token = "";
  state.queueItems = [];
  sessionStorage.removeItem(AUTH_STORAGE_KEY);
  els.bearerTokenInput.value = "";
  els.totpInput.value = "";
  clearCaseView();
  renderQueueList();
  updateAuthUI();
  showBanner("info", "Signed out", "Reviewer session token and in-memory signed URLs were cleared.");
}

async function fetchQueue() {
  if (!state.token) {
    renderQueueList();
    return;
  }

  const params = new URLSearchParams();
  params.set("status", state.statusFilter);
  if (state.tenantFilter) {
    params.set("tenant", state.tenantFilter);
  }

  try {
    const data = await apiRequest(`/internal/reviews?${params.toString()}`);
    state.queueItems = Array.isArray(data && data.items) ? data.items : [];
    renderQueueList();
  } catch (err) {
    handleApiError(err, "Failed to load review queue");
  }
}

function renderQueueList() {
  clearElement(els.queueList);
  els.queueCount.textContent = String(state.queueItems.length);

  if (!state.token) {
    const hint = document.createElement("p");
    hint.className = "empty-hint";
    hint.textContent = "Connect with a reviewer Bearer token to load the review queue.";
    els.queueList.appendChild(hint);
    return;
  }

  if (state.queueItems.length === 0) {
    const hint = document.createElement("p");
    hint.className = "empty-hint";
    hint.textContent = `No ${state.statusFilter} review items found.`;
    els.queueList.appendChild(hint);
    return;
  }

  for (const item of state.queueItems) {
    const card = document.createElement("article");
    card.className = "queue-card";
    card.setAttribute("role", "listitem");
    if (item.id === state.selectedReviewId) {
      card.classList.add("is-selected");
    }

    const top = document.createElement("div");
    top.className = "queue-card-top";

    const selectBtn = document.createElement("button");
    selectBtn.type = "button";
    selectBtn.className = "queue-select-btn";
    selectBtn.textContent = item.id || "rev_unknown";
    selectBtn.addEventListener("click", () => loadCaseDetail(item.id));

    top.appendChild(selectBtn);
    top.appendChild(createStatusPill(item.status));
    card.appendChild(top);

    const meta = document.createElement("div");
    meta.className = "queue-card-meta";

    const tenantSpan = document.createElement("span");
    tenantSpan.className = "mono";
    tenantSpan.textContent = `tenant: ${item.tenant_id || "—"}`;
    meta.appendChild(tenantSpan);

    const sessionSpan = document.createElement("span");
    sessionSpan.className = "mono";
    sessionSpan.textContent = `ses: ${item.session_id || "—"}`;
    meta.appendChild(sessionSpan);

    if (item.risk_score !== null && item.risk_score !== undefined) {
      const riskSpan = document.createElement("span");
      riskSpan.className = "mono";
      riskSpan.textContent = `risk: ${item.risk_score}`;
      meta.appendChild(riskSpan);
    }

    if (item.claimed_by) {
      const claimSpan = document.createElement("span");
      claimSpan.textContent = `claimed by ${item.claimed_by}`;
      meta.appendChild(claimSpan);
    }

    card.appendChild(meta);

    if (Array.isArray(item.reason_codes) && item.reason_codes.length > 0) {
      const chips = document.createElement("div");
      chips.className = "chip-list";
      renderReasonChips(chips, item.reason_codes);
      card.appendChild(chips);
    }

    const actions = document.createElement("div");
    actions.className = "queue-card-actions";

    const timeSpan = document.createElement("span");
    timeSpan.className = "mono";
    timeSpan.textContent = formatTimestamp(item.updated_at || item.created_at);
    actions.appendChild(timeSpan);

    const btnGroup = document.createElement("div");
    if (item.status === "open") {
      const claimBtn = document.createElement("button");
      claimBtn.type = "button";
      claimBtn.className = "btn btn-primary btn-sm";
      claimBtn.textContent = "Claim";
      claimBtn.addEventListener("click", () => claimReview(item.id));
      btnGroup.appendChild(claimBtn);
    } else if (item.status === "claimed") {
      const releaseBtn = document.createElement("button");
      releaseBtn.type = "button";
      releaseBtn.className = "btn btn-secondary btn-sm";
      releaseBtn.textContent = "Release";
      releaseBtn.addEventListener("click", () => releaseReview(item.id));
      btnGroup.appendChild(releaseBtn);
    }
    actions.appendChild(btnGroup);
    card.appendChild(actions);

    els.queueList.appendChild(card);
  }
}

async function claimReview(reviewId) {
  if (!reviewId) {
    return;
  }
  try {
    await apiRequest(`/internal/reviews/${encodeURIComponent(reviewId)}/claim`, {
      method: "POST",
    });
    showBanner("success", "Case claimed", `Lock acquired for review ${reviewId} (15 minutes).`);
    await fetchQueue();
    if (state.selectedReviewId === reviewId) {
      await loadCaseDetail(reviewId);
    }
  } catch (err) {
    handleApiError(err, "Claim failed");
    await fetchQueue();
  }
}

async function releaseReview(reviewId) {
  if (!reviewId) {
    return;
  }
  try {
    await apiRequest(`/internal/reviews/${encodeURIComponent(reviewId)}/release`, {
      method: "POST",
    });
    showBanner("info", "Lock released", `Review ${reviewId} returned to open queue.`);
    await fetchQueue();
    if (state.selectedReviewId === reviewId) {
      await loadCaseDetail(reviewId);
    }
  } catch (err) {
    handleApiError(err, "Release failed");
  }
}

async function loadCaseDetail(reviewId) {
  if (!reviewId) {
    return;
  }
  state.selectedReviewId = reviewId;
  renderQueueList();

  try {
    const detail = await apiRequest(`/internal/reviews/${encodeURIComponent(reviewId)}`);
    state.activeCase = detail;
    renderCaseDetail(detail);
  } catch (err) {
    handleApiError(err, "Failed to load case details");
  }
}

function setArtifactImage(imgEl, placeholderEl, metaEl, artifact, emptyMessage) {
  if (!artifact) {
    imgEl.removeAttribute("src");
    imgEl.hidden = true;
    placeholderEl.textContent = emptyMessage;
    placeholderEl.hidden = false;
    metaEl.textContent = "Not available";
    return;
  }

  const safeUrl = validateSafeMediaUrl(artifact.signed_url);
  const kindLabel = artifact.kind || "artifact";
  const idLabel = artifact.id ? ` (${artifact.id})` : "";
  metaEl.textContent = `${kindLabel}${idLabel}`;

  if (!safeUrl) {
    imgEl.removeAttribute("src");
    imgEl.hidden = true;
    placeholderEl.textContent = "Artifact URL missing or rejected by safety check.";
    placeholderEl.hidden = false;
    return;
  }

  imgEl.onerror = () => {
    imgEl.removeAttribute("src");
    imgEl.hidden = true;
    placeholderEl.textContent = "Unable to load signed image (expired or blocked by CORS).";
    placeholderEl.hidden = false;
  };
  imgEl.onload = () => {
    placeholderEl.hidden = true;
    imgEl.hidden = false;
  };
  imgEl.src = safeUrl;
}

function renderArtifacts(artifacts) {
  const list = Array.isArray(artifacts) ? artifacts : [];
  const docArtifact = list.find((a) => {
    const k = String((a && a.kind) || "").toLowerCase();
    return k.includes("doc") || k.includes("ktp");
  });

  const selfieList = list.filter((a) => {
    if (a === docArtifact) {
      return false;
    }
    const k = String((a && a.kind) || "").toLowerCase();
    return k.includes("selfie") || k.includes("face") || !k.includes("doc");
  });

  state.selfieArtifacts = selfieList;
  state.selectedSelfieIndex = 0;

  setArtifactImage(
    els.docArtifactImg,
    els.docArtifactPlaceholder,
    els.docArtifactMeta,
    docArtifact,
    "No KTP document artifact returned.",
  );

  clearElement(els.selfieFrameSelect);
  if (selfieList.length > 1) {
    selfieList.forEach((item, index) => {
      const opt = document.createElement("option");
      opt.value = String(index);
      opt.textContent = `${item.kind || "selfie"} #${index + 1}`;
      els.selfieFrameSelect.appendChild(opt);
    });
    els.selfieFrameControls.hidden = false;
  } else {
    els.selfieFrameControls.hidden = true;
  }

  setArtifactImage(
    els.selfieArtifactImg,
    els.selfieArtifactPlaceholder,
    els.selfieArtifactMeta,
    selfieList[0] || null,
    "No selfie artifact returned.",
  );

  startSignedUrlCountdown(list);
}

function appendCheckRow(name, statusText, signalText, notesText) {
  const tr = document.createElement("tr");

  const nameTd = document.createElement("td");
  nameTd.className = "mono";
  nameTd.textContent = name;
  tr.appendChild(nameTd);

  const statusTd = document.createElement("td");
  statusTd.appendChild(createStatusPill(statusText));
  tr.appendChild(statusTd);

  const signalTd = document.createElement("td");
  signalTd.className = "mono";
  signalTd.textContent = signalText || "—";
  tr.appendChild(signalTd);

  const notesTd = document.createElement("td");
  notesTd.textContent = notesText || "—";
  tr.appendChild(notesTd);

  els.checksTbody.appendChild(tr);
}

function renderChecksTable(detail) {
  clearElement(els.checksTbody);
  let rowCount = 0;

  if (Array.isArray(detail.checks)) {
    for (const chk of detail.checks) {
      if (!chk || typeof chk !== "object") {
        continue;
      }
      const name = chk.name || chk.kind || chk.check || "check";
      const status = chk.status || chk.outcome || chk.result || "unknown";
      const score =
        chk.score !== undefined && chk.score !== null
          ? `score: ${chk.score}`
          : chk.signal || "—";
      const reasonText = Array.isArray(chk.reason_codes)
        ? chk.reason_codes.join(", ")
        : chk.detail || chk.message || "—";
      appendCheckRow(String(name), String(status), String(score), String(reasonText));
      rowCount += 1;
    }
  } else if (detail.checks && typeof detail.checks === "object") {
    for (const [key, val] of Object.entries(detail.checks)) {
      if (val && typeof val === "object") {
        const status = val.status || val.outcome || (val.passed === true ? "pass" : val.passed === false ? "fail" : "info");
        const signal = val.score !== undefined ? `score: ${val.score}` : "—";
        appendCheckRow(key, String(status), signal, val.detail ? String(val.detail) : "—");
      } else {
        appendCheckRow(key, String(val), "—", "—");
      }
      rowCount += 1;
    }
  }

  const doc = detail.document && typeof detail.document === "object" ? detail.document : null;
  if (doc && doc.validation && typeof doc.validation === "object") {
    for (const [key, val] of Object.entries(doc.validation)) {
      appendCheckRow(`doc.${key}`, String(val), "validation", "NIK / region / consistency");
      rowCount += 1;
    }
  }
  if (doc && doc.forgery && typeof doc.forgery === "object") {
    const signals = Array.isArray(doc.forgery.signals) ? doc.forgery.signals.join(", ") : "—";
    appendCheckRow(
      "doc.forgery",
      String(doc.forgery.recapture || "unknown"),
      doc.forgery.score !== undefined ? `score: ${doc.forgery.score}` : "—",
      signals || "—",
    );
    rowCount += 1;
  }

  const face = detail.face && typeof detail.face === "object" ? detail.face : null;
  if (face) {
    if (face.liveness && typeof face.liveness === "object") {
      appendCheckRow(
        "face.liveness",
        face.liveness.passed ? "pass" : "fail",
        face.liveness.passive_score !== undefined ? `passive: ${face.liveness.passive_score}` : "—",
        face.liveness.active ? `active: ${face.liveness.active}` : "—",
      );
      rowCount += 1;
    }
    if (face.injection && typeof face.injection === "object") {
      appendCheckRow(
        "face.injection",
        face.injection.detected ? "fail" : "pass",
        face.injection.capture_channel ? `channel: ${face.injection.capture_channel}` : "—",
        face.injection.attested !== undefined ? `attested: ${face.injection.attested}` : "—",
      );
      rowCount += 1;
    }
    if (face.match && typeof face.match === "object") {
      appendCheckRow(
        "face.match",
        String(face.match.band || "unknown"),
        face.match.similarity !== undefined ? `similarity: ${face.match.similarity}` : "—",
        "1:1 document vs selfie",
      );
      rowCount += 1;
    }
    if (face.quality && typeof face.quality === "object") {
      const qText = Object.entries(face.quality)
        .map(([k, v]) => `${k}: ${v}`)
        .join(", ");
      appendCheckRow("face.quality", "info", qText || "—", "Image quality metrics");
      rowCount += 1;
    }
  }

  if (detail.duplicates && typeof detail.duplicates === "object") {
    const faceHits = detail.duplicates.face_hits ?? 0;
    const docHits = detail.duplicates.document_hits ?? 0;
    appendCheckRow(
      "duplicates",
      faceHits > 0 || docHits > 0 ? "fail" : "pass",
      `face: ${faceHits}, doc: ${docHits}`,
      "1:N duplicate index",
    );
    rowCount += 1;
  }

  if (rowCount === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.textContent = "No non-PII check results reported for this case.";
    tr.appendChild(td);
    els.checksTbody.appendChild(tr);
  }
}

function renderOcrConfidences(detail) {
  clearElement(els.ocrTbody);

  const doc = detail.document && typeof detail.document === "object" ? detail.document : null;
  const rawFields =
    (doc && doc.fields && typeof doc.fields === "object" && doc.fields) ||
    (doc && doc.ocr_confidences && typeof doc.ocr_confidences === "object" && doc.ocr_confidences) ||
    null;

  if (!rawFields || Object.keys(rawFields).length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 2;
    td.textContent = "No OCR field confidence metrics available.";
    tr.appendChild(td);
    els.ocrTbody.appendChild(tr);
    return;
  }

  // Strictly render field names and numeric confidence only; never expose field.value (PII-safe).
  for (const [fieldName, fieldEntry] of Object.entries(rawFields)) {
    const rawScore =
      typeof fieldEntry === "number"
        ? fieldEntry
        : fieldEntry && typeof fieldEntry === "object" && typeof fieldEntry.confidence === "number"
          ? fieldEntry.confidence
          : null;

    const tr = document.createElement("tr");

    const nameTd = document.createElement("td");
    nameTd.className = "mono";
    nameTd.textContent = fieldName;
    tr.appendChild(nameTd);

    const confTd = document.createElement("td");
    if (rawScore === null || !Number.isFinite(rawScore)) {
      confTd.textContent = "—";
    } else {
      const pct = rawScore <= 1 ? Math.round(rawScore * 100) : Math.round(rawScore);
      const clampedPct = Math.max(0, Math.min(100, pct));

      const wrap = document.createElement("div");
      wrap.className = "confidence-cell";

      const bar = document.createElement("div");
      bar.className = "confidence-bar";
      bar.setAttribute("aria-hidden", "true");

      const fill = document.createElement("div");
      fill.className = "confidence-fill";
      if (clampedPct < 60) {
        fill.classList.add("is-low");
      } else if (clampedPct < 85) {
        fill.classList.add("is-medium");
      }
      fill.style.width = `${clampedPct}%`;
      bar.appendChild(fill);

      const label = document.createElement("span");
      label.className = "mono";
      label.textContent = `${clampedPct}%`;

      wrap.appendChild(bar);
      wrap.appendChild(label);
      confTd.appendChild(wrap);
    }

    tr.appendChild(confTd);
    els.ocrTbody.appendChild(tr);
  }
}

function renderCaseDetail(detail) {
  const review = (detail && detail.review) || {};
  const session = (detail && detail.session) || {};
  const decision = (detail && detail.decision) || {};

  els.detailEmpty.hidden = true;
  els.detailContent.hidden = false;

  els.caseReviewId.textContent = review.id || state.selectedReviewId || "—";
  els.caseSessionId.textContent = review.session_id || session.id || "—";
  els.caseTenantId.textContent = review.tenant_id || session.tenant_id || "—";
  els.caseClaimedBy.textContent = review.claimed_by
    ? `${review.claimed_by} (${formatTimestamp(review.claimed_at)})`
    : "Unclaimed";
  els.caseSessionStatus.textContent = session.status || "—";
  els.caseUpdatedAt.textContent = formatTimestamp(review.updated_at || review.created_at);
  els.casePolicy.textContent = decision.policy || "—";

  const reviewStatus = review.status || "open";
  els.caseStatusBadge.textContent = reviewStatus;
  els.caseStatusBadge.className = `status-pill ${statusPillClass(reviewStatus)}`;

  const outcome = decision.outcome || review.decision_outcome || "";
  if (outcome) {
    els.caseOutcomeBadge.textContent = `Decision: ${outcome}`;
    els.caseOutcomeBadge.className = `status-pill ${statusPillClass(outcome)}`;
    els.caseOutcomeBadge.hidden = false;
  } else {
    els.caseOutcomeBadge.hidden = true;
  }

  const riskScore = decision.risk_score ?? review.risk_score;
  if (riskScore !== null && riskScore !== undefined) {
    els.caseRiskBadge.textContent = `Risk Score: ${riskScore}`;
    els.caseRiskBadge.hidden = false;
  } else {
    els.caseRiskBadge.hidden = true;
  }

  const reasons = decision.reason_codes || review.reason_codes || [];
  renderReasonChips(els.caseReasonChips, reasons);

  const isDone = reviewStatus === "done";
  els.caseClaimBtn.disabled = reviewStatus !== "open";
  els.caseReleaseBtn.disabled = reviewStatus !== "claimed";
  els.decisionSubmitBtn.disabled = isDone;
  els.decisionLockHint.textContent = isDone
    ? "This review is already completed (status: done)."
    : "Submit final manual adjudication with standardized reason codes and audit note.";

  // Pre-fill existing reviewer note & reason codes if present without exposing raw PII.
  els.decisionForm.reset();
  if (review.note) {
    els.decisionNoteInput.value = review.note;
  }
  const activeReasons = new Set(Array.isArray(reasons) ? reasons : []);
  for (const checkbox of els.reasonCodesGrid.querySelectorAll('input[type="checkbox"]')) {
    checkbox.checked = activeReasons.has(checkbox.value);
  }

  renderArtifacts(detail.artifacts);
  renderChecksTable(detail);
  renderOcrConfidences(detail);
}

async function handleDecisionSubmit(event) {
  event.preventDefault();
  if (!state.selectedReviewId) {
    return;
  }

  const outcomeInput = els.decisionForm.querySelector('input[name="outcome"]:checked');
  const outcome = outcomeInput ? outcomeInput.value : "";
  const note = els.decisionNoteInput.value.trim();

  if (outcome !== "approved" && outcome !== "rejected") {
    showBanner("error", "Validation error", "Select either Approved or Rejected before submitting.");
    return;
  }
  if (!note) {
    showBanner("error", "Validation error", "A reviewer note is required.");
    els.decisionNoteInput.focus();
    return;
  }

  const reasonCodes = Array.from(
    els.reasonCodesGrid.querySelectorAll('input[type="checkbox"]:checked'),
  ).map((input) => input.value);

  els.decisionSubmitBtn.disabled = true;
  try {
    await apiRequest(`/internal/reviews/${encodeURIComponent(state.selectedReviewId)}/decision`, {
      method: "POST",
      json: {
        outcome,
        reason_codes: reasonCodes,
        note,
      },
    });
    showBanner(
      "success",
      "Decision recorded",
      `Review ${state.selectedReviewId} marked as ${outcome}.`,
    );
    await fetchQueue();
    await loadCaseDetail(state.selectedReviewId);
  } catch (err) {
    handleApiError(err, "Decision submission failed");
    els.decisionSubmitBtn.disabled = false;
  }
}

function openBlocklistModal() {
  if (!state.activeCase) {
    return;
  }
  const review = state.activeCase.review || {};
  const session = state.activeCase.session || {};
  const sessionId = review.session_id || session.id || "";
  if (!sessionId) {
    showBanner("error", "Cannot blocklist", "Session ID is missing on the selected review.");
    return;
  }
  els.blocklistSessionId.value = sessionId;
  els.blocklistTarget.value = "both";
  els.blocklistReason.value = "";
  els.blocklistDialog.showModal();
  els.blocklistReason.focus();
}

async function handleBlocklistSubmit(event) {
  event.preventDefault();
  const sessionId = els.blocklistSessionId.value.trim();
  const target = els.blocklistTarget.value;
  const reason = els.blocklistReason.value.trim();

  if (!sessionId || !reason) {
    showBanner("error", "Validation error", "Session ID and fraud reason are required.");
    return;
  }

  els.blocklistSubmitBtn.disabled = true;
  try {
    await apiRequest("/internal/blocklist", {
      method: "POST",
      json: {
        session_id: sessionId,
        target,
        reason,
      },
    });
    els.blocklistDialog.close();
    showBanner(
      "success",
      "Fraud blocklist updated",
      `Added ${target} fingerprint for session ${sessionId} to the blocklist.`,
    );
  } catch (err) {
    handleApiError(err, "Blocklist update failed");
  } finally {
    els.blocklistSubmitBtn.disabled = false;
  }
}

function initReasonCodeCheckboxes() {
  clearElement(els.reasonCodesGrid);
  for (const code of REASON_CODES) {
    const label = document.createElement("label");
    label.className = "reason-check";

    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.name = "reason_codes";
    checkbox.value = code;

    const span = document.createElement("span");
    span.textContent = code;

    label.appendChild(checkbox);
    label.appendChild(span);
    els.reasonCodesGrid.appendChild(label);
  }
}

function bindEvents() {
  els.authForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    hideBanner();

    try {
      const apiBase = normalizeApiBase(els.apiBaseInput.value);
      const token = els.bearerTokenInput.value.trim();
      if (!token) {
        showBanner("error", "Token required", "Enter a reviewer Bearer token to connect.");
        els.bearerTokenInput.focus();
        return;
      }
      // Validate optional TOTP format before saving/connecting.
      readTotpHeader();

      state.apiBase = apiBase;
      state.token = token;
      saveSessionAuth();
      updateAuthUI();
      await fetchQueue();
    } catch (err) {
      showBanner("error", "Connection configuration error", err.message);
    }
  });

  els.signOutBtn.addEventListener("click", signOut);
  els.bannerDismissBtn.addEventListener("click", hideBanner);
  els.refreshQueueBtn.addEventListener("click", fetchQueue);

  for (const tab of els.statusTabs) {
    tab.addEventListener("click", async () => {
      const nextStatus = tab.dataset.status || "open";
      state.statusFilter = nextStatus;
      for (const btn of els.statusTabs) {
        btn.setAttribute("aria-selected", String(btn === tab));
      }
      await fetchQueue();
    });
  }

  els.queueFilterForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    state.tenantFilter = els.tenantFilterInput.value.trim();
    await fetchQueue();
  });

  els.clearTenantBtn.addEventListener("click", async () => {
    els.tenantFilterInput.value = "";
    state.tenantFilter = "";
    await fetchQueue();
  });

  els.caseClaimBtn.addEventListener("click", () => claimReview(state.selectedReviewId));
  els.caseReleaseBtn.addEventListener("click", () => releaseReview(state.selectedReviewId));
  els.refreshUrlsBtn.addEventListener("click", () => loadCaseDetail(state.selectedReviewId));

  els.selfieFrameSelect.addEventListener("change", () => {
    const idx = Number.parseInt(els.selfieFrameSelect.value, 10);
    if (!Number.isNaN(idx) && state.selfieArtifacts[idx]) {
      state.selectedSelfieIndex = idx;
      setArtifactImage(
        els.selfieArtifactImg,
        els.selfieArtifactPlaceholder,
        els.selfieArtifactMeta,
        state.selfieArtifacts[idx],
        "No selfie artifact returned.",
      );
    }
  });

  els.decisionForm.addEventListener("submit", handleDecisionSubmit);
  els.decisionResetBtn.addEventListener("click", () => {
    els.decisionForm.reset();
  });

  els.openBlocklistBtn.addEventListener("click", openBlocklistModal);
  els.blocklistCloseBtn.addEventListener("click", () => els.blocklistDialog.close());
  els.blocklistCancelBtn.addEventListener("click", () => els.blocklistDialog.close());
  els.blocklistForm.addEventListener("submit", handleBlocklistSubmit);
}

function init() {
  initReasonCodeCheckboxes();
  loadSessionAuth();
  updateAuthUI();
  bindEvents();
  if (state.token) {
    fetchQueue();
  }
}

init();
