import { mountEkyc } from "../../dist/index.js";

const form = document.getElementById("session-form");
const mountEl = document.getElementById("ekyc-mount");
const errorEl = document.getElementById("form-error");
const logEl = document.getElementById("event-log");
const destroyBtn = document.getElementById("destroy-btn");
const clearLogBtn = document.getElementById("clear-log-btn");

/** @type {ReturnType<typeof mountEkyc> | null} */
let activeHandle = null;

function clearEmptyState() {
  const empty = logEl.querySelector(".event-empty");
  if (empty) {
    empty.remove();
  }
}

function appendLog(label, detail) {
  clearEmptyState();
  const item = document.createElement("li");
  const stamp = new Date().toISOString().slice(11, 19);
  item.textContent = detail
    ? `[${stamp}] ${label}: ${JSON.stringify(detail)}`
    : `[${stamp}] ${label}`;
  logEl.appendChild(item);
  logEl.scrollTop = logEl.scrollHeight;
}

function showError(message) {
  errorEl.textContent = message;
  errorEl.hidden = false;
}

function hideError() {
  errorEl.textContent = "";
  errorEl.hidden = true;
}

function resetMountPlaceholder() {
  mountEl.innerHTML = "";
  const p = document.createElement("p");
  p.className = "mount-empty";
  p.textContent = "Komponen verifikasi akan muncul di sini setelah sesi dijalankan.";
  mountEl.appendChild(p);
}

function teardown() {
  if (activeHandle) {
    activeHandle.destroy();
    activeHandle = null;
  }
  destroyBtn.disabled = true;
  resetMountPlaceholder();
}

form.addEventListener("submit", (ev) => {
  ev.preventDefault();
  hideError();

  const data = new FormData(form);
  const apiBaseUrl = String(data.get("apiBaseUrl") ?? "").trim();
  const sessionId = String(data.get("sessionId") ?? "").trim();
  const sessionToken = String(data.get("sessionToken") ?? "").trim();
  const workflow = String(data.get("workflow") ?? "ktp_selfie");
  const locale = String(data.get("locale") ?? "id-ID");

  if (!apiBaseUrl || !sessionId || !sessionToken) {
    showError("API Base URL, Session ID, dan Session Token wajib diisi.");
    return;
  }

  teardown();
  appendLog("mount", { apiBaseUrl, sessionId, workflow, locale });

  try {
    activeHandle = mountEkyc({
      container: mountEl,
      apiBaseUrl,
      sessionId,
      sessionToken,
      workflow,
      locale,
      onEvent: (event) => {
        appendLog(event.type, { step: event.step, ...(event.data ?? {}) });
      },
      onComplete: (result) => {
        appendLog("complete", result);
      },
      onCancel: () => {
        appendLog("cancelled");
        activeHandle = null;
        destroyBtn.disabled = true;
        resetMountPlaceholder();
      },
      onError: (err) => {
        appendLog("error", { message: err.message });
      },
    });
    destroyBtn.disabled = false;
  } catch (err) {
    showError(err instanceof Error ? err.message : "Gagal menjalankan SDK.");
  }
});

destroyBtn.addEventListener("click", () => {
  teardown();
  appendLog("destroyed");
});

clearLogBtn.addEventListener("click", () => {
  logEl.innerHTML = "";
  const empty = document.createElement("li");
  empty.className = "event-empty";
  empty.textContent = "Log dikosongkan.";
  logEl.appendChild(empty);
});
