/**
 * Encapsulated SDK stylesheet (injected inside Shadow DOM or light DOM root).
 *
 * Design dials: ENERGY 1 / RHYTHM 1 / MOTION 1 (calm, clinical verification flow).
 * Palette:
 *   Canvas #f4f5f7, Surface #ffffff, Camera Stage #0f172a
 *   Text #111827 (17.74:1 on white), Secondary #475569 (7.58:1 on white)
 *   Accent #1d4ed8 with #ffffff (6.70:1), hover #1e40af (8.72:1)
 *   Status pairs: Pass #166534/#dcfce7 (6.49:1), Warn #92400e/#fef3c7 (6.37:1), Error #991b1b/#fee2e2 (6.80:1)
 */
export const SDK_STYLES = `
:host,
.ekyc-root {
  --ekyc-bg-canvas: #f4f5f7;
  --ekyc-bg-surface: #ffffff;
  --ekyc-bg-stage: #0f172a;
  --ekyc-text-primary: #111827;
  --ekyc-text-secondary: #475569;
  --ekyc-text-on-dark: #f8fafc;
  --ekyc-text-muted-on-dark: #cbd5e1;
  --ekyc-border: #cbd5e1;
  --ekyc-border-strong: #64748b;
  --ekyc-accent: #1d4ed8;
  --ekyc-accent-hover: #1e40af;
  --ekyc-focus-light: #2563eb;
  --ekyc-focus-dark: #60a5fa;
  --ekyc-pass-text: #166534;
  --ekyc-pass-bg: #dcfce7;
  --ekyc-pass-border: #86efac;
  --ekyc-warn-text: #92400e;
  --ekyc-warn-bg: #fef3c7;
  --ekyc-warn-border: #fcd34d;
  --ekyc-err-text: #991b1b;
  --ekyc-err-bg: #fee2e2;
  --ekyc-err-border: #fca5a5;
  --ekyc-radius-sm: 6px;
  --ekyc-radius-md: 10px;
  --ekyc-font: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --ekyc-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;

  display: block;
  width: 100%;
  max-width: 100%;
  color: var(--ekyc-text-primary);
  font-family: var(--ekyc-font);
  font-size: 15px;
  line-height: 1.5;
  box-sizing: border-box;
}

.ekyc-root *,
.ekyc-root *::before,
.ekyc-root *::after {
  box-sizing: border-box;
}

.ekyc-root [hidden] {
  display: none !important;
}

.ekyc-root button,
.ekyc-root a[href],
.ekyc-root select,
.ekyc-root label[for] {
  cursor: pointer;
}

.ekyc-root button:disabled {
  cursor: not-allowed;
  opacity: 0.6;
}

.ekyc-root :focus-visible {
  outline: 3px solid var(--ekyc-focus-light);
  outline-offset: 2px;
}

.ekyc-stage :focus-visible {
  outline: 3px solid var(--ekyc-focus-dark);
  outline-offset: 2px;
}

.ekyc-card {
  position: relative;
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 560px;
  margin: 0 auto;
  background: var(--ekyc-bg-surface);
  border: 1px solid var(--ekyc-border);
  border-radius: var(--ekyc-radius-md);
  overflow: hidden;
}

.ekyc-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--ekyc-border);
  background: var(--ekyc-bg-surface);
}

.ekyc-brand {
  margin: 0;
  font-size: 0.9375rem;
  font-weight: 600;
  color: var(--ekyc-text-primary);
}

.ekyc-topbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.ekyc-body {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 20px 16px calc(20px + env(safe-area-inset-bottom, 0px));
}

.ekyc-title {
  margin: 0;
  font-size: clamp(1.2rem, 2.5vw, 1.45rem);
  font-weight: 700;
  line-height: 1.25;
  color: var(--ekyc-text-primary);
}

.ekyc-lead {
  margin: 0;
  color: var(--ekyc-text-secondary);
  font-size: 0.95rem;
}

.ekyc-checklist {
  margin: 0;
  padding: 0 0 0 20px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  color: var(--ekyc-text-primary);
}

.ekyc-note {
  margin: 0;
  padding: 10px 12px;
  background: var(--ekyc-bg-canvas);
  border: 1px solid var(--ekyc-border);
  border-radius: var(--ekyc-radius-sm);
  color: var(--ekyc-text-secondary);
  font-size: 0.875rem;
}

.ekyc-stage {
  position: relative;
  width: 100%;
  aspect-ratio: 4 / 3;
  background: var(--ekyc-bg-stage);
  border-radius: var(--ekyc-radius-sm);
  overflow: hidden;
  border: 1px solid var(--ekyc-bg-stage);
}

.ekyc-stage-portrait {
  aspect-ratio: 4 / 5;
  max-height: 62dvh;
}

.ekyc-video,
.ekyc-preview-img {
  display: block;
  width: 100%;
  height: 100%;
  object-fit: cover;
}

.ekyc-video-mirrored {
  transform: scaleX(-1);
}

.ekyc-overlay-layer {
  position: absolute;
  inset: 0;
  pointer-events: none;
}

.ekyc-overlay-svg {
  display: block;
  width: 100%;
  height: 100%;
}

.ekyc-stage-banner {
  position: absolute;
  left: 12px;
  right: 12px;
  bottom: 12px;
  padding: 10px 12px;
  border-radius: var(--ekyc-radius-sm);
  background: rgba(15, 23, 42, 0.9);
  color: var(--ekyc-text-on-dark);
  font-size: 0.9rem;
  font-weight: 500;
  text-align: center;
}

.ekyc-stage-progress {
  position: absolute;
  top: 12px;
  left: 12px;
  right: 12px;
  padding: 8px 12px;
  border-radius: var(--ekyc-radius-sm);
  background: rgba(15, 23, 42, 0.9);
  color: var(--ekyc-text-muted-on-dark);
  font-size: 0.85rem;
  font-weight: 600;
  text-align: center;
}

.ekyc-status {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--ekyc-radius-sm);
  border: 1px solid var(--ekyc-border);
  background: var(--ekyc-bg-canvas);
  color: var(--ekyc-text-primary);
  font-size: 0.9rem;
}

.ekyc-status-ok {
  background: var(--ekyc-pass-bg);
  border-color: var(--ekyc-pass-border);
  color: var(--ekyc-pass-text);
}

.ekyc-status-warn {
  background: var(--ekyc-warn-bg);
  border-color: var(--ekyc-warn-border);
  color: var(--ekyc-warn-text);
}

.ekyc-status-error {
  background: var(--ekyc-err-bg);
  border-color: var(--ekyc-err-border);
  color: var(--ekyc-err-text);
}

.ekyc-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.ekyc-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 44px;
  min-width: 44px;
  padding: 10px 16px;
  border-radius: var(--ekyc-radius-sm);
  border: 1px solid transparent;
  font-family: inherit;
  font-size: 0.95rem;
  font-weight: 600;
  line-height: 1.2;
  flex: 1 1 auto;
}

.ekyc-btn-compact {
  flex: 0 0 auto;
  padding: 8px 12px;
  font-size: 0.875rem;
}

.ekyc-btn-primary {
  background: var(--ekyc-accent);
  color: #ffffff;
  border-color: var(--ekyc-accent);
}

.ekyc-btn-primary:hover:not(:disabled) {
  background: var(--ekyc-accent-hover);
  border-color: var(--ekyc-accent-hover);
}

.ekyc-btn-secondary {
  background: var(--ekyc-bg-surface);
  color: var(--ekyc-text-primary);
  border-color: var(--ekyc-border-strong);
}

.ekyc-btn-secondary:hover:not(:disabled) {
  background: var(--ekyc-bg-canvas);
}

.ekyc-btn-ghost {
  background: transparent;
  color: var(--ekyc-text-primary);
  border-color: var(--ekyc-border);
}

.ekyc-btn-ghost:hover:not(:disabled) {
  background: var(--ekyc-bg-canvas);
}

.ekyc-btn:active:not(:disabled) {
  transform: translateY(1px);
}

.ekyc-kv {
  margin: 0;
  padding: 12px;
  background: var(--ekyc-bg-canvas);
  border: 1px solid var(--ekyc-border);
  border-radius: var(--ekyc-radius-sm);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ekyc-kv-label {
  font-size: 0.8rem;
  font-weight: 600;
  color: var(--ekyc-text-secondary);
}

.ekyc-kv-value {
  margin: 0;
  font-family: var(--ekyc-mono);
  font-size: 0.85rem;
  word-break: break-all;
  color: var(--ekyc-text-primary);
}

.ekyc-dialog-backdrop {
  position: absolute;
  inset: 0;
  background: rgba(15, 23, 42, 0.72);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  z-index: 20;
}

.ekyc-dialog {
  width: 100%;
  max-width: 380px;
  background: var(--ekyc-bg-surface);
  border: 1px solid var(--ekyc-border);
  border-radius: var(--ekyc-radius-md);
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.ekyc-dialog-title {
  margin: 0;
  font-size: 1.05rem;
  font-weight: 700;
  color: var(--ekyc-text-primary);
}

.ekyc-dialog-body {
  margin: 0;
  font-size: 0.9rem;
  color: var(--ekyc-text-secondary);
}

.ekyc-sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

@media (prefers-reduced-motion: no-preference) {
  .ekyc-btn {
    transition: background-color 120ms ease, border-color 120ms ease, transform 80ms ease;
  }
}

@media (min-width: 640px) {
  .ekyc-body {
    padding: 24px;
  }

  .ekyc-actions {
    flex-wrap: nowrap;
  }
}
`;
