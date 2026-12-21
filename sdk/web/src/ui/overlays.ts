import type { FrameStep } from "../types.js";

/**
 * Clean ID-1 KTP-el framing overlay (856:540 aspect ratio) with dark outer mask and corner brackets.
 */
export function createKtpOverlaySvg(): string {
  return `<svg class="ekyc-overlay-svg" viewBox="0 0 856 540" aria-hidden="true" focusable="false">
  <defs>
    <mask id="ekyc-ktp-mask">
      <rect x="0" y="0" width="856" height="540" fill="#ffffff" />
      <rect x="78" y="64" width="700" height="412" rx="22" ry="22" fill="#000000" />
    </mask>
  </defs>
  <rect x="0" y="0" width="856" height="540" fill="rgba(15, 23, 42, 0.62)" mask="url(#ekyc-ktp-mask)" />
  <rect x="78" y="64" width="700" height="412" rx="22" ry="22" fill="none" stroke="rgba(248, 250, 252, 0.55)" stroke-width="2" stroke-dasharray="10 8" />
  <path d="M78 118 L78 86 Q78 64 100 64 L132 64" fill="none" stroke="#f8fafc" stroke-width="6" stroke-linecap="round" />
  <path d="M724 64 L756 64 Q778 64 778 86 L778 118" fill="none" stroke="#f8fafc" stroke-width="6" stroke-linecap="round" />
  <path d="M78 422 L78 454 Q78 476 100 476 L132 476" fill="none" stroke="#f8fafc" stroke-width="6" stroke-linecap="round" />
  <path d="M724 476 L756 476 Q778 476 778 454 L778 422" fill="none" stroke="#f8fafc" stroke-width="6" stroke-linecap="round" />
  <rect x="572" y="136" width="144" height="178" rx="8" ry="8" fill="none" stroke="rgba(248, 250, 252, 0.45)" stroke-width="2" stroke-dasharray="6 6" />
</svg>`;
}

function stepCueSvg(step: FrameStep): string {
  switch (step) {
    case "turn_left":
      return `<path d="M88 240 L52 240 M66 226 L52 240 L66 254" fill="none" stroke="#60a5fa" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />`;
    case "turn_right":
      return `<path d="M312 240 L348 240 M334 226 L348 240 L334 254" fill="none" stroke="#60a5fa" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />`;
    case "look_up":
      return `<path d="M200 72 L200 36 M186 50 L200 36 L214 50" fill="none" stroke="#60a5fa" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />`;
    case "blink":
      return `<path d="M138 212 Q160 198 182 212" fill="none" stroke="#60a5fa" stroke-width="5" stroke-linecap="round" />
  <path d="M218 212 Q240 198 262 212" fill="none" stroke="#60a5fa" stroke-width="5" stroke-linecap="round" />`;
    default:
      return "";
  }
}

/**
 * Clean face oval overlay (400:480 aspect ratio) with directional cue for the active challenge step.
 */
export function createFaceOverlaySvg(step: FrameStep = "neutral"): string {
  return `<svg class="ekyc-overlay-svg" viewBox="0 0 400 480" aria-hidden="true" focusable="false">
  <defs>
    <mask id="ekyc-face-mask">
      <rect x="0" y="0" width="400" height="480" fill="#ffffff" />
      <ellipse cx="200" cy="236" rx="118" ry="152" fill="#000000" />
    </mask>
  </defs>
  <rect x="0" y="0" width="400" height="480" fill="rgba(15, 23, 42, 0.62)" mask="url(#ekyc-face-mask)" />
  <ellipse cx="200" cy="236" rx="118" ry="152" fill="none" stroke="#f8fafc" stroke-width="4" />
  ${stepCueSvg(step)}
</svg>`;
}
