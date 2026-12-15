"""Golden reference for MiniFASNetV2-SE passive liveness (`minifas_v1`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np

from _common import GOLDEN_DIR, MODELS_DIR, create_cpu_session, serialize_json
from yunet_ref import detect_faces

MODEL_FILE = "minifasnet_v2se_98.20_fp32.onnx"
MODEL_IMG_SIZE = 128
DEFAULT_SCALE = 2.7
MULTI_SCALES: tuple[float, ...] = (1.0, 2.7, 4.0)


def crop_expanded_square(rgb_img: np.ndarray, bbox_xywh: list[float], scale: float) -> np.ndarray:
    """Extract expanded square crop around face bbox with reflection padding."""
    orig_h, orig_w = rgb_img.shape[:2]
    x1, y1, bw, bh = bbox_xywh
    max_dim = max(bw, bh)
    cx = x1 + bw / 2.0
    cy = y1 + bh / 2.0

    x = int(cx - max_dim * scale / 2.0)
    y = int(cy - max_dim * scale / 2.0)
    crop_size = int(max_dim * scale)

    crop_x1 = max(0, x)
    crop_y1 = max(0, y)
    crop_x2 = min(orig_w, x + crop_size)
    crop_y2 = min(orig_h, y + crop_size)

    top_pad = int(max(0, -y))
    left_pad = int(max(0, -x))
    bottom_pad = int(max(0, (y + crop_size) - orig_h))
    right_pad = int(max(0, (x + crop_size) - orig_w))

    if crop_x2 > crop_x1 and crop_y2 > crop_y1:
        patch = rgb_img[crop_y1:crop_y2, crop_x1:crop_x2, :]
    else:
        patch = np.zeros((0, 0, 3), dtype=rgb_img.dtype)

    return cv2.copyMakeBorder(
        patch, top_pad, bottom_pad, left_pad, right_pad, cv2.BORDER_REFLECT_101
    )


def preprocess_crop(crop_rgb: np.ndarray, size: int = MODEL_IMG_SIZE) -> np.ndarray:
    """Letterbox resize to 128x128 with reflection padding and scale to [0, 1] CHW float32."""
    old_h, old_w = crop_rgb.shape[:2]
    ratio = float(size) / float(max(old_h, old_w))
    scaled_h, scaled_w = int(old_h * ratio), int(old_w * ratio)
    interp = cv2.INTER_LANCZOS4 if ratio > 1.0 else cv2.INTER_AREA
    resized = cv2.resize(crop_rgb, (scaled_w, scaled_h), interpolation=interp)

    dw = size - scaled_w
    dh = size - scaled_h
    top, bottom = dh // 2, dh - (dh // 2)
    left, right = dw // 2, dw - (dw // 2)
    bordered = cv2.copyMakeBorder(
        resized, top, bottom, left, right, cv2.BORDER_REFLECT_101
    )
    return bordered.transpose(2, 0, 1).astype(np.float32) / 255.0


def _infer_scale(
    sess: Any,
    rgb_img: np.ndarray,
    bbox_xywh: list[float],
    scale: float,
) -> tuple[np.ndarray, np.ndarray]:
    """Run Silent-Face crop + reflect101 + softmax pipeline for a single expansion scale."""
    patch = crop_expanded_square(rgb_img, bbox_xywh, scale)
    blob = preprocess_crop(patch, MODEL_IMG_SIZE)[None, ...]
    logits = sess.run(["output"], {"input": blob})[0][0]
    shifted = logits - np.max(logits)
    exps = np.exp(shifted)
    probs = exps / np.sum(exps)
    return logits, probs


def predict_liveness(
    bgr_img: np.ndarray,
    scale: float = DEFAULT_SCALE,
    model_path: Path | None = None,
) -> dict[str, Any]:
    """Detect primary face via YuNet and compute MiniFASNetV2-SE logits and P(real)."""
    det = detect_faces(bgr_img)
    if not det["faces"]:
        raise RuntimeError("YuNet detected 0 faces in MiniFAS golden fixture")
    face = det["faces"][0]

    rgb_img = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2RGB)
    sess = create_cpu_session(model_path or (MODELS_DIR / MODEL_FILE))

    logits, probs = _infer_scale(sess, rgb_img, face["bbox"], scale)

    per_scale: dict[str, float] = {}
    raw_p_reals: list[float] = []
    for ms in MULTI_SCALES:
        _, ms_probs = _infer_scale(sess, rgb_img, face["bbox"], ms)
        p_real_val = float(ms_probs[0])
        raw_p_reals.append(p_real_val)
        per_scale[f"{ms:.1f}"] = round(p_real_val, 6)
    ensemble_mean = sum(raw_p_reals) / float(len(raw_p_reals))

    return {
        "model": "liveness_minifasnet",
        "version": "98.20",
        "scale": scale,
        "input_bbox": face["bbox"],
        "logits": [round(float(logits[0]), 6), round(float(logits[1]), 6)],
        "probs": [round(float(probs[0]), 6), round(float(probs[1]), 6)],
        "p_real": round(float(probs[0]), 6),
        "multi_scale": {
            "scales": [float(s) for s in MULTI_SCALES],
            "per_scale": per_scale,
            "ensemble_mean": round(ensemble_mean, 6),
        },
    }


def generate_case(case_dir: Path) -> dict[str, Any]:
    """Generate expected output dictionary for a single MiniFAS golden case directory."""
    img = cv2.imread(str(case_dir / "input.png"), cv2.IMREAD_COLOR)
    if img is None:
        raise FileNotFoundError(f"Missing or unreadable image: {case_dir / 'input.png'}")
    return predict_liveness(img)


def main() -> None:
    root = GOLDEN_DIR / "liveness_minifas"
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        res = generate_case(case_dir)
        (case_dir / "expected.json").write_text(serialize_json(res), encoding="utf-8")


if __name__ == "__main__":
    main()
