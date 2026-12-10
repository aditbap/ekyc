"""Golden reference for eDifFIQA(T) face image quality assessment (`ediffiqa_v1`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np

from _common import GOLDEN_DIR, MODELS_DIR, align_face_112, create_cpu_session, serialize_json
from yunet_ref import detect_faces

MODEL_FILE = "ediffiqa_tiny_jun2024.onnx"


def assess_quality(bgr_img: np.ndarray, model_path: Path | None = None) -> dict[str, Any]:
    """Detect primary face via YuNet, align to 112x112, and compute eDifFIQA(T) score."""
    det = detect_faces(bgr_img)
    if not det["faces"]:
        raise RuntimeError("YuNet detected 0 faces in eDifFIQA golden fixture")
    face = det["faces"][0]
    aligned_bgr = align_face_112(bgr_img, face["landmarks"])

    aligned_rgb = cv2.cvtColor(aligned_bgr, cv2.COLOR_BGR2RGB).astype(np.float32)
    normed = ((aligned_rgb / 255.0) - 0.5) / 0.5
    blob = normed.transpose(2, 0, 1)[None, ...]

    sess = create_cpu_session(model_path or (MODELS_DIR / MODEL_FILE))
    score = float(np.squeeze(sess.run(["output"], {"input": blob})[0]))

    return {
        "model": "face_quality_ediffiqa",
        "version": "jun2024",
        "input_bbox": face["bbox"],
        "input_landmarks": face["landmarks"],
        "quality_score": round(score, 6),
    }


def generate_case(case_dir: Path) -> dict[str, Any]:
    """Generate expected output dictionary for a single eDifFIQA golden case directory."""
    img = cv2.imread(str(case_dir / "input.png"), cv2.IMREAD_COLOR)
    if img is None:
        raise FileNotFoundError(f"Missing or unreadable image: {case_dir / 'input.png'}")
    return assess_quality(img)


def main() -> None:
    root = GOLDEN_DIR / "face_quality_ediffiqa"
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        res = generate_case(case_dir)
        (case_dir / "expected.json").write_text(serialize_json(res), encoding="utf-8")


if __name__ == "__main__":
    main()
