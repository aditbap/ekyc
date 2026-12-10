"""Golden reference for SFace face embedding (`sface_v1`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np

from _common import GOLDEN_DIR, MODELS_DIR, align_face_112, create_cpu_session, serialize_json
from yunet_ref import detect_faces

MODEL_FILE = "face_recognition_sface_2021dec.onnx"


def extract_embedding(bgr_img: np.ndarray, model_path: Path | None = None) -> dict[str, Any]:
    """Detect primary face via YuNet, align to 112x112, and compute L2-normalized SFace embedding."""
    det = detect_faces(bgr_img)
    if not det["faces"]:
        raise RuntimeError("YuNet detected 0 faces in SFace golden fixture")
    face = det["faces"][0]
    aligned_bgr = align_face_112(bgr_img, face["landmarks"])

    # OpenCV FaceRecognizerSF::feature passes swapRB=true and scale=1.0 (0..255 float32 RGB).
    aligned_rgb = cv2.cvtColor(aligned_bgr, cv2.COLOR_BGR2RGB)
    blob = aligned_rgb.astype(np.float32).transpose(2, 0, 1)[None, ...]

    sess = create_cpu_session(model_path or (MODELS_DIR / MODEL_FILE))
    raw_feat = sess.run(["fc1"], {"data": blob})[0][0]
    norm = float(np.linalg.norm(raw_feat))
    unit_feat = raw_feat / norm if norm > 0.0 else raw_feat

    return {
        "model": "face_recognition_sface",
        "version": "2021dec",
        "input_bbox": face["bbox"],
        "input_landmarks": face["landmarks"],
        "embedding_dim": int(unit_feat.shape[0]),
        "embedding": [round(float(v), 7) for v in unit_feat.tolist()],
    }


def generate_case(case_dir: Path) -> dict[str, Any]:
    """Generate expected output dictionary for a single SFace golden case directory."""
    img = cv2.imread(str(case_dir / "input.png"), cv2.IMREAD_COLOR)
    if img is None:
        raise FileNotFoundError(f"Missing or unreadable image: {case_dir / 'input.png'}")
    return extract_embedding(img)


def main() -> None:
    root = GOLDEN_DIR / "face_recognition_sface"
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        res = generate_case(case_dir)
        (case_dir / "expected.json").write_text(serialize_json(res), encoding="utf-8")


if __name__ == "__main__":
    main()
