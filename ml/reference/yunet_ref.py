"""Golden reference for YuNet face detection (`yunet_v1`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np

from _common import GOLDEN_DIR, MODELS_DIR, create_cpu_session, serialize_json

MODEL_FILE = "face_detection_yunet_2023mar.onnx"
INPUT_W = 640
INPUT_H = 640
STRIDES = (8, 16, 32)
SCORE_THRESHOLD = 0.6
NMS_THRESHOLD = 0.3
TOP_K = 5000


def detect_faces(
    bgr_img: np.ndarray,
    model_path: Path | None = None,
    score_threshold: float = SCORE_THRESHOLD,
    nms_threshold: float = NMS_THRESHOLD,
    top_k: int = TOP_K,
) -> dict[str, Any]:
    """Run YuNet ONNX inference on a BGR uint8 image using CPUExecutionProvider."""
    sess = create_cpu_session(model_path or (MODELS_DIR / MODEL_FILE))
    orig_h, orig_w = bgr_img.shape[:2]

    scale = min(float(INPUT_W) / float(orig_w), float(INPUT_H) / float(orig_h))
    resized_w = int(round(orig_w * scale))
    resized_h = int(round(orig_h * scale))
    resized = cv2.resize(bgr_img, (resized_w, resized_h), interpolation=cv2.INTER_LINEAR)

    canvas = np.zeros((INPUT_H, INPUT_W, 3), dtype=np.uint8)
    canvas[:resized_h, :resized_w] = resized

    blob = canvas.astype(np.float32).transpose(2, 0, 1)[None, ...]
    input_name = sess.get_inputs()[0].name
    output_names = [o.name for o in sess.get_outputs()]
    raw_outs = sess.run(output_names, {input_name: blob})
    outs = dict(zip(output_names, raw_outs))

    candidates: list[tuple[list[float], list[list[float]], float]] = []
    for stride in STRIDES:
        cols = INPUT_W // stride
        cls_arr = np.clip(outs[f"cls_{stride}"][0, :, 0], 0.0, 1.0)
        obj_arr = np.clip(outs[f"obj_{stride}"][0, :, 0], 0.0, 1.0)
        scores = np.sqrt(cls_arr * obj_arr)
        bbox_arr = outs[f"bbox_{stride}"][0]
        kps_arr = outs[f"kps_{stride}"][0]

        for idx in np.where(scores >= score_threshold)[0]:
            r, c = divmod(int(idx), cols)
            cx = (c + float(bbox_arr[idx, 0])) * stride
            cy = (r + float(bbox_arr[idx, 1])) * stride
            bw = float(np.exp(bbox_arr[idx, 2])) * stride
            bh = float(np.exp(bbox_arr[idx, 3])) * stride
            x1 = cx - bw / 2.0
            y1 = cy - bh / 2.0

            landmarks: list[list[float]] = []
            for k in range(5):
                kx = (c + float(kps_arr[idx, 2 * k])) * stride / scale
                ky = (r + float(kps_arr[idx, 2 * k + 1])) * stride / scale
                landmarks.append([round(kx, 4), round(ky, 4)])

            bbox = [
                round(x1 / scale, 4),
                round(y1 / scale, 4),
                round(bw / scale, 4),
                round(bh / scale, 4),
            ]
            candidates.append((bbox, landmarks, float(scores[idx])))

    faces: list[dict[str, Any]] = []
    if candidates:
        nms_boxes = [
            [
                int(c[0][0] * scale),
                int(c[0][1] * scale),
                int(c[0][2] * scale),
                int(c[0][3] * scale),
            ]
            for c in candidates
        ]
        nms_scores = [c[2] for c in candidates]
        keep = cv2.dnn.NMSBoxes(nms_boxes, nms_scores, score_threshold, nms_threshold, top_k=top_k)
        keep_indices = np.array(keep).flatten().tolist() if len(keep) > 0 else []
        for i in keep_indices:
            bbox, landmarks, score = candidates[i]
            faces.append(
                {
                    "bbox": bbox,
                    "landmarks": landmarks,
                    "score": round(score, 6),
                }
            )
        faces.sort(key=lambda f: (-f["score"], f["bbox"][0], f["bbox"][1]))

    return {
        "model": "face_detection_yunet",
        "version": "2023mar",
        "input_size": [INPUT_W, INPUT_H],
        "orig_size": [orig_w, orig_h],
        "scale": round(scale, 8),
        "score_threshold": score_threshold,
        "nms_threshold": nms_threshold,
        "faces": faces,
    }


def generate_case(case_dir: Path) -> dict[str, Any]:
    """Generate expected output dictionary for a single YuNet golden case directory."""
    img = cv2.imread(str(case_dir / "input.png"), cv2.IMREAD_COLOR)
    if img is None:
        raise FileNotFoundError(f"Missing or unreadable image: {case_dir / 'input.png'}")
    return detect_faces(img)


def main() -> None:
    root = GOLDEN_DIR / "face_detection_yunet"
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        res = generate_case(case_dir)
        (case_dir / "expected.json").write_text(serialize_json(res), encoding="utf-8")


if __name__ == "__main__":
    main()
