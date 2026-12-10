"""Golden reference for PP-OCRv4 text detection and recognition (`ppocr_det_v1`, `ppocr_rec_v1`)."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import pyclipper
from shapely.geometry import Polygon

from _common import DICT_PATH, GOLDEN_DIR, MODELS_DIR, create_cpu_session, serialize_json

DET_MODEL_FILE = "ch_PP-OCRv4_det_mobile.onnx"
REC_MODEL_FILE = "en_PP-OCRv4_rec_mobile.onnx"

DET_LIMIT_SIDE_LEN = 736
DET_LIMIT_TYPE = "min"
DET_THRESH = 0.3
DET_BOX_THRESH = 0.5
DET_UNCLIP_RATIO = 1.6
DET_MAX_CANDIDATES = 1000
DET_MIN_SIZE = 3

REC_HEIGHT = 48
BOX_SORT_Y_THRESHOLD = 10


def _order_points_clockwise(pts: np.ndarray) -> np.ndarray:
    x_sorted = pts[np.argsort(pts[:, 0]), :]
    left_most = x_sorted[:2, :]
    right_most = x_sorted[2:, :]
    left_most = left_most[np.argsort(left_most[:, 1]), :]
    tl, bl = left_most
    right_most = right_most[np.argsort(right_most[:, 1]), :]
    tr, br = right_most
    return np.array([tl, tr, br, bl], dtype=np.float32)


def _get_mini_boxes(contour: np.ndarray) -> tuple[np.ndarray, float]:
    bounding_box = cv2.minAreaRect(contour)
    points = sorted(list(cv2.boxPoints(bounding_box)), key=lambda p: p[0])
    i1, i4 = (0, 1) if points[1][1] > points[0][1] else (1, 0)
    i2, i3 = (2, 3) if points[3][1] > points[2][1] else (3, 2)
    box = np.array([points[i1], points[i2], points[i3], points[i4]], dtype=np.float32)
    return box, float(min(bounding_box[1]))


def _box_score_fast(bitmap: np.ndarray, box: np.ndarray) -> float:
    h, w = bitmap.shape[:2]
    b = box.copy()
    xmin = int(np.clip(np.floor(b[:, 0].min()), 0, w - 1))
    xmax = int(np.clip(np.ceil(b[:, 0].max()), 0, w - 1))
    ymin = int(np.clip(np.floor(b[:, 1].min()), 0, h - 1))
    ymax = int(np.clip(np.ceil(b[:, 1].max()), 0, h - 1))
    mask = np.zeros((ymax - ymin + 1, xmax - xmin + 1), dtype=np.uint8)
    b[:, 0] -= xmin
    b[:, 1] -= ymin
    cv2.fillPoly(mask, [b.reshape(-1, 2).astype(np.int32)], 1)
    return float(cv2.mean(bitmap[ymin : ymax + 1, xmin : xmax + 1], mask)[0])


def _unclip(box: np.ndarray, ratio: float) -> np.ndarray:
    poly = Polygon(box)
    distance = poly.area * ratio / poly.length
    offset = pyclipper.PyclipperOffset()
    offset.AddPath(box, pyclipper.JT_ROUND, pyclipper.ET_CLOSEDPOLYGON)
    return np.array(offset.Execute(distance)).reshape((-1, 1, 2))


def _sort_boxes(boxes_and_scores: list[tuple[np.ndarray, float]]) -> list[tuple[np.ndarray, float]]:
    if not boxes_and_scores:
        return []
    boxes = np.array([b for b, _ in boxes_and_scores])
    scores = [s for _, s in boxes_and_scores]
    y_coords = boxes[:, 0, 1]
    y_order = np.argsort(y_coords, kind="stable")
    boxes_y = boxes[y_order]
    y_sorted = y_coords[y_order]
    scores_y = [scores[i] for i in y_order]

    dy = np.diff(y_sorted)
    line_ids = np.concatenate([[0], np.cumsum((dy >= BOX_SORT_Y_THRESHOLD).astype(np.int32))])
    x_coords = boxes_y[:, 0, 0]
    order = np.lexsort((x_coords, line_ids))
    return [(boxes_y[i], scores_y[i]) for i in order]


def detect_text_boxes(bgr_img: np.ndarray, det_path: Path | None = None) -> list[tuple[np.ndarray, float]]:
    """Run PP-OCRv4 DBNet detection on a BGR image."""
    orig_h, orig_w = bgr_img.shape[:2]
    ratio = float(DET_LIMIT_SIDE_LEN) / float(min(orig_h, orig_w)) if min(orig_h, orig_w) < DET_LIMIT_SIDE_LEN else 1.0
    resize_h = int(round((orig_h * ratio) / 32.0) * 32)
    resize_w = int(round((orig_w * ratio) / 32.0) * 32)

    resized = cv2.resize(bgr_img, (resize_w, resize_h))
    normed = ((resized.astype(np.float32) / 255.0) - 0.5) / 0.5
    blob = normed.transpose(2, 0, 1)[None, ...]

    sess = create_cpu_session(det_path or (MODELS_DIR / DET_MODEL_FILE))
    in_name = sess.get_inputs()[0].name
    out_name = sess.get_outputs()[0].name
    pred = sess.run([out_name], {in_name: blob})[0][0, 0]

    mask = cv2.dilate((pred > DET_THRESH).astype(np.uint8), np.array([[1, 1], [1, 1]], dtype=np.uint8))
    contours, _ = cv2.findContours(mask * 255, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)

    raw_boxes: list[tuple[np.ndarray, float]] = []
    for contour in contours[:DET_MAX_CANDIDATES]:
        box, sside = _get_mini_boxes(contour)
        if sside < DET_MIN_SIZE:
            continue
        score = _box_score_fast(pred, box)
        if score < DET_BOX_THRESH:
            continue
        expanded = _unclip(box, DET_UNCLIP_RATIO)
        box2, sside2 = _get_mini_boxes(expanded)
        if sside2 < DET_MIN_SIZE + 2:
            continue

        box2[:, 0] = np.clip(np.round(box2[:, 0] / resize_w * orig_w), 0, orig_w)
        box2[:, 1] = np.clip(np.round(box2[:, 1] / resize_h * orig_h), 0, orig_h)
        ordered = _order_points_clockwise(box2)
        ordered[:, 0] = np.clip(ordered[:, 0], 0, orig_w - 1)
        ordered[:, 1] = np.clip(ordered[:, 1], 0, orig_h - 1)

        rect_w = int(np.linalg.norm(ordered[0] - ordered[1]))
        rect_h = int(np.linalg.norm(ordered[0] - ordered[3]))
        if rect_w <= 3 or rect_h <= 3:
            continue
        raw_boxes.append((ordered, float(score)))

    return _sort_boxes(raw_boxes)


def _crop_text_box(bgr_img: np.ndarray, pts: np.ndarray) -> np.ndarray:
    crop_w = int(max(np.linalg.norm(pts[0] - pts[1]), np.linalg.norm(pts[2] - pts[3])))
    crop_h = int(max(np.linalg.norm(pts[0] - pts[3]), np.linalg.norm(pts[1] - pts[2])))
    dst = np.array([[0, 0], [crop_w, 0], [crop_w, crop_h], [0, crop_h]], dtype=np.float32)
    mat = cv2.getPerspectiveTransform(pts.astype(np.float32), dst)
    crop = cv2.warpPerspective(
        bgr_img, mat, (crop_w, crop_h), borderMode=cv2.BORDER_REPLICATE, flags=cv2.INTER_CUBIC
    )
    if crop.shape[0] / float(max(1, crop.shape[1])) >= 1.5:
        crop = np.rot90(crop)
    return crop


def _load_dict(dict_path: Path) -> list[str]:
    lines = dict_path.read_text(encoding="utf-8").splitlines()
    return ["blank", *lines, " "]


def recognize_ocr(
    bgr_img: np.ndarray,
    det_path: Path | None = None,
    rec_path: Path | None = None,
    dict_path: Path | None = None,
) -> dict[str, Any]:
    """Run PP-OCRv4 det + rec pipeline on a BGR image."""
    boxes = detect_text_boxes(bgr_img, det_path=det_path)
    rec_sess = create_cpu_session(rec_path or (MODELS_DIR / REC_MODEL_FILE))
    chars = _load_dict(dict_path or DICT_PATH)

    meta_chars = rec_sess.get_modelmeta().custom_metadata_map.get("character")
    if meta_chars is not None:
        expected_chars = ["blank", *meta_chars.splitlines(), " "]
        if expected_chars != chars:
            raise ValueError("Dictionary file does not match ONNX character metadata")

    in_name = rec_sess.get_inputs()[0].name
    out_name = rec_sess.get_outputs()[0].name

    results: list[dict[str, Any]] = []
    for box, det_score in boxes:
        crop = _crop_text_box(bgr_img, box)
        ch, cw = crop.shape[:2]
        rw = max(1, int(math.ceil(REC_HEIGHT * (cw / float(ch)))))
        resized = cv2.resize(crop, (rw, REC_HEIGHT)).astype(np.float32)
        normed = ((resized / 255.0) - 0.5) / 0.5
        blob = normed.transpose(2, 0, 1)[None, ...]

        preds = rec_sess.run([out_name], {in_name: blob})[0][0]
        indices = preds.argmax(axis=1)
        probs = preds.max(axis=1)

        sel = np.ones(len(indices), dtype=bool)
        sel[1:] = indices[1:] != indices[:-1]
        sel &= indices != 0

        text = "".join(chars[int(idx)] for idx in indices[sel])
        rec_score = float(np.mean(probs[sel])) if np.any(sel) else 0.0
        results.append(
            {
                "box": [[int(round(p[0])), int(round(p[1]))] for p in box.tolist()],
                "det_score": round(float(det_score), 6),
                "text": text,
                "rec_score": round(rec_score, 6),
            }
        )

    return {
        "det_model": "ch_PP-OCRv4_det_mobile",
        "rec_model": "en_PP-OCRv4_rec_mobile",
        "lines": results,
    }


def generate_case(case_dir: Path) -> dict[str, Any]:
    """Generate expected output dictionary for a single PP-OCR golden case directory."""
    img = cv2.imread(str(case_dir / "input.png"), cv2.IMREAD_COLOR)
    if img is None:
        raise FileNotFoundError(f"Missing or unreadable image: {case_dir / 'input.png'}")
    return recognize_ocr(img)


def main() -> None:
    root = GOLDEN_DIR / "ocr_ppocr"
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        res = generate_case(case_dir)
        (case_dir / "expected.json").write_text(serialize_json(res), encoding="utf-8")


if __name__ == "__main__":
    main()
