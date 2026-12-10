"""Shared helpers for CPU-only ONNX Runtime golden reference scripts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import onnxruntime as ort

REPO_ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = REPO_ROOT / "models" / "bin"
DICT_PATH = REPO_ROOT / "models" / "ppocr_en_dict.txt"
GOLDEN_DIR = REPO_ROOT / "tests" / "golden"

ARCFACE_REF_PTS = np.array(
    [
        [38.2946, 51.6963],
        [73.5318, 51.5014],
        [56.0252, 71.7366],
        [41.5493, 92.3655],
        [70.7299, 92.2041],
    ],
    dtype=np.float64,
)


def create_cpu_session(model_path: Path) -> ort.InferenceSession:
    """Create a deterministic CPUExecutionProvider ONNX Runtime session."""
    if not model_path.is_file():
        raise FileNotFoundError(
            f"Model not found at {model_path}. Run `./scripts/fetch_models.sh --include-noncommercial` first."
        )
    opts = ort.SessionOptions()
    opts.log_severity_level = 3
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(
        str(model_path),
        sess_options=opts,
        providers=["CPUExecutionProvider"],
    )


def estimate_similarity_transform(src_pts: np.ndarray, dst_pts: np.ndarray = ARCFACE_REF_PTS) -> np.ndarray:
    """Compute 2x3 similarity transform matrix (rotation, uniform scale, translation).

    Matches OpenCV FaceRecognizerSF::getSimilarityTransformMatrix (Umeyama without reflection).
    """
    src = np.asarray(src_pts, dtype=np.float64)
    dst = np.asarray(dst_pts, dtype=np.float64)
    num = src.shape[0]
    src_mean = src.mean(axis=0)
    dst_mean = dst.mean(axis=0)
    src_demean = src - src_mean
    dst_demean = dst - dst_mean

    cov = (dst_demean.T @ src_demean) / float(num)
    u, s, vt = np.linalg.svd(cov)
    d = np.ones((2,), dtype=np.float64)
    if np.linalg.det(cov) < 0:
        d[1] = -1.0

    r = u @ np.diag(d) @ vt
    var_src = float(np.sum(src_demean ** 2) / float(num))
    scale = float(np.sum(s * d) / var_src)
    t = dst_mean - scale * (r @ src_mean)

    mat = np.zeros((2, 3), dtype=np.float64)
    mat[:, :2] = scale * r
    mat[:, 2] = t
    return mat


def align_face_112(bgr_img: np.ndarray, landmarks: list[list[float]]) -> np.ndarray:
    """Warp a BGR image to a 112x112 ArcFace-aligned BGR crop."""
    mat = estimate_similarity_transform(np.array(landmarks, dtype=np.float64))
    return cv2.warpAffine(bgr_img, mat, (112, 112), flags=cv2.INTER_LINEAR)


def serialize_json(payload: dict[str, Any]) -> str:
    """Serialize payload to deterministic pretty-printed JSON."""
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def file_sha256(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()
