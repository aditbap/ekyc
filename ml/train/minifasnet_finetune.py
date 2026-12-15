#!/usr/bin/env python3
"""Multi-scale MiniFASNetV2-SE fine-tuning and ONNX export script (Task T2.2).

Modeled on Silent-Face-Anti-Spoofing (minivision-ai/Silent-Face-Anti-Spoofing)
and aligned with the `minifas_v1` ONNX inference contract in `docs/MODELS.md`:
- Scales: `[1.0, 2.7, 4.0]` square bbox expansion with `BORDER_REFLECT_101`.
- Input tensor `"input"`: `float32[N, 3, 128, 128]`, RGB in `[0.0, 1.0]`.
- Output tensor `"output"`: `float32[N, 2]`, raw logits `[real_logit, spoof_logit]`,
  where `softmax(logits)[:, 0]` is `P(real)` (index 0 = bona fide, index 1 = spoof).

Strict data-hygiene guarantees:
- Validates that `train`, `val`, and `test` splits are strictly **subject-disjoint**
  and **device-disjoint** (zero `subject_id` or `device_id` overlap across splits).
- Uses fixed deterministic seeding (`--seed 42` by default).
- Computes ISO/IEC 30107-3 PAD metrics (APCER, BPCER, ACER) and ROC-AUC for each
  individual scale and for the multi-scale arithmetic-mean ensemble.
- Exports ONNX (opset 13 by default), verifies PyTorch vs ONNX Runtime parity
  (`|delta| <= 1e-4`), and emits SHA-256 checksum + training summary metadata.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import hashlib
import json
import math
import random
from collections import defaultdict
from pathlib import Path
from typing import Any, Sequence

import cv2
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset

DEFAULT_SCALES: tuple[float, ...] = (1.0, 2.7, 4.0)
MODEL_IMG_SIZE = 128
DEFAULT_SEED = 42


# ---------------------------------------------------------------------------
# Reproducibility & manifest validation
# ---------------------------------------------------------------------------


def set_deterministic_seed(seed: int) -> None:
    """Fix PRNG seeds across stdlib, NumPy, and PyTorch."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


@dataclasses.dataclass(frozen=True)
class ManifestRecord:
    """Single labeled sample in the training/evaluation manifest."""

    image_path: Path
    label: int  # 0 = bona fide (real), 1 = presentation attack (spoof)
    subject_id: str
    device_id: str
    split: str  # "train" | "val" | "test"
    bbox_xywh: tuple[float, float, float, float] | None = None
    attack_type: str = "unknown"


def _parse_label(raw: Any) -> int:
    if isinstance(raw, int):
        if raw in (0, 1):
            return raw
        raise ValueError(f"integer label must be 0 (real) or 1 (spoof), got {raw}")
    text = str(raw).strip().lower()
    if text in ("0", "real", "bona_fide", "bonafide", "live"):
        return 0
    if text in ("1", "spoof", "attack", "fake"):
        return 1
    raise ValueError(f"unrecognized label {raw!r}; expected real/0 or spoof/1")


def _parse_bbox(raw: Any) -> tuple[float, float, float, float] | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, str):
        parts = [float(p.strip()) for p in raw.split(",")]
    elif isinstance(raw, (list, tuple)):
        parts = [float(p) for p in raw]
    else:
        raise ValueError(f"invalid bbox format: {raw!r}")
    if len(parts) != 4 or not all(math.isfinite(v) for v in parts):
        raise ValueError(f"bbox must have 4 finite numbers [x, y, w, h], got {parts}")
    if parts[2] <= 0.0 or parts[3] <= 0.0:
        raise ValueError(f"bbox width/height must be positive, got {parts}")
    return (parts[0], parts[1], parts[2], parts[3])


def load_manifest(manifest_path: Path) -> list[ManifestRecord]:
    """Load a CSV or JSONL manifest file into validated `ManifestRecord` items."""
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    rows: list[dict[str, Any]] = []
    suffix = manifest_path.suffix.lower()
    if suffix == ".jsonl":
        for line_no, line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rows.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no} of {manifest_path}: {exc}") from exc
    elif suffix == ".csv":
        with manifest_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            rows.extend(reader)
    else:
        raise ValueError(f"Unsupported manifest format {suffix!r}; expected .jsonl or .csv")

    records: list[ManifestRecord] = []
    base_dir = manifest_path.parent
    for idx, row in enumerate(rows):
        split = str(row.get("split", "")).strip().lower()
        if split not in ("train", "val", "test"):
            raise ValueError(f"Row {idx}: split must be train/val/test, got {split!r}")
        subject_id = str(row.get("subject_id", "")).strip()
        device_id = str(row.get("device_id", "")).strip()
        if not subject_id:
            raise ValueError(f"Row {idx}: subject_id must be non-empty")
        if not device_id:
            raise ValueError(f"Row {idx}: device_id must be non-empty")

        raw_path = Path(str(row["image_path"]))
        img_path = raw_path if raw_path.is_absolute() else (base_dir / raw_path)
        records.append(
            ManifestRecord(
                image_path=img_path,
                label=_parse_label(row["label"]),
                subject_id=subject_id,
                device_id=device_id,
                split=split,
                bbox_xywh=_parse_bbox(row.get("bbox")),
                attack_type=str(row.get("attack_type", "unknown")).strip() or "unknown",
            )
        )
    return records


def validate_disjoint_splits(records: Sequence[ManifestRecord]) -> dict[str, list[ManifestRecord]]:
    """Enforce non-empty `train`/`val`/`test` splits with zero subject or device overlap."""
    by_split: dict[str, list[ManifestRecord]] = {"train": [], "val": [], "test": []}
    subjects: dict[str, set[str]] = {"train": set(), "val": set(), "test": set()}
    devices: dict[str, set[str]] = {"train": set(), "val": set(), "test": set()}

    for rec in records:
        by_split[rec.split].append(rec)
        subjects[rec.split].add(rec.subject_id)
        devices[rec.split].add(rec.device_id)

    for split_name, items in by_split.items():
        if not items:
            raise ValueError(f"Manifest split {split_name!r} is empty")
        labels = {r.label for r in items}
        if labels != {0, 1}:
            raise ValueError(
                f"Manifest split {split_name!r} must contain both real (0) and spoof (1) classes, got {labels}"
            )

    pairs = [("train", "val"), ("train", "test"), ("val", "test")]
    for left, right in pairs:
        subj_overlap = subjects[left] & subjects[right]
        if subj_overlap:
            raise ValueError(
                f"Subject leakage detected between {left!r} and {right!r}: "
                f"{len(subj_overlap)} shared subject_id(s)"
            )
        dev_overlap = devices[left] & devices[right]
        if dev_overlap:
            raise ValueError(
                f"Device leakage detected between {left!r} and {right!r}: "
                f"{len(dev_overlap)} shared device_id(s)"
            )

    return by_split


# ---------------------------------------------------------------------------
# Silent-Face crop + reflect101 preprocessing (exact match to minifas_ref.py)
# ---------------------------------------------------------------------------


def crop_expanded_square(
    rgb_img: np.ndarray,
    bbox_xywh: tuple[float, float, float, float],
    scale: float,
) -> np.ndarray:
    """Extract expanded square crop around `bbox_xywh` with `BORDER_REFLECT_101` padding."""
    orig_h, orig_w = rgb_img.shape[:2]
    x1, y1, bw, bh = bbox_xywh
    max_dim = max(bw, bh)
    cx = x1 + bw / 2.0
    cy = y1 + bh / 2.0

    x = int(cx - max_dim * scale / 2.0)
    y = int(cy - max_dim * scale / 2.0)
    crop_size = max(1, int(max_dim * scale))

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
        patch = np.zeros((1, 1, 3), dtype=rgb_img.dtype)

    return cv2.copyMakeBorder(
        patch, top_pad, bottom_pad, left_pad, right_pad, cv2.BORDER_REFLECT_101
    )


def preprocess_crop(crop_rgb: np.ndarray, size: int = MODEL_IMG_SIZE) -> np.ndarray:
    """Letterbox resize to `size x size` with `BORDER_REFLECT_101` and scale to `[0, 1]` CHW float32."""
    old_h, old_w = crop_rgb.shape[:2]
    ratio = float(size) / float(max(old_h, old_w))
    scaled_h = max(1, min(size, int(old_h * ratio)))
    scaled_w = max(1, min(size, int(old_w * ratio)))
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


class MultiScaleLivenessDataset(Dataset[tuple[torch.Tensor, int, int, str]]):
    """Dataset emitting multi-scale crops or single-scale samples for MiniFASNetV2-SE."""

    def __init__(
        self,
        records: Sequence[ManifestRecord],
        scales: Sequence[float] = DEFAULT_SCALES,
        img_size: int = MODEL_IMG_SIZE,
        augment: bool = False,
    ) -> None:
        self.samples: list[tuple[ManifestRecord, float]] = [
            (rec, float(scale)) for rec in records for scale in scales
        ]
        self.img_size = img_size
        self.augment = augment

    def __len__(self) -> int:
        return len(self.samples)

    def __getitem__(self, index: int) -> tuple[torch.Tensor, int, int, str]:
        rec, scale = self.samples[index]
        bgr = cv2.imread(str(rec.image_path), cv2.IMREAD_COLOR)
        if bgr is None:
            raise FileNotFoundError(f"Missing or unreadable image at index {index}")
        rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)

        if rec.bbox_xywh is not None:
            bbox = rec.bbox_xywh
        else:
            h, w = rgb.shape[:2]
            bbox = (0.0, 0.0, float(w), float(h))

        patch = crop_expanded_square(rgb, bbox, scale)
        if self.augment:
            patch = _augment_patch(patch)

        chw = preprocess_crop(patch, self.img_size)
        return torch.from_numpy(chw), rec.label, index // 1, rec.attack_type


def _augment_patch(rgb_patch: np.ndarray) -> np.ndarray:
    """Photometric and horizontal-flip augmentations preserving spoof textures."""
    out = rgb_patch
    if random.random() < 0.5:
        out = np.ascontiguousarray(out[:, ::-1, :])
    if random.random() < 0.5:
        alpha = random.uniform(0.85, 1.15)
        beta = random.uniform(-12.0, 12.0)
        out = np.clip(out.astype(np.float32) * alpha + beta, 0.0, 255.0).astype(np.uint8)
    return out


# ---------------------------------------------------------------------------
# MiniFASNetV2-SE architecture (128x128 input -> [real_logit, spoof_logit])
# ---------------------------------------------------------------------------


class ConvBlock(nn.Module):
    """Conv2d + BatchNorm2d + PReLU building block."""

    def __init__(
        self,
        in_c: int,
        out_c: int,
        kernel: tuple[int, int] = (1, 1),
        stride: tuple[int, int] = (1, 1),
        padding: tuple[int, int] = (0, 0),
        groups: int = 1,
    ) -> None:
        super().__init__()
        self.conv = nn.Conv2d(
            in_c, out_c, kernel_size=kernel, stride=stride, padding=padding, groups=groups, bias=False
        )
        self.bn = nn.BatchNorm2d(out_c)
        self.prelu = nn.PReLU(out_c)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.prelu(self.bn(self.conv(x)))


class LinearBlock(nn.Module):
    """Linear Conv2d + BatchNorm2d without activation."""

    def __init__(
        self,
        in_c: int,
        out_c: int,
        kernel: tuple[int, int] = (1, 1),
        stride: tuple[int, int] = (1, 1),
        padding: tuple[int, int] = (0, 0),
        groups: int = 1,
    ) -> None:
        super().__init__()
        self.conv = nn.Conv2d(
            in_c, out_c, kernel_size=kernel, stride=stride, padding=padding, groups=groups, bias=False
        )
        self.bn = nn.BatchNorm2d(out_c)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.bn(self.conv(x))


class SEModule(nn.Module):
    """Squeeze-and-Excitation channel attention."""

    def __init__(self, channels: int, reduction: int = 4) -> None:
        super().__init__()
        reduced = max(1, channels // reduction)
        self.avg_pool = nn.AdaptiveAvgPool2d(1)
        self.fc1 = nn.Conv2d(channels, reduced, kernel_size=1, padding=0, bias=False)
        self.bn1 = nn.BatchNorm2d(reduced)
        self.relu = nn.ReLU(inplace=True)
        self.fc2 = nn.Conv2d(reduced, channels, kernel_size=1, padding=0, bias=False)
        self.bn2 = nn.BatchNorm2d(channels)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        attn = self.avg_pool(x)
        attn = self.relu(self.bn1(self.fc1(attn)))
        attn = self.sigmoid(self.bn2(self.fc2(attn)))
        return x * attn


class DepthWiseSE(nn.Module):
    """Inverted bottleneck with optional residual connection and SE attention."""

    def __init__(
        self,
        in_c: int,
        out_c: int,
        residual: bool = False,
        kernel: tuple[int, int] = (3, 3),
        stride: tuple[int, int] = (2, 2),
        padding: tuple[int, int] = (1, 1),
        groups: int = 1,
        se_reduction: int = 4,
    ) -> None:
        super().__init__()
        self.conv = ConvBlock(in_c, groups, kernel=(1, 1), padding=(0, 0), stride=(1, 1))
        self.conv_dw = ConvBlock(
            groups, groups, kernel=kernel, padding=padding, stride=stride, groups=groups
        )
        self.project = LinearBlock(groups, out_c, kernel=(1, 1), padding=(0, 0), stride=(1, 1))
        self.residual = residual
        self.se = SEModule(out_c, reduction=se_reduction) if residual else None

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        short = x
        out = self.project(self.conv_dw(self.conv(x)))
        if self.residual and self.se is not None:
            return short + self.se(out)
        return out


class ResidualSE(nn.Module):
    """Sequence of residual DepthWiseSE blocks."""

    def __init__(
        self,
        in_c: int,
        num_blocks: int,
        groups: int,
        kernel: tuple[int, int] = (3, 3),
        stride: tuple[int, int] = (1, 1),
        padding: tuple[int, int] = (1, 1),
    ) -> None:
        super().__init__()
        self.model = nn.Sequential(
            *[
                DepthWiseSE(
                    in_c,
                    in_c,
                    residual=True,
                    kernel=kernel,
                    stride=stride,
                    padding=padding,
                    groups=groups,
                )
                for _ in range(num_blocks)
            ]
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.model(x)


class MiniFASNetV2SE(nn.Module):
    """MiniFASNetV2-SE adapted for 128x128 RGB `[0, 1]` -> `[real_logit, spoof_logit]`."""

    def __init__(
        self,
        embedding_size: int = 128,
        num_classes: int = 2,
        drop_p: float = 0.75,
        conv6_kernel: tuple[int, int] = (8, 8),
    ) -> None:
        super().__init__()
        # Channel widths following Silent-Face MiniFASNetV2SE (`keep_dict['1.8M_']`)
        self.conv1 = ConvBlock(3, 32, kernel=(3, 3), stride=(2, 2), padding=(1, 1))
        self.conv2_dw = ConvBlock(32, 32, kernel=(3, 3), stride=(1, 1), padding=(1, 1), groups=32)

        self.conv_23 = DepthWiseSE(32, 64, kernel=(3, 3), stride=(2, 2), padding=(1, 1), groups=103)
        self.conv_3 = ResidualSE(64, num_blocks=4, groups=13, kernel=(3, 3), stride=(1, 1), padding=(1, 1))

        self.conv_34 = DepthWiseSE(64, 128, kernel=(3, 3), stride=(2, 2), padding=(1, 1), groups=231)
        self.conv_4 = ResidualSE(128, num_blocks=6, groups=231, kernel=(3, 3), stride=(1, 1), padding=(1, 1))

        self.conv_45 = DepthWiseSE(128, 128, kernel=(3, 3), stride=(2, 2), padding=(1, 1), groups=53)
        self.conv_5 = ResidualSE(128, num_blocks=2, groups=46, kernel=(3, 3), stride=(1, 1), padding=(1, 1))

        self.conv_6_sep = ConvBlock(128, 512, kernel=(1, 1), stride=(1, 1), padding=(0, 0))
        self.conv_6_dw = LinearBlock(
            512, 512, groups=512, kernel=conv6_kernel, stride=(1, 1), padding=(0, 0)
        )
        self.conv_6_flatten = nn.Flatten()
        self.linear = nn.Linear(512, embedding_size, bias=False)
        self.bn = nn.BatchNorm1d(embedding_size)
        self.drop = nn.Dropout(p=drop_p)
        self.prob = nn.Linear(embedding_size, num_classes, bias=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.conv1(x)
        x = self.conv2_dw(x)
        x = self.conv_23(x)
        x = self.conv_3(x)
        x = self.conv_34(x)
        x = self.conv_4(x)
        x = self.conv_45(x)
        x = self.conv_5(x)
        x = self.conv_6_sep(x)
        x = self.conv_6_dw(x)
        x = self.conv_6_flatten(x)
        x = self.linear(x)
        x = self.bn(x)
        x = self.drop(x)
        return self.prob(x)


# ---------------------------------------------------------------------------
# Losses & PAD evaluation metrics (APCER, BPCER, ACER, ROC-AUC)
# ---------------------------------------------------------------------------


class FocalLoss(nn.Module):
    """Multi-class focal loss over raw logits (target 0=real, 1=spoof)."""

    def __init__(self, gamma: float = 2.0, weight: torch.Tensor | None = None) -> None:
        super().__init__()
        self.gamma = gamma
        self.register_buffer("weight", weight)

    def forward(self, logits: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        log_probs = F.log_softmax(logits, dim=1)
        probs = torch.exp(log_probs)
        target_log_p = log_probs.gather(1, targets.unsqueeze(1)).squeeze(1)
        target_p = probs.gather(1, targets.unsqueeze(1)).squeeze(1)
        loss = -((1.0 - target_p) ** self.gamma) * target_log_p
        if self.weight is not None:
            loss = loss * self.weight[targets]
        return loss.mean()


def compute_roc_auc(y_true_real: np.ndarray, y_score_real: np.ndarray) -> float:
    """Compute ROC-AUC using exact rank/trapezoidal integration (1=real positive class)."""
    positives = int(np.sum(y_true_real == 1))
    negatives = int(np.sum(y_true_real == 0))
    if positives == 0 or negatives == 0:
        return float("nan")

    order = np.argsort(-y_score_real, kind="mergesort")
    sorted_labels = y_true_real[order]
    sorted_scores = y_score_real[order]

    tps = np.cumsum(sorted_labels == 1, dtype=np.float64)
    fps = np.cumsum(sorted_labels == 0, dtype=np.float64)

    # Keep only the final index of each distinct score group for exact tie handling
    distinct_mask = np.r_[np.diff(sorted_scores) != 0, True]
    tps = np.r_[0.0, tps[distinct_mask]]
    fps = np.r_[0.0, fps[distinct_mask]]

    tpr = tps / float(positives)
    fpr = fps / float(negatives)
    return float(np.trapezoid(tpr, fpr))


def compute_pad_metrics(
    labels_spoof: np.ndarray,
    p_real: np.ndarray,
    threshold: float = 0.5,
    attack_types: Sequence[str] | None = None,
) -> dict[str, float]:
    """Compute APCER, BPCER, ACER, and ROC-AUC at `threshold` on `P(real)`."""
    real_mask = labels_spoof == 0
    spoof_mask = labels_spoof == 1
    if not np.any(real_mask) or not np.any(spoof_mask):
        raise ValueError("PAD evaluation requires both bona fide (0) and spoof (1) samples")

    # Bona fide classified as spoof when P(real) < threshold
    bpcer = float(np.mean(p_real[real_mask] < threshold))

    # Attack classified as bona fide when P(real) >= threshold
    if attack_types is not None and len(set(attack_types)) > 1:
        per_species: list[float] = []
        atk_arr = np.asarray(attack_types)
        for species in sorted(set(atk_arr[spoof_mask])):
            sp_mask = spoof_mask & (atk_arr == species)
            per_species.append(float(np.mean(p_real[sp_mask] >= threshold)))
        apcer = max(per_species)
    else:
        apcer = float(np.mean(p_real[spoof_mask] >= threshold))

    acer = 0.5 * (apcer + bpcer)
    y_true_real = (labels_spoof == 0).astype(np.int64)
    auc = compute_roc_auc(y_true_real, p_real)
    return {
        "threshold": float(threshold),
        "apcer": apcer,
        "bpcer": bpcer,
        "acer": acer,
        "roc_auc": auc,
    }


def find_eer_threshold(labels_spoof: np.ndarray, p_real: np.ndarray) -> float:
    """Find threshold minimizing |APCER - BPCER| on validation set."""
    candidates = np.unique(np.round(p_real, 4))
    best_thresh = 0.5
    best_gap = float("inf")
    for t in candidates:
        m = compute_pad_metrics(labels_spoof, p_real, threshold=float(t))
        gap = abs(m["apcer"] - m["bpcer"])
        if gap < best_gap:
            best_gap = gap
            best_thresh = float(t)
    return best_thresh


# ---------------------------------------------------------------------------
# Training, multi-scale evaluation, and ONNX export
# ---------------------------------------------------------------------------


@torch.no_grad()
def evaluate_multiscale(
    model: nn.Module,
    records: Sequence[ManifestRecord],
    scales: Sequence[float],
    device: torch.device,
    batch_size: int = 64,
    threshold: float | None = None,
) -> dict[str, Any]:
    """Evaluate per-scale and arithmetic-mean ensemble PAD metrics on a manifest split."""
    model.eval()
    per_scale_scores: dict[str, list[float]] = {f"{s:.1f}": [] for s in scales}
    labels_list = [r.label for r in records]
    attack_list = [r.attack_type for r in records]

    for scale in scales:
        ds = MultiScaleLivenessDataset(records, scales=[scale], augment=False)
        loader = DataLoader(ds, batch_size=batch_size, shuffle=False, num_workers=0)
        preds: list[float] = []
        for x, _, _, _ in loader:
            logits = model(x.to(device))
            probs = F.softmax(logits, dim=1)[:, 0].cpu().numpy()
            preds.extend(float(p) for p in probs)
        per_scale_scores[f"{scale:.1f}"] = preds

    labels_arr = np.asarray(labels_list, dtype=np.int64)
    score_matrix = np.stack([np.asarray(per_scale_scores[f"{s:.1f}"], dtype=np.float64) for s in scales], axis=0)
    ensemble_scores = np.mean(score_matrix, axis=0)

    resolved_threshold = (
        threshold if threshold is not None else find_eer_threshold(labels_arr, ensemble_scores)
    )

    per_scale_metrics = {
        key: compute_pad_metrics(labels_arr, np.asarray(vals, dtype=np.float64), resolved_threshold, attack_list)
        for key, vals in per_scale_scores.items()
    }
    ensemble_metrics = compute_pad_metrics(labels_arr, ensemble_scores, resolved_threshold, attack_list)
    return {
        "threshold": resolved_threshold,
        "per_scale": per_scale_metrics,
        "ensemble_mean": ensemble_metrics,
    }


def export_and_verify_onnx(
    model: nn.Module,
    onnx_out: Path,
    opset: int = 13,
    device: torch.device = torch.device("cpu"),
) -> str:
    """Export trained model to ONNX (`input` -> `output`), verify ORT parity, and write SHA-256."""
    import onnxruntime as ort

    model_cpu = model.to("cpu").eval()
    dummy = torch.rand(1, 3, MODEL_IMG_SIZE, MODEL_IMG_SIZE, dtype=torch.float32)

    onnx_out.parent.mkdir(parents=True, exist_ok=True)
    torch.onnx.export(
        model_cpu,
        dummy,
        str(onnx_out),
        export_params=True,
        opset_version=opset,
        do_constant_folding=True,
        input_names=["input"],
        output_names=["output"],
        dynamic_axes={"input": {0: "batch_size"}, "output": {0: "batch_size"}},
    )

    with torch.no_grad():
        torch_logits = model_cpu(dummy).numpy()
        torch_probs = F.softmax(torch.from_numpy(torch_logits), dim=1).numpy()

    sess = ort.InferenceSession(str(onnx_out), providers=["CPUExecutionProvider"])
    ort_logits = sess.run(["output"], {"input": dummy.numpy()})[0]
    shifted = ort_logits - np.max(ort_logits, axis=1, keepdims=True)
    exps = np.exp(shifted)
    ort_probs = exps / np.sum(exps, axis=1, keepdims=True)

    max_logit_diff = float(np.max(np.abs(torch_logits - ort_logits)))
    max_prob_diff = float(np.max(np.abs(torch_probs - ort_probs)))
    if max_logit_diff > 1e-4 or max_prob_diff > 1e-4:
        raise RuntimeError(
            f"ONNX export parity check failed: max_logit_diff={max_logit_diff:.2e}, "
            f"max_prob_diff={max_prob_diff:.2e} (> 1e-4)"
        )

    sha256_hex = hashlib.sha256(onnx_out.read_bytes()).hexdigest()
    sha_path = onnx_out.with_suffix(onnx_out.suffix + ".sha256")
    sha_path.write_text(f"{sha256_hex}  {onnx_out.name}\n", encoding="utf-8")
    model.to(device)
    return sha256_hex


def train_and_evaluate(args: argparse.Namespace) -> dict[str, Any]:
    """Run full fine-tuning, validation, test evaluation, and ONNX export."""
    set_deterministic_seed(args.seed)
    device = torch.device(args.device or ("cuda" if torch.cuda.is_available() else "cpu"))

    records = load_manifest(args.manifest)
    splits = validate_disjoint_splits(records)

    scales = tuple(float(s) for s in args.scales)
    train_ds = MultiScaleLivenessDataset(splits["train"], scales=scales, augment=True)
    train_loader = DataLoader(
        train_ds,
        batch_size=args.batch_size,
        shuffle=True,
        num_workers=args.num_workers,
        drop_last=False,
    )

    model = MiniFASNetV2SE(embedding_size=128, num_classes=2, drop_p=args.dropout).to(device)
    if args.init_checkpoint is not None:
        state = torch.load(args.init_checkpoint, map_location=device, weights_only=True)
        model_state = state.get("state_dict", state) if isinstance(state, dict) else state
        model.load_state_dict(model_state, strict=False)

    if args.loss == "focal":
        criterion: nn.Module = FocalLoss(gamma=args.focal_gamma).to(device)
    else:
        criterion = nn.CrossEntropyLoss(label_smoothing=args.label_smoothing).to(device)

    optimizer = torch.optim.SGD(
        model.parameters(),
        lr=args.lr,
        momentum=0.9,
        weight_decay=args.weight_decay,
        nesterov=True,
    )
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, args.epochs))

    best_acer = float("inf")
    best_state: dict[str, torch.Tensor] | None = None
    best_val_threshold = 0.5

    for epoch in range(1, args.epochs + 1):
        model.train()
        running_loss = 0.0
        total_items = 0
        for x, y, _, _ in train_loader:
            x = x.to(device)
            y = y.to(device)
            optimizer.zero_grad(set_to_none=True)
            logits = model(x)
            loss = criterion(logits, y)
            loss.backward()
            optimizer.step()

            batch_n = int(x.size(0))
            running_loss += float(loss.item()) * batch_n
            total_items += batch_n

        scheduler.step()
        val_report = evaluate_multiscale(model, splits["val"], scales, device, batch_size=args.batch_size)
        val_ens = val_report["ensemble_mean"]
        train_loss = running_loss / max(1, total_items)
        print(
            f"epoch={epoch}/{args.epochs} train_loss={train_loss:.4f} "
            f"val_apcer={val_ens['apcer']:.4f} val_bpcer={val_ens['bpcer']:.4f} "
            f"val_acer={val_ens['acer']:.4f} val_auc={val_ens['roc_auc']:.4f}"
        )

        if val_ens["acer"] < best_acer:
            best_acer = val_ens["acer"]
            best_val_threshold = float(val_report["threshold"])
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    ckpt_path = args.out_dir / "minifasnet_v2se_finetuned.pt"
    torch.save({"state_dict": model.state_dict(), "scales": list(scales), "seed": args.seed}, ckpt_path)

    val_final = evaluate_multiscale(
        model, splits["val"], scales, device, batch_size=args.batch_size, threshold=best_val_threshold
    )
    test_final = evaluate_multiscale(
        model, splits["test"], scales, device, batch_size=args.batch_size, threshold=best_val_threshold
    )

    onnx_path = args.out_dir / "minifasnet_v2se_finetuned.onnx"
    sha256_hex = export_and_verify_onnx(model, onnx_path, opset=args.opset, device=device)

    summary = {
        "seed": args.seed,
        "scales": list(scales),
        "loss": args.loss,
        "epochs": args.epochs,
        "split_counts": {k: len(v) for k, v in splits.items()},
        "selected_threshold": best_val_threshold,
        "val": val_final,
        "test": test_final,
        "onnx_file": onnx_path.name,
        "onnx_opset": args.opset,
        "onnx_sha256": sha256_hex,
    }
    summary_path = args.out_dir / "training_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Exported ONNX: {onnx_path} (sha256={sha256_hex})")
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for MiniFASNetV2-SE multi-scale fine-tuning."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to .jsonl or .csv manifest with image_path,label,subject_id,device_id,split[,bbox]",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("ml/train/artifacts/minifasnet_ft"),
        help="Directory for checkpoints, ONNX model, SHA-256, and metrics summary.",
    )
    parser.add_argument("--init-checkpoint", type=Path, default=None, help="Optional pretrained .pt weights.")
    parser.add_argument(
        "--scales",
        type=float,
        nargs="+",
        default=list(DEFAULT_SCALES),
        help="Crop expansion scales for multi-scale training and ensemble eval.",
    )
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--weight-decay", type=float, default=5e-4)
    parser.add_argument("--dropout", type=float, default=0.75)
    parser.add_argument("--loss", choices=("ce", "focal"), default="focal")
    parser.add_argument("--focal-gamma", type=float, default=2.0)
    parser.add_argument("--label-smoothing", type=float, default=0.05)
    parser.add_argument("--opset", type=int, default=13)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--num-workers", type=int, default=0)
    parser.add_argument("--device", type=str, default=None)
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()
    train_and_evaluate(args)


if __name__ == "__main__":
    main()
