#!/usr/bin/env python3
"""ONNX Runtime CPU evaluator for `doc_recapture_v1`.

Evaluates an exported 3-class ONNX recapture classifier (`genuine`, `screen`, `print`)
on a strictly device-disjoint and screen-disjoint manifest split and emits a Markdown
report with:
- Per-class OvR ROC-AUC + 95% bootstrap confidence intervals
- Binary recapture (`screen + print` vs `genuine`) ROC-AUC + 95% bootstrap CI
- Per-class precision, recall, F1, and support
- 3x3 confusion matrix
- Provenance metadata (model SHA-256, manifest SHA-256, git commit SHA)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import onnxruntime as ort

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from dataset import (  # noqa: E402
    CLASSES,
    IMAGENET_MEAN,
    IMAGENET_STD,
    MODEL_INPUT_SIZE,
    VALID_SPLITS,
    load_manifest,
    preprocess_image_numpy,
    validate_disjoint_splits,
)


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_commit_sha(cwd: Path | None = None) -> str:
    """Return current git HEAD commit SHA or `'unknown'` if unavailable."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        return proc.stdout.strip() or "unknown"
    except (subprocess.SubprocessError, OSError):
        return "unknown"


def softmax_batch(logits: np.ndarray) -> np.ndarray:
    """Numerically stable softmax over `[N, 3]` logits."""
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=1, keepdims=True)


def binary_roc_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    """Exact ROC-AUC via Mann-Whitney U statistic with average tie ranks."""
    pos_mask = y_true == 1
    n_pos = int(np.sum(pos_mask))
    n_neg = int(len(y_true) - n_pos)
    if n_pos == 0 or n_neg == 0:
        return float("nan")

    order = np.argsort(y_score, kind="mergesort")
    sorted_scores = y_score[order]
    ranks = np.empty(len(y_score), dtype=np.float64)
    i = 0
    n = len(sorted_scores)
    while i < n:
        j = i + 1
        while j < n and sorted_scores[j] == sorted_scores[i]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        ranks[order[i:j]] = avg_rank
        i = j

    pos_rank_sum = float(np.sum(ranks[pos_mask]))
    return (pos_rank_sum - n_pos * (n_pos + 1) / 2.0) / float(n_pos * n_neg)


def bootstrap_auc_ci(
    y_true: np.ndarray,
    y_score: np.ndarray,
    *,
    n_bootstrap: int = 1000,
    seed: int = 42,
) -> tuple[float, float, float]:
    """Return `(point_auc, ci95_low, ci95_high)` using stratified-safe bootstrap resampling."""
    point = binary_roc_auc(y_true, y_score)
    if np.isnan(point) or n_bootstrap <= 0:
        return point, float("nan"), float("nan")

    rng = np.random.default_rng(seed)
    n = len(y_true)
    samples: list[float] = []
    for _ in range(n_bootstrap):
        idx = rng.integers(0, n, size=n)
        auc = binary_roc_auc(y_true[idx], y_score[idx])
        if not np.isnan(auc):
            samples.append(auc)

    if not samples:
        return point, float("nan"), float("nan")

    low, high = np.percentile(np.asarray(samples, dtype=np.float64), [2.5, 97.5])
    return point, float(low), float(high)


def confusion_matrix_3x3(y_true: np.ndarray, y_pred: np.ndarray) -> np.ndarray:
    """Compute 3x3 confusion matrix where rows = true class and cols = predicted class."""
    cm = np.zeros((len(CLASSES), len(CLASSES)), dtype=np.int64)
    for t, p in zip(y_true.tolist(), y_pred.tolist()):
        cm[t, p] += 1
    return cm


def per_class_prf(cm: np.ndarray) -> list[dict[str, Any]]:
    """Compute precision, recall, F1, and support for each class from a 3x3 confusion matrix."""
    metrics: list[dict[str, Any]] = []
    for idx, cls_name in enumerate(CLASSES):
        tp = int(cm[idx, idx])
        fp = int(np.sum(cm[:, idx]) - tp)
        fn = int(np.sum(cm[idx, :]) - tp)
        support = int(np.sum(cm[idx, :]))
        precision = tp / float(tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / float(tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
        metrics.append(
            {
                "class": cls_name,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "support": support,
            }
        )
    return metrics


def run_ort_inference(model_path: Path, records: Sequence[Any]) -> tuple[np.ndarray, np.ndarray]:
    """Run ONNX Runtime CPU inference over `records`, returning `(labels, probs)`."""
    session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    output_name = session.get_outputs()[0].name

    logits_list: list[np.ndarray] = []
    labels: list[int] = []
    for rec in records:
        tensor = preprocess_image_numpy(
            rec.image_path,
            size=MODEL_INPUT_SIZE,
            mean=IMAGENET_MEAN,
            std=IMAGENET_STD,
        )
        batch = np.expand_dims(tensor, axis=0)
        out = session.run([output_name], {input_name: batch})[0]
        if out.shape != (1, len(CLASSES)):
            raise ValueError(
                f"Model output '{output_name}' expected shape (1, {len(CLASSES)}), got {out.shape}"
            )
        if not np.all(np.isfinite(out)):
            raise ValueError(f"Non-finite model output for {rec.image_path}")
        logits_list.append(out[0])
        labels.append(rec.label)

    logits_np = np.asarray(logits_list, dtype=np.float64)
    labels_np = np.asarray(labels, dtype=np.int64)
    probs_np = softmax_batch(logits_np)
    return labels_np, probs_np


def _fmt_float(val: float) -> str:
    return "N/A" if np.isnan(val) else f"{val:.4f}"


def render_markdown_report(
    *,
    model_path: Path,
    model_sha256: str,
    manifest_path: Path,
    manifest_sha256: str,
    commit_sha: str,
    split: str,
    records: Sequence[Any],
    labels: np.ndarray,
    probs: np.ndarray,
    threshold: float,
    n_bootstrap: int,
    seed: int,
) -> str:
    """Format evaluation metrics and provenance metadata into a Markdown report."""
    preds = np.argmax(probs, axis=1)
    accuracy = float(np.mean(preds == labels)) if len(labels) else 0.0
    cm = confusion_matrix_3x3(labels, preds)
    prf = per_class_prf(cm)

    auc_rows: list[str] = []
    valid_aucs: list[float] = []
    for cls_idx, cls_name in enumerate(CLASSES):
        y_bin = (labels == cls_idx).astype(np.int64)
        auc, lo, hi = bootstrap_auc_ci(
            y_bin,
            probs[:, cls_idx],
            n_bootstrap=n_bootstrap,
            seed=seed + cls_idx,
        )
        if not np.isnan(auc):
            valid_aucs.append(auc)
        auc_rows.append(
            f"| `{cls_name}` | {_fmt_float(auc)} | [{_fmt_float(lo)}, {_fmt_float(hi)}] |"
        )
    macro_auc = float(np.mean(valid_aucs)) if valid_aucs else float("nan")

    # Binary recapture operating point: P(recapture) = P(screen) + P(print)
    y_recap = (labels != 0).astype(np.int64)
    score_recap = probs[:, 1] + probs[:, 2]
    recap_auc, recap_lo, recap_hi = bootstrap_auc_ci(
        y_recap,
        score_recap,
        n_bootstrap=n_bootstrap,
        seed=seed + 99,
    )
    recap_pred = (score_recap >= threshold).astype(np.int64)
    recap_tp = int(np.sum((y_recap == 1) & (recap_pred == 1)))
    recap_fp = int(np.sum((y_recap == 0) & (recap_pred == 1)))
    recap_fn = int(np.sum((y_recap == 1) & (recap_pred == 0)))
    recap_tn = int(np.sum((y_recap == 0) & (recap_pred == 0)))
    recap_tpr = recap_tp / float(recap_tp + recap_fn) if (recap_tp + recap_fn) > 0 else 0.0
    recap_fpr = recap_fp / float(recap_fp + recap_tn) if (recap_fp + recap_tn) > 0 else 0.0

    unique_devices = len({r.device_id for r in records})
    unique_screens = len({r.screen_id for r in records if r.screen_id})
    timestamp_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        "# Recapture CNN v1 Evaluation Report (`doc_recapture_v1`)",
        "",
        "## Provenance",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Generated (UTC) | `{timestamp_utc}` |",
        f"| Git commit | `{commit_sha}` |",
        f"| Model path | `{model_path}` |",
        f"| Model SHA-256 | `{model_sha256}` |",
        f"| Manifest path | `{manifest_path}` |",
        f"| Manifest SHA-256 | `{manifest_sha256}` |",
        f"| Evaluated split | `{split}` ({len(records)} samples, {unique_devices} device(s), {unique_screens} screen(s)) |",
        f"| Bootstrap resamples | `{n_bootstrap}` (seed={seed}) |",
        "",
        "## Summary Metrics",
        "",
        f"- **3-Class Accuracy:** `{accuracy:.4f}`",
        f"- **Macro OvR ROC-AUC:** `{_fmt_float(macro_auc)}`",
        f"- **Binary Recapture (`screen + print` vs `genuine`) ROC-AUC:** `{_fmt_float(recap_auc)}` "
        f"(95% CI `[{_fmt_float(recap_lo)}, {_fmt_float(recap_hi)}]`) @ threshold `{threshold:.2f}` "
        f"(TPR=`{recap_tpr:.4f}`, FPR=`{recap_fpr:.4f}`)",
        "",
        "## Per-Class ROC-AUC (95% Bootstrap CI)",
        "",
        "| Class | OvR ROC-AUC | 95% Bootstrap CI |",
        "|---|---:|---:|",
        *auc_rows,
        "",
        "## Per-Class Classification Metrics",
        "",
        "| Class | Precision | Recall | F1 | Support |",
        "|---|---:|---:|---:|---:|",
        *[
            f"| `{row['class']}` | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} | {row['support']} |"
            for row in prf
        ],
        "",
        "## Confusion Matrix (rows = true, cols = predicted)",
        "",
        "| True \\ Pred | `genuine` | `screen` | `print` |",
        "|---|---:|---:|---:|",
        *[
            f"| `{cls_name}` | {cm[idx, 0]} | {cm[idx, 1]} | {cm[idx, 2]} |"
            for idx, cls_name in enumerate(CLASSES)
        ],
        "",
    ]
    return "\n".join(lines)


def evaluate_and_write_report(args: argparse.Namespace) -> Path:
    """Validate manifest splits, run ONNX Runtime evaluation, and write Markdown report."""
    if not args.model.is_file():
        raise FileNotFoundError(f"ONNX model not found: {args.model}")

    records = load_manifest(args.manifest)
    splits = validate_disjoint_splits(records)
    eval_records = splits[args.split]

    labels, probs = run_ort_inference(args.model, eval_records)
    report_md = render_markdown_report(
        model_path=args.model,
        model_sha256=sha256_file(args.model),
        manifest_path=args.manifest,
        manifest_sha256=sha256_file(args.manifest),
        commit_sha=git_commit_sha(args.manifest.parent),
        split=args.split,
        records=eval_records,
        labels=labels,
        probs=probs,
        threshold=args.threshold,
        n_bootstrap=args.bootstrap,
        seed=args.seed,
    )

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(report_md, encoding="utf-8")
    print(f"Wrote evaluation report to {args.report}")
    return args.report


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for `doc_recapture_v1` ONNX evaluation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("models/bin/doc_recapture_v1.onnx"),
        help="Path to exported doc_recapture_v1 ONNX model",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to CSV manifest (image_path,label,split,device_id,screen_id,subject_id)",
    )
    parser.add_argument(
        "--split",
        choices=list(VALID_SPLITS),
        default="test",
        help="Manifest split to evaluate (default: test)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("eval/reports/recapture_v1.md"),
        help="Output Markdown report path",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.50,
        help="Recapture decision threshold on P(screen) + P(print)",
    )
    parser.add_argument(
        "--bootstrap",
        type=int,
        default=1000,
        help="Number of bootstrap resamples for 95%% ROC-AUC confidence intervals",
    )
    parser.add_argument("--seed", type=int, default=42)
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()
    evaluate_and_write_report(args)


if __name__ == "__main__":
    main()
