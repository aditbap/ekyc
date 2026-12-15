#!/usr/bin/env python3
"""PyTorch MobileNetV3-Small 3-class training & ONNX export for `doc_recapture_v1`.

Classes:
    0: genuine
    1: screen
    2: print

Inference contract (`recapture_v1`):
    Input  "input" : float32[1, 3, 224, 224] RGB normalized with ImageNet mean/std
    Output "logits": float32[1, 3] raw class logits
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

import numpy as np

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from dataset import (  # noqa: E402
    CLASSES,
    IMAGENET_MEAN,
    IMAGENET_STD,
    MODEL_INPUT_SIZE,
    ManifestRecord,
    build_torch_dataset,
    load_manifest,
    validate_disjoint_splits,
)

DEFAULT_SEED = 42
DEFAULT_ONNX_PATH = Path("models/bin/doc_recapture_v1.onnx")
DEFAULT_OUT_DIR = Path("ml/train/artifacts/recapture_v1")


def _require_torch() -> tuple[Any, Any, Any, Any]:
    try:
        import torch
        import torch.nn as nn
        from torch.utils.data import DataLoader
        from torchvision.models import MobileNet_V3_Small_Weights, mobilenet_v3_small
    except ImportError as exc:
        raise RuntimeError(
            "PyTorch and torchvision are required to run train.py. "
            "Install torch + torchvision in your training environment."
        ) from exc
    return torch, nn, DataLoader, (mobilenet_v3_small, MobileNet_V3_Small_Weights)


def set_deterministic_seed(seed: int) -> None:
    """Fix PRNG seeds across stdlib, NumPy, and PyTorch."""
    torch, _, _, _ = _require_torch()
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def softmax_probs(logits: np.ndarray) -> np.ndarray:
    """Numerically stable row-wise softmax over `[N, C]` logits."""
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=1, keepdims=True)


def binary_roc_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    """Exact ROC-AUC via average-rank Mann-Whitney U statistic (handles ties)."""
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


def compute_macro_ovr_auc(labels: np.ndarray, probs: np.ndarray) -> tuple[float, dict[str, float]]:
    """Compute per-class One-vs-Rest ROC-AUC and unweighted macro-AUC."""
    per_class: dict[str, float] = {}
    valid_aucs: list[float] = []
    for cls_idx, cls_name in enumerate(CLASSES):
        y_bin = (labels == cls_idx).astype(np.int64)
        auc = binary_roc_auc(y_bin, probs[:, cls_idx])
        per_class[cls_name] = auc
        if not np.isnan(auc):
            valid_aucs.append(auc)
    macro_auc = float(np.mean(valid_aucs)) if valid_aucs else float("nan")
    return macro_auc, per_class


def compute_class_weights(records: Sequence[ManifestRecord]) -> list[float]:
    """Compute balanced inverse-frequency weights across the 3 classes."""
    counts = Counter(rec.label for rec in records)
    missing = [CLASSES[i] for i in range(len(CLASSES)) if counts[i] == 0]
    if missing:
        raise ValueError(f"Training split is missing class(es): {missing}")
    total = float(len(records))
    num_classes = float(len(CLASSES))
    return [total / (num_classes * float(counts[i])) for i in range(len(CLASSES))]


def build_mobilenet_v3_small(pretrained: bool = True) -> Any:
    """Build MobileNetV3-Small with a 3-class linear head (`genuine`, `screen`, `print`)."""
    _, nn, _, (mobilenet_v3_small, MobileNet_V3_Small_Weights) = _require_torch()
    weights = MobileNet_V3_Small_Weights.DEFAULT if pretrained else None
    model = mobilenet_v3_small(weights=weights)
    in_features = model.classifier[-1].in_features
    model.classifier[-1] = nn.Linear(in_features, len(CLASSES))
    return model


def evaluate_split(model: Any, loader: Any, device: Any) -> dict[str, Any]:
    """Run deterministic evaluation and return loss, accuracy, and macro/per-class AUC."""
    torch, nn, _, _ = _require_torch()
    model.eval()
    ce = nn.CrossEntropyLoss()
    total_loss = 0.0
    total_n = 0
    all_logits: list[np.ndarray] = []
    all_labels: list[np.ndarray] = []

    with torch.no_grad():
        for x, y in loader:
            x = x.to(device)
            y = y.to(device)
            logits = model(x)
            loss = ce(logits, y)
            bs = int(x.size(0))
            total_loss += float(loss.item()) * bs
            total_n += bs
            all_logits.append(logits.detach().cpu().numpy())
            all_labels.append(y.detach().cpu().numpy())

    logits_np = np.concatenate(all_logits, axis=0)
    labels_np = np.concatenate(all_labels, axis=0)
    probs_np = softmax_probs(logits_np)
    preds_np = np.argmax(probs_np, axis=1)
    acc = float(np.mean(preds_np == labels_np)) if len(labels_np) else 0.0
    macro_auc, per_class_auc = compute_macro_ovr_auc(labels_np, probs_np)
    return {
        "loss": total_loss / max(1, total_n),
        "accuracy": acc,
        "macro_auc": macro_auc,
        "per_class_auc": per_class_auc,
    }


def export_onnx_and_verify_parity(
    model: Any,
    onnx_path: Path,
    *,
    opset: int = 13,
    atol: float = 1e-4,
    seed: int = DEFAULT_SEED,
) -> tuple[str, float]:
    """Export `model` to ONNX opset `opset` and verify PyTorch vs ONNX Runtime CPU parity."""
    import onnxruntime as ort

    torch, _, _, _ = _require_torch()
    model_cpu = model.to("cpu").eval()
    dummy = torch.zeros((1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE), dtype=torch.float32)

    onnx_path.parent.mkdir(parents=True, exist_ok=True)
    torch.onnx.export(
        model_cpu,
        dummy,
        str(onnx_path),
        export_params=True,
        opset_version=opset,
        do_constant_folding=True,
        input_names=["input"],
        output_names=["logits"],
    )

    rng = np.random.default_rng(seed)
    session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    max_diff = 0.0
    for _ in range(4):
        probe_np = rng.normal(0.0, 1.0, size=(1, 3, MODEL_INPUT_SIZE, MODEL_INPUT_SIZE)).astype(
            np.float32
        )
        with torch.no_grad():
            pt_out = model_cpu(torch.from_numpy(probe_np)).numpy()
        ort_out = session.run(["logits"], {"input": probe_np})[0]
        if pt_out.shape != (1, len(CLASSES)) or ort_out.shape != (1, len(CLASSES)):
            raise RuntimeError(
                f"Unexpected output shape: PyTorch={pt_out.shape}, ORT={ort_out.shape}"
            )
        diff = float(np.max(np.abs(pt_out - ort_out)))
        max_diff = max(max_diff, diff)

    if max_diff > atol:
        raise RuntimeError(
            f"PyTorch vs ONNX Runtime parity check failed: max_abs_diff={max_diff:.6f} > {atol}"
        )

    sha256_hex = hashlib.sha256(onnx_path.read_bytes()).hexdigest()
    return sha256_hex, max_diff


def format_manifest_snippet(
    onnx_path: Path,
    sha256_hex: str,
    version: str,
    commercial_ok: bool,
) -> str:
    """Format a ready-to-review `[[model]]` entry for `models/manifest.toml`."""
    return (
        "[[model]]\n"
        'name            = "doc_recapture_v1"\n'
        f'version         = "{version}"\n'
        f'file            = "{onnx_path.name}"\n'
        'url             = ""\n'
        f'sha256          = "{sha256_hex}"\n'
        'source          = "internal:ml/train/recapture"\n'
        'code_license    = "Apache-2.0"\n'
        'weights_license = "Apache-2.0"\n'
        'training_data   = "Synthetic KTP recapture dataset (review commercial_ok before production)"\n'
        'attribution     = "eKYC MobileNetV3-Small recapture classifier (3 classes: genuine, screen, print)."\n'
        f"commercial_ok   = {'true' if commercial_ok else 'false'}\n"
        'reviewed_by     = ""\n'
        'reviewed_at     = ""\n'
        'input_contract  = "recapture_v1"\n'
    )


def train_and_export(args: argparse.Namespace) -> dict[str, Any]:
    """Train MobileNetV3-Small, checkpoint best val macro-AUC, export ONNX, and verify parity."""
    torch, nn, DataLoader, _ = _require_torch()
    set_deterministic_seed(args.seed)

    records = load_manifest(args.manifest)
    splits = validate_disjoint_splits(records)

    for required_split in ("train", "val"):
        present = {r.label for r in splits[required_split]}
        if present != {0, 1, 2}:
            raise ValueError(
                f"Split '{required_split}' must contain all 3 classes {{0, 1, 2}}, got {sorted(present)}"
            )

    class_weights_list = compute_class_weights(splits["train"])
    device = torch.device(args.device or ("cuda" if torch.cuda.is_available() else "cpu"))

    train_ds = build_torch_dataset(splits["train"], train=True)
    val_ds = build_torch_dataset(splits["val"], train=False)

    train_loader = DataLoader(
        train_ds,
        batch_size=args.batch_size,
        shuffle=True,
        num_workers=args.num_workers,
        pin_memory=(device.type == "cuda"),
    )
    val_loader = DataLoader(
        val_ds,
        batch_size=args.batch_size,
        shuffle=False,
        num_workers=args.num_workers,
        pin_memory=(device.type == "cuda"),
    )

    model = build_mobilenet_v3_small(pretrained=not args.no_pretrained).to(device)
    weights_tensor = torch.tensor(class_weights_list, dtype=torch.float32, device=device)
    criterion = nn.CrossEntropyLoss(weight=weights_tensor)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, args.epochs))

    args.out_dir.mkdir(parents=True, exist_ok=True)
    best_ckpt_path = args.out_dir / "best.pt"
    best_macro_auc = -1.0
    best_state: dict[str, Any] | None = None
    history: list[dict[str, Any]] = []

    for epoch in range(1, args.epochs + 1):
        model.train()
        running_loss = 0.0
        total_items = 0
        for x, y in train_loader:
            x = x.to(device)
            y = y.to(device)
            optimizer.zero_grad(set_to_none=True)
            logits = model(x)
            loss = criterion(logits, y)
            loss.backward()
            optimizer.step()

            bs = int(x.size(0))
            running_loss += float(loss.item()) * bs
            total_items += bs

        scheduler.step()
        train_loss = running_loss / max(1, total_items)
        val_metrics = evaluate_split(model, val_loader, device)
        val_macro_auc = float(val_metrics["macro_auc"])

        epoch_record = {
            "epoch": epoch,
            "train_loss": train_loss,
            "val_loss": val_metrics["loss"],
            "val_accuracy": val_metrics["accuracy"],
            "val_macro_auc": val_macro_auc,
            "val_per_class_auc": val_metrics["per_class_auc"],
            "lr": float(optimizer.param_groups[0]["lr"]),
        }
        history.append(epoch_record)
        print(
            f"epoch={epoch}/{args.epochs} train_loss={train_loss:.4f} "
            f"val_loss={val_metrics['loss']:.4f} val_acc={val_metrics['accuracy']:.4f} "
            f"val_macro_auc={val_macro_auc:.4f}"
        )

        if not np.isnan(val_macro_auc) and val_macro_auc > best_macro_auc:
            best_macro_auc = val_macro_auc
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            torch.save(
                {
                    "epoch": epoch,
                    "val_macro_auc": best_macro_auc,
                    "state_dict": best_state,
                    "classes": list(CLASSES),
                    "mean": list(IMAGENET_MEAN),
                    "std": list(IMAGENET_STD),
                    "seed": args.seed,
                },
                best_ckpt_path,
            )

    if best_state is not None:
        model.load_state_dict(best_state)
    else:
        torch.save(
            {
                "epoch": args.epochs,
                "val_macro_auc": best_macro_auc,
                "state_dict": {k: v.detach().cpu().clone() for k, v in model.state_dict().items()},
                "classes": list(CLASSES),
                "mean": list(IMAGENET_MEAN),
                "std": list(IMAGENET_STD),
                "seed": args.seed,
            },
            best_ckpt_path,
        )

    sha256_hex, max_diff = export_onnx_and_verify_parity(
        model,
        args.out_model,
        opset=args.opset,
        seed=args.seed,
    )

    summary = {
        "model": "doc_recapture_v1",
        "architecture": "mobilenet_v3_small",
        "classes": list(CLASSES),
        "input_size": MODEL_INPUT_SIZE,
        "imagenet_mean": list(IMAGENET_MEAN),
        "imagenet_std": list(IMAGENET_STD),
        "class_weights": class_weights_list,
        "best_val_macro_auc": best_macro_auc,
        "onnx_path": str(args.out_model),
        "onnx_opset": args.opset,
        "onnx_sha256": sha256_hex,
        "ort_parity_max_abs_diff": max_diff,
        "split_counts": {k: len(v) for k, v in splits.items()},
        "history": history,
    }
    summary_path = args.out_dir / "training_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    manifest_snippet = format_manifest_snippet(
        args.out_model,
        sha256_hex,
        version=args.version,
        commercial_ok=args.commercial_ok,
    )
    print(f"\nExported ONNX: {args.out_model}")
    print(f"SHA-256: {sha256_hex}")
    print(f"PyTorch vs ORT parity max |delta|: {max_diff:.2e}")
    print("\n--- models/manifest.toml snippet ---")
    print(manifest_snippet)
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for `doc_recapture_v1` training and ONNX export."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to CSV manifest (image_path,label,split,device_id,screen_id,subject_id)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="Directory for PyTorch checkpoints (best.pt) and training_summary.json",
    )
    parser.add_argument(
        "--out-model",
        type=Path,
        default=DEFAULT_ONNX_PATH,
        help="Output path for exported ONNX model",
    )
    parser.add_argument("--epochs", type=int, default=25)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=3e-4)
    parser.add_argument("--weight-decay", type=float, default=1e-4)
    parser.add_argument("--opset", type=int, default=13)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--num-workers", type=int, default=0)
    parser.add_argument("--device", type=str, default=None)
    parser.add_argument(
        "--no-pretrained",
        action="store_true",
        help="Initialize MobileNetV3-Small from scratch instead of ImageNet weights",
    )
    parser.add_argument(
        "--version",
        type=str,
        default="1.0.0",
        help="Model version string printed in the manifest.toml snippet",
    )
    parser.add_argument(
        "--commercial-ok",
        action="store_true",
        help="Set commercial_ok = true in the printed manifest snippet (only after license audit)",
    )
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()
    train_and_export(args)


if __name__ == "__main__":
    main()
