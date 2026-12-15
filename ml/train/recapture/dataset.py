#!/usr/bin/env python3
"""Dataset manifest loader and strict split-disjoint validator for doc_recapture_v1.

Enforces the `recapture_v1` input contract:
- 3 classes: `{"genuine": 0, "screen": 1, "print": 2}`
- CSV columns: `image_path,label,split,device_id,screen_id,subject_id`
- Strict device-disjoint and screen-disjoint validation across `train`, `val`, and `test`
- 224x224 bilinear RGB resize + ImageNet normalization (`mean=[0.485, 0.456, 0.406]`,
  `std=[0.229, 0.224, 0.225]`)
"""

from __future__ import annotations

import csv
import dataclasses
from pathlib import Path
from typing import Any, Sequence

CLASSES: tuple[str, str, str] = ("genuine", "screen", "print")
CLASS_TO_IDX: dict[str, int] = {"genuine": 0, "screen": 1, "print": 2}
IDX_TO_CLASS: dict[int, str] = {0: "genuine", 1: "screen", 2: "print"}
VALID_SPLITS: tuple[str, str, str] = ("train", "val", "test")
REQUIRED_COLUMNS: tuple[str, ...] = (
    "image_path",
    "label",
    "split",
    "device_id",
    "screen_id",
    "subject_id",
)

MODEL_INPUT_SIZE: int = 224
IMAGENET_MEAN: tuple[float, float, float] = (0.485, 0.456, 0.406)
IMAGENET_STD: tuple[float, float, float] = (0.229, 0.224, 0.225)


@dataclasses.dataclass(frozen=True)
class ManifestRecord:
    """Single labeled recapture dataset entry."""

    image_path: Path
    label: int
    split: str
    device_id: str
    screen_id: str
    subject_id: str


def parse_label(raw: Any) -> int:
    """Parse class label (`genuine`/0, `screen`/1, `print`/2) into canonical class index."""
    if isinstance(raw, bool):
        raise ValueError(f"label cannot be boolean: {raw!r}")
    if isinstance(raw, int):
        if raw in IDX_TO_CLASS:
            return raw
        raise ValueError(f"integer label must be one of {sorted(IDX_TO_CLASS)}, got {raw}")

    text = str(raw).strip().lower()
    if text in CLASS_TO_IDX:
        return CLASS_TO_IDX[text]
    if text in ("0", "1", "2"):
        return int(text)
    raise ValueError(
        f"unrecognized label {raw!r}; expected one of {list(CLASS_TO_IDX)} or 0/1/2"
    )


def load_manifest(manifest_path: Path | str) -> list[ManifestRecord]:
    """Load and validate a CSV manifest with schema `image_path,label,split,device_id,screen_id,subject_id`."""
    path = Path(manifest_path)
    if not path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {path}")

    records: list[ManifestRecord] = []
    base_dir = path.parent
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"Manifest CSV is empty or missing header: {path}")
        missing_cols = [col for col in REQUIRED_COLUMNS if col not in reader.fieldnames]
        if missing_cols:
            raise ValueError(
                f"Manifest CSV missing required column(s) {missing_cols}; "
                f"found {reader.fieldnames}"
            )

        for row_idx, row in enumerate(reader, start=2):
            raw_img = str(row.get("image_path") or "").strip()
            if not raw_img:
                raise ValueError(f"Row {row_idx}: image_path must be non-empty")
            raw_path = Path(raw_img)
            img_path = raw_path if raw_path.is_absolute() else (base_dir / raw_path)

            label = parse_label(row.get("label", ""))

            split = str(row.get("split") or "").strip().lower()
            if split not in VALID_SPLITS:
                raise ValueError(
                    f"Row {row_idx}: split must be one of {VALID_SPLITS}, got {split!r}"
                )

            device_id = str(row.get("device_id") or "").strip()
            if not device_id:
                raise ValueError(f"Row {row_idx}: device_id must be non-empty")

            screen_id = str(row.get("screen_id") or "").strip()
            if label == CLASS_TO_IDX["screen"] and not screen_id:
                raise ValueError(
                    f"Row {row_idx}: screen_id must be non-empty when label is 'screen'"
                )

            subject_id = str(row.get("subject_id") or "").strip()
            if not subject_id:
                raise ValueError(f"Row {row_idx}: subject_id must be non-empty")

            records.append(
                ManifestRecord(
                    image_path=img_path,
                    label=label,
                    split=split,
                    device_id=device_id,
                    screen_id=screen_id,
                    subject_id=subject_id,
                )
            )

    if not records:
        raise ValueError(f"Manifest contains zero records: {path}")

    return records


def validate_disjoint_splits(
    records: Sequence[ManifestRecord],
) -> dict[str, list[ManifestRecord]]:
    """Enforce strict device-disjoint and screen-disjoint splits across `train`, `val`, and `test`.

    Raises:
        ValueError: With explicit overlap details if any `device_id` or non-empty `screen_id`
            appears in more than one split, or if any required split is invalid/empty.
    """
    by_split: dict[str, list[ManifestRecord]] = {split: [] for split in VALID_SPLITS}
    devices: dict[str, set[str]] = {split: set() for split in VALID_SPLITS}
    screens: dict[str, set[str]] = {split: set() for split in VALID_SPLITS}

    for idx, rec in enumerate(records):
        split = rec.split.strip().lower()
        if split not in VALID_SPLITS:
            raise ValueError(
                f"Record {idx}: split must be one of {VALID_SPLITS}, got {rec.split!r}"
            )
        device_id = rec.device_id.strip()
        if not device_id:
            raise ValueError(f"Record {idx}: device_id must be non-empty")
        screen_id = rec.screen_id.strip()
        if rec.label == CLASS_TO_IDX["screen"] and not screen_id:
            raise ValueError(
                f"Record {idx}: screen_id must be non-empty for 'screen' class"
            )

        by_split[split].append(rec)
        devices[split].add(device_id)
        if screen_id:
            screens[split].add(screen_id)

    split_pairs = (("train", "val"), ("train", "test"), ("val", "test"))
    for left, right in split_pairs:
        dev_overlap = sorted(devices[left] & devices[right])
        if dev_overlap:
            raise ValueError(
                f"Device leakage detected between '{left}' and '{right}' splits: "
                f"{len(dev_overlap)} shared device_id(s): {dev_overlap}"
            )
        scr_overlap = sorted(screens[left] & screens[right])
        if scr_overlap:
            raise ValueError(
                f"Screen leakage detected between '{left}' and '{right}' splits: "
                f"{len(scr_overlap)} shared screen_id(s): {scr_overlap}"
            )

    for split_name in VALID_SPLITS:
        if not by_split[split_name]:
            raise ValueError(f"Manifest split '{split_name}' is empty")

    return by_split


def preprocess_image_numpy(
    image_path: Path | str,
    size: int = MODEL_INPUT_SIZE,
    mean: Sequence[float] = IMAGENET_MEAN,
    std: Sequence[float] = IMAGENET_STD,
) -> Any:
    """Load an image as RGB, bilinear-resize to `size x size`, and ImageNet-normalize to `[3, H, W]` float32."""
    import numpy as np
    from PIL import Image

    with Image.open(image_path) as img:
        rgb = img.convert("RGB")
        if rgb.size != (size, size):
            rgb = rgb.resize((size, size), Image.Resampling.BILINEAR)
        arr = np.asarray(rgb, dtype=np.float32) / 255.0

    mean_arr = np.asarray(mean, dtype=np.float32).reshape(1, 1, 3)
    std_arr = np.asarray(std, dtype=np.float32).reshape(1, 1, 3)
    normalized = (arr - mean_arr) / std_arr
    return np.ascontiguousarray(normalized.transpose(2, 0, 1), dtype=np.float32)


def build_torch_dataset(records: Sequence[ManifestRecord], *, train: bool = False) -> Any:
    """Construct a PyTorch `Dataset` emitting `(tensor[3, 224, 224], label_int)` pairs."""
    from PIL import Image
    from torch.utils.data import Dataset
    from torchvision import transforms

    if train:
        transform = transforms.Compose(
            [
                transforms.Resize(
                    (MODEL_INPUT_SIZE, MODEL_INPUT_SIZE),
                    interpolation=transforms.InterpolationMode.BILINEAR,
                ),
                transforms.RandomHorizontalFlip(p=0.5),
                transforms.ColorJitter(brightness=0.15, contrast=0.15, saturation=0.1),
                transforms.ToTensor(),
                transforms.Normalize(mean=list(IMAGENET_MEAN), std=list(IMAGENET_STD)),
            ]
        )
    else:
        transform = transforms.Compose(
            [
                transforms.Resize(
                    (MODEL_INPUT_SIZE, MODEL_INPUT_SIZE),
                    interpolation=transforms.InterpolationMode.BILINEAR,
                ),
                transforms.ToTensor(),
                transforms.Normalize(mean=list(IMAGENET_MEAN), std=list(IMAGENET_STD)),
            ]
        )

    class _RecaptureTorchDataset(Dataset[tuple[Any, int]]):
        def __init__(self, items: Sequence[ManifestRecord]) -> None:
            self._items = list(items)

        def __len__(self) -> int:
            return len(self._items)

        def __getitem__(self, idx: int) -> tuple[Any, int]:
            rec = self._items[idx]
            with Image.open(rec.image_path) as img:
                rgb = img.convert("RGB")
                tensor = transform(rgb)
            return tensor, rec.label

    return _RecaptureTorchDataset(records)


def _run_self_test() -> None:
    """Run offline self-test verifying CSV parsing and device/screen leakage rejection."""
    import tempfile

    def _write_csv(path: Path, rows: list[list[str]]) -> None:
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(list(REQUIRED_COLUMNS))
            writer.writerows(rows)

    with tempfile.TemporaryDirectory(prefix="recapture_dataset_test_") as tmp:
        tmp_dir = Path(tmp)

        # 1. Valid device-disjoint and screen-disjoint manifest.
        valid_csv = tmp_dir / "valid.csv"
        _write_csv(
            valid_csv,
            [
                ["a.jpg", "genuine", "train", "dev_tr_1", "", "sub_1"],
                ["b.jpg", "screen", "train", "dev_tr_1", "scr_tr_1", "sub_1"],
                ["c.jpg", "print", "train", "dev_tr_2", "", "sub_2"],
                ["d.jpg", "genuine", "val", "dev_va_1", "", "sub_3"],
                ["e.jpg", "screen", "val", "dev_va_1", "scr_va_1", "sub_3"],
                ["f.jpg", "print", "val", "dev_va_1", "", "sub_4"],
                ["g.jpg", "genuine", "test", "dev_te_1", "", "sub_5"],
                ["h.jpg", "screen", "test", "dev_te_1", "scr_te_1", "sub_5"],
                ["i.jpg", "print", "test", "dev_te_1", "", "sub_6"],
            ],
        )
        records = load_manifest(valid_csv)
        splits = validate_disjoint_splits(records)
        assert len(splits["train"]) == 3
        assert len(splits["val"]) == 3
        assert len(splits["test"]) == 3

        # 2. Device leakage between train and test must raise ValueError with explicit details.
        dev_leak_csv = tmp_dir / "device_leak.csv"
        _write_csv(
            dev_leak_csv,
            [
                ["a.jpg", "genuine", "train", "shared_phone_1", "", "sub_1"],
                ["b.jpg", "genuine", "val", "dev_va_1", "", "sub_2"],
                ["c.jpg", "genuine", "test", "shared_phone_1", "", "sub_3"],
            ],
        )
        try:
            validate_disjoint_splits(load_manifest(dev_leak_csv))
            raise AssertionError("Expected ValueError for device leakage")
        except ValueError as exc:
            msg = str(exc)
            assert "Device leakage" in msg and "shared_phone_1" in msg, msg

        # 3. Screen leakage between val and test must raise ValueError with explicit details.
        scr_leak_csv = tmp_dir / "screen_leak.csv"
        _write_csv(
            scr_leak_csv,
            [
                ["a.jpg", "screen", "train", "dev_tr_1", "scr_tr_1", "sub_1"],
                ["b.jpg", "screen", "val", "dev_va_1", "shared_monitor_9", "sub_2"],
                ["c.jpg", "screen", "test", "dev_te_1", "shared_monitor_9", "sub_3"],
            ],
        )
        try:
            validate_disjoint_splits(load_manifest(scr_leak_csv))
            raise AssertionError("Expected ValueError for screen leakage")
        except ValueError as exc:
            msg = str(exc)
            assert "Screen leakage" in msg and "shared_monitor_9" in msg, msg

        # 4. Missing screen_id on 'screen' sample must raise ValueError.
        missing_scr_csv = tmp_dir / "missing_screen.csv"
        _write_csv(
            missing_scr_csv,
            [
                ["a.jpg", "screen", "train", "dev_tr_1", "", "sub_1"],
            ],
        )
        try:
            load_manifest(missing_scr_csv)
            raise AssertionError("Expected ValueError for missing screen_id")
        except ValueError as exc:
            assert "screen_id" in str(exc)

    print("dataset.py self-test passed: manifest parsing & device/screen disjoint validation OK")


if __name__ == "__main__":
    _run_self_test()
