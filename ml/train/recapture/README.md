# Recapture CNN v1 (`doc_recapture_v1`) Training & Evaluation Pipeline

This directory contains the dataset validation, training, ONNX export, and evaluation pipeline for `doc_recapture_v1`, a 3-class document recapture classifier (`genuine`, `screen`, `print`) built on MobileNetV3-Small (`[1, 3, 224, 224]` ImageNet-normalized RGB -> `logits [1, 3]`).

---

## 1. Inference Contract (`recapture_v1`)

| Property | Value |
|---|---|
| Manifest model name | `doc_recapture_v1` |
| Architecture | `torchvision.models.mobilenet_v3_small` (3-class head) |
| Input tensor | `input`: `float32[1, 3, 224, 224]`, RGB, bilinear resize to `224x224` |
| Normalization | `(pixel / 255.0 - mean) / std`, `mean = [0.485, 0.456, 0.406]`, `std = [0.229, 0.224, 0.225]` |
| Output tensor | `logits`: `float32[1, 3]` (`0 = genuine`, `1 = screen`, `2 = print`) |
| Recapture score | `P(screen) + P(print)` after softmax |
| ONNX export | Opset 13+, CPU execution provider verified |

---

## 2. Physical Dataset Collection Protocol

> **Privacy rule:** Never photograph or store real citizens' KTP-el documents. Generate synthetic KTP-el templates using `ml/synth/ktp_generator.py` (all synthetic NIKs/names/photos).

To avoid overfitting to a single camera sensor or display panel, collect data across all 3 classes under diverse physical capture conditions:

1. **`genuine` (label `0`)**
   - Physical PVC/laminated prints of synthetic KTPs photographed directly by **5+ smartphones** (varied sensors, focal lengths, ISO/exposure, indoor/daylight lighting, slight perspective tilt).
   - Direct non-recaptured synthetic card renders/captures where applicable, ensuring camera diversity matches target mobile capture.
   - `screen_id` may be empty (`""`) for genuine samples.

2. **`screen` (label `1`)**
   - Display synthetic KTPs across **5+ distinct screens** covering diverse display technologies and sizes:
     - Smartphones (OLED and IPS LCD)
     - Laptops (matte and glossy IPS)
     - External desktop monitors (IPS/VA/TN, 60Hz–144Hz)
   - Photograph each screen using **5+ smartphones** across multiple distances, off-axis angles, screen brightness levels (30%–100%), and ambient lighting to capture moiré fringes, sub-pixel grid structure, refresh banding, and specular glare.
   - Every `screen` row **must** specify a non-empty `screen_id` and `device_id`.

3. **`print` (label `2`)**
   - Print synthetic KTPs on **multiple printers and substrates** (inkjet plain paper, inkjet photo paper, laser matte paper, PVC card printer).
   - Photograph each printed copy using **5+ smartphones** under varied lighting and focus distances to capture halftone dot patterns, paper fibers, ink bleed, and gamut compression.
   - `screen_id` may be empty (`""`) for print samples.

### Mandatory Split Hygiene (Device- & Screen-Disjoint)

Never randomly split images across `train`, `val`, and `test`. Every `device_id` and every non-empty `screen_id` **must appear in at most one split**. `dataset.py:validate_disjoint_splits` enforces this invariant and raises `ValueError` with exact overlap details if any leakage is detected.

---

## 3. Commercial License Review Checklist (Public Datasets)

Before blending any public recapture dataset (such as **DLC-2021** or **KID34K**) with internal synthetic captures, complete this audit:

- [ ] **Commercial Rights:** Verify the dataset license explicitly permits commercial use and commercial deployment of trained weights (reject `CC-BY-NC`, `Research Only`, or missing/ambiguous terms if targeting `commercial_ok = true`).
- [ ] **Derivative Model Weights:** Confirm whether trained model weights trigger share-alike (`CC-BY-SA`), attribution (`CC-BY-4.0`), or redistribution restrictions.
- [ ] **PII & Consent:** Confirm no unconsented real personal identity documents or PII exist in the dataset (compliance with Indonesian UU PDP / GDPR).
- [ ] **Label & Domain Mapping:** Verify class definitions align with `genuine` / `screen` / `print` and assign distinct `device_id` / `screen_id` prefixes (e.g., `dlc21_dev_...`) so cross-dataset split disjointness holds.
- [ ] **Manifest Provenance:** Record exact dataset names, licenses, and reviewer sign-off in `models/manifest.toml`:
  - Set `commercial_ok = true` **only** when 100% of training data is commercially cleared.
  - Otherwise set `commercial_ok = false` (enforced by `LicensePolicy::production()`).

---

## 4. CSV Manifest Schema

`dataset.py` expects a UTF-8 CSV file with header:

```csv
image_path,label,split,device_id,screen_id,subject_id
```

| Column | Required | Allowed Values / Notes |
|---|---|---|
| `image_path` | Yes | Relative (to manifest directory) or absolute path to RGB image |
| `label` | Yes | `genuine`/`0`, `screen`/`1`, or `print`/`2` |
| `split` | Yes | `train`, `val`, or `test` |
| `device_id` | Yes | Non-empty capture camera identifier (strictly disjoint across splits) |
| `screen_id` | Required for `screen` | Display identifier (strictly disjoint across splits; `""` allowed for `genuine`/`print`) |
| `subject_id` | Yes | Synthetic KTP template / card subject identifier |

Example:

```csv
image_path,label,split,device_id,screen_id,subject_id
images/syn_001_camA.jpg,genuine,train,phone_pixel7,,syn_ktp_001
images/syn_001_scr1_camA.jpg,screen,train,phone_pixel7,monitor_dell_u2720q,syn_ktp_001
images/syn_001_prt1_camA.jpg,print,train,phone_pixel7,,syn_ktp_001
images/syn_002_camB.jpg,genuine,val,phone_s23,,syn_ktp_002
images/syn_002_scr2_camB.jpg,screen,val,phone_s23,laptop_mbp14_retina,syn_ktp_002
images/syn_003_camC.jpg,genuine,test,phone_iphone14,,syn_ktp_003
images/syn_003_scr3_camC.jpg,screen,test,phone_iphone14,phone_oled_a54,syn_ktp_003
```

---

## 5. CLI Usage

### Verify manifest & split-leakage validation self-test

```bash
python3 ml/train/recapture/dataset.py
```

### Train MobileNetV3-Small & export ONNX (`models/bin/doc_recapture_v1.onnx`)

Requires PyTorch and torchvision in your training environment:

```bash
python3 ml/train/recapture/train.py \
  --manifest data/recapture/manifest.csv \
  --out-dir ml/train/artifacts/recapture_v1 \
  --out-model models/bin/doc_recapture_v1.onnx \
  --epochs 25 \
  --batch-size 32 \
  --lr 3e-4 \
  --opset 13 \
  --seed 42
```

`train.py` prints the exported ONNX SHA-256 and a ready-to-review `models/manifest.toml` `[[model]]` block.

### Evaluate exported ONNX on the held-out test split

Runs with `onnxruntime` CPU EP (from `ml/requirements.lock`):

```bash
uv run --offline --with-requirements ml/requirements.lock python ml/train/recapture/eval.py \
  --model models/bin/doc_recapture_v1.onnx \
  --manifest data/recapture/manifest.csv \
  --split test \
  --report eval/reports/recapture_v1.md
```
