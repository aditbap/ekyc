# Evaluation Datasets

This directory stores schemas and documentation for offline evaluation datasets consumed by `ekyc-cli eval run`. Do not commit real biometric data, identity documents, or unmasked PII to this repository. Do not commit synthetic dry-run reports as benchmark evidence.

## JSONL Schemas

Every dataset file is UTF-8 JSON Lines (one JSON object per non-empty line). Unknown extra metadata fields (such as `sample_id`, `device_id`, or `split`) are ignored by the harness.

### 1. Face Verification (`--suite face`)

Scores come from 1:1 cosine similarity comparisons between document portraits and selfies.

```json
{"label":"genuine","similarity":0.74}
{"label":"impostor","similarity":0.22}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `label` | `"genuine" \| "impostor"` | Yes | Ground-truth identity pair relationship |
| `similarity` | `number` (finite) | Yes | Cosine similarity score (higher means more similar) |

Metrics computed: genuine/impostor counts, FMR, FNMR, TAR, EER and threshold, ROC AUC (trapezoidal), and DET threshold sweep table.

### 2. Presentation Attack Detection / Passive Liveness (`--suite pad`)

Scores come from passive liveness inference estimating `P(real)`.

```json
{"label":"bonafide","p_real":0.93}
{"label":"attack","p_real":0.18,"attack_type":"print"}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `label` | `"bonafide" \| "attack"` | Yes | Ground-truth presentation class |
| `p_real` | `number` (finite) | Yes | Predicted probability of a live human face |
| `attack_type` | `string` | No | Optional attack category (`print`, `replay`, `mask`, `deepfake`) for per-attack APCER breakdown |

Metrics computed: APCER, BPCER, ACER, best ACER threshold, threshold sweep table, and per-attack-type APCER when `attack_type` is present.

### 3. Document Forgery & Recapture (`--suite forgery`)

Scores represent anomaly confidence where higher values indicate a forged or recaptured document. Labels `"genuine"` and `"bonafide"` are treated as the negative class for binary ROC AUC; all other labels are treated as attack classes.

```json
{"label":"genuine","predicted_class":"genuine","score":0.08}
{"label":"splice","predicted_class":"splice","score":0.91}
{"label":"screen_recapture","score":0.84}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `label` | `string` | Yes | Ground-truth document class |
| `predicted_class` | `string` | No | Predicted class name; defaults to `"forgery"` if `score >= 0.5`, else `"genuine"` |
| `score` | `number` (finite) | Yes | Anomaly score (higher means more likely forged or recaptured) |

Metrics computed: per-class TP, FP, FN, Precision, Recall, F1, and overall attack-vs-genuine ROC AUC.

### 4. Document OCR (`--suite ocr`)

Maps extracted field values to verified ground-truth transcriptions.

```json
{"predicted":{"nik":"3171011204950001","nama":"BUDI SANTOSO"},"ground_truth":{"nik":"3171011204950001","nama":"BUDI SANTOSO"}}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `predicted` | `object<string, string>` | Yes | Map of field names to OCR-extracted values |
| `ground_truth` | `object<string, string>` | Yes | Map of field names to human-verified ground-truth values |

Metrics computed: Unicode scalar Levenshtein edit distance, overall Character Error Rate (CER), per-field CER, and per-field exact-match accuracy.

### 5. End-to-End Decision (`--suite e2e`)

Compares expected session outcomes against actual pipeline decisions.

```json
{"expected":"approved","actual":"approved","latency_ms":420}
{"expected":"rejected","actual":"rejected","latency_ms":390}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `expected` | `"approved" \| "manual_review" \| "rejected"` | Yes | Expected decision outcome |
| `actual` | `"approved" \| "manual_review" \| "rejected"` | Yes | Actual pipeline decision outcome |
| `latency_ms` | `integer` (`>= 0`) | No | Optional end-to-end processing latency in milliseconds |

Metrics computed: 3x3 confusion matrix, overall accuracy, false-accept rate (expected rejected but approved), and latency p50 / p95 (nearest-rank).

## Split Rules

To avoid data leakage and inflated metrics:

- **Subject-disjoint splits**: every person (or identity document holder) must appear in at most one split (train, validation, or holdout test). Never place different captures or recaptures of the same subject in both train and test sets.
- **Device-disjoint splits**: holdout evaluation sets should include camera sensors, screen panels, and printers not present during model calibration or threshold tuning.
- **Temporal separation**: when collecting production-like recapture or forgery samples, keep later capture batches in the test split.
- **Deterministic versioning**: record the dataset SHA-256 emitted by `ekyc-cli eval run` alongside the model manifest entry used to generate the scores.

## Consent and UU PDP Retention Policy

All human-subject evaluation data must comply with Indonesia Law No. 27 of 2022 (UU PDP):

- **Explicit written consent**: collect documented, revocable consent covering model evaluation and internal accuracy testing before capturing faces or identity documents.
- **Data minimization**: prefer anonymized score files (`.jsonl` with numeric scores and non-PII labels) over raw images whenever running metric reports.
- **Access control and encryption**: store raw consented images only in encrypted, access-controlled object storage with tenant/project isolation and audit logging. Never commit raw images or PII JSONL files to git.
- **Retention and deletion**: delete raw evaluation captures once the evaluation cycle concludes or within the retention window disclosed in the consent form (and immediately upon consent withdrawal). Retain only aggregated non-PII metric reports and dataset checksums for auditability.
- **Commercial licensing**: do not evaluate production release readiness on non-commercial research datasets where license terms forbid commercial deployment.

## Running the Harness

```bash
cargo run -p ekyc-cli -- eval run \
  --suite face \
  --dataset eval/datasets/face_holdout.jsonl \
  --report eval/reports/face_holdout.md \
  --manifest models/manifest.toml \
  --group-field cohort

cargo run -p ekyc-cli -- eval run \
  --suite pad \
  --dataset eval/datasets/pad_holdout.jsonl \
  --report eval/reports/pad_holdout.md

cargo run -p ekyc-cli -- eval run \
  --suite forgery \
  --dataset eval/datasets/forgery_holdout.jsonl \
  --report eval/reports/forgery_holdout.md

cargo run -p ekyc-cli -- eval run \
  --suite ocr \
  --dataset eval/datasets/ocr_holdout.jsonl \
  --report eval/reports/ocr_holdout.md

cargo run -p ekyc-cli -- eval run \
  --suite e2e \
  --dataset eval/datasets/e2e_holdout.jsonl \
  --report eval/reports/e2e_holdout.md
```

When testing the CLI pipeline with synthetic fixtures, always pass `--synthetic` so the generated Markdown report displays an unmistakable dry-run banner. Never commit synthetic reports as real evaluation results.

Pass `--group-field <name>` on `--suite face` or `--suite pad` to slice error rates (`FMR`/`FNMR` or `APCER`/`BPCER`) by a top-level or `metadata.<name>` string cohort and flag any max/min disparity ratio greater than `2.0x` as a `BLOCKER` per `T4.4`.
