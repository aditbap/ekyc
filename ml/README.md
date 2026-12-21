# `ml/` — Python ML Tooling & Reference Scripts

Python is used **only** for offline model workflows, synthetic fixture generation, golden parity checks, and training/export scripts. Production inference runs purely in Rust via ONNX Runtime (`ekyc-inference`).

| Subdirectory | Purpose |
|---|---|
| [reference/](reference/) | Official Python reference pipelines used to generate and verify `tests/golden/` (`run_all.py --check`) |
| [synth/](synth/) | Synthetic KTP-el fixture generator (never uses real people's documents or photos) |
| [train/](train/) | Fine-tuning and training scripts (`minifasnet_finetune.py`, `recapture/` pipeline for `T2.5`) |
| [export/](export/) | Helpers to export/prepare ONNX models |

## Setup

Use a dedicated virtual environment (ignored by git at `ml/.venv/`):

```bash
python3.11 -m venv ml/.venv
source ml/.venv/bin/activate
pip install -r ml/requirements.lock
```

## License Rule

Non-commercial model weights (`commercial_ok = false` in [models/manifest.toml](../models/manifest.toml)) are strictly isolated to offline evaluation/training and `#[ignore = "noncommercial"]` tests. Never load them in production.
