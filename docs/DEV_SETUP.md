# Developer Setup

## 1. Prasyarat

| Tool | Versi | Cek |
|---|---|---|
| Rust | stable, dipin di `rust-toolchain.toml` | `rustc --version` |
| `just` | terbaru | `just --version` |
| Docker + Compose v2 | terbaru | `docker compose version` |
| `cargo-nextest` | terbaru | `cargo nextest --version` |
| `sqlx-cli` (fitur postgres) | sesuai versi `sqlx` di workspace | `cargo sqlx --version` |
| `cargo-deny`, `cargo-audit` | terbaru | |
| `cargo-fuzz` + toolchain nightly | untuk fuzzing | `cargo +nightly fuzz --help` |
| Python | 3.11 (hanya untuk `ml/` & golden reference) | `python3 --version` |
| Node + pnpm | LTS (hanya untuk `sdk/web`, `apps/`) | `pnpm --version` |
| `psql` (opsional) | 16 | |

Instal tool Rust:

```bash
cargo install just cargo-nextest cargo-deny cargo-audit cargo-fuzz
cargo install sqlx-cli --no-default-features --features rustls,postgres
```

Python untuk `ml/` (pakai venv terpisah, jangan instal global):

```bash
python3.11 -m venv ml/.venv
source ml/.venv/bin/activate
pip install -r ml/requirements.lock
```

### Catatan Apple Silicon

- `ort` mengunduh binary ONNX Runtime otomatis untuk `aarch64-apple-darwin`. Bila gagal, set `ORT_DYLIB_PATH` ke `libonnxruntime.dylib` lokal dan aktifkan fitur `load-dynamic`.
- Execution provider CoreML boleh dicoba untuk benchmark lokal, tetapi **golden test dan eval selalu memakai CPU EP** agar hasil reprodusibel lintas mesin.

## 2. Pertama Kali

```bash
git clone <repo> ekyc && cd ekyc
cp deploy/compose/.env.example deploy/compose/.env
just up              # postgres(pgvector), redis, minio (+ bucket)
just migrate         # sqlx migrate run
just models          # unduh & verifikasi model ONNX
cargo run -p ekyc-cli -- kek generate --out .secrets/kek-dev   # KEK lokal (gitignored)
cargo run -p ekyc-cli -- wilayah import                        # isi tabel wilayah
```

## 3. Menjalankan

```bash
just run-api         # http://localhost:8080, metrics :9090, docs http://localhost:8080/docs
just run-worker      # konsumsi jobs:pipeline
just run-webhook
```

Atau semua di container: `just up-all` (profile `app` di compose).

Observability lokal (opsional): `just up-obs` → Jaeger di http://localhost:16686.

## 4. Variabel Lingkungan (dev)

`deploy/compose/.env.example`:

```dotenv
EKYC_ENV=dev
EKYC_DATABASE_URL=postgres://ekyc:ekyc@localhost:5432/ekyc
EKYC_REDIS_URL=redis://localhost:6379
EKYC_S3_ENDPOINT=http://localhost:9000
EKYC_S3_BUCKET=ekyc-artifacts
EKYC_S3_ACCESS_KEY=minioadmin
EKYC_S3_SECRET_KEY=minioadmin
EKYC_KMS=local:.secrets/kek-dev
EKYC_PASETO_KEY=local:.secrets/paseto-dev.ed25519
EKYC_MODELS_DIR=./models/bin
EKYC_MODELS_MANIFEST=./models/manifest.toml
EKYC_ALLOW_NONCOMMERCIAL_MODELS=true     # dev saja; startup gagal bila prod
EKYC_INFERENCE_THREADS=4
EKYC_ORT_EP=cpu
EKYC_LOG=info,ekyc=debug
```

Jangan commit `.env` atau `.secrets/`.

## 5. Smoke Test End-to-End

```bash
# 1. tenant & API key
TENANT=$(cargo run -q -p ekyc-cli -- tenant create --name demo --policy default-financial)
cargo run -q -p ekyc-cli -- apikey create --tenant "$TENANT" --scopes sessions:write,sessions:read
# → cetak API_KEY dan SECRET sekali; simpan ke env

# 2. jalankan demo (membuat sesi, upload fixture, submit, polling hasil, menampilkan webhook)
API_KEY=... SECRET=... scripts/demo_mvp.sh tests/fixtures/ktp_synthetic/001.jpg tests/fixtures/selfie/001/
```

`scripts/demo_mvp.sh` menjalankan penerima webhook lokal kecil (port 8099) dan mencetak payload + hasil verifikasi signature.

## 6. Perintah `just`

| Perintah | Fungsi |
|---|---|
| `just ci` | fmt check + clippy + nextest + deny (sama dengan CI) |
| `just test` | `cargo nextest run --workspace` |
| `just test-int` | integration test (butuh `just up`) |
| `just e2e` | stack penuh + skenario `tests/e2e` |
| `just golden` | regenerasi golden reference (Python) |
| `just fuzz <target> <detik>` | fuzzing |
| `just openapi` | tulis `docs/openapi.json` |
| `just sqlx-prepare` | perbarui `.sqlx/` untuk build offline |
| `just models` | unduh & verifikasi model |
| `just up` / `just down` | infra lokal |

## 7. Data Uji

- `tests/fixtures/` **hanya** berisi gambar sintetis atau berlisensi jelas. Dilarang memakai KTP/wajah orang asli di repo.
- KTP sintetis dibangkitkan oleh `ml/synth/ktp_generator.py` (template tata letak + data palsu + wajah sintetis berlisensi) — dibuat di T1.10.
- Dataset internal dengan consent (T4.1) disimpan di storage terenkripsi terpisah, tidak pernah di repo atau laptop tanpa enkripsi disk.

## 8. Troubleshooting

| Gejala | Penyebab umum | Solusi |
|---|---|---|
| `sqlx` error saat compile tanpa DB | mode offline belum disiapkan | `just up && just sqlx-prepare` atau set `SQLX_OFFLINE=true` |
| Worker gagal start: `model … not approved` | `commercial_ok=false` dan flag tidak diset | set `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true` (dev) |
| Worker gagal start: checksum | file model korup / versi lain | hapus file di `models/bin/`, `just models` |
| Hasil golden berbeda tipis di Mac vs Linux | EP berbeda (CoreML) | paksa `EKYC_ORT_EP=cpu` |
| MinIO `NoSuchBucket` | job init belum jalan | `just down && just up` |
