# Implementation Plan — eKYC Rust

> Rencana eksekusi langkah demi langkah. Setiap task punya **ID, dependensi, langkah, kriteria selesai, dan perintah verifikasi**. Kerjakan berurutan sesuai dependensi; task tanpa dependensi satu sama lain boleh paralel.
>
> Acuan: [ARCHITECTURE.md](ARCHITECTURE.md) · [API_SPEC.md](API_SPEC.md) · [MODELS.md](MODELS.md) · [DEV_SETUP.md](DEV_SETUP.md) · [TESTING.md](TESTING.md)

---

## 0. Cara Memakai Dokumen Ini

### 0.1 Format task

```
### T<fase>.<n> — Judul
- Depends: T…           ← harus selesai dulu
- Output: path file/crate yang dihasilkan
- Langkah: …
- Selesai bila (DoD): …  ← kriteria yang bisa dicek
- Verify: perintah       ← harus hijau
```

### 0.2 Definition of Done global (berlaku untuk semua task)

1. `just ci` hijau: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `cargo deny check`.
2. Tidak ada `unwrap()`/`expect()` di kode non-test kecuali dengan komentar `// INVARIANT:` yang menjelaskan kenapa aman.
3. Tidak ada PII (NIK, nama, gambar) di log; tipe sensitif dibungkus `Redacted<T>`.
4. Public API crate punya doc comment.
5. Bila task mengubah API HTTP → `docs/openapi.json` ter-regenerasi dan [API_SPEC.md](API_SPEC.md) diperbarui.
6. Bila task menambah model → entri di `models/manifest.toml` + baris di [MODELS.md](MODELS.md).
7. Status task di tabel §9 diperbarui.

### 0.3 Aturan saat eksekusi

- **Jangan** memakai bobot model dengan `commercial_ok = false` di luar `ml/` dan test yang ditandai `#[ignore = "noncommercial"]`.
- **Jangan** menyalin kode dari repo tanpa lisensi (mis. `bensondevs/indonesian-ktp`). Ambil aturannya, tulis ulang.
- Kalau hasil verifikasi gagal dan perbaikannya butuh mengubah kriteria DoD → **berhenti dan catat di §10 (Issue Log)**, jangan longgarkan kriteria sendiri.
- Angka akurasi hanya ditulis dari hasil eval yang benar-benar dijalankan (output di `eval/reports/`).

---

## 1. Ringkasan Fase & Milestone

| Fase | Tujuan | Milestone (demo yang harus bisa) | Estimasi |
|---|---|---|---|
| **0 — Fondasi** | Repo, CI, infra lokal, kerangka service | `docker compose up` → `GET /healthz` 200; buat tenant & API key via CLI | 2 minggu |
| **1 — MVP** | KTP + selfie end-to-end dengan model dasar | Sesi dibuat → upload KTP & selfie via curl → keputusan + webhook | 5–6 minggu |
| **2 — Anti-fraud** | Liveness aktif, forgery, injection Web, dedup, review | Serangan foto-dari-layar & foto cetak ditolak; review console bisa memutus kasus | 5–6 minggu |
| **3 — SDK** | Web SDK lengkap, Android, iOS, hosted flow | Demo app Web & Android menyelesaikan verifikasi | 4 minggu |
| **4 — Evaluasi & hardening** | Akurasi terukur, keamanan teruji | Laporan eval + bias + pentest; semua target NFR terukur | 3–4 minggu |
| **5 — Produksi** | Rilis bertahap | Shadow mode → canary → GA | berkelanjutan |

Jalur kritis: T0.1 → T0.3 → T1.1 → T1.6 → T1.8 → T1.10 → T1.14 → T1.16.

---

## 2. Fase 0 — Fondasi

### T0.1 — Inisialisasi repo & workspace
- Depends: —
- Output: `Cargo.toml` (workspace), `rust-toolchain.toml`, `.gitignore`, `justfile`, `deny.toml`, `clippy.toml`, `rustfmt.toml`, `docs/adr/0001…0008`
- Langkah:
  1. `git init`, branch `main`.
  2. Buat workspace dengan semua crate & service dari [ARCHITECTURE.md §4](ARCHITECTURE.md#4-crate-layout-c4-level-3) sebagai crate kosong (`lib.rs`/`main.rs` minimal).
  3. `[workspace.dependencies]` memusatkan versi; crate memakai `{ workspace = true }`.
  4. `[workspace.lints]`: `unsafe_code = "forbid"` (override `allow` hanya di `ekyc-inference`), `clippy::unwrap_used = "deny"`, `clippy::dbg_macro = "deny"`, `clippy::print_stdout = "deny"`.
  5. `deny.toml`: izinkan lisensi `MIT, Apache-2.0, BSD-2/3-Clause, ISC, Unicode-3.0, Zlib, MPL-2.0`; tolak sisanya.
  6. `justfile` target: `fmt`, `lint`, `test`, `deny`, `ci`, `up`, `down`, `migrate`, `models`, `run-api`, `run-worker`, `e2e`.
  7. Tulis ADR 0001–0008 (lihat [ARCHITECTURE.md §12](ARCHITECTURE.md#12-architecture-decision-records)), masing-masing ≤ 1 halaman.
- DoD: `cargo build --workspace` sukses; `just ci` hijau.
- Verify: `just ci`

### T0.2 — CI pipeline
- Depends: T0.1
- Output: `.github/workflows/ci.yml` (atau setara GitLab)
- Langkah: job `check` (fmt, clippy, deny, audit), `test` (nextest + service Postgres/Redis/MinIO), `sqlx-offline` (`cargo sqlx prepare --check`), cache `~/.cargo` + `target`.
- DoD: PR menampilkan status ketiga job; gagal bila salah satu merah.
- Verify: push branch uji, semua job hijau.

### T0.3 — Infra lokal (docker compose)
- Depends: T0.1
- Output: `deploy/compose/docker-compose.yml`, `deploy/compose/.env.example`
- Langkah: service `postgres` (image `pgvector/pgvector:pg16`), `redis:7`, `minio` + job `minio-init` membuat bucket `ekyc-artifacts`, `otel-collector` + `jaeger` (opsional, profile `obs`).
- DoD: `just up` → semua healthcheck hijau dalam < 60 s; `just down` membersihkan.
- Verify: `just up && docker compose -f deploy/compose/docker-compose.yml ps`

### T0.4 — Migrasi database awal
- Depends: T0.3
- Output: `migrations/0001_init.sql` … (tabel di [ARCHITECTURE.md §8.1](ARCHITECTURE.md#81-postgresql) + design doc §13), `CREATE EXTENSION vector`
- Langkah: pakai `sqlx migrate`; semua tabel tenant-scoped punya `tenant_id NOT NULL` + index; `audit_log` tanpa UPDATE/DELETE (REVOKE untuk role aplikasi).
- DoD: `just migrate` idempotent; rollback tidak diperlukan (forward-only) tetapi migrasi diuji di DB kosong di CI.
- Verify: `just up && just migrate && psql … -c '\dt'` (atau `cargo sqlx migrate info`)

### T0.5 — `ekyc-core`: tipe domain dasar
- Depends: T0.1
- Output: `crates/ekyc-core/src/{ids.rs, image.rs, geometry.rs, error.rs, reason.rs, session.rs, redacted.rs}`
- Langkah:
  1. ID bertipe (`SessionId`, `TenantId`, `ArtifactId`) berbasis ULID dengan prefix (`ses_`, `ten_`, `art_`).
  2. `ReasonCode` enum lengkap (design doc §7) dengan `serde(rename_all = "SCREAMING_SNAKE_CASE")`.
  3. `SessionStatus` + fungsi `transition(from, to) -> Result<…>` yang hanya mengizinkan transisi di design doc §4.2.
  4. `Redacted<T>`: `Debug`/`Display` → `"***"`, `Serialize` → `"***"` kecuali via `expose()`.
- DoD: unit test semua transisi status (valid & invalid); property test ID round-trip string ↔ tipe.
- Verify: `cargo nextest run -p ekyc-core`

### T0.6 — `ekyc-security`: HMAC, PASETO, envelope crypto, audit chain
- Depends: T0.5
- Output: `crates/ekyc-security/src/{hmac_sig.rs, token.rs, envelope.rs, kms.rs, audit.rs}`
- Langkah: implementasi sesuai [ARCHITECTURE.md §9](ARCHITECTURE.md#9-keamanan--detail-implementasi); `LocalKms` membaca KEK 32 byte dari file; `zeroize` pada DEK.
- DoD:
  - test vector HMAC request signing (tulis vektor tetap di `tests/vectors/hmac.json`, dipakai juga oleh SDK & dokumentasi klien)
  - token kedaluwarsa / `sid` salah / tanda tangan salah → ditolak
  - encrypt→decrypt round-trip; AAD berbeda → gagal
  - audit chain: ubah satu entri → `verify` gagal di entri itu
- Verify: `cargo nextest run -p ekyc-security`

### T0.7 — `ekyc-storage`: repository + blob store
- Depends: T0.4, T0.6
- Output: `crates/ekyc-storage/src/{db.rs, tenants.rs, credentials.rs, sessions.rs, artifacts.rs, results.rs, audit.rs, blob.rs}`
- Langkah: repository per tabel, setiap method menerima `&TenantId`; `BlobStore` trait + impl S3 (`aws-sdk-s3` dengan endpoint override) yang otomatis envelope-encrypt.
- DoD: integration test terhadap compose (Postgres + MinIO) untuk CRUD sesi, simpan/ambil artifact terenkripsi (byte di MinIO ≠ plaintext), isolasi tenant (tenant A tidak bisa membaca sesi tenant B).
- Verify: `just up && cargo nextest run -p ekyc-storage --features integration`

### T0.8 — `services/api`: kerangka axum
- Depends: T0.6, T0.7
- Output: `services/api/src/{main.rs, settings.rs, routes/, middleware/, error.rs}`
- Langkah:
  1. `Settings` via `figment` ([ARCHITECTURE.md §10](ARCHITECTURE.md#10-konfigurasi)).
  2. Middleware: request id, tracing, timeout 30 s, body limit, CORS (hanya origin hosted flow), auth API key + HMAC, auth session token, rate limit Redis token bucket, idempotency.
  3. Route `GET /healthz` (liveness), `GET /readyz` (DB + Redis + S3), `GET /metrics` di port 9090.
  4. `ApiError` → RFC 9457.
  5. OpenAPI via `utoipa`, disajikan di `/docs` hanya bila `EKYC_ENV != prod`; dump ke `docs/openapi.json` via `cargo run -p api -- openapi`.
- DoD: test auth (tanpa header 401, signature salah 401, timestamp basi 401, benar 200); idempotency (request sama → response sama; body beda dengan key sama → 409).
- Verify: `cargo nextest run -p api`

### T0.9 — `tools/ekyc-cli`
- Depends: T0.7
- Output: `tools/ekyc-cli` dengan subcommand `tenant create`, `apikey create|revoke`, `kek generate`, `audit verify`, `models check`, `wilayah import`.
- DoD: `ekyc-cli tenant create --name demo` lalu `apikey create --tenant …` mencetak API key **sekali** (tidak tersimpan plaintext).
- Verify: skenario manual di [DEV_SETUP.md §5](DEV_SETUP.md#5-smoke-test-end-to-end)

**Milestone Fase 0:** `just up && just migrate && just run-api` → `curl localhost:8080/healthz` = 200; API key dari CLI bisa dipakai memanggil endpoint terautentikasi dummy.

---

## 3. Fase 1 — MVP (KTP + Selfie)

### T1.1 — `ekyc-inference`: wrapper ONNX Runtime + manifest + license gate
- Depends: T0.5
- Output: `crates/ekyc-inference/src/{manifest.rs, gate.rs, session_pool.rs, tensor.rs}`, `models/manifest.toml`
- Langkah:
  1. Parse `manifest.toml` (skema di [MODELS.md §2](MODELS.md#2-skema-manifest)).
  2. `load(name)`: baca file → cek SHA-256 → cek `commercial_ok` (kecuali `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true` dan env ≠ prod) → buat `ort::Session`.
  3. `SessionPool`: N session per model (N = `EKYC_INFERENCE_THREADS`), checkout/checkin agar tidak ada kontensi `&mut`.
  4. Feature `cuda` mengaktifkan CUDA execution provider.
  5. `warm_up()` menjalankan satu inference dummy per model.
- DoD: test: checksum salah → error; `commercial_ok=false` di env prod → error walau flag true; model dummy kecil (`tests/fixtures/identity.onnx`, dibuat oleh skrip Python di `ml/`) bisa di-run.
- Verify: `cargo nextest run -p ekyc-inference`

### T1.2 — Skrip unduh & verifikasi model
- Depends: T1.1
- Output: `scripts/fetch_models.sh`, `ml/export/*.py`, entri manifest untuk YuNet, SFace, eDifFIQA(T), MiniFASNetV2-SE, PP-OCR det/rec
- Langkah: ikuti [MODELS.md §3](MODELS.md#3-katalog-model-v1) per model — unduh dari sumber resmi, simpan ke `models/bin/` (di-gitignore), hitung SHA-256, isi manifest, catat lisensi & sumber. Baca `MODEL_LICENSES.md` RapidOCR & LICENSE tiap model; catat hasilnya di manifest.
- DoD: `just models` di mesin bersih mengunduh semua model; `ekyc-cli models check` hijau.
- Verify: `rm -rf models/bin && just models && cargo run -p ekyc-cli -- models check`

### T1.3 — Golden reference (paritas Python ↔ Rust)
- Depends: T1.2
- Output: `ml/reference/*.py`, `tests/golden/{model}/{input.png, expected.json}`
- Langkah: untuk tiap model, jalankan pipeline referensi resmi (demo.py OpenCV Zoo, RapidOCR, repo facenox) pada 5 gambar fixture sintetis/berlisensi; simpan output mentah (bbox, landmark, embedding, skor, teks).
- DoD: file golden ter-commit; README di `tests/golden/` menjelaskan cara regenerasi.
- Verify: `python ml/reference/run_all.py --check` (tidak ada diff)

### T1.4 — `ekyc-wilayah`: tabel kode wilayah
- Depends: T0.5
- Output: `crates/ekyc-wilayah/{build.rs, data/wilayah_*.csv, src/lib.rs}`, `scripts/update_wilayah.sh`
- Langkah:
  1. Skrip mengambil rilis cahyadsn/wilayah (versi terbaru + arsip historis), mengekstrak level provinsi/kab/kec → CSV `kode,nama,tingkat,versi`.
  2. `build.rs` membangkitkan `phf::Map` statis (tanpa I/O runtime, aman untuk WASM).
  3. `impl RegionLookup` — `exists()` benar bila kode ada di **versi mana pun**; `name(code, versi)`.
  4. Catat sumber & tanggal snapshot di `data/SOURCE.md`.
- DoD: test: `31` (DKI Jakarta), `3171`, `317101` ada; kode acak `99` tidak ada; jumlah kecamatan versi terbaru sesuai CSV sumber.
- Verify: `cargo nextest run -p ekyc-wilayah`

### T1.5 — Validator NIK
- Depends: T1.4
- Output: `crates/ekyc-core/src/nik.rs`, `tests/vectors/nik.json`
- Langkah: implementasi `parse_nik` (design doc §19.2) + `cross_check(nik_info, printed_dob, printed_gender, printed_province, printed_city)`. Susun test vector dari aturan validator rujukan (Go `klepon46/nik-validator`, Dart `nik_validator`) — **tulis ulang**, jangan salin kode.
- DoD: ≥ 40 kasus uji (valid, panjang salah, huruf, tanggal 31 Feb, perempuan DD 41–71, nomor urut 0000, wilayah tak dikenal, wilayah historis); property test: NIK yang dibangkitkan valid selalu lolos.
- Verify: `cargo nextest run -p ekyc-core nik`

### T1.6 — `ekyc-imaging`: dasar
- Depends: T0.5
- Output: `crates/ekyc-imaging/src/{decode.rs, resize.rs, warp.rs, align.rs, quality.rs, hash.rs}`
- Langkah:
  1. `decode_safe(bytes, limits)`: cek magic bytes, dimensi sebelum decode penuh, tolak > limit; EXIF orientation diterapkan; EXIF disimpan terpisah untuk integrity check.
  2. Resize (`fast_image_resize`), perspective warp (4 titik → 856×540 untuk KTP), similarity transform 5-landmark → 112×112 (acuan `norm_crop` face_id-rs / template ArcFace standar).
  3. Quality: variance of Laplacian, rasio piksel jenuh (glare), mean luminance.
  4. SHA-256 & pHash (DCT 32×32 → 64-bit).
- DoD: fuzz target `decode_safe` jalan 5 menit tanpa crash; unit test alignment: landmark referensi → hasil identik template (toleransi 0,5 px).
- Verify: `cargo nextest run -p ekyc-imaging && cargo +nightly fuzz run decode_safe -- -max_total_time=300`

### T1.7 — Face detection (YuNet)
- Depends: T1.1, T1.3, T1.6
- Output: `crates/ekyc-face/src/detect/yunet.rs`
- Langkah: preprocessing & decode output sesuai kontrak di [MODELS.md](MODELS.md#31-yunet--face-detection) (verifikasi nama/shape output dengan `netron` atau `onnx` Python di T1.3); NMS; skala balik ke koordinat asli.
- DoD: paritas dengan golden: IoU bbox ≥ 0,95, landmark ≤ 2 px.
- Verify: `cargo nextest run -p ekyc-face yunet`

### T1.8 — Face quality (eDifFIQA) & SFace embedding
- Depends: T1.7
- Output: `crates/ekyc-face/src/{quality/ediffiqa.rs, embed/sface.rs, matcher.rs}`
- DoD: paritas golden: skor kualitas |Δ| ≤ 1e-3; cosine(embedding Rust, embedding Python) ≥ 0,999. `FaceMatcher` dengan threshold dari config (nilai awal dari rekomendasi OpenCV Zoo, ditandai `UNCALIBRATED` sampai T4.3).
- Verify: `cargo nextest run -p ekyc-face sface ediffiqa matcher`

### T1.9 — Passive liveness (MiniFASNetV2-SE, multi-scale)
- Depends: T1.7
- Output: `crates/ekyc-face/src/liveness/passive.rs`
- Langkah: crop wajah pada skala konfigurasi (default `[2.7]` di v1; multi-skala ditambah di T2.2), resize 128×128, inference, softmax → P(real); agregasi median atas frame.
- DoD: paritas golden |Δ| ≤ 1e-3.
- Verify: `cargo nextest run -p ekyc-face passive`

### T1.10 — Document quality, deteksi tepi, normalisasi KTP
- Depends: T1.6
- Output: `crates/ekyc-document/src/{quality.rs, locate.rs, normalize.rs}`
- Langkah: v1 tanpa model: deteksi kontur kartu (Canny + kontur terbesar 4 sisi + rasio aspek ID-1 ± 10%); fallback: minta retake. Hasil warp 856×540.
- DoD: pada set fixture `tests/fixtures/ktp_synthetic/` (KTP sintetis, **bukan** data orang asli) ≥ 90% terlokalisasi; sisanya menghasilkan `LOW_QUALITY`, bukan crash.
- Verify: `cargo nextest run -p ekyc-document locate`

### T1.11 — OCR (PP-OCR det + rec) & parser field KTP
- Depends: T1.1, T1.3, T1.10
- Output: `crates/ekyc-document/src/{ocr/det.rs, ocr/rec.rs, ocr/mod.rs, ktp/parser.rs, ktp/normalize.rs}`
- Langkah:
  1. Det (DBNet): preprocessing & post-processing (threshold peta probabilitas → kontur → unclip → box) mengikuti kontrak [MODELS.md §3.5](MODELS.md#35-pp-ocr--text-detection--recognition) dan implementasi acuan usls/RapidOCR.
  2. Rec (SVTR): crop + rotasi per box, tinggi tetap, CTC greedy decode dengan dictionary file model.
  3. Parser KTP: anchor label → nilai di kanan/bawah; fallback zona template; normalisasi karakter numerik; kamus nilai tetap (jenis kelamin, agama, status, gol. darah, kewarganegaraan).
  4. Output `KtpFields` + confidence per field.
- DoD: paritas golden teks ≥ 98% karakter sama; pada set KTP sintetis: NIK exact-match ≥ 95% (target produksi 99% diukur di T4.2).
- Verify: `cargo nextest run -p ekyc-document ocr ktp`

### T1.12 — `ekyc-decision`: policy engine
- Depends: T0.5
- Output: `crates/ekyc-decision/src/{policy.rs, eval.rs, score.rs}`, `policies/default-financial.yaml`, `policies/default-general.yaml`
- Langkah: parse YAML (design doc §7) ke AST tervalidasi saat load (field tak dikenal = error); evaluasi hard rules berurutan → soft score → threshold. Ekspresi terbatas: perbandingan (`== != < <= > >=`) atas path field hasil check; tidak ada eksekusi kode bebas.
- DoD: tabel uji ≥ 20 kombinasi hasil → outcome & reason codes yang diharapkan; policy invalid ditolak dengan pesan jelas; snapshot test (`insta`).
- Verify: `cargo nextest run -p ekyc-decision`

### T1.13 — `ekyc-pipeline`: orchestrator DAG
- Depends: T1.7–T1.12, T0.7
- Output: `crates/ekyc-pipeline/src/{dag.rs, checks/*.rs, context.rs}`
- Langkah: implementasi DAG [ARCHITECTURE.md §6](ARCHITECTURE.md#6-pipeline-dag) untuk node v1: `integrity, doc_quality, doc_locate, ocr_extract, nik_validate, doc_face_crop, selfie_detect, selfie_quality, doc_face_quality, passive_liveness, face_match, decision`. Node fase berikut didaftarkan sebagai stub yang mengembalikan `inconclusive` dan tidak memengaruhi policy v1.
- DoD: test dengan check mock: urutan dependensi dihormati, node independen paralel, timeout → `error` → `MODULE_ERROR`, panic di node tertangkap.
- Verify: `cargo nextest run -p ekyc-pipeline`

### T1.14 — Endpoint sesi & capture
- Depends: T0.8, T1.13
- Output: route di `services/api` sesuai [API_SPEC.md](API_SPEC.md) §3.1–3.9
- DoD: integration test alur penuh via HTTP: create → challenge → upload document → upload selfie → submit → status `submitted`, job ada di `jobs:pipeline`. Upload salah tipe/terlalu besar → 413/422. Upload setelah submit → 409.
- Verify: `just up && cargo nextest run -p api --features integration`

### T1.15 — `services/worker`
- Depends: T1.13, T1.14
- Output: `services/worker/src/main.rs`
- Langkah: load & warm-up model → readiness; loop `XREADGROUP` → ambil artifact → jalankan pipeline → simpan `check_results` + `decisions` dalam satu transaksi → update status → enqueue webhook → `XACK`. Reaper untuk pesan pending (`XAUTOCLAIM`) & sesi basi.
- DoD: kill worker di tengah job → job diproses ulang oleh worker lain tanpa duplikasi hasil (idempoten berdasarkan `session_id`).
- Verify: `just e2e` (skenario `worker_crash_recovery`)

### T1.16 — `services/webhook` + endpoint hasil
- Depends: T1.15
- Output: `services/webhook`, route `GET /v1/sessions/{id}`, `/result`
- Langkah: signing sesuai [API_SPEC.md §5](API_SPEC.md#5-webhook); retry 1m, 5m, 30m, 2j, 12j → DLQ (`webhook_deliveries.status = failed`); endpoint hasil dengan masking NIK default.
- DoD: penerima uji yang mengembalikan 500 tiga kali lalu 200 → terkirim pada attempt ke-4; signature terverifikasi dengan test vector.
- Verify: `just e2e` (skenario `webhook_retry`)

### T1.17 — E2E MVP
- Depends: T1.16
- Output: `tests/e2e/` (Rust test yang menjalankan stack compose), `scripts/demo_mvp.sh`
- DoD: skenario lulus:
  1. KTP sintetis + selfie orang yang sama (fixture berlisensi/sintetis) → `approved` atau `manual_review` (threshold belum dikalibrasi)
  2. Selfie orang berbeda → `rejected` `FACE_MISMATCH`
  3. NIK tanggal tidak valid → `rejected` `NIK_INVALID`
  4. Gambar buram → `rejected` `LOW_QUALITY`
  5. Worker mati → `manual_review` `MODULE_ERROR` setelah 3 attempt
- Verify: `just e2e`

**Milestone Fase 1:** `scripts/demo_mvp.sh` menjalankan alur penuh dengan curl dan mencetak hasil + webhook yang diterima.

---

## 4. Fase 2 — Anti-fraud

### T2.1 — Liveness aktif (challenge-response)
- Depends: T1.7, T1.14
- Output: `crates/ekyc-face/src/liveness/active.rs`, endpoint challenge lengkap
- Langkah: server membangkitkan nonce 128-bit + 3 langkah acak dari `{turn_left, turn_right, look_up, blink}`; head pose dari 5 landmark (estimasi yaw/pitch dengan solvePnP sederhana terhadap model wajah 3D rata-rata); kedip dari perubahan skor/landmark area mata antar-frame (atau model kedip ringan bila landmark 5 titik tidak cukup — evaluasi dan catat keputusan di ADR); verifikasi urutan & jendela waktu.
- DoD: rekaman uji (fixture video sintetis/berlisensi): urutan benar → pass; urutan salah / statis → fail.
- Verify: `cargo nextest run -p ekyc-face active`

### T2.2 — Passive liveness multi-skala + fine-tune
- Depends: T1.9
- Output: konfigurasi skala `[1.0, 2.7, 4.0]`, `ml/train/minifasnet_finetune.py`
- Langkah: ensemble rata-rata; siapkan skrip fine-tune (acuan training Silent-Face) untuk dijalankan saat dataset internal tersedia (T4.1).
- DoD: paritas golden untuk tiap skala; ensemble tidak menurunkan AUC pada set uji publik yang lisensinya mengizinkan (catat di `eval/reports/`).
- Verify: `cargo nextest run -p ekyc-face passive`

### T2.3 — Integrity & reuse
- Depends: T1.6, T0.7
- Output: check `integrity` lengkap, tabel `document_fingerprints`
- Langkah: EXIF (software editor, tanpa metadata kamera), SHA-256 & pHash dibandingkan lintas sesi tenant (Hamming ≤ 6 = near-duplicate).
- DoD: gambar yang sama di-upload di dua sesi → sinyal `DUPLICATE_DOCUMENT`.
- Verify: `just e2e` (skenario `document_reuse`)

### T2.4 — Forgery: sinyal klasik
- Depends: T1.10
- Output: `crates/ekyc-document/src/forgery/{ela.rs, noise.rs, fft_moire.rs, layout.rs}`
- Langkah: ELA per-region (area foto vs latar), noise residual SRM, spektrum FFT untuk puncak periodik (moiré), konsistensi layout box OCR vs template KTP.
- DoD: tiap sinyal punya unit test pada gambar buatan (ditempel / di-resample / pola moiré sintetis); semua sinyal dilaporkan di `forgery_signals` dengan skor.
- Verify: `cargo nextest run -p ekyc-document forgery`

### T2.5 — Recapture CNN v1
- Depends: T2.4, T1.1
- Output: `ml/train/recapture/`, model `doc_recapture_v1.onnx` + entri manifest (`commercial_ok` sesuai lisensi data)
- Langkah: kumpulkan dataset: KTP sintetis dicetak & ditampilkan di 5+ layar (HP, laptop, monitor) lalu difoto dengan 5+ HP; tambah dataset publik yang lisensinya mengizinkan komersial (cek DLC-2021/KID34K). Latih MobileNetV3-small 3 kelas `{genuine, screen, print}`; ekspor ONNX.
- DoD: laporan eval di `eval/reports/recapture_v1.md` dengan AUC & recall per kelas pada set test terpisah (split per **perangkat/layar**, bukan per gambar, agar tidak bocor).
- Verify: `python ml/train/recapture/eval.py --report eval/reports/recapture_v1.md`

### T2.6 — Injection detection (server-side + Web)
- Depends: T1.14, T0.6
- Output: verifikasi `X-Capture-Mac`, check `injection`, sinyal Web (dari SDK di T3.1)
- Langkah: tolak upload tanpa MAC valid; sinyal temporal (frame duplikat via pHash antar-frame, jitter timestamp = 0, fps mustahil); terima & simpan `capture_signals` dari SDK (nama device kamera, capabilities, `getSettings()`), tandai indikator virtual camera; `capture_channel` disimpan.
- DoD: frame identik berulang → `INJECTION_DETECTED`; MAC salah → 401.
- Verify: `cargo nextest run -p api injection && just e2e` (skenario `injection_replay`)

### T2.7 — Dedup 1:N
- Depends: T1.8, T0.7
- Output: tabel `face_embeddings` (HNSW), check `dedup`
- Langkah: setelah keputusan `approved` → simpan embedding status `verified`; setelah `rejected` karena fraud → `blocked`. Saat verifikasi: kNN top-5 di tenant; similarity ≥ `T_accept` dengan NIK berbeda → `DUPLICATE_FACE`; NIK sama dengan wajah berbeda → `review`.
- DoD: e2e: dua sesi wajah sama NIK berbeda → sesi kedua `manual_review` `DUPLICATE_FACE`.
- Verify: `just e2e` (skenario `duplicate_face`)

### T2.8 — Review console API + UI minimal
- Depends: T1.16
- Output: route `/internal/*` ([API_SPEC.md §6](API_SPEC.md#6-internal-review-api)), `apps/review-console/` (web sederhana)
- Langkah: auth reviewer (OIDC atau akun lokal + TOTP di v1), claim/lock, signed URL gambar 5 menit, keputusan + catatan, audit log setiap akses gambar.
- DoD: dua reviewer tidak bisa meng-claim kasus yang sama; setiap view gambar tercatat di audit.
- Verify: `cargo nextest run -p api internal`

### T2.9 — Policy v2
- Depends: T2.1–T2.7
- Output: `policies/default-financial.yaml` versi 2 dengan aturan liveness aktif, recapture, injection, dedup.
- DoD: e2e skenario serangan: foto KTP dari layar → `DOCUMENT_RECAPTURED`; selfie dari foto cetak → `LIVENESS_FAILED`.
- Verify: `just e2e`

---

## 5. Fase 3 — SDK & Hosted Flow

### T3.1 — Web SDK (TypeScript)
- Depends: T2.1, T2.6
- Output: `sdk/web/` (paket `@ekyc/web-sdk`), `sdk/web/examples/`
- Langkah: kamera (`getUserMedia`), overlay panduan KTP & wajah, quality check lokal (WASM dari `ekyc-core` + `ekyc-imaging` subset), alur challenge, signing capture, pengumpulan sinyal kamera, i18n `id-ID`/`en-US`, aksesibilitas (label, fokus keyboard, kontras).
- DoD: demo `examples/vanilla` menyelesaikan verifikasi di Chrome Android, Safari iOS, Chrome desktop; bundle gzip < 250 KB (tanpa WASM) .
- Verify: `cd sdk/web && pnpm test && pnpm build && pnpm size`

### T3.2 — Hosted flow
- Depends: T3.1
- Output: `apps/hosted/` disajikan di `verify.<domain>/s/{id}`
- DoD: redirect kembali ke `redirect_url` dengan `?session_id=…&status=submitted`; tampil benar di WebView Android/iOS.

### T3.3 — `ekyc-core` → WASM & UniFFI
- Depends: T1.5
- Output: `crates/ekyc-core-ffi/` (UniFFI), target `wasm32-unknown-unknown`
- DoD: validator NIK memberi hasil identik di Rust, WASM, Kotlin, Swift untuk `tests/vectors/nik.json`.

### T3.4 — Android SDK
- Depends: T3.3, T2.6
- Output: `sdk/android/` (Kotlin, CameraX, Play Integrity)
- DoD: demo app menyelesaikan verifikasi; token Play Integrity diverifikasi server; emulator → sinyal injection.

### T3.5 — iOS SDK
- Depends: T3.3, T2.6
- Output: `sdk/ios/` (Swift, AVFoundation, App Attest)
- DoD: setara T3.4.

### T3.6 — Wrapper Flutter & React Native
- Depends: T3.4, T3.5
- DoD: contoh app tiap framework menyelesaikan verifikasi.

### T3.7 — Dokumentasi integrasi & sandbox
- Depends: T3.1, T3.2
- Output: `docs/integration/{quickstart.md, webhooks.md, sdk-web.md, sdk-android.md, sdk-ios.md, errors.md}`, environment `sandbox` dengan model mock deterministik
- DoD: developer baru (bukan penulis) bisa integrasi hosted flow dalam < 1 jam mengikuti quickstart (uji dengan satu orang).

---

## 6. Fase 4 — Evaluasi & Hardening

### T4.1 — Dataset internal & consent
- Depends: —  (mulai paralel sejak Fase 1)
- Output: `eval/datasets/README.md` (deskripsi, consent, retensi), data di storage terenkripsi terpisah
- DoD: ≥ 500 subjek pasangan KTP↔selfie (beragam usia, jenis kelamin, warna kulit, HP), ≥ 2.000 sampel serangan (cetak, layar, replay, topeng sederhana, recapture KTP); split per subjek/perangkat terdokumentasi.

### T4.2 — Harness evaluasi
- Depends: T4.1, T1.17
- Output: `tools/ekyc-cli eval run --suite …`, `eval/reports/*.md`
- DoD: menghasilkan FMR/FNMR + DET (face), APCER/BPCER (PAD), recall per serangan (forgery), CER & field accuracy (OCR), metrik end-to-end; laporan menyertakan versi model & hash dataset.

### T4.3 — Bake-off & kalibrasi threshold
- Depends: T4.2
- Langkah: bandingkan SFace vs AdaFace vs ArcFace (dua terakhir hanya di lingkungan eval, flag non-komersial) pada set validasi; pilih threshold `T_accept`/`T_reject` untuk target FMR; kunci; ukur di set test.
- DoD: `eval/reports/face_bakeoff.md` + rekomendasi (tetap SFace / lisensi / latih sendiri) → ADR baru; threshold di config tidak lagi bertanda `UNCALIBRATED`.

### T4.4 — Analisis bias
- Depends: T4.3
- DoD: FMR/FNMR per kelompok demografis dilaporkan; selisih > 2× antar-kelompok = blocker dengan rencana mitigasi.

### T4.5 — Red-team & pentest
- Depends: T2.9, T3.1
- DoD: laporan red-team (presentation, injection, document) + pentest eksternal; semua temuan High/Critical ditutup.

### T4.6 — Load test & tuning
- Depends: T1.17
- Output: `tests/load/*.js` (k6)
- DoD: target NFR [ARCHITECTURE.md §13](ARCHITECTURE.md#13-non-functional-targets) terpenuhi atau gap terdokumentasi; kuantisasi INT8 dievaluasi (akurasi vs latensi).

### T4.7 — Audit lisensi final
- Depends: semua model final
- DoD: setiap entri manifest punya `reviewed_by`/`reviewed_at`; `third_party/NOTICES.md` lengkap (atribusi CC-BY eDifFIQA, NOTICE Apache); `cargo deny check licenses` hijau.

---

## 7. Fase 5 — Produksi

| Task | Isi | DoD |
|---|---|---|
| T5.1 | Helm chart, secrets via Vault, HPA berbasis panjang stream | Deploy staging dari CI |
| T5.2 | Observability produksi: dashboard & alert ([design doc §16](../EKYC_SYSTEM_DESIGN.md#16-observability)) | Alert teruji dengan fault injection |
| T5.3 | Shadow mode bersama proses manual klien pilot | ≥ 2 minggu data, laporan kesepakatan keputusan |
| T5.4 | Canary per tenant → GA | Runbook rollback model & rilis |
| T5.5 | Paspor (MRZ, crate `mrz`) | Workflow `passport_selfie` lulus e2e |

---

## 8. Peta Dependensi

```mermaid
flowchart LR
    T01[T0.1] --> T02[T0.2] & T03[T0.3] & T05[T0.5]
    T03 --> T04[T0.4]
    T05 --> T06[T0.6] --> T07[T0.7]
    T04 --> T07
    T07 --> T08[T0.8] & T09[T0.9]
    T06 --> T08
    T05 --> T11[T1.1] --> T12[T1.2] --> T13[T1.3]
    T05 --> T14[T1.4] --> T15[T1.5]
    T05 --> T16[T1.6]
    T11 & T13 & T16 --> T17[T1.7] --> T18[T1.8] & T19[T1.9]
    T16 --> T110[T1.10] --> T111[T1.11]
    T11 & T13 --> T111
    T05 --> T112[T1.12]
    T17 & T18 & T19 & T110 & T111 & T112 & T15 --> T113[T1.13]
    T08 & T113 --> T114[T1.14] --> T115[T1.15] --> T116[T1.16] --> T117[T1.17]
```

Paralelisasi yang aman untuk 2–3 engineer:
- **A (platform):** T0.x → T1.12 → T1.13 → T1.14 → T1.15 → T1.16
- **B (vision):** T1.1 → T1.2 → T1.3 → T1.6 → T1.7 → T1.8 → T1.9
- **C (dokumen):** T1.4 → T1.5 → T1.10 → T1.11 (+ T4.1 dataset sejak awal)

---

## 9. Status Tracker

Perbarui kolom Status: ⬜ belum · 🟡 jalan · ✅ selesai · ⛔ terblokir (tulis alasan di §10).

| ID | Judul | Status | Catatan |
|---|---|---|---|
| T0.1 | Init repo & workspace | ✅ | |
| T0.2 | CI | ✅ | `.github/workflows/ci.yml` valid; belum ada git remote untuk push uji |
| T0.3 | Docker compose | ✅ | Chainguard MinIO images |
| T0.4 | Migrasi awal | ✅ | |
| T0.5 | ekyc-core dasar | ✅ | |
| T0.6 | ekyc-security | ✅ | |
| T0.7 | ekyc-storage | ✅ | |
| T0.8 | api skeleton | ✅ | |
| T0.9 | ekyc-cli | ✅ | Fase 0 milestone smoke test passed |
| T1.1 | ekyc-inference + license gate | ✅ | `ort` 2.0.0-rc.15 `load-dynamic` + `api-20` |
| T1.2 | Unduh model | ✅ | 6 model v1 terunduh & terverifikasi SHA-256; MiniFASNet `commercial_ok=false` (CelebA-Spoof) |
| T1.3 | Golden reference | ✅ | 16 kasus golden (`ml/reference/run_all.py --check` OK); kontrak `docs/MODELS.md` terverifikasi |
| T1.4 | ekyc-wilayah | ✅ | Kepmendagri 2025 + arsip 2016–2023 (8,457 kode, 7,285 kec terbaru) |
| T1.5 | Validator NIK | ✅ | |
| T1.6 | ekyc-imaging | ✅ | |
| T1.7 | YuNet | ✅ | Golden parity 4/4 kasus (IoU ≥ 0,95, landmark ≤ 2 px) |
| T1.8 | eDifFIQA + SFace | ✅ | eDifFIQA `|Δ| ≤ 1e-3`, SFace cosine ≥ 0,999, `FaceMatcher` `UNCALIBRATED` |
| T1.9 | Passive liveness | ✅ | MiniFASNetV2-SE golden parity 3/3 (`|Δ| ≤ 1e-3`, `#[ignore = "noncommercial"]`) |
| T1.10 | Doc quality & locate | ✅ | 12/12 KTP sintetis terlokalisasi |
| T1.11 | OCR + parser KTP | ✅ | PP-OCRv4 det/rec golden parity ≥ 98%, NIK sintetis ≥ 95% |
| T1.12 | Policy engine | ✅ | |
| T1.13 | Pipeline DAG | ✅ | |
| T1.14 | Endpoint sesi & capture | ✅ | |
| T1.15 | Worker | ✅ | |
| T1.16 | Webhook + hasil | ✅ | `services/webhook` + `GET /v1/sessions/{id}` & `/result` |
| T1.17 | E2E MVP | ✅ | 5/5 skenario E2E MVP hijau + scripts/demo_mvp.sh |
| T2.1 | Liveness aktif | ✅ | 5-pt solvePnP + eye-ROI blink (ADR 0009), endpoint challenge & ActiveLivenessCheck |
| T2.2 | Liveness multi-skala | ✅ | Skala [1.0, 2.7, 4.0], parity \|Δ\| <= 4.41e-4, ml/train/minifasnet_finetune.py, eval/reports/passive_liveness_multiscale.md |
| T2.3 | Integrity & reuse | ✅ | document_fingerprints repo + EXIF/SHA-256/pHash<=6 IntegrityCheck + e2e_document_reuse |
| T2.4 | Forgery klasik | ✅ | ELA, SRM noise residual, FFT moire, layout consistency + ForgeryAnalyzer (10/10 unit tests) |
| T2.5 | Recapture CNN | ⛔ | ml/train/recapture/ + RecaptureClassifier ONNX wrapper siap & teruji; training bobot doc_recapture_v1.onnx menunggu PyTorch + dataset fisik 5 layar/5 HP / audit lisensi DLC-2021 |
| T2.6 | Injection | ✅ | X-Capture-Mac enforced, InjectionDetector + InjectionCheck, capture_signals/channel persistence, injection_auth + e2e_injection_replay |
| T2.7 | Dedup 1:N | ✅ | pgvector face_embeddings repo, DedupCheck + verified/blocked persistence, e2e_duplicate_face |
| T2.8 | Review console | ✅ | /internal/* review/artifact/blocklist API + TOTP/Bearer auth + audit log + apps/review-console UI, internal_reviews tests |
| T2.9 | Policy v2 | ✅ | default-financial@2 (with v1 archive), DocForgeryCheck wired, e2e_policy_v2_screen_recapture_rejected & e2e_policy_v2_printed_photo_liveness_failed |
| T3.1 | Web SDK | ✅ | `@ekyc/web-sdk` zero-dep TS SDK (Shadow DOM, KTP/face overlays, local quality + WASM hook, capture MAC, signals, i18n id-ID/en-US, vanilla demo); 19/19 Vitest pass, 14.29 KB gzip (<250 KB); physical mobile browser QA pending real device |
| T3.2 | Hosted flow | ✅ | `apps/hosted/` (`@ekyc/hosted-flow`) wrapping `@ekyc/web-sdk`, `#token=` scrubbing, strict redirect validation, 10/10 Vitest pass, WCAG AA contrast checked; physical mobile WebView QA pending real device |
| T3.3 | WASM & UniFFI | ⬜ | |
| T3.4 | Android SDK | ⬜ | |
| T3.5 | iOS SDK | ⬜ | |
| T3.6 | Flutter & RN | ⬜ | |
| T3.7 | Docs integrasi & sandbox | ✅ | `services/worker/src/sandbox.rs` (engine mock deterministik + trigger warna RGB + 5 unit test DAG), `config/sandbox.toml`, `config/prod.toml.example`, & `docs/integration/{README,quickstart,webhooks,sdk-web,errors,sandbox}.md` |
| T4.1 | Dataset internal | ⬜ | `eval/datasets/README.md` (skema JSONL + UU PDP) siap; pengumpulan data ≥500 subjek ber-consent harus dilakukan di luar repo |
| T4.2 | Harness eval | ✅ | `tools/ekyc-cli/src/eval.rs` (`ekyc-cli eval run --suite face\|pad\|forgery\|ocr\|e2e`) streaming JSONL + SHA-256 + laporan Markdown + flag `--synthetic` (8 unit test lulus) |
| T4.3 | Bake-off & kalibrasi | ⬜ | Menunggu dataset internal T4.1 |
| T4.4 | Analisis bias | 🟡 | Tooling `--group-field` di `ekyc-cli eval run` (`face`/`pad`, flag BLOCKER jika disparitas >2,0x) siap & teruji; eksekusi menunggu dataset internal T4.1 & kalibrasi T4.3 |
| T4.5 | Red-team & pentest | ⬜ | Membutuhkan pengujian eksternal & tim red-team |
| T4.6 | Load test | 🟡 | `tests/load/{README.md,api_sync.js,session_flow.js}` (k6 HMAC & `X-Capture-Mac`, threshold p95 <150 ms / <5 s) siap; eksekusi live menunggu binary `k6` & cluster target |
| T4.7 | Audit lisensi final | ⬜ | `LICENSE` (Apache-2.0), `NOTICE`, `third_party/NOTICES.md`, & `cargo deny check` hijau; audit akhir menunggu model komersial pengganti `liveness_minifasnet` & `doc_recapture_v1.onnx` |
| T5.1 | Helm chart, Vault, HPA | 🟡 | `deploy/helm/ekyc/` (17 template, non-root, split Ingress, HPA/KEDA, PDB, NetworkPolicy, ServiceMonitor, migration hook), Dockerfiles, Compose `app` profile, Caddyfile, `VaultTransitKms`, & validasi prod API/worker siap; `helm lint`/deploy staging CI menunggu run GitHub Actions |
| T5.2 | Observability produksi | 🟡 | `services/api` meng-emit `http_requests_total` & `http_request_duration_seconds`, `alerts.yml` (11 aturan aktif), `grafana/ekyc-overview.json` (16 panel live), & `docs/RUNBOOK.md` siap; uji fault injection live masih tertunda |
| T5.3 | Shadow mode | ⬜ | Prosedur terdokumentasi di `docs/RUNBOOK.md`; menunggu trafik pilot ≥2 minggu |
| T5.4 | Canary per tenant → GA | ⬜ | Prosedur & rollback terdokumentasi di `docs/RUNBOOK.md`; menunggu rilis staging |
| T5.5 | Paspor (MRZ) | ✅ | `crates/ekyc-document/src/mrz.rs` (ICAO Doc 9303 TD3, check digit 7-3-1, PII `Redacted<T>`), `ReasonCode::MrzInvalid`, `SignalField::DocMrzValid`, `policies/default-passport.yaml`, & alur `Workflow::PassportSelfie` teruji |

---

## 10. Issue Log

Catat di sini setiap kali: verifikasi gagal dan butuh keputusan, asumsi di dokumen ternyata salah (mis. shape output model berbeda), atau lisensi ternyata tidak cocok.

| Tanggal | Task | Masalah | Keputusan / Tindak lanjut |
|---|---|---|---|
| 2026-12-10 | T0.3 | `minio/minio:latest` dan `minio/mc:latest` tidak lagi tersedia publik di Docker Hub (`pull access denied`) | Gunakan image publik Chainguard `cgr.dev/chainguard/minio:latest-dev` dan `cgr.dev/chainguard/minio-client:latest-dev` di `docker-compose.yml` dan `.github/workflows/ci.yml` |
| 2026-12-16 | T2.5 | Lingkungan lokal tidak memiliki PyTorch maupun dataset fisik 5+ layar × 5+ HP / DLC-2021 yang terverifikasi lisensinya untuk melatih bobot `doc_recapture_v1.onnx` dan menjalankan `eval/reports/recapture_v1.md` | Pipeline training/eval (`ml/train/recapture/`) dan wrapper Rust ONNX (`RecaptureClassifier`) telah diimplementasi & teruji dengan graf ONNX sintetis; bobot & laporan eval nyata akan dihasilkan saat lingkungan GPU/PyTorch dan dataset fisik/berlisensi tersedia (T4.1/T4.2). |
