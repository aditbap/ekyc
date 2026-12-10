# Testing & Evaluation Strategy

Dua hal berbeda yang tidak boleh dicampur:
- **Testing** — apakah kode benar (deterministik, jalan di CI setiap PR).
- **Evaluasi** — seberapa akurat sistem (statistik, butuh dataset, dijalankan per rilis model).

---

## 1. Piramida Test

| Lapisan | Lokasi | Jalan di | Contoh |
|---|---|---|---|
| Unit | `src/**` `#[cfg(test)]` | setiap PR | transisi status, parser NIK, decode YuNet, policy eval |
| Property | `proptest` di unit test | setiap PR | NIK valid yang dibangkitkan selalu lolos; ID round-trip; encrypt/decrypt |
| Golden / paritas | `tests/golden/` | setiap PR | output model Rust vs referensi Python |
| Snapshot | `insta` | setiap PR | hasil policy, bentuk response JSON, error body |
| Integration | `--features integration` | setiap PR (service container di CI) | repository Postgres, blob MinIO, endpoint HTTP |
| E2E | `tests/e2e/` | setiap PR ke `main` (bisa nightly bila lambat) | alur sesi lengkap, retry webhook, crash worker |
| Fuzz | `fuzz/` | nightly 10 menit/target | `decode_safe`, multipart parser, policy YAML, NIK parser |
| Load | `tests/load/` (k6) | sebelum rilis | target NFR |
| Security | pentest, red-team | per rilis mayor | §4 |

## 2. Aturan Test

- Test tidak boleh bergantung jaringan eksternal. Model diunduh oleh `just models` sebelum test; test yang butuh model di-skip dengan pesan jelas bila file tidak ada **hanya** di lingkungan lokal — di CI harus gagal.
- Test dengan bobot non-komersial ditandai `#[ignore = "noncommercial"]` dan tidak jalan di CI default.
- Tidak ada data orang asli di fixture.
- Setiap bug yang diperbaiki → test regresi.
- Snapshot berubah → review diff, jangan `cargo insta accept` buta.

## 3. Golden Reference

```
tests/golden/
  README.md                     # cara regenerasi
  face_detection_yunet/
    001/input.png
    001/expected.json           # {"faces":[{"bbox":[..],"landmarks":[..],"score":..}]}
  face_recognition_sface/
  face_quality_ediffiqa/
  liveness_minifas/
  ocr_ppocr/
```

- Dibangkitkan oleh `ml/reference/run_all.py` memakai implementasi referensi resmi (OpenCV Zoo demo, RapidOCR, skrip facenox) dengan ONNX Runtime **CPU**.
- Toleransi per model ada di [MODELS.md](MODELS.md#3-katalog-model-v1).
- Golden diregenerasi hanya saat versi model berubah; PR harus menyebut alasannya.

## 4. Skenario E2E Wajib

| Skenario | Ekspektasi |
|---|---|
| `happy_path` | sesi `approved` atau `manual_review` (sebelum kalibrasi) dengan semua check `pass` |
| `face_mismatch` | `rejected`, `FACE_MISMATCH` |
| `nik_invalid` | `rejected`, `NIK_INVALID` |
| `nik_dob_mismatch` | `rejected` / `manual_review` sesuai policy, `NIK_DOB_MISMATCH` |
| `low_quality` | `rejected`, `LOW_QUALITY` |
| `document_reuse` | sesi kedua mendapat `DUPLICATE_DOCUMENT` |
| `duplicate_face` | sesi kedua `manual_review`, `DUPLICATE_FACE` |
| `screen_recapture` (Fase 2) | `rejected`, `DOCUMENT_RECAPTURED` |
| `printed_selfie` (Fase 2) | `rejected`, `LIVENESS_FAILED` |
| `injection_replay` (Fase 2) | `rejected`, `INJECTION_DETECTED` |
| `active_liveness_wrong_order` (Fase 2) | `rejected`, `LIVENESS_FAILED` |
| `worker_crash_recovery` | job diproses ulang, satu hasil saja |
| `module_timeout` | `manual_review`, `MODULE_ERROR` |
| `webhook_retry` | terkirim pada attempt ke-4 |
| `tenant_isolation` | tenant B dapat 404 untuk sesi tenant A |
| `expired_session` | upload setelah TTL → 410 |
| `idempotency` | POST ulang dengan key sama → respons identik, satu sesi |
| `no_pii_in_logs` | log seluruh e2e tidak mengandung pola `\b\d{16}\b` maupun nama fixture |

## 5. Security Testing

| Area | Cara |
|---|---|
| Auth | test negatif untuk setiap endpoint (tanpa token, token sesi lain, scope kurang, signature salah, timestamp basi, replay nonce) |
| Upload | file polyglot, decompression bomb, dimensi ekstrem, MIME palsu → fuzz + unit test |
| Injection | SQL (sqlx parameterized — cek tidak ada `format!` ke query), header injection di webhook URL, SSRF (webhook URL ke IP privat/metadata cloud ditolak) |
| Crypto | test vector HMAC/PASETO; AAD mismatch; DEK tidak pernah tersimpan plaintext |
| Dependensi | `cargo audit` & `cargo deny` di CI |
| Red-team | presentation attack (cetak, layar, video, topeng), injection (virtual camera, emulator, hook), dokumen (edit NIK, ganti foto, recapture) |
| Pentest | pihak ketiga sebelum GA |

## 6. Evaluasi Akurasi

### 6.1 Dataset

| Set | Isi | Fungsi |
|---|---|---|
| `dev` | sampel kecil campuran | iterasi cepat |
| `val` | ≥ 30% subjek | pilih model & threshold |
| `test` | ≥ 30% subjek, **dikunci** | angka laporan; dipakai sekali per kandidat rilis |
| `attack` | serangan per jenis & per alat | APCER, recall forgery |

Split per **subjek** dan per **perangkat/layar serangan** — satu orang atau satu layar tidak boleh muncul di dua split.

### 6.2 Metrik & Laporan

`ekyc-cli eval run --suite <face|pad|ocr|forgery|e2e> --split val` menulis `eval/reports/<suite>-<tanggal>.md` berisi:
- versi & sha256 model, hash manifest dataset, commit git
- metrik utama (lihat design doc §14.1) dengan **interval kepercayaan bootstrap 95%**
- kurva DET (face), tabel APCER/BPCER per jenis serangan (PAD), CER & akurasi per field (OCR)
- breakdown demografis (usia, jenis kelamin, warna kulit bila tersedia dengan consent)
- daftar 20 kesalahan terburuk (ID sampel, bukan gambar) untuk analisis

### 6.3 Gate Rilis Model

Model baru boleh menggantikan model lama di produksi bila, pada `test`:
1. Metrik utama tidak lebih buruk daripada model lama di luar interval kepercayaan.
2. Tidak ada kelompok demografis yang FNMR/BPCER-nya naik > 1,5×.
3. Latensi p95 tidak naik > 20%.
4. Lisensi sudah direview (`commercial_ok = true`).

### 6.4 Larangan

- Tidak menyetel threshold di set `test`.
- Tidak melaporkan angka dari README upstream sebagai angka sistem.
- Tidak membuang sampel "sulit" dari set uji tanpa mencatatnya di laporan.
