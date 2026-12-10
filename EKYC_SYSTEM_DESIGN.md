# eKYC System — Technical Design Document

**Bahasa implementasi:** Rust (core service & inference runtime)
**Status:** Draft v0.2 — desain, belum ada kode
**Tanggal:** 10 Desember 2026

**Dokumen eksekusi:** [README](README.md) · [Architecture](docs/ARCHITECTURE.md) · [Implementation Plan](docs/IMPLEMENTATION_PLAN.md) · [API Spec](docs/API_SPEC.md) · [Models](docs/MODELS.md) · [Dev Setup](docs/DEV_SETUP.md) · [Testing](docs/TESTING.md). Bila ada pertentangan, `docs/ARCHITECTURE.md` yang berlaku.

**Perubahan dari v0.1**
- Verifikasi tanda tangan **dihapus** dari lingkup.
- Integrasi Dukcapil **dihapus** dari lingkup.
- Ditambahkan §5 **Referensi Open-Source**: hasil riset repo GitHub per modul, status lisensi, dan keputusan pakai/adaptasi/hindari. Setiap modul di §6 kini menyebut komponen open-source yang dipakai.

---

## Daftar Isi

1. [Tujuan & Ruang Lingkup](#1-tujuan--ruang-lingkup)
2. [Prinsip Desain](#2-prinsip-desain)
3. [Arsitektur Tingkat Tinggi](#3-arsitektur-tingkat-tinggi)
4. [Alur Verifikasi (Pipeline)](#4-alur-verifikasi-pipeline)
5. [Referensi Open-Source & Strategi Penggabungan](#5-referensi-open-source--strategi-penggabungan)
6. [Modul Verifikasi — Detail Teknis](#6-modul-verifikasi--detail-teknis)
7. [Decision Engine & Risk Scoring](#7-decision-engine--risk-scoring)
8. [Model Integrasi (API, SDK, Webhook)](#8-model-integrasi-api-sdk-webhook)
9. [Keamanan](#9-keamanan)
10. [Privasi & Kepatuhan Regulasi](#10-privasi--kepatuhan-regulasi)
11. [Stack Teknologi Rust](#11-stack-teknologi-rust)
12. [Struktur Proyek (Cargo Workspace)](#12-struktur-proyek-cargo-workspace)
13. [Model Data](#13-model-data)
14. [Akurasi: Metrik, Evaluasi & Kalibrasi](#14-akurasi-metrik-evaluasi--kalibrasi)
15. [Deployment & Operasional](#15-deployment--operasional)
16. [Observability](#16-observability)
17. [Roadmap Implementasi](#17-roadmap-implementasi)
18. [Risiko & Keterbatasan](#18-risiko--keterbatasan)
19. [Lampiran](#19-lampiran)

---

## 1. Tujuan & Ruang Lingkup

### 1.1 Tujuan

Membangun layanan **electronic Know Your Customer (eKYC)** yang:

- **Valid**: memastikan dokumen identitas asli (tidak dipalsukan, tidak difoto dari layar), orang yang melakukan verifikasi adalah pemilik dokumen, dan orang tersebut hadir secara langsung (bukan foto, video, topeng, atau deepfake).
- **Aman**: data biometrik dan PII terenkripsi, akses terautentikasi, setiap keputusan dapat diaudit.
- **Akurat**: ambang keputusan dikalibrasi terhadap data uji nyata dengan target error rate yang terukur.
- **Mudah diintegrasikan**: satu REST API + SDK (Web, Android, iOS, Flutter, React Native) + *hosted flow* (redirect/iframe).

### 1.2 Fitur Inti

| # | Fitur | Keterangan |
|---|---|---|
| F1 | Document capture & quality check | Blur, glare, crop, resolusi, orientasi |
| F2 | Document classification | KTP-el (v1); SIM, Paspor, KITAS (bertahap) |
| F3 | OCR & ekstraksi field | NIK, nama, TTL, alamat, dll. |
| F4 | Validasi data dokumen | Struktur NIK + kode wilayah, konsistensi NIK ↔ TTL ↔ jenis kelamin, MRZ checksum (paspor) |
| F5 | **Document forgery detection** | Manipulasi digital, foto pengganti, *screen recapture*, cetakan ulang |
| F6 | **Face detection & quality** | Deteksi, landmark, pose, oklusi, skor kualitas wajah |
| F7 | **Liveness / Presentation Attack Detection (PAD)** | Pasif + aktif (challenge-response) |
| F8 | **Injection attack & deepfake detection** | Virtual camera, emulator, stream sintetis |
| F9 | **Face comparison (selfie ↔ foto KTP)** | 1:1 matching berbasis embedding |
| F10 | Duplicate / fraud check | 1:N terhadap wajah & dokumen yang pernah terdaftar/ditolak |
| F11 | Decision engine | Auto-approve / manual review / reject + reason codes |
| F12 | Manual review console | Antrian untuk kasus ambang batas |
| F13 | Audit trail | Log keputusan tamper-evident |

### 1.3 Di Luar Lingkup

- **Verifikasi tanda tangan.**
- **Verifikasi ke Dukcapil / database kependudukan resmi.** Konsekuensinya: sistem memastikan dokumen *tampak asli & konsisten* dan *pemegangnya cocok*, tetapi **tidak** mengonfirmasi bahwa NIK terdaftar di database pemerintah. Ini harus dinyatakan jelas ke klien (lihat §18).
- Pelatihan model dari nol (v1: model pra-latih berlisensi komersial + fine-tune, ekspor ke ONNX).
- AML/sanctions screening (disediakan sebagai *extension point*).
- Video KYC dengan agen manusia secara *live*.

---

## 2. Prinsip Desain

1. **Rust untuk sistem, ONNX untuk model.** Rust menangani API, orkestrasi, pra/pasca-proses gambar, keamanan, dan inference (ONNX Runtime via crate `ort`). Model dilatih/di-fine-tune di Python, diekspor ke ONNX. Akurasi ditentukan model dan data, bukan bahasa.
2. **Rakit dari open-source yang lisensinya bersih.** Pakai komponen terbukti (OpenCV Zoo, MiniFASNet, PaddleOCR/RapidOCR, dll.) daripada membuat dari nol, tetapi **setiap bobot model harus lolos audit lisensi** sebelum masuk produksi (§5.3).
3. **Defense in depth.** Tidak ada satu pemeriksaan pun yang menjadi satu-satunya penentu.
4. **Server adalah sumber kebenaran.** SDK hanya menangkap gambar dan memberi panduan UX; keputusan keamanan dibuat di server.
5. **Fail closed.** Modul gagal/timeout → `manual_review`, bukan `approved`.
6. **Explainable decisions.** Setiap keputusan menyertakan *reason codes*.
7. **Privacy by design.** Simpan seminimal mungkin, enkripsi semuanya, hapus sesuai retensi.
8. **API-first & versioned.** Kontrak OpenAPI adalah sumber utama.

---

## 3. Arsitektur Tingkat Tinggi

```
                ┌──────────────────────────────────────────────────────────┐
                │                       CLIENT SIDE                         │
                │  Web SDK (TS/WASM) · Android · iOS · Flutter · RN          │
                │  Hosted Flow (redirect / iframe)                          │
                └───────────────┬──────────────────────────────────────────┘
                                │ HTTPS (TLS 1.3) + signed capture payload
                                ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         API GATEWAY  (axum)                               │
│  AuthN (API key + HMAC / OAuth2 CC) · Rate limit · Idempotency · Validasi │
└───────┬────────────────────────┬───────────────────────────┬──────────────┘
        │                        │                           │
        ▼                        ▼                           ▼
┌───────────────┐      ┌───────────────────┐       ┌────────────────────┐
│ Session Svc   │◄────►│ Orchestrator      │──────►│ Webhook Dispatcher │
│ (state machine│      │ (pipeline runner) │       │ (retry + signing)  │
└───────┬───────┘      └─────────┬─────────┘       └────────────────────┘
        │                        │ job queue (Redis Streams / NATS)
        │                        ▼
        │          ┌──────────────────────────────────────────────┐
        │          │              INFERENCE WORKERS               │
        │          │  (Rust + ort / ONNX Runtime, CPU atau GPU)   │
        │          │                                              │
        │          │  doc-quality  doc-classify  ocr  doc-forgery │
        │          │  face-detect  face-quality  liveness         │
        │          │  injection/deepfake  face-match  dedup(1:N)  │
        │          └──────────────────┬───────────────────────────┘
        │                             ▼
        │                   ┌───────────────────┐
        │                   │ Decision Engine   │──► Manual Review Console
        │                   └─────────┬─────────┘
        ▼                             ▼
┌───────────────┐  ┌─────────────────────────┐  ┌─────────────────────────┐
│ PostgreSQL    │  │ Object Storage (S3/MinIO)│  │ Vector Index (1:N)      │
│ sesi, hasil,  │  │ gambar terenkripsi       │  │ pgvector / Qdrant       │
│ audit, wilayah│  │ (envelope encryption)    │  │ embedding terenkripsi   │
└───────────────┘  └─────────────────────────┘  └─────────────────────────┘
                                ▲
                        ┌───────────────┐
                        │ KMS / Vault   │
                        └───────────────┘
```

| Komponen | Tanggung jawab | Skala |
|---|---|---|
| **API Gateway** | Autentikasi, rate limiting, validasi skema, idempotency | Stateless, horizontal |
| **Session Service** | State machine per verifikasi, nonce/challenge liveness, TTL | Stateless + Postgres/Redis |
| **Orchestrator** | Menjalankan pipeline sesuai *workflow* per tenant | Stateless |
| **Inference Workers** | Menjalankan model ONNX; dipisah per jenis agar bisa diskalakan sendiri | CPU/GPU pool |
| **Decision Engine** | Skor + aturan → keputusan + reason codes | Stateless |
| **Webhook Dispatcher** | Event ke klien, HMAC-signed, retry eksponensial | Queue-backed |
| **Review Console** | UI internal reviewer | — |

**Mode deployment:** SaaS multi-tenant (kunci enkripsi per tenant) atau on-premise (binary Rust statis + file ONNX + Postgres).

---

## 4. Alur Verifikasi (Pipeline)

### 4.1 Alur Pengguna

```
[1] Backend klien buat sesi (server-to-server) → session_token + hosted URL
[2] User foto KTP (depan)                      → quality check real-time di SDK (UX saja)
[3] User selfie + liveness challenge           → nonce dari server, urutan gerakan acak
[4] SDK kirim payload bertanda tangan          → server memproses async
[5] Server kirim webhook                       → klien ambil hasil lengkap via API
```

### 4.2 State Machine Sesi

```
created ──► capturing ──► submitted ──► processing ──┬──► approved
   │            │                                    ├──► rejected
   │            └──► expired (TTL habis)             └──► manual_review ──┬──► approved
   └──► cancelled                                                         └──► rejected
```

Transisi hanya maju; setiap transisi dicatat di audit log.

### 4.3 Pipeline Server

```
   Gambar KTP ──► [1] Integrity (hash, pHash, EXIF, signature payload)
                        │
                        ▼
                  [2] Doc quality + classification ──► gagal → retake
                        │
        ┌───────────────┼──────────────────┐            (paralel)
        ▼               ▼                  ▼
  [3a] OCR + parse  [3b] Forgery &     [3c] Crop foto wajah KTP
       + validasi        recapture             │
       NIK/wilayah       detection             │
        │               │                      │
        │               │   Selfie ──► [4] Face detect + quality (selfie)
        │               │                      │
        │               │          ┌───────────┴───────────┐
        │               │          ▼                       ▼
        │               │   [5a] Liveness (PAD)    [5b] Injection/deepfake
        │               │          └───────────┬───────────┘
        │               │                      ▼
        │               │          [6] Face match selfie ↔ KTP
        │               │          [7] Dedup 1:N (wajah + dokumen)
        ▼               ▼                      ▼
              [8] Decision Engine → approved / manual_review / rejected
```

Langkah independen dijalankan paralel (`tokio::join!`). Target latensi p95 < 5 detik di CPU (diukur saat load test, bukan dijanjikan).

---

## 5. Referensi Open-Source & Strategi Penggabungan

Riset dilakukan 10 Desember 2026 terhadap repo GitHub yang relevan. **Status lisensi di bawah berdasarkan README/halaman repo; file LICENSE belum dibaca satu per satu kecuali disebut.** Audit final wajib dilakukan sebelum produksi (§5.3).

### 5.1 Katalog Repo per Modul

Legenda keputusan:
- **PAKAI** — dipakai langsung (bobot model dan/atau kode).
- **ADAPTASI** — logika/arsitektur dijadikan acuan dan diimplementasi ulang di Rust.
- **BENCHMARK** — hanya untuk evaluasi internal/pembanding, tidak dikirim ke produksi (biasanya karena lisensi non-komersial).
- **HINDARI** — tidak cocok.

#### a. Face Detection

| Repo | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [opencv/opencv_zoo — YuNet](https://github.com/opencv/opencv_zoo/tree/main/models/face_detection_yunet) | Detektor wajah ringan, 5 landmark, ONNX (fp32 & int8) | **MIT** (direktori model) | **PAKAI** — detektor utama |
| [RuurdBijlsma/face_id-rs](https://github.com/RuurdBijlsma/face_id-rs) | Crate Rust: SCRFD + alignment + ArcFace via `ort` | Kode Apache-2.0; bobot dari InsightFace (lisensi bobot **belum terverifikasi**, InsightFace menyatakan model pra-latihnya untuk riset non-komersial) | **ADAPTASI** — pola kode Rust (preprocessing, `norm_crop` alignment, session pool). Bobot InsightFace **tidak** dipakai di produksi tanpa lisensi |
| [jamjamjon/usls](https://github.com/jamjamjon/usls) | Framework Rust di atas `ort` untuk banyak model vision | MIT; setiap model ikut lisensi upstream | **ADAPTASI** — referensi desain wrapper inference & execution provider |

#### b. Face Recognition (1:1 & 1:N)

| Repo | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [opencv/opencv_zoo — SFace](https://github.com/opencv/opencv_zoo/tree/main/models/face_recognition_sface) | Embedding wajah 128-d, ONNX | **Apache-2.0** (direktori model); dataset latih tidak disebut | **PAKAI** — baseline v1 yang lisensinya bersih |
| [mk-minchul/AdaFace](https://github.com/mk-minchul/AdaFace) | Quality-adaptive margin, kuat untuk gambar kualitas rendah (cocok untuk foto KTP) | Kode MIT; **bobot pra-latih hanya non-komersial** (dibaca dari file LICENSE). Komersial butuh lisensi Michigan State University | **BENCHMARK** — atau **PAKAI** bila lisensi komersial dibeli |
| InsightFace (ArcFace, buffalo_l) via face_id-rs | ArcFace 512-d, akurasi tinggi | Kode MIT; bobot pra-latih non-komersial / harus menghubungi InsightFace untuk lisensi | **BENCHMARK** |

> **Implikasi:** SFace adalah satu-satunya model recognition di riset ini yang lisensinya jelas komersial, tetapi akurasinya di bawah ArcFace/AdaFace. Rencana: SFace untuk MVP → fine-tune / latih ulang backbone ArcFace-family pada dataset berlisensi komersial, **atau** beli lisensi AdaFace/InsightFace. Keputusan ini ada di §19.3.

#### c. Face Image Quality

| Repo | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [opencv/opencv_zoo — eDifFIQA(T)](https://github.com/opencv/opencv_zoo/tree/main/models/face_image_quality_assessment_ediffiqa) (upstream [LSIbabnikz/eDifFIQA](https://github.com/LSIbabnikz/eDifFIQA)) | Skor kualitas wajah, input crop 112×112, ONNX | **CC-BY-4.0** (wajib atribusi) | **PAKAI** — quality gate sebelum face match |
| [fdbtrs/CR-FIQA](https://github.com/fdbtrs/cr-fiqa) | Quality assessment berbasis classifiability | Belum terverifikasi; tidak ada ONNX resmi | **BENCHMARK** |

#### d. Liveness / Presentation Attack Detection

| Repo | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [minivision-ai/Silent-Face-Anti-Spoofing](https://github.com/minivision-ai/Silent-Face-Anti-Spoofing) | Liveness pasif: ensemble MiniFASNetV1/V2 multi-skala + auxiliary Fourier spectrum | Apache-2.0. Catatan: model akurasi tertinggi **tidak** dirilis (hanya versi APK) | **ADAPTASI** — arsitektur ensemble multi-skala & skrip training untuk fine-tune |
| [suriAI → facenox/face-antispoof-onnx](https://github.com/suriAI/face-antispoof-onnx) | MiniFASNetV2-SE, ONNX fp32 (1,8 MB) & int8 (600 KB), input 128×128 | Apache-2.0; dilatih pada CelebA-Spoof (lisensi dataset perlu dicek) | **PAKAI** — model PAD pasif #1 (setelah audit dataset) |
| [credona/age-decision-antispoof](https://github.com/credona/age-decision-antispoof) | Service FastAPI di sekitar MiniFASNetV2 ONNX + heuristik multi-sinyal | Apache-2.0 | **ADAPTASI** — referensi desain service PAD (input/output, privasi) |
| FaceOnLive/OpenKYC (kini IDV-Agent) | Liveness, face match, OCR | Produk komersial, butuh license key | **HINDARI** sebagai dependensi (bukan open-source sungguhan) |

Liveness **aktif** (challenge-response gerakan kepala, kedip, flash warna) tidak ada repo matang yang cocok; diimplementasi sendiri di Rust dari landmark YuNet + head-pose (§6.6).

#### e. Injection Attack & Deepfake

| Sumber | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [SCLBD/DeepfakeBench](https://github.com/SCLBD/DeepfakeBench) | Benchmark 30+ detektor deepfake | **CC BY-NC 4.0** (non-komersial) | **BENCHMARK** — untuk memilih arsitektur & menguji; detektor produksi dilatih ulang pada data berlisensi |
| arXiv 2512.10653 — *Virtual camera detection: Catching video injection attacks in remote biometric systems* | Deteksi virtual camera lewat challenge ke driver kamera via browser API | Paper | **ADAPTASI** — konsep untuk Web SDK |
| CEN/TS 18099 | Spesifikasi teknis Eropa untuk *biometric data injection attack detection* | Standar | Acuan metodologi uji |

Tidak ditemukan repo open-source matang untuk injection detection. Modul ini dibangun sendiri (attestation perangkat + payload signing + deteksi kamera virtual + konsistensi temporal).

#### f. OCR

| Repo | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [RapidAI/RapidOCR](https://github.com/RapidAI/RapidOCR) | Model PaddleOCR (PP-OCR det DBNet + rec SVTR) dikonversi ke ONNX | Kode Apache-2.0; model turunan PaddleOCR Apache-2.0 (rinci di `MODEL_LICENSES.md`, perlu dibaca) | **PAKAI** — bobot ONNX det + rec, dijalankan di Rust via `ort` |
| [jamjamjon/usls](https://github.com/jamjamjon/usls) | Implementasi Rust DB + SVTR (pre/post-processing PaddleOCR) | MIT | **ADAPTASI** — referensi pre/post-processing DBNet & CTC decoding di Rust |
| [robertknight/ocrs](https://github.com/robertknight/ocrs) | OCR murni Rust (runtime RTen), Latin | Apache-2.0 OR MIT; lisensi model di repo `ocrs-models` belum dicek. Penulis menyebut masih *early preview* | **BENCHMARK** — alternatif tanpa ONNX Runtime |
| [adibmuhamad/ekyc](https://github.com/adibmuhamad/ekyc) | eKYC Indonesia di Go: OCR KTP/NPWP/SIM/paspor, face compare, forgery | Kode MIT; model belum teridentifikasi | **ADAPTASI** — referensi alur & parsing field KTP |
| [YukaLangbuana/KTP-OCR](https://github.com/YukaLangbuana/KTP-OCR) | Ekstraksi field KTP dengan Tesseract | Belum dicek | **ADAPTASI** — referensi regex/aturan perbaikan field |

#### g. Validasi NIK & Data Wilayah

| Repo | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [cahyadsn/wilayah](https://github.com/cahyadsn/wilayah) | Kode wilayah provinsi → desa sesuai Kepmendagri 300.2.2-2430/2025, SQL; aktif diperbarui | Kode MIT; **lisensi data tidak dinyatakan** (sumber: Kemendagri/BIG) | **PAKAI** — sumber tabel `wilayah` (impor ke Postgres + snapshot ke crate). Konfirmasi syarat penggunaan data |
| [yonatanyl/KODE-WILAYAH-KEPMENDAGRI-2025](https://github.com/yonatanyl/KODE-WILAYAH-KEPMENDAGRI-2025) | CSV kode wilayah 2025 | Belum dicek | **BENCHMARK** — pembanding silang data wilayah |
| [bensondevs/indonesian-ktp](https://github.com/bensondevs/indonesian-ktp) | Validator NIK PHP: struktur, tanggal lahir, gender, hierarki wilayah | **Tidak ada file LICENSE** | **ADAPTASI** — hanya *aturan validasi* sebagai acuan; **kode tidak disalin**, ditulis ulang di Rust |
| [klepon46/nik-validator](https://github.com/klepon46/nik-validator) (Go), `nik_validator` (Dart) | Validator NIK | MIT (Go) | **ADAPTASI** — pembanding test case |

#### h. MRZ (Paspor, fase lanjut)

| Crate | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [`mrz`](https://docs.rs/mrz) | Parser + validator check-digit ICAO 9303 (TD1/TD2/TD3, visa), tanpa `unsafe`, tanpa dependensi | Cek di crates.io | **PAKAI** |
| `mrz-parser`, `mrtd` | Alternatif; `mrz-parser` membersihkan output OCR | Belum dicek | Cadangan |

#### i. Document Forgery & Recapture

| Sumber | Isi | Lisensi | Keputusan |
|---|---|---|---|
| [photoholmes/photoholmes](https://github.com/photoholmes/photoholmes) | Library Python + benchmark banyak metode forensik citra | Apache-2.0 dasar; **lisensi per metode berbeda**, TruFor non-komersial | **BENCHMARK** — harness evaluasi; pilih metode berlisensi bebas untuk di-port |
| [grip-unina/TruFor](https://github.com/grip-unina/TruFor) | Deteksi & lokalisasi manipulasi (Noiseprint++), skor integritas + peta reliabilitas | Non-profit/informational only | **BENCHMARK** saja |
| Dataset DLC-2021, KID34K, SynID; [receipt-replay-ood](https://github.com/tehnix53/receipt-replay-ood) | Dataset serangan dokumen (screen replay, print) | Per dataset | Data latih/uji detektor recapture (cek lisensi tiap dataset) |
| *Identity Card Presentation Attack Detection: A Systematic Review* (arXiv 2511.06056) | Survei metode & dataset PAD kartu identitas | Paper | Acuan desain |

Tidak ada model open-source siap pakai untuk recapture KTP. Rencana: fitur klasik (FFT/moiré, ELA, noise residual) diimplementasi di Rust + CNN ringan yang **dilatih sendiri** pada KTP asli vs KTP yang difoto dari layar/cetakan (dataset internal dengan consent).

### 5.2 Peta Penggabungan (Stack Produksi v1)

```
┌───────────────────────────────────────────────────────────────────────────┐
│                       ekyc-inference (Rust, ort)                          │
│   pola kode dari: face_id-rs (alignment), usls (DB/SVTR pre/post-proc)    │
├──────────────┬──────────────┬───────────────┬──────────────┬──────────────┤
│ Face detect  │ Face quality │ Face recog.   │ Liveness     │ OCR          │
│ YuNet (MIT)  │ eDifFIQA     │ SFace (Apache)│ MiniFASNetV2 │ PP-OCR det + │
│              │ (CC-BY-4.0)  │ → upgrade ke  │ -SE ONNX     │ rec ONNX     │
│              │              │ model berlisensi│ (Apache) +  │ via RapidOCR │
│              │              │ (§19.3)       │ ensemble ala │ (Apache)     │
│              │              │               │ Silent-Face  │              │
├──────────────┴──────────────┴───────────────┴──────────────┴──────────────┤
│ Dibangun sendiri di Rust:                                                 │
│  • Liveness aktif (head pose / kedip / flash) dari landmark YuNet         │
│  • Injection detection (attestation, signing, virtual-cam, temporal)      │
│  • Forgery: ELA, noise residual, FFT moiré, pHash, template layout KTP    │
│  • Recapture CNN (dilatih sendiri)                                        │
│  • Parser field KTP (acuan: adibmuhamad/ekyc, KTP-OCR)                    │
│  • Validator NIK (aturan: bensondevs/indonesian-ktp; data: cahyadsn/wilayah)│
│  • MRZ: crate `mrz`                                                       │
├───────────────────────────────────────────────────────────────────────────┤
│ Hanya untuk evaluasi (tidak dikirim ke produksi):                         │
│  AdaFace, InsightFace ArcFace, CR-FIQA, DeepfakeBench, TruFor, ocrs,      │
│  photoholmes (sebagai harness)                                            │
└───────────────────────────────────────────────────────────────────────────┘
```

### 5.3 Aturan Audit Lisensi Model

Setiap model wajib tercatat di `models/manifest.toml` sebelum boleh di-load:

```toml
[[model]]
name        = "face_detection_yunet"
version     = "2023mar"
file        = "face_detection_yunet_2023mar.onnx"
sha256      = "…"
source      = "https://github.com/opencv/opencv_zoo/tree/main/models/face_detection_yunet"
code_license    = "MIT"
weights_license = "MIT"
training_data   = "WIDER FACE"        # syarat dataset ikut dicatat
commercial_ok   = true                # diisi setelah review legal
reviewed_by     = ""
reviewed_at     = ""
```

- `ekyc-inference` **menolak memuat** model yang `commercial_ok = false` di build produksi (cek saat startup), sehingga model BENCHMARK tidak mungkin terbawa ke produksi secara tidak sengaja.
- `cargo deny` dipakai untuk lisensi crate Rust; manifest ini untuk lisensi bobot model dan dataset.
- Model berlisensi CC-BY (eDifFIQA) → atribusi otomatis di halaman `/licenses` dan dokumentasi.

---

## 6. Modul Verifikasi — Detail Teknis

### 6.1 Integrity Check (Pra-pemrosesan)

| Cek | Metode |
|---|---|
| Format & ukuran | Magic bytes, batas resolusi & ukuran file |
| Decode aman | Decode dengan batas memori & dimensi (cegah *decompression bomb*) |
| Payload SDK | Verifikasi signature payload + nonce sesi + timestamp |
| Metadata | EXIF (`kamadak-exif`): software editor, timestamp janggal, metadata kamera hilang |
| Hash | SHA-256 → gambar identik dipakai ulang lintas sesi |
| Perceptual hash | pHash/dHash → gambar hampir identik (di-crop/resize) dipakai ulang |

### 6.2 Document Quality & Classification

- **Quality**: variance of Laplacian (blur), deteksi glare, deteksi 4 sudut + koreksi perspektif, rasio aspek ID-1 (85,60 × 53,98 mm).
- **Classification**: CNN ringan (MobileNetV3) yang dilatih sendiri → `ktp_el | sim | passport | unknown` + sisi depan/belakang.

### 6.3 OCR & Validasi Data

**OCR** — PP-OCR det (DBNet) + rec (SVTR) ONNX dari RapidOCR, dijalankan via `ort`; pre/post-processing (resize, normalisasi, DB box extraction, CTC decoding) mengacu implementasi `usls`.

**Ekstraksi field KTP** — setelah perspektif dikoreksi, posisi field relatif stabil. Kombinasi:
1. Anchor label (`NIK`, `Nama`, `Tempat/Tgl Lahir`, …) dari hasil OCR
2. Zona template sebagai fallback
3. Normalisasi khas KTP (acuan: adibmuhamad/ekyc, KTP-OCR): koreksi `O→0`, `I/l→1`, `B→8` khusus di field numerik; kamus nilai tetap (jenis kelamin, agama, status perkawinan, golongan darah)

**Validasi NIK (16 digit)**

```
PP KK CC DDMMYY NNNN
│  │  │  │      └─ nomor urut
│  │  │  └─ tanggal lahir (DD + 40 untuk perempuan)
│  │  └─ kode kecamatan
│  └─ kode kabupaten/kota
└─ kode provinsi
```

| Validasi | Aturan | Sumber acuan |
|---|---|---|
| Format | Tepat 16 digit numerik | — |
| Kode wilayah | `PP`, `PPKK`, `PPKKCC` ada di tabel wilayah | data cahyadsn/wilayah |
| Tanggal lahir | DD (−40 bila > 40), MM, YY membentuk tanggal valid | bensondevs/indonesian-ktp |
| NIK ↔ TTL | Tanggal lahir di NIK = tanggal tercetak (abad diinferensi dari usia wajar) | — |
| NIK ↔ jenis kelamin | DD > 40 ⇔ `PEREMPUAN` | — |
| NIK ↔ alamat | Kode provinsi/kab konsisten dengan provinsi/kota tercetak | data wilayah |
| Nomor urut | `NNNN` ≠ `0000` | — |
| Usia | Sesuai batas minimum kebijakan tenant | — |

> Catatan kode wilayah historis: NIK lama bisa memakai kode wilayah sebelum pemekaran. Simpan **seluruh versi historis** tabel wilayah (repo cahyadsn menyediakan arsip sejak 2015) dan validasi terhadap gabungannya, agar NIK sah dari wilayah yang sudah dimekarkan tidak ditolak.

> **Batas validasi ini:** lolos validasi struktur ≠ NIK terdaftar. Tanpa Dukcapil, NIK yang dikarang dengan benar (kode wilayah + tanggal lahir konsisten) tetap lolos. Pertahanan terhadap ini ada di forgery detection (§6.4), konsistensi field, dan dedup (§6.9).

**Paspor (fase lanjut)**: crate `mrz` untuk parsing + check digit ICAO 9303, lalu cocokkan MRZ ↔ halaman data.

### 6.4 Document Forgery & Recapture Detection

| Jenis serangan | Teknik | Implementasi |
|---|---|---|
| **Screen recapture** (KTP difoto dari layar) | Pola moiré & spektrum frekuensi (FFT), refresh-line, pantulan; + CNN | FFT di Rust (`rustfft`) + CNN dilatih sendiri (data: DLC-2021/KID34K bila lisensi cocok + dataset internal) |
| **Print / fotokopi** | Halftone, warna pudar, hilangnya pola latar | CNN yang sama (multi-kelas) |
| **Photo substitution** | Inkonsistensi noise/kompresi area foto vs latar, tepi tajam tidak wajar | Noise residual (filter SRM) + ELA per-region di Rust |
| **Text tampering** | Font, kerning, baseline, warna vs template; box OCR vs zona template | Statistik box OCR + template layout KTP |
| **Splicing / copy-move** | ELA, noise residual, keypoint matching | Rust; dibandingkan dengan metode di photoholmes untuk validasi |
| **Template palsu** | Elemen visual & tata letak KTP-el | Template matching |
| **Reuse** | SHA-256 + pHash lintas sesi | §6.1 |

**Output**: `forgery_score` (0–1) + `forgery_signals[]` (mis. `SCREEN_RECAPTURE`, `PHOTO_SUBSTITUTION`, `TEXT_TAMPERING`).

> Forensik klasik (ELA dll.) rentan false positive pada foto HP yang dikompresi berulang. Bobotnya rendah; keputusan kuat hanya dari kombinasi sinyal atau CNN terkalibrasi. TruFor dipakai hanya sebagai pembanding akurasi karena lisensinya non-komersial.

### 6.5 Face Detection & Quality

- **Detector**: YuNet ONNX (MIT) → bbox + 5 landmark.
- **Alignment**: similarity transform 5 landmark → crop 112×112 (mengacu `norm_crop` di face_id-rs).
- **Quality gates** (selfie dan foto KTP):
  - tepat 1 wajah di selfie
  - ukuran wajah minimum (mis. jarak antar-mata ≥ 60 px di selfie)
  - pose dari landmark: |yaw| < 20°, |pitch| < 20°
  - blur & eksposur
  - **eDifFIQA** skor kualitas wajah → di bawah ambang, wajah tidak dipakai matching

### 6.6 Liveness / Presentation Attack Detection (PAD)

Target metodologi: **ISO/IEC 30107-3**.

**Pasif**:
- MiniFASNetV2-SE ONNX (facenox/face-antispoof-onnx), input 128×128.
- **Ensemble multi-skala** ala Silent-Face-Anti-Spoofing: crop wajah pada 2–3 skala (mis. 1.0×, 2.7×, 4.0× bbox) → rata-rata probabilitas. Skala besar menangkap tepi kertas/bezel layar.
- Fine-tune pada data internal (wajah Indonesia, kamera HP kelas menengah-bawah) memakai skrip training Silent-Face.
- Dijalankan pada beberapa frame, bukan satu.

**Aktif** (dibangun sendiri):
- Server membangkitkan **nonce + urutan challenge acak** (mis. `turn_left → blink → turn_right`), sekali pakai, berumur pendek.
- Verifikasi di server: head pose dari landmark YuNet, kedip dari perubahan landmark/area mata, urutan dan waktu sesuai challenge.
- Opsional **flash challenge**: layar memancarkan urutan warna acak; server mengecek pantulan warna di wajah sesuai urutan nonce (sulit dipalsukan oleh video replay maupun injeksi yang tidak real-time).

**Output**: `liveness_score`, `liveness_passed`, `attack_type_hint`.

### 6.7 Injection Attack & Deepfake Detection

| Lapisan | Mekanisme |
|---|---|
| Device attestation | Android Play Integrity API, iOS App Attest — diverifikasi di server |
| Lingkungan | Deteksi emulator, root/jailbreak, hooking framework |
| Virtual camera (Web) | Daftar & properti device kamera, konsistensi `MediaStreamTrack` capabilities/settings, challenge ke driver kamera (konsep arXiv 2512.10653) |
| Payload binding | Frame ditandatangani SDK dengan kunci sesi + nonce + timestamp |
| Konsistensi temporal | Frame duplikat, frame rate/jitter tidak wajar |
| Challenge coupling | Respons gerakan/flash harus muncul di frame yang tepat relatif terhadap nonce |
| Deepfake classifier | Arsitektur dipilih lewat DeepfakeBench; **dilatih ulang** pada data berlisensi komersial karena DeepfakeBench CC BY-NC |

> Attestation di Web jauh lebih lemah daripada di mobile native. Untuk use case risiko tinggi, wajibkan SDK native; hasil menyertakan `capture_channel` agar klien tahu tingkat jaminannya.

### 6.8 Face Comparison (Selfie ↔ Foto KTP)

- **Model v1**: SFace ONNX (Apache-2.0), embedding L2-normalized, skor cosine similarity.
- **Upgrade path**: ArcFace/AdaFace-family yang berlisensi komersial (dilatih sendiri atau dilisensikan) — AdaFace khususnya relevan karena dirancang untuk gambar kualitas rendah seperti foto KTP. Selama belum berlisensi, AdaFace & InsightFace hanya dipakai sebagai **pembanding akurasi** di set uji.
- **Tantangan foto KTP**: kecil, laminasi memantul, foto lama. Mitigasi:
  - quality-aware threshold (pakai skor eDifFIQA foto KTP)
  - agregat beberapa frame selfie terbaik (median top-3)
  - kalibrasi pada pasangan **foto dokumen ↔ selfie**, bukan selfie ↔ selfie
- **Tiga zona ambang** dari kurva DET set validasi:

```
skor < T_reject             → mismatch   → reject
T_reject ≤ skor < T_accept  → borderline → manual_review
skor ≥ T_accept             → match
```

### 6.9 Duplicate & Fraud Check (1:N)

- Embedding wajah terenkripsi di vector index per tenant (pgvector / Qdrant).
- Cek terhadap: identitas lain yang sudah terverifikasi (satu wajah, banyak NIK), blocklist wajah/dokumen fraud, NIK sama dengan wajah berbeda, dokumen sama (SHA-256/pHash) di sesi lain.
- Karena tidak ada Dukcapil, **dedup adalah pertahanan utama** terhadap NIK karangan yang dipakai berulang.

---

## 7. Decision Engine & Risk Scoring

- **Hard rules** dievaluasi lebih dulu dan tidak bisa dikalahkan skor lain.
- **Soft signals** digabung menjadi `risk_score` (0–100).
- Policy per tenant, **versioned**, agar keputusan lama dapat direproduksi.

```yaml
policy_id: default-financial
version: 1
hard_rules:
  - if: liveness.passed == false              then: reject   reason: LIVENESS_FAILED
  - if: injection.detected == true            then: reject   reason: INJECTION_DETECTED
  - if: doc.forgery_score >= 0.90             then: reject   reason: DOCUMENT_FORGED
  - if: doc.recapture == true                 then: reject   reason: DOCUMENT_RECAPTURED
  - if: face_match.band == "mismatch"         then: reject   reason: FACE_MISMATCH
  - if: nik.valid == false                    then: reject   reason: NIK_INVALID
  - if: dedup.hits_other_identity > 0         then: review   reason: DUPLICATE_FACE
  - if: module.error == true                  then: review   reason: MODULE_ERROR   # fail closed
soft_signals:
  face_match.similarity:   { weight: 0.40 }
  liveness.score:          { weight: 0.30 }
  doc.forgery_score:       { weight: 0.20, invert: true }
  ocr.consistency:         { weight: 0.10 }
thresholds:
  approve_if_risk_below: 20
  reject_if_risk_above: 70
```

| Reason code | Arti |
|---|---|
| `LIVENESS_FAILED` | Presentation attack terdeteksi |
| `INJECTION_DETECTED` | Stream tidak berasal dari kamera fisik |
| `FACE_MISMATCH` / `FACE_BORDERLINE` | Selfie tidak cocok / ragu-ragu |
| `DOCUMENT_FORGED` | Indikasi kuat pemalsuan |
| `DOCUMENT_RECAPTURED` | Dokumen difoto dari layar/cetakan |
| `NIK_INVALID` | Struktur NIK / kode wilayah tidak valid |
| `NIK_DOB_MISMATCH` / `NIK_GENDER_MISMATCH` | NIK tidak konsisten dengan field tercetak |
| `DUPLICATE_FACE` / `DUPLICATE_DOCUMENT` | Wajah/dokumen sudah dipakai identitas lain |
| `LOW_QUALITY` | Kualitas tidak cukup untuk keputusan |
| `MODULE_ERROR` | Modul gagal → fail closed |

---

## 8. Model Integrasi (API, SDK, Webhook)

| Mode | Cocok untuk | Effort klien |
|---|---|---|
| **A. Hosted Flow** | Ingin cepat live | Redirect / iframe / WebView + webhook |
| **B. SDK + API** | UI menyatu dengan brand | Pasang SDK, panggil `start(sessionToken)` |
| **C. API murni** | Sistem capture sendiri (kiosk, back-office) | Upload langsung (jaminan liveness/injection lebih rendah, ditandai di hasil) |

### 8.1 Autentikasi

- **Server-to-server**: API key + **HMAC-SHA256 request signing** (`X-Signature`, `X-Timestamp`), atau OAuth2 client credentials; opsional mTLS.
- **SDK**: tidak pernah memegang API key, hanya **session token** berumur pendek (PASETO, ~15 menit) yang terbatas ke satu sesi.

```
Backend klien ──(API key)──► POST /v1/sessions ──► session_token
Backend klien ──► kirim session_token ke frontend/app
SDK ──(session_token)──► upload capture
```

### 8.2 REST API (v1)

Base URL `https://api.<domain>/v1` · JSON · Error: RFC 9457 Problem Details · Semua `POST` mendukung `Idempotency-Key`.

| Method | Endpoint | Fungsi | Auth |
|---|---|---|---|
| `POST` | `/sessions` | Buat sesi | API key |
| `GET` | `/sessions/{id}` | Status ringkas | API key |
| `GET` | `/sessions/{id}/result` | Hasil lengkap | API key |
| `POST` | `/sessions/{id}/cancel` | Batalkan | API key |
| `DELETE` | `/sessions/{id}/data` | Hapus data biometrik | API key |
| `GET` | `/sessions/{id}/challenge` | Nonce + urutan challenge liveness | Session token |
| `POST` | `/sessions/{id}/document` | Upload dokumen | Session token |
| `POST` | `/sessions/{id}/selfie` | Upload frame selfie/liveness | Session token |
| `POST` | `/sessions/{id}/submit` | Selesai capture | Session token |
| `POST` | `/verify/face-match` | Utilitas 1:1 | API key |
| `POST` | `/verify/document` | Utilitas OCR + validasi + forgery | API key |
| `POST` | `/verify/nik` | Utilitas validasi struktur NIK | API key |

**Buat sesi:**

```http
POST /v1/sessions
Authorization: Bearer sk_live_xxx
X-Timestamp: 1765330000
X-Signature: 3f9a...      # HMAC-SHA256(secret, method + path + timestamp + body)
Idempotency-Key: 7d1c2e0a-...
Content-Type: application/json

{
  "reference_id": "user-12345",
  "workflow": "ktp_selfie",
  "document_types": ["ktp_el"],
  "redirect_url": "https://app.klien.com/kyc/done",
  "webhook_url": "https://api.klien.com/webhooks/ekyc",
  "locale": "id-ID"
}
```

```json
{
  "id": "ses_01JF3K8Z9Q",
  "status": "created",
  "session_token": "v4.public.eyJ...",
  "hosted_url": "https://verify.<domain>/s/ses_01JF3K8Z9Q",
  "expires_at": "2026-12-10T10:15:00Z"
}
```

**Hasil:**

```json
{
  "id": "ses_01JF3K8Z9Q",
  "status": "approved",
  "decision": {
    "outcome": "approved",
    "risk_score": 12,
    "reason_codes": [],
    "policy": "default-financial@1"
  },
  "document": {
    "type": "ktp_el",
    "fields": {
      "nik":        { "value": "3171xxxxxxxxxxxx", "confidence": 0.99 },
      "name":       { "value": "BUDI SANTOSO",     "confidence": 0.97 },
      "birth_date": { "value": "1995-04-12",       "confidence": 0.98 }
    },
    "validation": {
      "nik_structure": "pass",
      "nik_region": "pass",
      "nik_dob_consistency": "pass",
      "nik_gender_consistency": "pass",
      "registry_verified": false
    },
    "forgery": { "score": 0.04, "recapture": false, "signals": [] }
  },
  "face": {
    "quality":   { "selfie": 0.81, "document": 0.55 },
    "liveness":  { "passed": true, "score": 0.98, "method": ["passive", "active"] },
    "injection": { "detected": false, "capture_channel": "android_native" },
    "match":     { "similarity": 0.71, "band": "match" }
  },
  "duplicates": { "hits": 0 },
  "models": {
    "face_detection": "yunet@2023mar",
    "face_recognition": "sface@2021dec",
    "liveness": "minifasnetv2-se@…"
  },
  "completed_at": "2026-12-10T10:03:41Z"
}
```

`registry_verified: false` selalu dikirim agar klien tidak mengira NIK sudah dicek ke database resmi. PII di response dapat dimasking per tenant.

### 8.3 Webhook

```http
POST https://api.klien.com/webhooks/ekyc
X-Ekyc-Event: session.completed
X-Ekyc-Timestamp: 1765330221
X-Ekyc-Signature: v1=5b2c...   # HMAC-SHA256(webhook_secret, timestamp + "." + body)

{ "event": "session.completed", "session_id": "ses_01JF3K8Z9Q", "status": "approved" }
```

- Hanya ringkasan; detail via `GET /result`.
- Retry eksponensial (1m, 5m, 30m, 2j, 12j) + dead-letter queue.
- Klien wajib verifikasi signature & tolak timestamp > 5 menit.
- Event: `session.submitted`, `session.completed`, `session.manual_review`, `session.reviewed`, `session.expired`.

### 8.4 SDK

| Platform | Teknologi | Isi |
|---|---|---|
| Web | TypeScript + WASM (dari `ekyc-core`) | Kamera, overlay, quality check lokal, challenge liveness, sinyal virtual camera |
| Android | Kotlin, CameraX | + Play Integrity, deteksi root/emulator |
| iOS | Swift, AVFoundation | + App Attest, deteksi jailbreak |
| Flutter / React Native | Wrapper SDK native | API seragam |

```ts
import { Ekyc } from "@ekyc/web-sdk";

const result = await Ekyc.start({
  sessionToken,               // dari backend klien
  container: "#kyc-root",
  locale: "id-ID",
});
// result.status === "submitted" → tunggu webhook di backend
```

`ekyc-core` (validasi NIK + tabel wilayah ringkas, quality check ringan, format payload) dikompilasi ke **WASM** (Web) dan **UniFFI** (Android/iOS), sehingga aturan validasi sama di semua platform.

### 8.5 Integrasi Lain

- **gRPC** (`tonic`) untuk klien internal.
- **OpenAPI 3.1** dari kode (`utoipa`) → klien bisa membangkitkan SDK backend (Java, Go, PHP, Python, Node).
- **Sandbox** dengan gambar uji sintetis yang menghasilkan outcome deterministik.

---

## 9. Keamanan

### 9.1 Threat Model

| Ancaman | Mitigasi |
|---|---|
| Foto/video/topeng di depan kamera | PAD pasif + aktif (§6.6) |
| Virtual camera / emulator / deepfake stream | Attestation, injection detection, payload signing (§6.7) |
| Dokumen palsu / diedit / difoto dari layar | Forgery & recapture detection (§6.4) |
| NIK karangan yang strukturnya valid | Konsistensi field, forgery detection, dedup 1:N (§6.9) |
| Replay request | Nonce sekali pakai, timestamp window, idempotency |
| Pencurian API key dari aplikasi | API key tidak pernah di klien; session token berumur pendek |
| Kebocoran database | Envelope encryption, kunci per tenant di KMS, embedding terenkripsi |
| Penyalahgunaan oleh reviewer | RBAC, akses tercatat, masking default, four-eyes untuk ekspor |
| Brute-force / enumerasi | Rate limit per IP/tenant/sesi, ID non-sekuensial (ULID) |
| Upload file berbahaya | Magic bytes, decode dengan batas, batas ukuran & dimensi |
| Adversarial attack ke model | Ensemble, multi-skala, monitoring drift skor |
| Model berlisensi non-komersial terbawa ke produksi | Manifest + penolakan load saat startup (§5.3) |
| Model ONNX diganti/dirusak | Verifikasi SHA-256 dari manifest saat startup |

### 9.2 Kontrol Teknis

- **Transport**: TLS 1.3 (`rustls`), HSTS, opsional mTLS & certificate pinning di SDK mobile.
- **At-rest**: envelope encryption (DEK AES-256-GCM per objek, KEK per tenant di KMS/Vault), rotasi KEK.
- **Logging**: tidak mencatat gambar, NIK lengkap, atau token. Tipe `Redacted<T>` yang `Debug`/`Display`-nya `***`.
- **Audit log**: append-only dengan hash chain.
- **Memory safety**: `unsafe` hanya di boundary FFI ONNX Runtime, diisolasi di `ekyc-inference`. `zeroize` untuk buffer sensitif.
- **Supply chain**: `cargo audit`, `cargo deny`, SBOM, model manifest + checksum.
- **Pengujian**: fuzzing parser gambar & payload (`cargo fuzz`), pentest eksternal sebelum go-live.

---

## 10. Privasi & Kepatuhan Regulasi

> Panduan desain, **bukan nasihat hukum**.

| Area | Acuan | Implikasi desain |
|---|---|---|
| Pelindungan data pribadi | UU No. 27 Tahun 2022 (UU PDP) | Biometrik = data pribadi spesifik → dasar pemrosesan, consent, minimisasi, hak hapus, notifikasi insiden, DPIA |
| Sektor jasa keuangan | Ketentuan OJK & BI terkait APU-PPT / identifikasi nasabah elektronik | Bila klien adalah LJK, regulasi mungkin mensyaratkan verifikasi ke data kependudukan — **di luar lingkup sistem ini**, klien perlu memenuhinya terpisah |
| PAD | ISO/IEC 30107-3 | Metodologi uji liveness, APCER/BPCER |
| Injection | CEN/TS 18099 | Metodologi uji injection attack |
| Keamanan informasi | ISO/IEC 27001 | Kontrol akses, insiden, change management |
| Lisensi pihak ketiga | Lisensi tiap model/dataset (§5.3) | Atribusi CC-BY, larangan bobot non-komersial |

**Fitur privasi bawaan**: layar consent (versi teks tercatat), retensi per tenant (gambar mentah dihapus otomatis setelah N hari), `DELETE /sessions/{id}/data`, ekspor data subjek.

---

## 11. Stack Teknologi Rust

| Kebutuhan | Crate / Tool |
|---|---|
| Async runtime | `tokio` |
| HTTP | `axum`, `tower`, `tower-http` |
| gRPC | `tonic` (opsional) |
| ML inference | `ort` (ONNX Runtime: CPU, CUDA, TensorRT, CoreML, OpenVINO) |
| Tensor | `ndarray` |
| Image | `image`, `fast_image_resize`, `imageproc`; `opencv` binding opsional |
| FFT (recapture) | `rustfft` |
| EXIF | `kamadak-exif` |
| MRZ | `mrz` |
| Database | `sqlx` (PostgreSQL), `pgvector` / `qdrant-client` |
| Queue / cache | `redis` (Streams) atau `async-nats` |
| Storage | `aws-sdk-s3` / `object_store` |
| Serialisasi & validasi | `serde`, `serde_json`, `toml`, `garde` |
| OpenAPI | `utoipa`, `utoipa-swagger-ui` |
| Kripto | `rustls`, `aws-lc-rs`/`ring`, `aes-gcm`, `hmac`, `sha2`, `zeroize`, `argon2` |
| Token | `pasetors` |
| Error | `thiserror`, `anyhow` |
| Observability | `tracing`, `opentelemetry`, `metrics` + Prometheus |
| ID | `ulid` |
| Mobile / Web | `uniffi`, `wasm-bindgen`, `wasm-pack` |
| Testing | `cargo nextest`, `insta`, `proptest`, `cargo fuzz`, `criterion` |
| Supply chain | `cargo audit`, `cargo deny` |

**Referensi kode Rust dari riset**: `face_id-rs` (SCRFD/ArcFace + alignment di atas `ort`), `usls` (wrapper `ort` multi-model, DB/SVTR OCR), `ocrs` (OCR murni Rust, pembanding).

**Sisi ML (Python, di luar binary)**: fine-tune MiniFASNet (skrip Silent-Face), training CNN recapture & klasifikasi dokumen, evaluasi (photoholmes, DeepfakeBench sebagai harness), ekspor ONNX, kuantisasi INT8/FP16.

---

## 12. Struktur Proyek (Cargo Workspace)

```
ekyc/
├── Cargo.toml
├── EKYC_SYSTEM_DESIGN.md
├── crates/
│   ├── ekyc-core/          # tipe domain, validator NIK, reason codes (WASM/UniFFI-friendly)
│   ├── ekyc-wilayah/       # tabel kode wilayah (snapshot + historis) dari cahyadsn/wilayah
│   ├── ekyc-imaging/       # decode aman, quality metrics, perspektif, alignment, FFT, ELA
│   ├── ekyc-inference/     # wrapper ort, session pool, model manifest & license gate (satu-satunya unsafe/FFI)
│   ├── ekyc-document/      # klasifikasi, OCR (PP-OCR), parser KTP, forgery & recapture
│   ├── ekyc-face/          # YuNet, eDifFIQA, MiniFASNet, liveness aktif, injection, SFace, dedup
│   ├── ekyc-decision/      # policy engine, risk scoring
│   ├── ekyc-storage/       # Postgres, S3, vector index, envelope encryption
│   └── ekyc-security/      # HMAC, PASETO, Redacted<T>, audit hash chain
├── services/
│   ├── api/                # axum gateway + session service
│   ├── worker/             # inference worker
│   ├── webhook/            # webhook dispatcher
│   └── review-console-api/
├── sdk/ {web, android, ios, flutter, react-native}
├── models/
│   └── manifest.toml       # nama, versi, sha256, sumber, lisensi, commercial_ok
├── ml/                     # Python: fine-tune, training, evaluasi, ekspor ONNX
├── third_party/
│   └── NOTICES.md          # atribusi (CC-BY eDifFIQA, Apache NOTICE, dll.)
├── policies/
├── migrations/
├── deploy/
├── docs/                   # OpenAPI, panduan integrasi, ADR
└── tests/
    ├── integration/
    ├── fixtures/           # gambar uji sintetis (tanpa data orang asli)
    └── red-team/           # skenario serangan
```

---

## 13. Model Data

```sql
CREATE TABLE tenants (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  kek_ref         TEXT NOT NULL,
  retention_days  INT  NOT NULL DEFAULT 30,
  default_policy  TEXT NOT NULL
);

CREATE TABLE api_credentials (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT REFERENCES tenants(id),
  key_prefix      TEXT NOT NULL,
  secret_hash     TEXT NOT NULL,          -- argon2id
  scopes          TEXT[] NOT NULL,
  revoked_at      TIMESTAMPTZ
);

CREATE TABLE wilayah (                    -- impor dari cahyadsn/wilayah
  kode            TEXT NOT NULL,          -- '31', '31.71', '31.71.01'
  nama            TEXT NOT NULL,
  tingkat         SMALLINT NOT NULL,      -- 1 prov, 2 kab/kota, 3 kec
  berlaku_sejak   TEXT NOT NULL,          -- versi Kepmendagri
  berlaku_hingga  TEXT,                   -- NULL = masih berlaku
  PRIMARY KEY (kode, berlaku_sejak)
);

CREATE TABLE sessions (
  id              TEXT PRIMARY KEY,       -- ULID
  tenant_id       TEXT REFERENCES tenants(id),
  reference_id    TEXT,
  workflow        TEXT NOT NULL,
  status          TEXT NOT NULL,
  policy_version  TEXT,
  challenge_nonce BYTEA,
  capture_channel TEXT,                   -- web, android_native, ios_native, api
  expires_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE artifacts (
  id              TEXT PRIMARY KEY,
  session_id      TEXT REFERENCES sessions(id),
  kind            TEXT NOT NULL,          -- doc_front, selfie_frame
  object_key      TEXT NOT NULL,
  sha256          BYTEA NOT NULL,
  phash           BIGINT,
  wrapped_dek     BYTEA NOT NULL,
  delete_after    TIMESTAMPTZ NOT NULL
);

CREATE TABLE check_results (
  id              TEXT PRIMARY KEY,
  session_id      TEXT REFERENCES sessions(id),
  module          TEXT NOT NULL,
  model_name      TEXT NOT NULL,
  model_version   TEXT NOT NULL,
  model_sha256    BYTEA NOT NULL,
  score           REAL,
  passed          BOOLEAN,
  details         JSONB NOT NULL,         -- PII dienkripsi field-level
  latency_ms      INT
);

CREATE TABLE decisions (
  session_id      TEXT PRIMARY KEY REFERENCES sessions(id),
  outcome         TEXT NOT NULL,
  risk_score      INT NOT NULL,
  reason_codes    TEXT[] NOT NULL,
  decided_by      TEXT NOT NULL           -- 'engine' atau reviewer id
);

CREATE TABLE audit_log (
  seq             BIGSERIAL PRIMARY KEY,
  tenant_id       TEXT,
  actor           TEXT NOT NULL,
  action          TEXT NOT NULL,
  target          TEXT NOT NULL,
  payload_hash    BYTEA NOT NULL,
  prev_hash       BYTEA NOT NULL,
  entry_hash      BYTEA NOT NULL
);
```

---

## 14. Akurasi: Metrik, Evaluasi & Kalibrasi

### 14.1 Metrik per Modul

| Modul | Metrik | Target awal (direvisi setelah evaluasi) |
|---|---|---|
| Face match | FMR, FNMR, kurva DET (dokumen ↔ selfie) | FNMR ≤ 3% pada FMR = 1:10.000 |
| Liveness | APCER, BPCER (ISO/IEC 30107-3) | APCER ≤ 1%, BPCER ≤ 3% |
| Injection | Detection rate pada skenario red-team | 100% pada skenario virtual camera yang diketahui |
| Forgery / recapture | Precision/recall per jenis serangan, AUC | Recall ≥ 95% untuk screen recapture |
| OCR | Field accuracy, CER | NIK exact-match ≥ 99% pada gambar lolos quality gate |
| Validator NIK | Test case vs validator rujukan | 100% sesuai pada test suite |
| End-to-end | Auto-approve, manual review rate, fraud lolos | Review rate < 10% |

> Angka akurasi yang dilaporkan repo upstream (mis. 98,20% accuracy MiniFASNetV2-SE di CelebA-Spoof) **tidak** dipakai sebagai klaim produk. Semua angka harus diukur ulang pada data Indonesia dan kondisi HP nyata.

### 14.2 Proses Evaluasi

1. **Dataset internal** dengan consent: KTP ↔ selfie dari berbagai usia, jenis kelamin, warna kulit, pencahayaan, jenis HP.
2. **Dataset serangan** (red-team): cetak foto, layar, video replay, topeng, deepfake, virtual camera, KTP diedit, KTP difoto dari layar/fotokopi.
3. **Bake-off model**: SFace vs AdaFace vs ArcFace pada set yang sama → besarnya selisih akurasi menentukan apakah lisensi komersial AdaFace/ArcFace layak dibeli.
4. **Kalibrasi ambang** di set validasi, dikunci, lalu diuji di set test terpisah.
5. **Analisis bias**: FMR/FNMR per kelompok demografis; selisih besar = blocker rilis.
6. **Validator NIK**: test suite diturunkan dari kasus di bensondevs/indonesian-ktp, klepon46/nik-validator, dan `nik_validator` (Dart), ditambah kasus wilayah hasil pemekaran.
7. **Shadow mode** sebelum go-live.

### 14.3 Monitoring Produksi

Distribusi skor per modul (drift), umpan balik reviewer & fraud terkonfirmasi → dataset retraining, rilis model via canary + rollback dari model registry.

---

## 15. Deployment & Operasional

- **Container**: multi-stage, binary statis di atas distroless; image worker GPU terpisah.
- **Orkestrasi**: Kubernetes + Helm; HPA berdasarkan panjang antrian.
- **Model**: diunduh dari registry internal saat startup, diverifikasi SHA-256 & `commercial_ok`, di-warm-up sebelum readiness probe lulus.
- **Dev lokal**: `docker compose up` → Postgres + Redis + MinIO + api + worker (model CPU).
- **Environment**: `sandbox` (model mock deterministik), `staging`, `production`.
- **Backup/DR**: Postgres PITR, object storage versioning; target RPO ≤ 15 menit, RTO ≤ 1 jam.
- **Update data wilayah**: job berkala menarik rilis baru cahyadsn/wilayah, disimpan sebagai versi baru (versi lama tetap valid untuk NIK historis).

---

## 16. Observability

- **Tracing**: OpenTelemetry, satu trace per sesi (api → queue → worker → decision).
- **Metrik**: latency per modul (p50/p95/p99), error rate, queue depth, outcome rate per tenant, distribusi skor per model+versi.
- **Alert**: lonjakan reject rate, lonjakan injection detection, webhook failure, model gagal load.
- **Fraud dashboard**: pola serangan per waktu, device, IP/ASN, tenant.

---

## 17. Roadmap Implementasi

| Fase | Durasi indikatif | Hasil |
|---|---|---|
| **0. Fondasi** | 2 minggu | Workspace, CI (fmt, clippy, test, audit, deny), API skeleton, auth, sesi, storage terenkripsi, OpenAPI, model manifest + license gate |
| **1. MVP** | 4–6 minggu | `ekyc-wilayah` + validator NIK, quality check, PP-OCR + parser KTP, YuNet + eDifFIQA, SFace 1:1, MiniFASNet pasif, decision engine, webhook, Web SDK dasar |
| **2. Anti-fraud** | 4–6 minggu | Liveness aktif + nonce, forgery (ELA, noise residual, pHash, template), CNN recapture v1, injection detection Web, dedup 1:N, review console |
| **3. Mobile** | 3–4 minggu | SDK Android/iOS + attestation, Flutter/RN wrapper |
| **4. Evaluasi & hardening** | 3–4 minggu | Bake-off model wajah, fine-tune MiniFASNet, analisis bias, red-team, pentest, load test, audit lisensi final |
| **5. Produksi** | berkelanjutan | Shadow mode → canary → GA; upgrade model wajah sesuai hasil bake-off; paspor (MRZ) |

---

## 18. Risiko & Keterbatasan

| Risiko | Dampak | Mitigasi |
|---|---|---|
| **Tanpa Dukcapil**, NIK tidak bisa dipastikan terdaftar | NIK karangan yang strukturnya benar lolos validasi struktur | Forgery/recapture detection, konsistensi field, dedup 1:N; field `registry_verified: false` di hasil; komunikasikan ke klien |
| Model recognition berlisensi bersih (SFace) kurang akurat | FNMR lebih tinggi, review rate naik | Bake-off; beli lisensi AdaFace/ArcFace atau latih sendiri bila selisihnya signifikan |
| Bobot open-source berlisensi non-komersial (AdaFace, InsightFace, TruFor, DeepfakeBench) | Pelanggaran lisensi | Manifest + license gate saat startup; hanya dipakai di lingkungan evaluasi |
| Lisensi data/dataset belum jelas (data wilayah, CelebA-Spoof, WIDER FACE, DLC-2021) | Risiko hukum | Review legal sebelum produksi; dataset internal dengan consent sebagai prioritas |
| Model akurasi tertinggi Silent-Face tidak open-source | Akurasi PAD pasif bawaan terbatas | Ensemble multi-skala + fine-tune + liveness aktif |
| Tidak ada OSS matang untuk recapture & injection | Effort pengembangan sendiri | Dianggarkan di Fase 2; acuan paper & standar |
| Repo kecil/personal tidak terawat (usls, face_id-rs) | Bug, berhenti update | Dipakai sebagai acuan kode, bukan dependensi inti; `ort` dipakai langsung |
| Web SDK mudah dimanipulasi | Injection attack | SDK native untuk use case risiko tinggi; `capture_channel` di hasil |
| Bias demografis | Diskriminasi, risiko hukum | Evaluasi per kelompok sebagai gate rilis |
| Tidak ada sistem yang 100% akurat | — | Selalu ada manual review & proses banding |

---

## 19. Lampiran

### 19.1 Glosarium

| Istilah | Arti |
|---|---|
| **FMR / FAR** | Orang berbeda dianggap sama |
| **FNMR / FRR** | Orang sama dianggap berbeda |
| **APCER** | Serangan dianggap asli |
| **BPCER** | Orang asli dianggap serangan |
| **PAD** | Presentation Attack Detection (liveness) |
| **Injection attack** | Gambar/video disuntikkan langsung ke pipeline, melewati kamera fisik |
| **Recapture** | Dokumen difoto ulang dari layar atau cetakan |
| **DET curve** | FMR vs FNMR di berbagai ambang |
| **DEK / KEK** | Data Encryption Key / Key Encryption Key |

### 19.2 Contoh Skeleton Rust

```rust
// crates/ekyc-core/src/nik.rs
use chrono::NaiveDate;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum NikError {
    #[error("NIK harus 16 digit angka")]
    Format,
    #[error("tanggal lahir di NIK tidak valid")]
    BirthDate,
    #[error("kode wilayah tidak dikenal: {0}")]
    Region(String),
    #[error("nomor urut tidak boleh 0000")]
    Serial,
}

#[derive(Debug, Clone)]
pub struct NikInfo {
    pub province: String,   // "31"
    pub regency: String,    // "3171"
    pub district: String,   // "317101"
    pub day: u32,
    pub month: u32,
    pub yy: u32,            // 2 digit; abad ditentukan pemanggil
    pub is_female: bool,
}

pub trait RegionLookup {
    fn exists(&self, code: &str) -> bool; // termasuk kode historis
}

pub fn parse_nik(s: &str, regions: &impl RegionLookup) -> Result<NikInfo, NikError> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NikError::Format);
    }
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap();

    let (province, regency, district) = (&s[0..2], &s[0..4], &s[0..6]);
    for code in [province, regency, district] {
        if !regions.exists(code) {
            return Err(NikError::Region(code.to_owned()));
        }
    }

    let mut day = num(6..8);
    let is_female = day > 40;
    if is_female {
        day -= 40;
    }
    let (month, yy) = (num(8..10), num(10..12));
    // Cek tanggal valid pada salah satu abad (1900/2000); abad pasti ditentukan
    // saat dicocokkan dengan TTL tercetak.
    let valid = [1900, 2000]
        .iter()
        .any(|c| NaiveDate::from_ymd_opt((c + yy) as i32, month, day).is_some());
    if !valid {
        return Err(NikError::BirthDate);
    }
    if &s[12..16] == "0000" {
        return Err(NikError::Serial);
    }

    Ok(NikInfo {
        province: province.into(),
        regency: regency.into(),
        district: district.into(),
        day,
        month,
        yy,
        is_female,
    })
}
```

```rust
// crates/ekyc-inference/src/manifest.rs
#[derive(serde::Deserialize)]
pub struct ModelEntry {
    pub name: String,
    pub version: String,
    pub file: String,
    pub sha256: String,
    pub weights_license: String,
    pub commercial_ok: bool,
}

pub fn verify_for_production(entry: &ModelEntry, bytes: &[u8]) -> anyhow::Result<()> {
    use sha2::{Digest, Sha256};
    anyhow::ensure!(
        entry.commercial_ok,
        "model {} ({}) tidak disetujui untuk penggunaan komersial",
        entry.name,
        entry.weights_license
    );
    let actual = hex::encode(Sha256::digest(bytes));
    anyhow::ensure!(actual == entry.sha256, "checksum model {} tidak cocok", entry.name);
    Ok(())
}
```

```rust
// crates/ekyc-face/src/matcher.rs
pub enum MatchBand { Match, Borderline, Mismatch }

pub struct FaceMatcher {
    model: ekyc_inference::Model, // SFace v1; bisa diganti model lain via manifest
    t_accept: f32,                // dari kalibrasi DET
    t_reject: f32,
}

impl FaceMatcher {
    pub fn compare(&self, a: &AlignedFace, b: &AlignedFace) -> anyhow::Result<(f32, MatchBand)> {
        let ea = self.model.embed(a)?; // L2-normalized
        let eb = self.model.embed(b)?;
        let sim: f32 = ea.iter().zip(eb.iter()).map(|(x, y)| x * y).sum();
        let band = if sim >= self.t_accept {
            MatchBand::Match
        } else if sim >= self.t_reject {
            MatchBand::Borderline
        } else {
            MatchBand::Mismatch
        };
        Ok((sim, band))
    }
}
```

### 19.3 Keputusan Terbuka

1. **Model face recognition produksi**: tetap SFace, latih sendiri ArcFace-family pada data berlisensi, atau beli lisensi AdaFace (MSU) / InsightFace? → putuskan setelah bake-off Fase 4.
2. Target klien pertama: fintech/bank (ketat; regulasi mungkin mensyaratkan verifikasi kependudukan yang di luar lingkup) atau aplikasi umum?
3. SaaS, on-prem, atau keduanya?
4. Dokumen selain KTP-el di v1?
5. Sumber dataset internal (wajah + KTP + serangan) dan mekanisme consent-nya.
6. Siapa yang menandatangani review lisensi (`reviewed_by` di manifest)?

### 19.4 Daftar Sumber Riset

- opencv_zoo: https://github.com/opencv/opencv_zoo
- face_id-rs: https://github.com/RuurdBijlsma/face_id-rs
- usls: https://github.com/jamjamjon/usls
- AdaFace: https://github.com/mk-minchul/AdaFace
- eDifFIQA: https://github.com/LSIbabnikz/eDifFIQA
- CR-FIQA: https://github.com/fdbtrs/cr-fiqa
- Silent-Face-Anti-Spoofing: https://github.com/minivision-ai/Silent-Face-Anti-Spoofing
- face-antispoof-onnx: https://github.com/suriAI/face-antispoof-onnx
- age-decision-antispoof: https://github.com/credona/age-decision-antispoof
- FaceOnLive OpenKYC: https://github.com/FaceOnLive/OpenKYC
- DeepfakeBench: https://github.com/SCLBD/DeepfakeBench
- Virtual camera detection (arXiv 2512.10653): https://arxiv.org/abs/2512.10653v1
- RapidOCR: https://github.com/RapidAI/RapidOCR
- ocrs: https://github.com/robertknight/ocrs
- adibmuhamad/ekyc: https://github.com/adibmuhamad/ekyc
- KTP-OCR: https://github.com/YukaLangbuana/KTP-OCR
- cahyadsn/wilayah: https://github.com/cahyadsn/wilayah
- KODE-WILAYAH-KEPMENDAGRI-2025: https://github.com/yonatanyl/KODE-WILAYAH-KEPMENDAGRI-2025
- indonesian-ktp: https://github.com/bensondevs/indonesian-ktp
- nik-validator (Go): https://github.com/klepon46/nik-validator
- mrz crate: https://docs.rs/mrz
- photoholmes: https://github.com/photoholmes/photoholmes
- TruFor: https://github.com/grip-unina/TruFor
- ID Card PAD Systematic Review (arXiv 2511.06056): https://arxiv.org/html/2511.06056v1
- receipt-replay-ood: https://github.com/tehnix53/receipt-replay-ood
