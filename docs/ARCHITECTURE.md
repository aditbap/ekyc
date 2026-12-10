# Architecture — eKYC Rust

> Dokumen ini adalah **kontrak teknis** untuk implementasi. Desain "mengapa"-nya ada di [`../EKYC_SYSTEM_DESIGN.md`](../EKYC_SYSTEM_DESIGN.md). Kalau dokumen ini dan design doc bertentangan, **dokumen ini yang berlaku** dan design doc diperbarui.

---

## 1. Keputusan Baseline (default yang dipakai untuk eksekusi)

Keputusan terbuka di design doc §19.3 diberi default agar pekerjaan bisa jalan. Ubah lewat ADR di §12 bila perlu.

| # | Topik | Default v1 |
|---|---|---|
| D1 | Model face recognition | **SFace** (Apache-2.0). AdaFace/ArcFace hanya di lingkungan evaluasi |
| D2 | Policy default | Ketat (profil keuangan); tenant bisa melonggarkan |
| D3 | Deployment | Satu codebase, jalan sebagai SaaS **dan** on-prem (docker compose / Helm) |
| D4 | Dokumen | **KTP-el sisi depan saja**. Paspor (MRZ) di Fase 5 |
| D5 | Queue | **Redis Streams** (bukan NATS) — satu komponen lebih sedikit |
| D6 | Vector index | **pgvector** di Postgres yang sama (bukan Qdrant) |
| D7 | Object storage | S3 API; **MinIO** untuk dev & on-prem |
| D8 | Token sesi | **PASETO v4.public** (Ed25519) |
| D9 | Unit kerja worker | **Satu job = satu sesi**; DAG pipeline dijalankan di dalam worker |
| D10 | Runtime inference | **ONNX Runtime via `ort` 2.x**, CPU default, CUDA opsional via feature flag |
| D11 | Bahasa SDK pertama | **Web (TypeScript)**. Android/iOS di Fase 3 |
| D12 | Rust | Edition 2024, MSRV = stable saat Task T0.1, dipin di `rust-toolchain.toml` |

---

## 2. System Context (C4 Level 1)

```mermaid
flowchart LR
    EU[End user<br/>HP / browser] -->|capture KTP + selfie| SDK[eKYC SDK / Hosted Flow]
    CB[Backend klien] -->|API key + HMAC| API[(eKYC Platform)]
    SDK -->|session token| API
    API -->|webhook HMAC| CB
    REV[Reviewer internal] -->|SSO| API
    API --> KMS[(KMS / Vault)]
```

Aktor:
- **Backend klien** — membuat sesi, menerima webhook, mengambil hasil. Memegang API key.
- **End user** — hanya berinteraksi via SDK/hosted flow; memegang session token berumur pendek.
- **Reviewer** — menangani `manual_review`.

---

## 3. Container (C4 Level 2)

```mermaid
flowchart TB
    subgraph Edge
        API[api<br/>axum HTTP]
    end
    subgraph Async
        W[worker<br/>pipeline + ONNX]
        WH[webhook<br/>dispatcher]
    end
    subgraph Data
        PG[(PostgreSQL 16<br/>+ pgvector)]
        RD[(Redis 7<br/>Streams + rate limit)]
        S3[(MinIO / S3<br/>encrypted blobs)]
    end
    API -->|XADD jobs:pipeline| RD
    W -->|XREADGROUP| RD
    W -->|XADD jobs:webhook| RD
    WH -->|XREADGROUP| RD
    API --> PG
    W --> PG
    WH --> PG
    API -->|put/get| S3
    W -->|get| S3
    API -.->|wrap/unwrap DEK| KMS[(KMS)]
    W -.-> KMS
```

| Container | Binary | Port | Stateless | Skala |
|---|---|---|---|---|
| `api` | `services/api` | 8080 (public), 9090 (metrics) | ya | HPA CPU/RPS |
| `worker` | `services/worker` | 9091 (metrics) | ya | HPA panjang stream `jobs:pipeline` |
| `webhook` | `services/webhook` | 9092 (metrics) | ya | 1–2 replika |
| Review console | `services/api` (route `/internal/*`) + web UI terpisah | — | ya | — |

Review console API sengaja digabung ke `api` (route prefix `/internal`, auth terpisah) supaya v1 hanya punya 3 binary.

---

## 4. Crate Layout (C4 Level 3)

```
crates/
  ekyc-core        → domain types, NIK validator, reason codes, errors (no I/O, wasm-ok)
  ekyc-wilayah     → tabel kode wilayah tertanam (build.rs dari CSV), RegionLookup impl
  ekyc-security    → HMAC, PASETO, envelope crypto, Redacted<T>, audit hash chain
  ekyc-imaging     → decode aman, resize, warp/align, quality metrics, FFT, ELA, pHash
  ekyc-inference   → ort wrapper, SessionPool, ModelManifest, license gate
  ekyc-document    → doc classify, OCR (PP-OCR), KTP parser, forgery/recapture
  ekyc-face        → YuNet, eDifFIQA, MiniFASNet, active liveness, injection, SFace
  ekyc-decision    → policy (YAML) parse & eval, risk score
  ekyc-storage     → sqlx repos, S3 blob store, pgvector
  ekyc-pipeline    → orchestrator DAG: menyusun check dari crate di atas
services/
  api, worker, webhook
tools/
  ekyc-cli         → admin: buat tenant, API key, impor wilayah, cek manifest, eval run
```

### 4.1 Aturan dependensi (ditegakkan di CI dengan `cargo deny` bans + review)

```
ekyc-core ◄── semua
ekyc-wilayah ──► ekyc-core
ekyc-imaging ──► ekyc-core
ekyc-inference ──► ekyc-core
ekyc-document ──► ekyc-imaging, ekyc-inference, ekyc-wilayah, ekyc-core
ekyc-face ──► ekyc-imaging, ekyc-inference, ekyc-core
ekyc-decision ──► ekyc-core
ekyc-storage ──► ekyc-security, ekyc-core
ekyc-pipeline ──► document, face, decision, storage, security
services/* ──► pipeline, storage, security, decision
```

- `ekyc-core` **tidak boleh** bergantung pada tokio, sqlx, ort, atau I/O apa pun (dikompilasi ke WASM/UniFFI).
- Hanya `ekyc-inference` yang boleh memakai `unsafe` atau menyentuh `ort` langsung. Crate lain memakai trait-nya.
- Crate modul (`document`, `face`) **sinkron dan CPU-bound**. Async hanya di `pipeline`, `storage`, dan `services`.

---

## 5. Interface Inti (trait kontrak)

Semua trait di bawah ditulis di `ekyc-core` (kecuali yang butuh tipe imaging) agar modul bisa diganti dan dites dengan mock.

```rust
// ekyc-core::image
pub struct RgbImage { pub width: u32, pub height: u32, pub data: Vec<u8> } // RGB8, row-major

// ekyc-core::geometry
pub struct BBox { pub x: f32, pub y: f32, pub w: f32, pub h: f32 }
pub struct Landmarks5(pub [(f32, f32); 5]); // re, le, nose, rm, lm (urutan YuNet)

// ekyc-face
pub trait FaceDetector: Send + Sync {
    fn detect(&self, img: &RgbImage) -> Result<Vec<DetectedFace>, ModuleError>;
}
pub struct DetectedFace { pub bbox: BBox, pub landmarks: Landmarks5, pub score: f32 }

pub trait FaceQuality: Send + Sync {
    fn score(&self, aligned: &AlignedFace) -> Result<f32, ModuleError>; // makin tinggi makin baik
}

pub trait PassiveLiveness: Send + Sync {
    fn score(&self, img: &RgbImage, face: &DetectedFace) -> Result<f32, ModuleError>; // P(real)
}

pub trait FaceEmbedder: Send + Sync {
    fn embed(&self, aligned: &AlignedFace) -> Result<Embedding, ModuleError>; // L2-normalized
    fn model_id(&self) -> &ModelId;
}

// ekyc-document
pub trait OcrEngine: Send + Sync {
    fn recognize(&self, img: &RgbImage) -> Result<Vec<TextLine>, ModuleError>;
}
pub struct TextLine { pub text: String, pub confidence: f32, pub quad: [(f32, f32); 4] }

pub trait ForgerySignal: Send + Sync {
    fn name(&self) -> &'static str;
    fn evaluate(&self, doc: &NormalizedDocument) -> Result<SignalResult, ModuleError>;
}

// ekyc-pipeline
#[async_trait::async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> CheckId;
    fn depends_on(&self) -> &[CheckId];
    async fn run(&self, ctx: &CheckContext) -> CheckOutcome;
}
```

`CheckOutcome` selalu berisi: `check_id`, `status ∈ {pass, fail, inconclusive, error}`, `score: Option<f32>`, `reason_codes`, `details: serde_json::Value`, `model: Option<ModelRef>`, `latency_ms`. Error **tidak** pernah membuat pipeline panik; error → `status = error` → policy `MODULE_ERROR` → manual review (fail closed).

---

## 6. Pipeline DAG

```mermaid
flowchart TD
    I[integrity] --> DQ[doc_quality]
    DQ --> DC[doc_classify]
    DC --> OCR[ocr_extract]
    OCR --> NIK[nik_validate]
    DC --> FG[doc_forgery]
    DC --> DF[doc_face_crop]
    I --> SD[selfie_detect]
    SD --> SQ[selfie_quality]
    SD --> PL[passive_liveness]
    SD --> AL[active_liveness]
    I --> INJ[injection]
    DF --> FQ[doc_face_quality]
    SQ --> FM[face_match]
    FQ --> FM
    FM --> DD[dedup]
    NIK --> DD
    NIK & FG & PL & AL & INJ & FM & DD --> DEC[decision]
```

- Orchestrator menjalankan semua node yang dependensinya selesai secara paralel (`FuturesUnordered`).
- Node CPU-bound dibungkus `tokio::task::spawn_blocking` ke pool terbatas (`EKYC_INFERENCE_THREADS`).
- **Short-circuit**: jika `doc_quality` atau `selfie_detect` gagal dengan alasan retake, pipeline berhenti → status `rejected` dengan reason `LOW_QUALITY` (klien bisa membuat sesi baru).
- Timeout per node (default 10 s) dan per sesi (default 60 s) → `error`.

---

## 7. Alur Utama (Sequence)

### 7.1 Buat sesi → capture → submit

```mermaid
sequenceDiagram
    participant CB as Backend klien
    participant API as api
    participant SDK
    participant S3
    participant R as Redis
    participant W as worker
    participant WH as webhook

    CB->>API: POST /v1/sessions (API key + HMAC)
    API->>API: verify HMAC, idempotency
    API-->>CB: {id, session_token, hosted_url}
    CB->>SDK: session_token
    SDK->>API: GET /v1/sessions/{id}/challenge
    API-->>SDK: {nonce, steps[], expires_at}
    SDK->>API: POST /document (multipart, signed)
    API->>S3: put encrypted blob
    SDK->>API: POST /selfie (frames + nonce, signed)
    API->>S3: put encrypted blobs
    SDK->>API: POST /submit
    API->>R: XADD jobs:pipeline {session_id}
    API-->>SDK: 202 submitted
    W->>R: XREADGROUP
    W->>S3: get + decrypt
    W->>W: run DAG
    W->>API: (DB) simpan check_results + decision
    W->>R: XADD jobs:webhook
    WH->>R: XREADGROUP
    WH->>CB: POST webhook (HMAC)
    CB->>API: GET /v1/sessions/{id}/result
```

### 7.2 Manual review

```mermaid
sequenceDiagram
    participant RV as Reviewer
    participant API as api /internal
    participant DB as Postgres
    RV->>API: GET /internal/reviews?status=open
    RV->>API: POST /internal/reviews/{id}/claim
    API->>DB: lock row (claimed_by, claimed_at)
    RV->>API: GET /internal/reviews/{id} (gambar via signed URL 5 menit)
    RV->>API: POST /internal/reviews/{id}/decision {approved|rejected, note}
    API->>DB: decisions.decided_by = reviewer, audit_log
    API->>API: enqueue webhook session.reviewed
```

---

## 8. Data & Storage

### 8.1 PostgreSQL

Skema lengkap ada di migrasi `migrations/`; daftar tabel dan kolom kunci di design doc §13. Tambahan untuk implementasi:

| Tabel | Catatan implementasi |
|---|---|
| `idempotency_keys` | `(tenant_id, key)` PK, `request_hash`, `response_body`, `status_code`, `expires_at` (24 jam) |
| `reviews` | `session_id`, `status ∈ {open, claimed, done}`, `claimed_by`, `claimed_at` |
| `webhook_deliveries` | `id`, `session_id`, `event`, `attempt`, `next_attempt_at`, `last_status`, `last_error` |
| `face_embeddings` | `session_id`, `tenant_id`, `model_id`, `embedding vector(128)` (dimensi mengikuti model), `status ∈ {verified, blocked}` |
| `document_fingerprints` | `session_id`, `tenant_id`, `sha256`, `phash`, `nik_hash` (HMAC-SHA256 NIK dengan kunci tenant, bukan NIK mentah) |

Aturan:
- Semua query lewat `sqlx::query!`/`query_as!` (dicek saat compile, `SQLX_OFFLINE=true` di CI dengan `.sqlx/` ter-commit).
- Setiap tabel milik tenant punya kolom `tenant_id`; repository **mewajibkan** `TenantId` di setiap method.
- Embedding: index HNSW `vector_cosine_ops`. Satu kolom per `model_id` dimensi — ganti model = tabel/kolom baru + backfill, bukan campur dimensi.

### 8.2 Object storage

Key: `{tenant_id}/{session_id}/{artifact_id}.bin`. Isi = `nonce(12) || AES-256-GCM(ciphertext+tag)`. AAD = `tenant_id|session_id|artifact_id|kind`. DEK per artifact, di-wrap KEK tenant, `wrapped_dek` di tabel `artifacts`.

### 8.3 Redis

| Key / stream | Isi | Retensi |
|---|---|---|
| `jobs:pipeline` | `{session_id, tenant_id, attempt}` | MAXLEN ~100k |
| `jobs:webhook` | `{delivery_id}` | MAXLEN ~100k |
| `rl:{tenant}:{bucket}` | token bucket rate limit | TTL |
| `nonce:{session_id}` | challenge nonce aktif | TTL = TTL challenge |

Consumer group `workers`, `webhooks`. Pesan tidak di-ACK sampai hasil tersimpan di Postgres. Pesan pending > 5 menit di-`XAUTOCLAIM`. Setelah 3 attempt → status sesi `manual_review` dengan `MODULE_ERROR`.

Redis **bukan** sumber kebenaran: status sesi selalu di Postgres; Redis boleh hilang tanpa kehilangan data (job bisa di-requeue dari sesi berstatus `submitted`/`processing` yang basi oleh reaper job).

---

## 9. Keamanan — Detail Implementasi

| Kontrol | Implementasi |
|---|---|
| API key | Format `sk_{env}_{prefix8}_{secret32}`; simpan `argon2id(secret)`; lookup by prefix |
| Request signing | `X-Timestamp` (±300 s), `X-Signature = hex(HMAC-SHA256(secret, METHOD\n PATH\n TIMESTAMP\n SHA256(body)))`. Constant-time compare |
| Session token | PASETO v4.public, claims `{sid, tid, scope:["capture"], exp (≤15 m)}`, kunci Ed25519 di KMS, `kid` di footer untuk rotasi |
| Capture signing | SDK menerima `capture_key` (32 byte acak per sesi) bersama challenge; setiap upload mengirim `X-Capture-Mac = HMAC(capture_key, nonce ‖ sha256(file) ‖ ts)` |
| Upload | Maks 10 MB/gambar, maks 30 frame selfie, maks 4096×4096 px, magic bytes JPEG/PNG/WebP saja |
| Envelope crypto | trait `Kms { wrap(dek, tenant) ; unwrap(..) }`; impl `LocalKms` (dev, kunci dari file) dan `VaultTransitKms` |
| PII di log | `Redacted<T>`; lint `clippy::print_stdout`/`dbg_macro` = deny; test snapshot memastikan log tidak berisi pola NIK `\d{16}` |
| Audit | `audit_log` hash chain; `ekyc-cli audit verify` memvalidasi rantai |
| Model | `ModelManifest` + license gate + SHA-256 (design doc §5.3) |

---

## 10. Konfigurasi

Satu struct `Settings` per service, di-load dengan `figment`: default → `config/{env}.toml` → env var `EKYC_*`.

| Env var | Contoh | Service |
|---|---|---|
| `EKYC_ENV` | `dev` / `staging` / `prod` | semua |
| `EKYC_DATABASE_URL` | `postgres://ekyc:ekyc@localhost:5432/ekyc` | semua |
| `EKYC_REDIS_URL` | `redis://localhost:6379` | semua |
| `EKYC_S3_ENDPOINT` | `http://localhost:9000` | api, worker |
| `EKYC_S3_BUCKET` | `ekyc-artifacts` | api, worker |
| `EKYC_KMS` | `local:/secrets/kek` / `vault:https://…` | api, worker |
| `EKYC_PASETO_KEY` | `kms:paseto-ed25519` | api |
| `EKYC_MODELS_DIR` | `./models/bin` | worker |
| `EKYC_MODELS_MANIFEST` | `./models/manifest.toml` | worker |
| `EKYC_ALLOW_NONCOMMERCIAL_MODELS` | `false` (wajib false di prod; startup gagal bila true & env=prod) | worker |
| `EKYC_INFERENCE_THREADS` | `4` | worker |
| `EKYC_ORT_EP` | `cpu` / `cuda` | worker |
| `EKYC_LOG` | `info,ekyc=debug` | semua |
| `EKYC_OTLP_ENDPOINT` | `http://localhost:4317` | semua |

---

## 11. Error Model

```rust
// ekyc-core::error
#[derive(Debug, thiserror::Error)]
pub enum ModuleError {
    #[error("input invalid: {0}")]        InvalidInput(String),
    #[error("model failure: {0}")]        Model(String),
    #[error("timeout")]                   Timeout,
}

// services/api — dipetakan ke RFC 9457
pub enum ApiError {
    Unauthorized,            // 401 ekyc/unauthorized
    Forbidden,               // 403 ekyc/forbidden
    NotFound,                // 404 ekyc/not-found
    Conflict(&'static str),  // 409 ekyc/invalid-state | ekyc/idempotency-mismatch
    Validation(Vec<FieldError>), // 422 ekyc/validation
    PayloadTooLarge,         // 413 ekyc/payload-too-large
    RateLimited { retry_after: u32 }, // 429 ekyc/rate-limited
    Internal,                // 500 ekyc/internal (detail hanya di log, dengan trace_id)
}
```

Body error selalu `application/problem+json` dengan `type`, `title`, `status`, `detail`, `trace_id`.

---

## 12. Architecture Decision Records

ADR disimpan di `docs/adr/NNNN-judul.md` (format: Context, Decision, Consequences). ADR awal yang harus ditulis di Task T0.1:

| ADR | Judul |
|---|---|
| 0001 | Rust + ONNX Runtime untuk inference |
| 0002 | Satu job = satu sesi, DAG di dalam worker |
| 0003 | Redis Streams sebagai queue, Postgres sebagai sumber kebenaran |
| 0004 | pgvector untuk dedup 1:N |
| 0005 | SFace sebagai baseline face recognition karena lisensi |
| 0006 | License gate pada model manifest |
| 0007 | Tanpa verifikasi Dukcapil; `registry_verified=false` |
| 0008 | PASETO v4.public untuk session token |

---

## 13. Non-Functional Targets

| Atribut | Target v1 | Cara ukur |
|---|---|---|
| Latensi pipeline p95 | < 5 s (CPU 8 vCPU, 1 sesi = 1 KTP + 8 frame) | `criterion` + load test k6 |
| Latensi API sinkron p95 | < 150 ms (kecuali upload) | Prometheus histogram |
| Throughput | ≥ 20 sesi/menit/worker 8 vCPU | load test |
| Ketersediaan | 99,5% (v1) | uptime probe |
| Memori worker | < 2 GB RSS dengan semua model termuat | metrik proses |
| Cold start worker | < 20 s (load + warm-up model) | readiness probe |
