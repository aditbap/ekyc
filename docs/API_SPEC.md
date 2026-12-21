# API Specification — eKYC v1

> Kontrak HTTP publik. Sumber kebenaran mesin: `docs/openapi.json` (dibangkitkan dari kode, Task T0.8). Dokumen ini harus selalu sinkron dengan file tersebut.

- Base URL: `https://api.<domain>/v1` (dev: `http://localhost:8080/v1`)
- Format: `application/json` (kecuali upload: `multipart/form-data`)
- Waktu: RFC 3339 UTC
- ID: string ber-prefix (`ses_…`, `art_…`)
- Error: RFC 9457 `application/problem+json`

---

## 1. Autentikasi

### 1.1 Server-to-server (API key + HMAC)

| Header | Isi |
|---|---|
| `Authorization` | `Bearer sk_live_ab12cd34_<secret>` |
| `X-Timestamp` | Unix seconds; ditolak bila selisih > 300 s |
| `X-Signature` | `hex(HMAC-SHA256(secret, canonical))` |
| `Idempotency-Key` | Wajib di semua `POST`, UUID/ULID, berlaku 24 jam |

```
canonical = METHOD + "\n" + PATH_WITH_QUERY + "\n" + X-Timestamp + "\n" + hex(SHA256(body))
```

Body kosong → `SHA256("")`. Test vector: `tests/vectors/hmac.json`.

Contoh (bash):

```bash
TS=$(date +%s)
BODY='{"reference_id":"user-1","workflow":"ktp_selfie"}'
BODY_HASH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | awk '{print $2}')
SIG=$(printf 'POST\n/v1/sessions\n%s\n%s' "$TS" "$BODY_HASH" \
      | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')
curl -sS http://localhost:8080/v1/sessions \
  -H "Authorization: Bearer $API_KEY" -H "X-Timestamp: $TS" -H "X-Signature: $SIG" \
  -H "Idempotency-Key: $(uuidgen)" -H 'Content-Type: application/json' -d "$BODY"
```

### 1.2 Client-side (session token)

| Header | Isi |
|---|---|
| `Authorization` | `Bearer v4.public.…` (PASETO, ≤ 15 menit, terikat satu sesi) |
| `X-Capture-Mac` | Untuk upload: `hex(HMAC-SHA256(capture_key, nonce ‖ hex(sha256(file)) ‖ X-Timestamp))` |
| `X-Timestamp` | Unix seconds |

### 1.3 Scope

| Scope | Dipakai oleh | Endpoint |
|---|---|---|
| `sessions:write` | API key | buat, cancel, delete data |
| `sessions:read` | API key | status, result |
| `verify:utility` | API key | `/verify/*` |
| `capture` | session token | challenge, upload, submit |

---

## 2. Objek

### 2.1 Session

```json
{
  "id": "ses_01JF3K8Z9QX7",
  "status": "created | capturing | submitted | processing | approved | rejected | manual_review | expired | cancelled",
  "reference_id": "user-12345",
  "workflow": "ktp_selfie",
  "created_at": "2026-12-10T10:00:00Z",
  "expires_at": "2026-12-10T10:15:00Z",
  "completed_at": null
}
```

### 2.2 Workflow

| Nama | Langkah | Fase |
|---|---|---|
| `ktp_selfie` | KTP depan + selfie + liveness pasif & aktif | 1–2 |
| `ktp_only` | KTP depan (OCR + validasi + forgery) | 1 |
| `selfie_only` | Selfie + liveness (re-auth terhadap wajah terdaftar, `subject_ref` wajib) | 2 |
| `passport_selfie` | Paspor + selfie | 5 |

### 2.3 Result

Lihat contoh lengkap di §3.11. Field tingkat atas: `id`, `status`, `decision`, `document`, `face`, `duplicates`, `models`, `completed_at`.

---

## 3. Endpoint Publik

### 3.1 `POST /v1/sessions` — buat sesi
Auth: API key, scope `sessions:write`

Request:

| Field | Tipe | Wajib | Catatan |
|---|---|---|---|
| `reference_id` | string ≤ 128 | ya | ID user di sistem klien |
| `workflow` | enum | ya | §2.2 |
| `document_types` | string[] | tidak | default `["ktp_el"]` |
| `redirect_url` | URL https | tidak | wajib untuk hosted flow |
| `webhook_url` | URL https | tidak | default dari konfigurasi tenant |
| `locale` | `id-ID` \| `en-US` | tidak | default `id-ID` |
| `ttl_seconds` | int 300–3600 | tidak | default 900 |
| `policy` | string | tidak | default policy tenant |
| `subject_ref` | string ≤ 128 | khusus `selfie_only` | ID sesi `approved` sebelumnya yang wajahnya jadi acuan |
| `metadata` | object ≤ 4 KB | tidak | dikembalikan apa adanya, **jangan isi PII** |

Response `201`:

```json
{
  "id": "ses_01JF3K8Z9QX7",
  "status": "created",
  "session_token": "v4.public.eyJ…",
  "hosted_url": "https://verify.<domain>/s/ses_01JF3K8Z9QX7",
  "expires_at": "2026-12-10T10:15:00Z"
}
```

Error: `401`, `422`, `429`.

### 3.2 `GET /v1/sessions/{id}` — status
Auth: API key `sessions:read` → `200` objek Session.

### 3.3 `GET /v1/sessions/{id}/challenge` — challenge liveness
Auth: session token. Memindahkan status `created → capturing`.

```json
{
  "nonce": "b64url-16-bytes",
  "capture_key": "b64url-32-bytes",
  "steps": ["turn_left", "blink", "turn_right"],
  "flash_sequence": null,
  "expires_at": "2026-12-10T10:05:00Z"
}
```

Dipanggil ulang → challenge baru, yang lama tidak berlaku.

### 3.4 `POST /v1/sessions/{id}/document` — upload dokumen
Auth: session token + `X-Capture-Mac`. `multipart/form-data`:

| Part | Tipe | Wajib |
|---|---|---|
| `side` | `front` | ya |
| `image` | JPEG/PNG/WebP ≤ 10 MB, ≤ 4096 px | ya |
| `capture_signals` | JSON (lihat §3.6) | tidak |

Response `201`: `{ "artifact_id": "art_…", "quality": { "ok": true, "issues": [] } }`

`quality.issues` (cek cepat sinkron, < 300 ms): `blur`, `glare`, `not_found`, `too_small`. Upload ulang mengganti artifact sebelumnya.

### 3.5 `POST /v1/sessions/{id}/selfie` — upload frame selfie
Auth: session token + `X-Capture-Mac` per frame. `multipart/form-data`:

| Part | Tipe | Wajib |
|---|---|---|
| `frames[]` | 3–30 gambar JPEG ≤ 2 MB | ya |
| `frame_meta` | JSON `[{ "index": 0, "ts_ms": 0, "step": "neutral" }, …]` | ya |
| `capture_signals` | JSON | tidak |

Response `201`: `{ "artifact_ids": ["art_…"], "face_found": true }`

### 3.6 `capture_signals` (dikirim SDK)

```json
{
  "channel": "web | android_native | ios_native | api",
  "sdk_version": "1.0.0",
  "device": { "model": "…", "os": "…" },
  "camera": { "label": "…", "facing": "user", "settings": { }, "capabilities": { } },
  "attestation": { "type": "play_integrity | app_attest | none", "token": "…" },
  "env_flags": ["emulator", "rooted", "virtual_camera_suspected"]
}
```

Semua sinyal klien dianggap **tidak tepercaya**; hanya menambah risiko, tidak pernah menguranginya (kecuali attestation yang diverifikasi server).

### 3.7 `POST /v1/sessions/{id}/submit`
Auth: session token. Prasyarat sesuai workflow (mis. `ktp_selfie`: dokumen + selfie ada). → `202 { "status": "submitted" }`. Prasyarat kurang → `409 ekyc/incomplete-capture`.

### 3.8 `POST /v1/sessions/{id}/cancel`
Auth: API key. Hanya dari `created`/`capturing` → `200`; lainnya `409`.

### 3.9 `DELETE /v1/sessions/{id}/data`
Auth: API key. Menghapus artifact & embedding; hasil keputusan + audit tetap disimpan (tanpa PII). → `204`.

### 3.10 `GET /v1/sessions/{id}/result`
Auth: API key `sessions:read`. Sebelum selesai → `200` dengan `decision: null`.

Query `?unmask=nik` hanya jika tenant mengizinkan dan scope `pii:read`.

### 3.11 Contoh result lengkap

```json
{
  "id": "ses_01JF3K8Z9QX7",
  "status": "approved",
  "decision": {
    "outcome": "approved",
    "risk_score": 12,
    "reason_codes": [],
    "policy": "default-financial@2",
    "decided_by": "engine",
    "decided_at": "2026-12-10T10:03:41Z"
  },
  "document": {
    "type": "ktp_el",
    "fields": {
      "nik":              { "value": "3171********0001", "confidence": 0.99 },
      "name":             { "value": "BUDI SANTOSO", "confidence": 0.97 },
      "birth_place":      { "value": "JAKARTA", "confidence": 0.95 },
      "birth_date":       { "value": "1995-04-12", "confidence": 0.98 },
      "gender":           { "value": "LAKI-LAKI", "confidence": 0.99 },
      "address":          { "value": "JL. …", "confidence": 0.90 },
      "rt_rw":            { "value": "001/002", "confidence": 0.93 },
      "kel_desa":         { "value": "…", "confidence": 0.91 },
      "kecamatan":        { "value": "…", "confidence": 0.92 },
      "religion":         { "value": "ISLAM", "confidence": 0.98 },
      "marital_status":   { "value": "BELUM KAWIN", "confidence": 0.97 },
      "occupation":       { "value": "KARYAWAN SWASTA", "confidence": 0.94 },
      "nationality":      { "value": "WNI", "confidence": 0.99 },
      "valid_until":      { "value": "SEUMUR HIDUP", "confidence": 0.96 },
      "province":         { "value": "DKI JAKARTA", "confidence": 0.97 },
      "city":             { "value": "JAKARTA PUSAT", "confidence": 0.96 }
    },
    "validation": {
      "nik_structure": "pass",
      "nik_region": "pass",
      "nik_dob_consistency": "pass",
      "nik_gender_consistency": "pass",
      "nik_address_consistency": "pass",
      "registry_verified": false
    },
    "forgery": { "score": 0.04, "recapture": "genuine", "signals": [] }
  },
  "face": {
    "quality":   { "selfie": 0.81, "document": 0.55 },
    "liveness":  { "passed": true, "passive_score": 0.98, "active": "pass" },
    "injection": { "detected": false, "capture_channel": "android_native", "attested": true },
    "match":     { "similarity": 0.71, "band": "match" }
  },
  "duplicates": { "face_hits": 0, "document_hits": 0 },
  "models": {
    "face_detection": "yunet@2023mar",
    "face_quality": "ediffiqa-t@2024jun",
    "face_recognition": "sface@2021dec",
    "liveness_passive": "minifasnetv2-se@<ver>",
    "ocr": "ppocr@<ver>"
  },
  "completed_at": "2026-12-10T10:03:41Z"
}
```

Nilai enum: `validation.*` ∈ `pass | fail | inconclusive`; `forgery.recapture` ∈ `genuine | screen | print | inconclusive`; `match.band` ∈ `match | borderline | mismatch`; `liveness.active` ∈ `pass | fail | not_run`.

### 3.12 Utilitas (`verify:utility`)

| Endpoint | Input (multipart) | Output |
|---|---|---|
| `POST /v1/verify/face-match` | `image_a`, `image_b` | `{similarity, band, quality_a, quality_b}` |
| `POST /v1/verify/document` | `image` | `document` seperti §3.11 |
| `POST /v1/verify/nik` | JSON `{nik, birth_date?, gender?, province?, city?}` | `{valid, info{province, regency, district, birth_date, gender}, checks{…}}` |

Utilitas **tidak** menjalankan liveness/injection → jangan dipakai sebagai pengganti alur sesi.

---

## 4. Error

```json
{
  "type": "https://docs.<domain>/errors/validation",
  "title": "Validation failed",
  "status": 422,
  "detail": "workflow: unknown value 'ktp_signature'",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "errors": [{ "field": "workflow", "code": "enum" }]
}
```

| HTTP | `type` slug | Kapan |
|---|---|---|
| 400 | `bad-request` | JSON rusak |
| 401 | `unauthorized` | Auth/signature/timestamp/MAC salah |
| 403 | `forbidden` | Scope kurang, sesi milik tenant lain |
| 404 | `not-found` | ID tidak ada |
| 409 | `invalid-state` | Aksi tidak sah untuk status sesi |
| 409 | `idempotency-mismatch` | Key sama, body berbeda |
| 409 | `incomplete-capture` | Submit sebelum capture lengkap |
| 410 | `session-expired` | Sesi kedaluwarsa |
| 413 | `payload-too-large` | Batas ukuran |
| 415 | `unsupported-media` | Bukan JPEG/PNG/WebP |
| 422 | `validation` | Field invalid |
| 429 | `rate-limited` | Header `Retry-After` |
| 500 | `internal` | Detail hanya di log |
| 503 | `unavailable` | Dependensi down |

---

## 5. Webhook

Request ke `webhook_url`:

| Header | Isi |
|---|---|
| `X-Ekyc-Event` | nama event |
| `X-Ekyc-Delivery` | ID pengiriman (sama di setiap retry) |
| `X-Ekyc-Timestamp` | Unix seconds |
| `X-Ekyc-Signature` | `v1=hex(HMAC-SHA256(webhook_secret, timestamp + "." + raw_body))` |

Body:

```json
{
  "event": "session.completed",
  "delivery_id": "whd_01JF…",
  "session_id": "ses_01JF3K8Z9QX7",
  "reference_id": "user-12345",
  "status": "approved",
  "occurred_at": "2026-12-10T10:03:41Z"
}
```

| Event | Kapan |
|---|---|
| `session.submitted` | capture selesai |
| `session.completed` | keputusan engine `approved`/`rejected` |
| `session.manual_review` | engine memutuskan review |
| `session.reviewed` | reviewer memutus |
| `session.expired` | TTL habis tanpa submit |

Pengiriman: sukses bila respons 2xx dalam 10 s. Retry: 1m, 5m, 30m, 2j, 12j → gagal permanen (terlihat di dashboard tenant). Klien harus idempoten berdasarkan `delivery_id`.

Verifikasi di sisi klien (Node):

```js
import crypto from "node:crypto";
function verify(rawBody, ts, sigHeader, secret) {
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const expected = "v1=" + crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sigHeader));
}
```

---

## 6. Internal Review API

Prefix `/internal`, auth reviewer (`Authorization: Bearer <token>` + opsional header `X-Reviewer-Totp` bila TOTP diaktifkan), tidak diekspos ke internet publik (ingress terpisah / VPN).

| Method | Endpoint | Fungsi |
|---|---|---|
| `GET` | `/internal/reviews?status=open&tenant=…` | Daftar antrian |
| `POST` | `/internal/reviews/{id}/claim` | Lock 15 menit |
| `POST` | `/internal/reviews/{id}/release` | Lepas lock |
| `GET` | `/internal/reviews/{id}` | Detail + signed URL gambar (5 menit), PII tetap termasking |
| `GET` | `/internal/artifacts/{id}` | Unduh gambar terdekripsi via signed URL (5 menit), tercatat di `audit_log` tiap akses |
| `POST` | `/internal/reviews/{id}/decision` | `{outcome: approved\|rejected, reason_codes[], note}` |
| `POST` | `/internal/blocklist` | `{session_id, target: face\|document\|both, reason}` — tandai sesi sebagai fraud |

---

## 7. Rate Limit (default per tenant)

| Kelompok | Limit |
|---|---|
| `POST /sessions` | 60/menit |
| Upload (per sesi) | 20/menit |
| `GET` | 600/menit |
| `/verify/*` | 60/menit |

Header respons: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`.

---

## 8. Versioning

- Versi di path (`/v1`). Perubahan aditif (field baru, enum baru, event baru) tidak menaikkan versi — klien wajib mengabaikan field/enum yang tidak dikenal.
- Perubahan breaking → `/v2`, `/v1` dipertahankan ≥ 12 bulan dengan header `Deprecation` & `Sunset`.
