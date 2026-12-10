# ADR 0006: License Gate pada Model Manifest

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Model evaluasi berlisensi non-komersial berada di ekosistem riset yang sama dengan model produksi. Risiko hukum timbul jika bobot non-komersial atau bobot yang dimodifikasi tanpa verifikasi termuat di worker produksi.

## Decision
Semua model wajib terdaftar di `models/manifest.toml` beserta SHA-256, lisensi kode, lisensi bobot, data latih, dan flag `commercial_ok`. `ekyc-inference` memverifikasi SHA-256 dan menolak memuat model dengan `commercial_ok = false` saat startup. Override `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true` dilarang keras ketika `EKYC_ENV=prod` (startup gagal).

## Consequences
- Mustahil memuat model benchmark non-komersial atau model tanpa audit checksum di produksi secara tidak sengaja.
- Setiap penambahan atau pembaruan model harus melalui pembaruan manifest dan review lisensi.
