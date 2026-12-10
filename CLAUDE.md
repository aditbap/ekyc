# CLAUDE.md — eKYC Rust

> Proyek ini **tidak berhubungan** dengan skripsi SHAP/LIME di `/Users/adit/Downloads/CLAUDE.md`. Aturan environment Python/conda di file itu tidak berlaku di sini.

## Konteks

Layanan eKYC (KTP-el + selfie) dalam Rust. Baca berurutan sebelum bekerja:
1. `docs/IMPLEMENTATION_PLAN.md` — task berikutnya & DoD
2. `docs/ARCHITECTURE.md` — kontrak teknis (menang bila bertentangan dengan design doc)
3. Dokumen spesifik task: `docs/API_SPEC.md`, `docs/MODELS.md`, `docs/TESTING.md`

## Cara Kerja

1. Ambil task dengan status ⬜ yang semua dependensinya ✅. Ubah status ke 🟡.
2. Kerjakan hanya lingkup task itu. Perubahan di luar lingkup → catat di Issue Log, jangan dikerjakan diam-diam.
3. Selesai bila DoD task + DoD global (§0.2) terpenuhi dan perintah **Verify** hijau. Tempel ringkasan output verifikasi saat melapor.
4. Ubah status ke ✅, lalu **berhenti dan lapor** sebelum lanjut ke task berikutnya, kecuali diminta lanjut beberapa task sekaligus.

## Aturan Keras

- Jangan longgarkan kriteria DoD, toleransi golden, atau threshold agar test lulus. Bila gagal → laporkan apa adanya di Issue Log.
- Jangan memuat atau mengunduh bobot `commercial_ok = false` di luar `ml/` dan test `#[ignore = "noncommercial"]`.
- Jangan salin kode dari repo tanpa LICENSE (mis. `bensondevs/indonesian-ktp`); tulis ulang dari aturannya.
- Jangan commit: `models/bin/`, `.env`, `.secrets/`, dataset, gambar orang asli.
- Jangan log PII (NIK, nama, gambar, token). Pakai `Redacted<T>`.
- `unsafe` hanya di `crates/ekyc-inference`.
- `ekyc-core` tetap bebas I/O & async (harus bisa dikompilasi ke WASM).
- Kontrak I/O model bertanda 🔎 di `docs/MODELS.md` harus diverifikasi terhadap kode referensi sebelum diimplementasi; jangan menebak.
- Angka akurasi hanya dari laporan di `eval/reports/` yang benar-benar dijalankan.
- Perubahan API → regenerasi `docs/openapi.json` + perbarui `docs/API_SPEC.md`.
- Perubahan keputusan arsitektur → ADR baru di `docs/adr/`.

## Perintah

```bash
just ci        # wajib hijau sebelum menyatakan selesai
just test-int  # butuh `just up`
just e2e
```

## Konvensi

- Rust edition 2024, `thiserror` di library, `anyhow` hanya di binary.
- Nama crate `ekyc-*`; modul dan komentar boleh bahasa Inggris, dokumen proyek bahasa Indonesia.
- Commit: Conventional Commits (`feat(face): …`, `fix(api): …`), satu task = satu atau beberapa commit dengan ID task di body (`Task: T1.7`).
