# ADR 0001: Rust + ONNX Runtime untuk Inference

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Layanan eKYC membutuhkan API berlatensi rendah, keamanan memori untuk memproses input gambar tidak tepercaya, serta kemampuan menjalankan beberapa model computer vision (deteksi wajah, embedding, kualitas wajah, liveness pasif, OCR) di CPU maupun GPU.

## Decision
Seluruh core service, pra/pasca-pemrosesan citra, dan runtime inference ditulis dalam **Rust** (edition 2024), sedangkan model ML dilatih/diekspor dari Python ke format **ONNX** dan dieksekusi di Rust melalui crate `ort` (ONNX Runtime). Hanya crate `ekyc-inference` yang diizinkan menyentuh `ort` dan `unsafe`.

## Consequences
- Binary deployment statis dan hemat memori tanpa runtime Python di produksi.
- Isolasi FFI dan batas `unsafe` terpusat di satu crate (`ekyc-inference`).
- Diperlukan pengujian paritas golden Python ↔ Rust untuk setiap model agar pra/pasca-pemrosesan identik.
