# ADR 0005: SFace sebagai Baseline Face Recognition karena Lisensi

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Model face recognition populer seperti InsightFace (ArcFace) dan AdaFace memiliki bobot pra-latih berlisensi non-komersial atau memerlukan lisensi komersial terpisah. Sistem membutuhkan baseline v1 yang legal digunakan di lingkungan komersial sejak awal.

## Decision
Menggunakan **SFace** (`opencv_zoo`, Apache-2.0) sebagai model face recognition baseline v1. AdaFace dan ArcFace diizinkan hanya di lingkungan evaluasi (`commercial_ok = false`) untuk bake-off di Fase 4 guna mengukur selisih akurasi secara objektif sebelum memutuskan pembelian lisensi atau pelatihan ulang.

## Consequences
- Kepatuhan lisensi komersial terjaga sejak hari pertama.
- Ambang kecocokan KTP ↔ selfie (`T_accept`, `T_reject`) ditandai `UNCALIBRATED` sampai kalibrasi Fase 4 selesai.
