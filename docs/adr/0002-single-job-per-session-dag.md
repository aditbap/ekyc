# ADR 0002: Satu Job = Satu Sesi, DAG di Dalam Worker

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Pipeline verifikasi terdiri atas banyak check (integritas, kualitas dokumen, OCR, validasi NIK, deteksi wajah, liveness, face match, dedup, decision) yang sebagian paralel dan sebagian bergantung satu sama lain. Memecah setiap check menjadi pesan antrean terpisah menambah overhead jaringan dan kompleksitas koordinasi status parsial.

## Decision
Satu unit kerja di antrean `jobs:pipeline` merepresentasikan **satu sesi**. Worker mengambil artefak sesi sekali, lalu mengeksekusi seluruh **DAG** check secara paralel di dalam proses worker (`FuturesUnordered` + `spawn_blocking` untuk CPU-bound inference), dan menyimpan semua `check_results` beserta `decisions` secara atomik.

## Consequences
- Tidak ada round-trip serialisasi gambar/embedding antar-service di tengah satu sesi.
- Skalabilitas horizontal dicapai dengan menambah replika worker berbasis panjang stream.
- Jika worker crash di tengah sesi, seluruh sesi diulang secara idempoten (upaya maks 3 sebelum fail-closed ke `manual_review`).
