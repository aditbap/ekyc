# ADR 0004: pgvector untuk Dedup 1:N

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Deteksi duplikasi wajah 1:N per tenant memerlukan pencarian nearest-neighbor (cosine similarity) atas embedding wajah yang sudah terverifikasi atau diblokir.

## Decision
Menggunakan ekstensi **pgvector** dengan indeks **HNSW** (`vector_cosine_ops`) di database PostgreSQL yang sama alih-alih menjalankan vector database terpisah (seperti Qdrant) pada v1. Setiap dimensi/model embedding dipisahkan per kolom atau tabel agar tidak tercampur.

## Consequences
- Query dedup dapat berpartisipasi langsung dalam isolasi tenant (`tenant_id`) dan transaksi relasional PostgreSQL.
- Mengurangi jumlah komponen stateful yang harus dipelihara pada v1; migrasi ke vector store khusus tetap dimungkinkan bila skala embedding melampaui ratusan juta vektor.
