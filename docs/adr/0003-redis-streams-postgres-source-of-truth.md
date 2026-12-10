# ADR 0003: Redis Streams sebagai Queue, PostgreSQL sebagai Sumber Kebenaran

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Sistem memerlukan antrean kerja asinkron dengan consumer group, retry/claim pesan macet, dan rate limiting, sekaligus konsistensi transaksional untuk state sesi, audit log, dan hasil verifikasi.

## Decision
Menggunakan **Redis 7 Streams** (`jobs:pipeline`, `jobs:webhook`) untuk antrean dan rate limit, sementara **PostgreSQL 16** menjadi satu-satunya sumber kebenaran status sesi, artefak, hasil check, keputusan, dan audit log. Jika Redis kehilangan data, reaper job mengantrekan ulang sesi berstatus `submitted`/`processing` yang tertinggal dari PostgreSQL.

## Consequences
- Infrastruktur operasional v1 lebih ramping (tanpa NATS atau broker tambahan).
- Pengiriman job bersifat at-least-once sehingga worker dan webhook dispatcher wajib idempoten.
