# ADR 0007: Tanpa Verifikasi Dukcapil; `registry_verified = false`

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
Akses ke database kependudukan resmi (Dukcapil) memerlukan perjanjian dan integrasi khusus per institusi yang berada di luar ruang lingkup layanan inti ini.

## Decision
Sistem memvalidasi struktur NIK 16 digit, kode wilayah historis maupun mutakhir, dan konsistensi dengan data tercetak pada KTP, namun **tidak** terhubung ke Dukcapil. Setiap respons hasil verifikasi secara eksplisit menyertakan `"registry_verified": false`.

## Consequences
- Klien mendapatkan sinyal kepatuhan yang jujur dan tidak salah mengira validasi struktural sama dengan verifikasi registri pemerintah.
- Pertahanan terhadap NIK karangan bertumpu pada deteksi pemalsuan/recapture dokumen, konsistensi lintas field, dan dedup 1:N.
