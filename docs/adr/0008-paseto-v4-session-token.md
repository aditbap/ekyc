# ADR 0008: PASETO v4.public untuk Session Token

- **Status:** Accepted
- **Tanggal:** 2026-12-10

## Context
SDK klien (Web dan mobile) membutuhkan token sesi berumur pendek untuk mengunggah dokumen/selfie tanpa pernah memegang API key rahasia milik backend klien. JWT memiliki riwayat kerentanan akibat kebebasan pemilihan algoritma (`alg: none`, kebingungan HS256/RS256).

## Decision
Menggunakan **PASETO v4.public** (tanda tangan asimetris Ed25519) dengan masa berlaku maksimal 15 menit, terikat pada `sid`, `tid`, dan `scope: ["capture"]`, serta `kid` di footer untuk rotasi kunci.

## Consequences
- Algoritma kriptografi terkunci pada Ed25519 tanpa negosiasi header.
- Verifikasi token oleh komponen internal cukup menggunakan kunci publik sementara penerbitan tetap berada di kunci privat/KMS.
