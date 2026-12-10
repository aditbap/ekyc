# eKYC (Rust)

Layanan verifikasi identitas elektronik untuk KTP-el Indonesia: OCR & validasi NIK, deteksi pemalsuan dokumen, deteksi wajah, liveness, deteksi injection, dan pencocokan selfie ↔ foto KTP. Ditulis dalam Rust, model ML dijalankan via ONNX Runtime. Diintegrasikan lewat REST API, webhook, SDK (Web/Android/iOS/Flutter/RN), atau hosted flow.

**Status:** desain & rencana selesai, implementasi belum dimulai (lihat tracker di [IMPLEMENTATION_PLAN §9](docs/IMPLEMENTATION_PLAN.md#9-status-tracker)).

## Dokumen

| Dokumen | Isi | Kapan dibaca |
|---|---|---|
| [EKYC_SYSTEM_DESIGN.md](EKYC_SYSTEM_DESIGN.md) | Desain sistem, alasan, riset open-source, risiko | Memahami *mengapa* |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Keputusan baseline, container, crate, trait, DAG, data, keamanan, config | Sebelum menulis kode |
| [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | Task per fase dengan DoD & perintah verifikasi, tracker | Setiap mulai kerja |
| [docs/API_SPEC.md](docs/API_SPEC.md) | Kontrak HTTP, auth, webhook, error | Menyentuh API / integrasi klien |
| [docs/MODELS.md](docs/MODELS.md) | Katalog model, lisensi, kontrak I/O, manifest | Menyentuh inference |
| [docs/DEV_SETUP.md](docs/DEV_SETUP.md) | Setup lokal, perintah, troubleshooting | Hari pertama |
| [docs/TESTING.md](docs/TESTING.md) | Strategi test, skenario e2e, evaluasi akurasi | Menulis test / rilis model |
| `docs/adr/` | Architecture Decision Records | Mengubah keputusan |

## Mulai Cepat

```bash
just up && just migrate && just models
just run-api       # terminal 1
just run-worker    # terminal 2
```

Detail: [docs/DEV_SETUP.md](docs/DEV_SETUP.md).

## Batas Sistem

- **Tidak** memverifikasi NIK ke database Dukcapil. Validasi NIK bersifat struktural (format, kode wilayah, konsistensi dengan data tercetak). Hasil API selalu menyertakan `registry_verified: false`.
- **Tidak** memverifikasi tanda tangan.
- Model dengan lisensi non-komersial (AdaFace, InsightFace, TruFor, DeepfakeBench) hanya dipakai untuk evaluasi; sistem menolak memuatnya di produksi.
