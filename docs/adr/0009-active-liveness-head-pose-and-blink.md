# ADR 0009: Estimasi Head Pose 5-Titik dan Deteksi Kedip pada Active Liveness

- **Status:** Accepted
- **Tanggal:** 2026-12-16

## Context
Task T2.1 mewajibkan verifikasi *active challenge-response liveness* atas urutan acak 3 langkah dari `{turn_left, turn_right, look_up, blink}` di sisi server. Detektor wajah baseline (YuNet `2023mar`, ADR 0001) hanya menghasilkan **5 landmark** (`right_eye`, `left_eye`, `nose_tip`, `right_mouth`, `left_mouth`).

Untuk head pose (`turn_left`, `turn_right`, `look_up`), 5 landmark sudah cukup untuk memecahkan *perspective-n-point* (`solvePnP`) terhadap model wajah 3D rata-rata. Namun untuk kedipan (`blink`), Eye Aspect Ratio (EAR) geometris membutuhkan minimal 6 landmark per kontur kelopak mata (total 12 titik mata), sehingga 1 titik pusat mata dari YuNet tidak cukup untuk menghitung rasio kelopak atas-bawah secara geometris. Penambahan model ONNX khusus *68/106-point face alignment* atau *eye-state classifier* pada tahap ini akan menambah beban latensi pipeline, ukuran memori worker, dan audit lisensi model baru sebelum dataset evaluasi internal (T4.1–T4.2) tersedia.

## Decision
1. **Head pose via `solvePnP` 5-titik (pure Rust):** Mengestimasi `yaw`, `pitch`, dan `roll` menggunakan optimasi *damped Levenberg-Marquardt* terhadap model antropometrik wajah 3D rata-rata 5 titik dengan jarak inter-okular dan proyeksi pinhole intrinsik (`f = max(w, h)`), tanpa crate aljabar linear eksternal dan tanpa `unsafe`.
2. **Deteksi kedip v1 via fotometri ROI mata bilateral (`ActiveLiveness` trait):** Mengekstrak patch `16×10` piksel sejajar sudut *roll* di sekitar `right_eye` dan `left_eye` (dinormalisasi terhadap jarak inter-okular), menghitung gabungan energi gradien vertikal dan kontras `(p90 - p10)`, lalu menormalisasi terhadap luminans patch kulit referensi di bawah mata agar invarian terhadap perubahan pencahayaan global. Kedipan valid harus menunjukkan transisi bilateral `open → closed → reopened` dalam rentang durasi fisiologis (`50–3000 ms`).
3. **Jalur upgrade di Fase 4:** Kontrak `ekyc_core::ActiveLiveness` memisahkan trait verifikasi dari implementasi. Apabila harness evaluasi di **T4.2** menunjukkan tingkat *false reject* atau *false accept* pada deteksi kedip fotometrik di bawah target PAD (khususnya pada kacamata tebal atau kondisi cahaya rendah), implementasi dapat diganti dengan model klasifikasi status mata ONNX ringan yang berlisensi komersial aman tanpa mengubah API maupun DAG pipeline.

## Consequences
- Zero model ONNX tambahan dan zero risiko lisensi baru di Fase 2; latensi tambahan per frame hanya pada level mikrodetik–milidetik awal.
- Verifikasi urutan waktu, monotonicitas timestamp, anti-static sequence, dan anti-global-dimming berjalan deterministik di server.
- Kualitas deteksi kedip fotometrik terhadap variasi kacamata dan kamera nyata perlu diukur secara kuantitatif pada dataset internal di T4.2.
