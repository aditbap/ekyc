# Models — Katalog, Kontrak I/O, dan Prosedur

> Semua model ML yang dimuat sistem. Kontrak pre/post-processing di bawah sudah **diverifikasi** di Task T1.2–T1.3 terhadap graph ONNX aktual (`onnx` + `onnxruntime` CPUExecutionProvider) dan implementasi referensi resmi (`opencv/opencv_zoo`, `opencv` C++, `facenox/face-antispoof-onnx`, `RapidAI/RapidOCR`).

---

## 1. Ringkasan

| Model | Fungsi | Sumber | Lisensi (per README/LICENSE direktori) | Status v1 |
|---|---|---|---|---|
| YuNet 2023mar | Face detection + 5 landmark | opencv_zoo `models/face_detection_yunet` (`face_detection_yunet_2023mar.onnx`) | MIT (WIDER FACE) | **Produksi** |
| SFace 2021dec | Face embedding | opencv_zoo `models/face_recognition_sface` (`face_recognition_sface_2021dec.onnx`) | Apache-2.0 | **Produksi** |
| eDifFIQA(T) jun2024 | Face image quality | opencv_zoo `models/face_image_quality_assessment_ediffiqa` (`ediffiqa_tiny_jun2024.onnx`) | CC-BY-4.0 (atribusi wajib) | **Produksi** |
| MiniFASNetV2-SE 98.20 | Passive liveness | `facenox/face-antispoof-onnx` (`models/best/98.20/best_model.onnx`) | Apache-2.0 (kode/ONNX); dataset latih **CelebA-Spoof (non-komersial)** | **Non-komersial** (`commercial_ok=false`; dev/eval saja sampai fine-tune T2.2/T4.1) |
| PP-OCRv4 det | Text detection | RapidOCR `v3.10.0` (`ch_PP-OCRv4_det_mobile.onnx`) | Apache-2.0 (per `RapidOCR/python/MODEL_LICENSES.md`) | **Produksi** |
| PP-OCRv4 rec (en) | Text recognition | RapidOCR `v3.10.0` (`en_PP-OCRv4_rec_mobile.onnx`) + `models/ppocr_en_dict.txt` | Apache-2.0 (per `RapidOCR/python/MODEL_LICENSES.md`) | **Produksi** |
| doc_recapture_v1 | Genuine / screen / print | Dilatih sendiri (T2.5) | Internal | Fase 2 |
| doc_classifier_v1 | Jenis & sisi dokumen | Dilatih sendiri | Internal | Fase 2+ (v1 cukup locator geometri) |
| AdaFace IR-101 | Face embedding (pembanding) | `mk-minchul/AdaFace` | Bobot **non-komersial** | **Eval saja** |
| ArcFace w600k_r50 | Face embedding (pembanding) | InsightFace buffalo_l | Bobot **non-komersial** | **Eval saja** |

Bobot model **tidak** di-commit ke git. Lokasi: `models/bin/` (gitignored), diunduh `just models`.

---

## 2. Skema Manifest

`models/manifest.toml`:

```toml
[[model]]
name            = "face_detection_yunet"     # dipakai di kode: inference::load("face_detection_yunet")
version         = "2023mar"
file            = "face_detection_yunet_2023mar.onnx"
url             = "https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx"
sha256          = "<diisi T1.2>"
source          = "https://github.com/opencv/opencv_zoo/tree/main/models/face_detection_yunet"
code_license    = "MIT"
weights_license = "MIT"
training_data   = "WIDER FACE"
attribution     = ""                         # wajib diisi bila lisensi mensyaratkan (CC-BY)
commercial_ok   = true                       # hanya diubah oleh reviewer lisensi
reviewed_by     = ""
reviewed_at     = ""
input_contract  = "yunet_v1"                 # ID kontrak di dokumen ini
```

Aturan:
- `url` harus sumber resmi. Mirror pihak ketiga tidak boleh.
- `sha256` dihitung saat pertama diunduh lalu **dikunci**; mismatch berikutnya = error keras.
- `commercial_ok = true` hanya bila `weights_license` **dan** `training_data` sudah direview (T4.7). Sebelum direview, gunakan `EKYC_ALLOW_NONCOMMERCIAL_MODELS=true` di dev — tidak mungkin di prod.

> Catatan: URL di contoh mengikuti struktur repo opencv_zoo saat riset; repo tersebut memakai Git LFS. Bila `raw` mengembalikan pointer LFS, pakai URL `media.githubusercontent.com/media/...` atau mirror Hugging Face resmi `opencv/opencv_zoo`. Putuskan di T1.2 dan perbarui manifest.

---

## 3. Katalog Model v1

### 3.1 YuNet — Face Detection
- Kontrak: `yunet_v1` (`face_detection_yunet_2023mar.onnx`, opset 11)
- Referensi kode: `opencv/modules/objdetect/src/face_detect.cpp` (OpenCV 4.8+) dan `ml/reference/yunet_ref.py`
- Input (terverifikasi): tensor `input`, shape **statis** `[1, 3, 640, 640]` `float32`, **BGR**, rentang `[0, 255]` tanpa normalisasi mean/std. Catatan: `2023mar.onnx` memiliki dimensi statis `640×640` di ONNX Runtime (OpenCV 4.x DNN melakukan reshape dinamis internal, sedangkan ORT tidak); gambar berukuran `(W, H)` di-scale dengan `scale = min(640/W, 640/H)` ke `(round(W*scale), round(H*scale))` lalu zero-pad di kanan/bawah ke `640×640`.
- Output (terverifikasi): 12 tensor `float32` untuk stride `8` (grid `80×80 = 6400`), `16` (`40×40 = 1600`), `32` (`20×20 = 400`):
  - `cls_8` `[1, 6400, 1]`, `cls_16` `[1, 1600, 1]`, `cls_32` `[1, 400, 1]`
  - `obj_8` `[1, 6400, 1]`, `obj_16` `[1, 1600, 1]`, `obj_32` `[1, 400, 1]`
  - `bbox_8` `[1, 6400, 4]`, `bbox_16` `[1, 1600, 4]`, `bbox_32` `[1, 400, 4]`
  - `kps_8` `[1, 6400, 10]`, `kps_16` `[1, 1600, 10]`, `kps_32` `[1, 400, 10]`
- Decode (terverifikasi, per anchor di grid stride `s`, posisi `(r, c)` dengan `cols = 640 / s`):
  ```
  score = sqrt(clamp(cls, 0, 1) * clamp(obj, 0, 1))
  cx = (c + bbox[0]) * s ; cy = (r + bbox[1]) * s
  w  = exp(bbox[2]) * s  ; h  = exp(bbox[3]) * s
  x1 = cx - w / 2        ; y1 = cy - h / 2
  kps_k = ((c + kps[2k]) * s, (r + kps[2k+1]) * s)   k = 0..4
  ```
  lalu threshold skor (default `0.6`), NMS IoU `0.3`, `top_k = 5000`, dan bagi koordinat `(x1, y1, w, h, kps)` dengan `scale` ke ukuran asli.
- Urutan landmark: mata kanan, mata kiri, ujung hidung, sudut mulut kanan, sudut mulut kiri (perspektif subjek).
- Golden: IoU ≥ 0,95, landmark ≤ 2 px (`ml/reference/yunet_ref.py` vs `cv2.FaceDetectorYN` selisih maks `3.05e-5`).

### 3.2 SFace — Face Embedding
- Kontrak: `sface_v1` (`face_recognition_sface_2021dec.onnx`, opset 11)
- Referensi kode: `opencv/modules/objdetect/src/face_recognize.cpp` (`alignCrop`, `feature`, `match`) dan `ml/reference/sface_ref.py`
- Alignment: similarity transform (Umeyama / `getSimilarityTransformMatrix`) 5 landmark → `112×112` terhadap template ArcFace standar:
  ```
  (38.2946, 51.6963) (73.5318, 51.5014) (56.0252, 71.7366) (41.5493, 92.3655) (70.7299, 92.2041)
  ```
- Input (terverifikasi): tensor `data`, shape `[1, 3, 112, 112]` `float32`, **RGB** (`swapRB = true` pada `face_recognize.cpp`), nilai mentah `[0, 255]` tanpa normalisasi eksternal (graph ONNX internal melakukan `Sub(127.5)` lalu `Mul(0.0078125)`). Catatan: ekspor ONNX lama menaruh initializer di `graph.input`, cukup kirim input `data` saja via ORT.
- Output (terverifikasi): tensor `fc1`, shape `[1, 128]` `float32` → L2-normalize di Rust/Python.
- Skor: cosine similarity. Threshold referensi OpenCV: cosine ≥ 0,363 = same identity (dihitung pada LFW, **bukan** KTP↔selfie) → hanya nilai awal, ditandai `UNCALIBRATED` sampai T4.3.
- Golden: cosine(Rust, Python) ≥ 0,999 (`ml/reference/sface_ref.py` vs `cv2.FaceRecognizerSF` cosine `0.99999994`).

### 3.3 eDifFIQA(T) — Face Image Quality
- Kontrak: `ediffiqa_v1` (`ediffiqa_tiny_jun2024.onnx`, opset 14)
- Referensi kode: `opencv_zoo/models/face_image_quality_assessment_ediffiqa/{ediffiqa.py, demo.py}` dan `ml/reference/ediffiqa_ref.py`
- Input (terverifikasi): tensor `input`, shape `[batch_size, 3, 112, 112]` `float32`, wajah teralign `112×112` (alignment sama dengan §3.2), **RGB**, dinormalisasi `((x / 255.0) - 0.5) / 0.5` ke rentang `[-1.0, 1.0]`.
- Output (terverifikasi): tensor `output`, shape `[batch_size, 1]` `float32` (satu skalar kualitas; makin tinggi makin baik).
- Atribusi CC-BY-4.0 wajib → `third_party/NOTICES.md` + field `attribution` di `models/manifest.toml`.
- Golden: `|Δ| ≤ 1e-3` (`ml/reference/ediffiqa_ref.py` vs `cv2.dnn` selisih `0.0`).

### 3.4 MiniFASNetV2-SE — Passive Liveness
- Kontrak: `minifas_v1` (`minifasnet_v2se_98.20_fp32.onnx`, opset 13)
- Referensi kode: `facenox/face-antispoof-onnx` (`src/inference/{preprocess.py, inference.py}`) dan `ml/reference/minifas_ref.py`
- Crop (terverifikasi): bbox wajah `(x1, y1, w, h)` diperbesar menjadi bujur sangkar `crop_size = int(max(w, h) * scale)` (default v1 `scale = 2.7`; `[1.0, 2.7, 4.0]` di T2.2) berpusat di titik tengah bbox, dipad dengan `BORDER_REFLECT_101` bila melewati tepi gambar, lalu letterbox-resize ke `128×128` (`INTER_LANCZOS4` jika `ratio > 1.0` else `INTER_AREA`) + `BORDER_REFLECT_101`.
- Input (terverifikasi): tensor `input`, shape `[batch_size, 3, 128, 128]` `float32`, **RGB**, skala `x / 255.0` ke rentang `[0.0, 1.0]` (tanpa mean/std).
- Output (terverifikasi): tensor `output`, shape `[batch_size, 2]` `float32` raw logits `[real_logit, spoof_logit]`. Terapkan softmax → **indeks `0` = `P(real)`**, **indeks `1` = `P(spoof)`** (berbeda dari Silent-Face 3-kelas yang memakai indeks 1).
- Varian & lisensi: FP32 (~1,91 MB) dan INT8 (~626 KB). v1 dev/eval pakai FP32 (`commercial_ok = false` karena dataset latih CelebA-Spoof non-komersial; wajib fine-tune di T2.2/T4.1 sebelum produksi).
- Golden: `|Δ| ≤ 1e-3` pada `P(real)`.

### 3.5 PP-OCRv4 — Text Detection & Recognition
- Kontrak: `ppocr_det_v1` (`ch_PP-OCRv4_det_mobile.onnx`, opset 12), `ppocr_rec_v1` (`en_PP-OCRv4_rec_mobile.onnx`, opset 14)
- Referensi kode: `RapidAI/RapidOCR` (`python/rapidocr/ch_ppocr_det`, `ch_ppocr_rec`, `config.yaml`) dan `ml/reference/ppocr_ref.py`
- Pilihan model rec (terverifikasi pada KTP sintetis): dipilih **`en_PP-OCRv4_rec_mobile.onnx`** (97 kelas + `models/ppocr_en_dict.txt` 95 karakter, identik dengan metadata ONNX `character` dan `PaddleOCR/ppocr/utils/en_dict.txt`). Pada uji komparasi KTP sintetis, `en_PP-OCRv4_rec_mobile.onnx` mempertahankan spasi antar kata dan tanda titik dua ASCII (`: 3171010101900001` skor `0.9997`), sedangkan `ch_PP-OCRv4_rec_mobile.onnx` menghilangkan spasi dan menghasilkan titik dua full-width `：`.

**Det (DBNet — `ch_PP-OCRv4_det_mobile.onnx`)**
- Resize (terverifikasi per RapidOCR `config.yaml`): `limit_type = min`, `limit_side_len = 736` (perbesar jika `min(H, W) < 736`), kedua sisi dibulatkan ke kelipatan 32.
- Input: tensor `x`, shape `[N, 3, H, W]` `float32`, **BGR**, normalisasi `((x / 255.0) - 0.5) / 0.5` (`mean = [0.5, 0.5, 0.5]`, `std = [0.5, 0.5, 0.5]`).
- Output: tensor `sigmoid_0.tmp_0`, shape `[N, 1, H, W]` `float32` peta probabilitas.
- Post: binarisasi `prob > 0.3` → dilasi kernel `2×2` (`use_dilation = true`) → `findContours` → skor box (`box_score_fast`) ≥ `0.5` → `unclip(ratio = 1.6)` → `minAreaRect` (`min_size >= 5`) → skala balik ke koordinat asli & urutkan atas-ke-bawah / kiri-ke-kanan.

**Rec (SVTR — `en_PP-OCRv4_rec_mobile.onnx`)**
- Crop setiap box (perspective warp `INTER_CUBIC`, `BORDER_REPLICATE`), rotasi 90° CCW bila `height / width >= 1.5`.
- Input: tensor `x`, shape `[N, 3, 48, W]` `float32` (`H = 48` tetap, `W = ceil(48 * w / h)`), **BGR**, normalisasi `((x / 255.0) - 0.5) / 0.5`.
- Output: tensor `softmax_2.tmp_0`, shape `[N, T, 97]` `float32` probabilitas CTC → greedy `argmax`, buang duplikat berurutan dan indeks blank (`0`), petakan indeks `1..95` via `models/ppocr_en_dict.txt` dan indeks `96` → `" "`.
- Confidence baris = rata-rata probabilitas token terpilih.

- Golden: ≥ 98% karakter identik dengan referensi Python pada fixture.

---

## 4. Model Dilatih Sendiri

| Model | Task | Arsitektur | Data | Ekspor |
|---|---|---|---|---|
| `doc_recapture_v1` | T2.5 | MobileNetV3-Small, 3 kelas | KTP sintetis dicetak/ditampilkan, + dataset publik berlisensi komersial | ONNX opset 17, input `[1,3,224,224]` |
| `doc_classifier_v1` | Fase 2+ | MobileNetV3-Small | Sintetis + internal | ONNX |
| `minifas_ft_v1` | T2.2 / T4.1 | Fine-tune MiniFASNetV2-SE | Dataset internal dengan consent | ONNX |

Aturan training (di `ml/`):
- Split berdasarkan **subjek dan perangkat**, tidak per gambar.
- Seed tetap (42) dan dicatat; `requirements.lock` untuk lingkungan Python.
- Setiap model menghasilkan `model_card.md`: data, metrik di set test, keterbatasan, lisensi data.
- Ekspor diverifikasi: output ONNX Runtime Python vs PyTorch |Δ| ≤ 1e-4.

---

## 5. Prosedur

### 5.1 Unduh (`just models`)

```bash
scripts/fetch_models.sh            # baca manifest, unduh yang belum ada, verifikasi sha256
cargo run -p ekyc-cli -- models check
```

`fetch_models.sh` harus: idempoten, gagal keras bila sha256 tidak cocok, tidak pernah mengunduh model dengan `commercial_ok=false` kecuali `--include-noncommercial` (untuk `ml/` dan eval).

### 5.2 Menambah / mengganti model

1. Tambah entri manifest (`commercial_ok = false`).
2. Tulis kontrak I/O di §3 dengan 🔎 sampai diverifikasi.
3. Buat golden reference (`ml/reference/`), commit ke `tests/golden/`.
4. Implementasi di crate terkait + test paritas.
5. Jalankan eval suite (`ekyc-cli eval run`) → laporan di `eval/reports/`.
6. Review lisensi → `commercial_ok = true`, `reviewed_by/at`.
7. Rilis canary (T5.4).

### 5.3 Inspeksi graph

```bash
python -c "import onnx,sys; m=onnx.load(sys.argv[1]); \
print([ (i.name,[d.dim_value or d.dim_param for d in i.type.tensor_type.shape.dim]) for i in m.graph.input]); \
print([ (o.name,[d.dim_value or d.dim_param for d in o.type.tensor_type.shape.dim]) for o in m.graph.output])" models/bin/<file>.onnx
```

---

## 6. Atribusi

`third_party/NOTICES.md` minimal berisi:
- eDifFIQA — Babnik, Peer, Štruc; CC-BY-4.0; tautan sumber.
- YuNet — MIT, opencv_zoo / ShiqiYu/libfacedetection.train.
- SFace — Apache-2.0, opencv_zoo / zhongyy/SFace.
- MiniFASNet — Apache-2.0, minivision-ai/Silent-Face-Anti-Spoofing & facenox/face-antispoof-onnx.
- PaddleOCR / RapidOCR — Apache-2.0.
- Data wilayah — cahyadsn/wilayah (MIT untuk kode; syarat data sesuai hasil review), bersumber dari Kepmendagri.
