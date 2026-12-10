# Models — Katalog, Kontrak I/O, dan Prosedur

> Semua model ML yang dimuat sistem. Kontrak pre/post-processing di bawah adalah **titik awal dari implementasi referensi**; setiap butir bertanda 🔎 **wajib diverifikasi** di Task T1.3 (golden reference) dengan membaca kode referensi yang disebut dan memeriksa graph ONNX (`netron` atau `python -c "import onnx; …"`). Hasil verifikasi → perbarui dokumen ini + catat di Issue Log bila berbeda.

---

## 1. Ringkasan

| Model | Fungsi | Sumber | Lisensi (per README/LICENSE direktori) | Status v1 |
|---|---|---|---|---|
| YuNet 2023mar | Face detection + 5 landmark | opencv_zoo `models/face_detection_yunet` | MIT | **Produksi** |
| SFace 2021dec | Face embedding | opencv_zoo `models/face_recognition_sface` | Apache-2.0 | **Produksi** |
| eDifFIQA(T) | Face image quality | opencv_zoo `models/face_image_quality_assessment_ediffiqa` | CC-BY-4.0 (atribusi) | **Produksi** |
| MiniFASNetV2-SE | Passive liveness | `facenox/face-antispoof-onnx` (dulu `suriAI/…`) | Apache-2.0 (kode); dataset latih CelebA-Spoof 🔎 | **Produksi** setelah cek dataset |
| PP-OCR det | Text detection | RapidOCR (PaddleOCR → ONNX) | Apache-2.0 🔎 `MODEL_LICENSES.md` | **Produksi** |
| PP-OCR rec | Text recognition | RapidOCR (PaddleOCR → ONNX) | Apache-2.0 🔎 | **Produksi** |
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
- Kontrak: `yunet_v1`
- Referensi kode: `opencv/modules/objdetect/src/face_detect.cpp` (OpenCV 4.8+) dan `opencv_zoo/models/face_detection_yunet/yunet.py`
- Input 🔎: 1 tensor `[1, 3, H, W]` float32, **BGR**, nilai 0–255 tanpa normalisasi. Ukuran: pad/resize ke kelipatan 32 (cek apakah file 2023mar menerima ukuran dinamis atau tetap 640×640).
- Output 🔎: 12 tensor untuk stride 8/16/32: `cls_{s}`, `obj_{s}`, `bbox_{s}`, `kps_{s}`.
- Decode 🔎 (per anchor di grid stride `s`, posisi `(r, c)`):
  ```
  score = sqrt(clamp(cls,0,1) * clamp(obj,0,1))
  cx = (c + bbox[0]) * s ; cy = (r + bbox[1]) * s
  w  = exp(bbox[2]) * s  ; h  = exp(bbox[3]) * s
  kps_k = ((c + kps[2k]) * s, (r + kps[2k+1]) * s)   k = 0..4
  ```
  lalu threshold skor (default 0,6), NMS IoU 0,3, top-k 50, skala balik ke ukuran asli.
- Urutan landmark: mata kanan, mata kiri, ujung hidung, sudut mulut kanan, sudut mulut kiri.
- Golden: IoU ≥ 0,95, landmark ≤ 2 px.

### 3.2 SFace — Face Embedding
- Kontrak: `sface_v1`
- Referensi kode: `opencv/modules/objdetect/src/face_recognize.cpp` (`alignCrop`, `feature`, `match`)
- Alignment: similarity transform 5 landmark → 112×112 terhadap template ArcFace standar:
  ```
  (38.2946, 51.6963) (73.5318, 51.5014) (56.0252, 71.7366) (41.5493, 92.3655) (70.7299, 92.2041)
  ```
- Input 🔎: `[1, 3, 112, 112]` float32; cek `swapRB` dan skala di `feature()` (perkiraan: RGB, 0–255, tanpa mean).
- Output: embedding 128-d → L2-normalize di Rust.
- Skor: cosine similarity. Threshold referensi OpenCV: cosine ≥ 0,363 = same identity (dihitung pada LFW, **bukan** KTP↔selfie) → hanya nilai awal, ditandai `UNCALIBRATED` sampai T4.3.
- Golden: cosine(Rust, Python) ≥ 0,999.

### 3.3 eDifFIQA(T) — Face Image Quality
- Kontrak: `ediffiqa_v1`
- Referensi kode: `opencv_zoo/models/face_image_quality_assessment_ediffiqa/{ediffiqa.py, demo.py}`
- Input 🔎: wajah teralign 112×112 (alignment sama dengan §3.2); cek urutan kanal & normalisasi di `ediffiqa.py`.
- Output: satu skalar kualitas (makin tinggi makin baik).
- Atribusi CC-BY-4.0 wajib → `third_party/NOTICES.md` + field `attribution`.
- Golden: |Δ| ≤ 1e-3.

### 3.4 MiniFASNetV2-SE — Passive Liveness
- Kontrak: `minifas_v1`
- Referensi kode: repo `facenox/face-antispoof-onnx` (skrip inference) + `minivision-ai/Silent-Face-Anti-Spoofing` (`src/generate_patches.py` untuk crop multi-skala)
- Crop: bbox wajah diperbesar dengan faktor skala (`2.7` default v1; `[1.0, 2.7, 4.0]` di T2.2), dipotong ke batas gambar, resize 128×128.
- Input 🔎: `[1, 3, 128, 128]` float32; README menyebut RGB; cek skala (0–1 atau 0–255) dan mean/std di skrip inference.
- Output 🔎: logits kelas → softmax. Cek jumlah kelas & indeks kelas "real" (Silent-Face asli memakai 3 kelas dengan indeks 1 = real; varian facenox bisa berbeda).
- Varian: FP32 (~1,8 MB) dan INT8 (~600 KB). v1 pakai FP32; INT8 dievaluasi di T4.6.
- Golden: |Δ| ≤ 1e-3 pada P(real).

### 3.5 PP-OCR — Text Detection & Recognition
- Kontrak: `ppocr_det_v1`, `ppocr_rec_v1`
- Referensi kode: `RapidAI/RapidOCR` (`python/rapidocr/ch_ppocr_det`, `ch_ppocr_rec`), implementasi Rust `jamjamjon/usls` (model DB & SVTR)
- Pilihan model 🔎: bandingkan di T1.11 pada KTP sintetis: (a) model default ch+en PP-OCRv4/v5 dari RapidOCR, (b) model rec `en`/`latin` PaddleOCR yang dikonversi ke ONNX. KTP memakai huruf Latin kapital + angka; pilih yang CER-nya terendah dan catat di Issue Log.

**Det (DBNet)** 🔎
- Resize: sisi terpanjang ≤ 960, kedua sisi dibulatkan ke kelipatan 32.
- Normalisasi: `(x/255 − mean) / std`, mean `[0.485, 0.456, 0.406]`, std `[0.229, 0.224, 0.225]`, urutan kanal sesuai referensi.
- Output: peta probabilitas `[1, 1, H, W]`.
- Post: binarisasi `thresh = 0.3` → kontur → skor box (mean prob) ≥ `box_thresh = 0.6` → unclip `ratio = 1.5` → min-area rect → skala balik.

**Rec (SVTR / CRNN)** 🔎
- Crop setiap box (perspective), rotasi 90° bila tinggi/lebar > 1,5.
- Resize tinggi 48 (v4/v5; v3 = 48, versi lama 32), lebar proporsional dengan pad.
- Normalisasi: `(x/255 − 0.5) / 0.5`.
- Output: `[1, T, C]` probabilitas → CTC greedy: argmax, buang duplikat berurutan dan indeks blank (0), map ke dictionary (`ppocr_keys` / dictionary model terkait, **wajib** file yang sama dengan model).
- Confidence baris = rata-rata prob karakter terpilih.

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
