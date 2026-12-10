# Third-Party Notices and Model Attributions

This project uses open-source ML models, reference assets, and region datasets
whose licenses require attribution and notice retention.

---

## 1. eDifFIQA(T) — Face Image Quality Assessment

- **Model file:** `ediffiqa_tiny_jun2024.onnx`
- **Authors:** Žiga Babnik, Peter Peer, Vitomir Štruc
- **Upstream paper:** *eDifFIQA: Towards Efficient Face Image Quality Assessment based on Denoising Diffusion Probabilistic Models* (IEEE T-BIOM, 2024)
- **Original repository:** <https://github.com/LSIbabnikz/eDifFIQA>
- **OpenCV Zoo distribution:** <https://github.com/opencv/opencv_zoo/tree/main/models/face_image_quality_assessment_ediffiqa>
- **License:** Creative Commons Attribution 4.0 International (`CC-BY-4.0`)
- **Attribution statement:** Includes the eDifFIQA(T) ONNX model by Žiga Babnik, Peter Peer, and Vitomir Štruc via OpenCV Zoo, licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). No modifications were made to the distributed ONNX model weights.

---

## 2. YuNet — Face Detection & 5-Point Landmark Localization

- **Model file:** `face_detection_yunet_2023mar.onnx`
- **Authors:** Wei Wu, Hanyang Peng, Shiqi Yu
- **Upstream repository:** <https://github.com/ShiqiYu/libfacedetection.train>
- **OpenCV Zoo distribution:** <https://github.com/opencv/opencv_zoo/tree/main/models/face_detection_yunet>
- **License:** `MIT` (Copyright (c) 2020 Shiqi Yu; Copyright (C) 2021 Shenzhen Institute of Artificial Intelligence and Robotics for Society)

---

## 3. SFace — Face Recognition Embedding

- **Model file:** `face_recognition_sface_2021dec.onnx`
- **Authors:** Yaoyao Zhong, Weihong Deng (ONNX conversion by Chengrui Wang)
- **Upstream repository:** <https://github.com/zhongyy/SFace>
- **OpenCV Zoo distribution:** <https://github.com/opencv/opencv_zoo/tree/main/models/face_recognition_sface>
- **License:** `Apache-2.0`

---

## 4. MiniFASNetV2-SE — Passive Face Anti-Spoofing (Non-Commercial Dev/Eval Only)

- **Model file:** `minifasnet_v2se_98.20_fp32.onnx` (`models/best/98.20/best_model.onnx`)
- **Authors:** John Raiven Olazo (`facenox/face-antispoof-onnx`), derived from `minivision-ai/Silent-Face-Anti-Spoofing`
- **Repositories:**
  - <https://github.com/facenox/face-antispoof-onnx> (`Apache-2.0`, Copyright 2025 John Raiven Olazo)
  - <https://github.com/minivision-ai/Silent-Face-Anti-Spoofing> (`Apache-2.0`)
- **License:** `Apache-2.0` (code and exported ONNX architecture/weights wrapper)
- **Training Data Notice:** The upstream checkpoint was trained on **CelebA-Spoof**, which carries a non-commercial research-only dataset license. Therefore, `commercial_ok = false` is enforced in `models/manifest.toml` and `ekyc-inference` blocks these weights in production until replaced by a model trained/fine-tuned on commercially cleared data (T2.2 / T4.1).

---

## 5. PaddleOCR / RapidOCR — Text Detection & Recognition

- **Model files:** `ch_PP-OCRv4_det_mobile.onnx`, `en_PP-OCRv4_rec_mobile.onnx`
- **Character dictionary:** `models/ppocr_en_dict.txt` (from `PaddleOCR/ppocr/utils/en_dict.txt`)
- **Upstream projects:**
  - <https://github.com/PaddlePaddle/PaddleOCR> (`Apache-2.0`, Copyright Baidu / PaddleOCR Authors)
  - <https://github.com/RapidAI/RapidOCR> (`Apache-2.0`, Copyright 2021 RapidOCR Authors)
  - License notice: <https://github.com/RapidAI/RapidOCR/blob/main/python/MODEL_LICENSES.md>
- **Modification / Conversion Notice (per RapidOCR `MODEL_LICENSES.md` §7):**
  > Converted from an official PaddleOCR model to ONNX and packaged for use with RapidOCR. The upstream model weights are copyright Baidu and/or the applicable PaddleOCR rights holders and are licensed under the Apache License, Version 2.0.

---

## 6. Indonesian Administrative Region Codes (`wilayah`)

- **Upstream repository:** <https://github.com/cahyadsn/wilayah> (`MIT` license for repository scripts)
- **Official source:** Kementerian Dalam Negeri Republik Indonesia (Kepmendagri administrative region codes)
- **Integration crate:** `crates/ekyc-wilayah` (populated in T1.4 with snapshot metadata in `crates/ekyc-wilayah/data/SOURCE.md`)

---

## 7. OpenCV Golden Test Fixtures

- `grace_hopper_227.png` — Public Domain U.S. Navy portrait of Rear Admiral Grace Murray Hopper, distributed in `opencv/opencv_extra/testdata/dnn`.
- `gray_face.png` — Face test fixture from `opencv/opencv_extra/testdata/dnn` (`Apache-2.0`).
- `david1.jpg`, `david2.jpg` (converted to PNG in `tests/golden/`) — Video frames from `opencv/opencv_extra/testdata/cv/face` (`Apache-2.0`).
