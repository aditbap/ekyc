import type { ChallengeStep, Locale, LocalQualityIssue } from "./types.js";

export interface Messages {
  localeLabel: string;
  switchLocale: string;
  cancelButton: string;
  cancelConfirmTitle: string;
  cancelConfirmBody: string;
  cancelConfirmYes: string;
  cancelConfirmNo: string;

  introTitle: string;
  introDescription: string;
  introStepDocument: string;
  introStepSelfie: string;
  introStartButton: string;
  introCameraNotice: string;

  documentTitle: string;
  documentInstruction: string;
  documentCaptureButton: string;
  documentSwitchCamera: string;
  documentPreviewTitle: string;
  documentPreviewHint: string;
  documentRetakeButton: string;
  documentUseButton: string;
  documentUploading: string;

  selfieTitle: string;
  selfieInstruction: string;
  selfieStartButton: string;
  selfieCaptureProgress: string;
  selfieUploading: string;
  selfieNeutralPrompt: string;
  challengePrompts: Record<ChallengeStep, string>;

  qualityGood: string;
  qualityIssues: Record<LocalQualityIssue, string>;

  cameraStarting: string;
  cameraUnavailable: string;
  cameraPermissionDenied: string;
  cameraNotFound: string;
  cameraInUse: string;
  cameraGenericError: string;
  cameraRetryButton: string;

  submittingTitle: string;
  submittingBody: string;

  completeTitle: string;
  completeBody: string;
  completeSessionLabel: string;

  errorTitle: string;
  errorRetryButton: string;
  errorRestartButton: string;
  errorChallengeExpired: string;
  errorDocumentServerQuality: string;
  errorNetwork: string;
}

const ID_MESSAGES: Messages = {
  localeLabel: "Bahasa",
  switchLocale: "EN",
  cancelButton: "Batal",
  cancelConfirmTitle: "Batalkan verifikasi?",
  cancelConfirmBody:
    "Sesi saat ini belum dikirim. Anda dapat kembali dan melanjutkan sekarang.",
  cancelConfirmYes: "Ya, batalkan",
  cancelConfirmNo: "Lanjutkan verifikasi",

  introTitle: "Verifikasi Identitas",
  introDescription:
    "Siapkan KTP-el asli dan pastikan Anda berada di ruangan dengan pencahayaan cukup.",
  introStepDocument: "Foto bagian depan KTP-el di dalam bingkai panduan.",
  introStepSelfie: "Ambil selfie singkat mengikuti instruksi gerak di layar.",
  introStartButton: "Mulai verifikasi",
  introCameraNotice: "Browser akan meminta izin akses kamera setelah Anda menekan Mulai.",

  documentTitle: "Foto KTP-el",
  documentInstruction: "Posisikan seluruh kartu KTP-el di dalam bingkai.",
  documentCaptureButton: "Ambil foto KTP",
  documentSwitchCamera: "Ganti kamera",
  documentPreviewTitle: "Periksa foto KTP-el",
  documentPreviewHint:
    "Pastikan seluruh teks dan foto wajah terlihat jelas tanpa pantulan cahaya.",
  documentRetakeButton: "Foto ulang",
  documentUseButton: "Gunakan foto ini",
  documentUploading: "Mengunggah foto KTP-el...",

  selfieTitle: "Verifikasi Wajah",
  selfieInstruction:
    "Posisikan wajah di dalam oval, lalu ikuti instruksi singkat secara berurutan.",
  selfieStartButton: "Mulai ambil selfie",
  selfieCaptureProgress: "Merekam langkah {current} dari {total}",
  selfieUploading: "Mengunggah rekaman selfie...",
  selfieNeutralPrompt: "Tatap kamera dengan wajah lurus.",
  challengePrompts: {
    turn_left: "Toleh perlahan ke kiri.",
    turn_right: "Toleh perlahan ke kanan.",
    look_up: "Angkat dagu sedikit ke atas.",
    blink: "Kedipkan mata dua kali.",
  },

  qualityGood: "Pencahayaan dan ketajaman baik.",
  qualityIssues: {
    blur: "Gambar kurang fokus. Tahan kamera agar tidak goyang.",
    glare: "Terlalu banyak pantulan cahaya. Miringkan sedikit kartu atau wajah.",
    too_dark: "Pencahayaan terlalu gelap. Pindah ke area yang lebih terang.",
    too_bright: "Pencahayaan terlalu terang. Hindari sorotan lampu langsung.",
    too_small: "Resolusi gambar terlalu kecil. Dekatkan kamera ke objek.",
  },

  cameraStarting: "Menyalakan kamera...",
  cameraUnavailable:
    "Browser ini tidak mendukung akses kamera. Gunakan HTTPS atau browser terbaru.",
  cameraPermissionDenied:
    "Izin kamera ditolak. Aktifkan izin kamera pada pengaturan browser, lalu coba lagi.",
  cameraNotFound: "Kamera tidak ditemukan pada perangkat ini.",
  cameraInUse: "Kamera sedang digunakan aplikasi lain. Tutup aplikasi tersebut lalu coba lagi.",
  cameraGenericError: "Gagal membuka kamera. Silakan coba kembali.",
  cameraRetryButton: "Coba lagi",

  submittingTitle: "Mengirim data verifikasi",
  submittingBody: "Mohon tunggu, sesi verifikasi sedang dikirim ke server.",

  completeTitle: "Data verifikasi terkirim",
  completeBody:
    "Terima kasih. Data Anda sedang diproses untuk pemeriksaan keamanan.",
  completeSessionLabel: "ID Sesi",

  errorTitle: "Terjadi kendala",
  errorRetryButton: "Coba lagi",
  errorRestartButton: "Ulangi dari awal",
  errorChallengeExpired: "Tantangan keamanan kedaluwarsa. Memuat ulang...",
  errorDocumentServerQuality:
    "Foto KTP-el belum memenuhi kualitas server. Silakan foto ulang.",
  errorNetwork: "Koneksi ke server terganggu. Periksa jaringan Anda lalu coba lagi.",
};

const EN_MESSAGES: Messages = {
  localeLabel: "Language",
  switchLocale: "ID",
  cancelButton: "Cancel",
  cancelConfirmTitle: "Cancel verification?",
  cancelConfirmBody:
    "This session has not been submitted yet. You can stay and finish now.",
  cancelConfirmYes: "Yes, cancel",
  cancelConfirmNo: "Continue verification",

  introTitle: "Identity Verification",
  introDescription:
    "Keep your original KTP-el ready and move to a well-lit area before continuing.",
  introStepDocument: "Capture the front side of your KTP-el inside the frame.",
  introStepSelfie: "Record a short guided selfie following the on-screen prompts.",
  introStartButton: "Start verification",
  introCameraNotice: "Your browser will ask for camera permission when you start.",

  documentTitle: "Capture KTP-el",
  documentInstruction: "Align all four corners of your KTP-el inside the frame.",
  documentCaptureButton: "Take KTP photo",
  documentSwitchCamera: "Switch camera",
  documentPreviewTitle: "Review KTP-el photo",
  documentPreviewHint:
    "Make sure all text and the portrait are sharp and free of glare.",
  documentRetakeButton: "Retake photo",
  documentUseButton: "Use this photo",
  documentUploading: "Uploading KTP-el photo...",

  selfieTitle: "Face Verification",
  selfieInstruction:
    "Center your face inside the oval, then follow each prompt in order.",
  selfieStartButton: "Start selfie capture",
  selfieCaptureProgress: "Recording step {current} of {total}",
  selfieUploading: "Uploading selfie frames...",
  selfieNeutralPrompt: "Look straight at the camera.",
  challengePrompts: {
    turn_left: "Turn your head slowly to the left.",
    turn_right: "Turn your head slowly to the right.",
    look_up: "Tilt your chin slightly upward.",
    blink: "Blink your eyes twice.",
  },

  qualityGood: "Lighting and sharpness look good.",
  qualityIssues: {
    blur: "Image looks blurry. Hold the camera steady.",
    glare: "Too much glare detected. Tilt the card or adjust the angle.",
    too_dark: "Too dark. Move to a brighter area.",
    too_bright: "Too bright. Avoid direct overhead lighting.",
    too_small: "Resolution is too low. Move closer to the camera.",
  },

  cameraStarting: "Starting camera...",
  cameraUnavailable:
    "Camera access is unavailable in this browser. Open this page over HTTPS or update your browser.",
  cameraPermissionDenied:
    "Camera permission was denied. Enable camera access in browser settings and retry.",
  cameraNotFound: "No camera device was detected on this device.",
  cameraInUse: "The camera is busy in another app. Close it and retry.",
  cameraGenericError: "Unable to open the camera. Please try again.",
  cameraRetryButton: "Retry",

  submittingTitle: "Submitting verification",
  submittingBody: "Please wait while your verification session is submitted.",

  completeTitle: "Verification submitted",
  completeBody:
    "Thank you. Your submission is now queued for automated verification checks.",
  completeSessionLabel: "Session ID",

  errorTitle: "Something went wrong",
  errorRetryButton: "Try again",
  errorRestartButton: "Start over",
  errorChallengeExpired: "Security challenge expired. Fetching a fresh challenge.",
  errorDocumentServerQuality:
    "The KTP-el photo did not pass server quality checks. Please retake it.",
  errorNetwork: "Network connection failed. Check your connection and try again.",
};

export function getMessages(locale: Locale): Messages {
  return locale === "en-US" ? EN_MESSAGES : ID_MESSAGES;
}

export function formatProgress(template: string, current: number, total: number): string {
  return template
    .replace("{current}", String(current))
    .replace("{total}", String(total));
}
