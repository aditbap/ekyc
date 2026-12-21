# eKYC Web SDK: Vanilla Example

Contoh integrasi minimal `@ekyc/web-sdk` tanpa framework.

## Cara Menjalankan

1. Build SDK terlebih dahulu:

   ```bash
   cd sdk/web
   pnpm install
   pnpm build
   ```

2. Pastikan backend eKYC (`api`, `worker`, `webhook`) berjalan di `http://localhost:8080` dengan `EKYC_CORS_ORIGINS` mengizinkan `http://localhost:3002`.

3. Serve folder `sdk/web/` agar browser dapat mengimpor `../../dist/index.js`:

   ```bash
   python3 -m http.server 3002 -d sdk/web
   ```

4. Buka `http://localhost:3002/examples/vanilla/` (untuk pengujian kamera di HP Android/iOS, gunakan HTTPS atau port forwarding localhost).

5. Buat sesi baru dari backend menggunakan API key tenant (`POST /v1/sessions`), lalu masukkan `Session ID` (`ses_...`) dan `Session Token` (`v4.public...`) ke form di halaman demo.

## Catatan Keamanan

- Demo ini tidak pernah menyimpan `session_token` di `localStorage` dan tidak mencetak token atau gambar mentah ke log event.
- Browser wajib disajikan lewat `https://` atau `http://localhost` agar `navigator.mediaDevices.getUserMedia` dan Web Crypto API (`crypto.subtle`) tersedia.
