# Cookie & Security Auditor (Browser Extension)

Extension **Manifest V3** (100% lokal, tanpa mengirim data keluar) untuk mengaudit keamanan cookie, `localStorage`/`sessionStorage`, header HTTP, serta membersihkan cookie otomatis pada browser berbasis Chromium (Google Chrome, Microsoft Edge, Brave).

## Fitur Utama
- **Situs Aktif**:
  - Cek protokol (`HTTPS` vs `HTTP`).
  - Audit 6 header keamanan HTTP (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).
  - Skor keamanan situs (0-100).
  - Audit cookie situs aktif beserta flag `HttpOnly`, `Secure`, `SameSite`, dan penanda cookie indikasi sesi/token.
  - Audit `localStorage` & `sessionStorage` untuk mendeteksi token/JWT yang rentan terhadap XSS, beserta tombol hapus satuan atau bersihkan semua.
- **Semua Cookie**:
  - Ringkasan total cookie, cookie tanpa `HttpOnly`, dan cookie tanpa `Secure`.
  - Pencarian berdasarkan domain atau nama cookie, filter risiko, hapus hasil filter, dan **Export Laporan JSON** (nilai cookie/token tidak disertakan demi keamanan).
- **Proteksi**:
  - **Auto-Clean Cookie saat Tab Ditutup**: otomatis menghapus cookie domain saat semua tab domain tersebut ditutup (kecuali domain di Whitelist).
  - **Badge Peringatan Ikon**: menampilkan tanda `!` di ikon toolbar jika situs memakai HTTP tanpa enkripsi atau memiliki cookie sesi tanpa `HttpOnly`.
  - **Whitelist Domain**: daftar domain tepercaya agar tidak ikut terhapus oleh Auto-Clean.

## Cara Memasang / Memperbarui di Chrome / Edge / Brave
1. Buka `chrome://extensions` (atau `edge://extensions` / `brave://extensions`).
2. Aktifkan **Developer mode** di pojok kanan atas.
3. Jika baru memasang: klik **Load unpacked** dan pilih folder `d:\xampp\htdocs\keamanan\browser-audit-ext`.
4. Jika sudah terpasang sebelumnya: klik tombol **Reload** pada kartu extension **Cookie & Security Auditor**.
