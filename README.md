# Cookie & Security Auditor (Browser Extension)

Extension **Manifest V3** (100% lokal, tanpa mengirim data keluar) untuk mengaudit keamanan cookie, `localStorage`/`sessionStorage`, header HTTP, serta membersihkan cookie otomatis pada browser berbasis Chromium (Google Chrome, Microsoft Edge, Brave).

## Tampilan

| Audit Situs Aktif | Kontrol Semua Cookie | Proteksi & Whitelist |
| :---: | :---: | :---: |
| ![Audit Situs Aktif](asset/image.png) | ![Semua Cookie](asset/image%20copy.png) | ![Proteksi & Whitelist](asset/image%20copy%202.png) |

## Fitur Utama
- **Situs Aktif**:
  - Cek protokol (`HTTPS` vs `HTTP`).
  - Audit 6 header keamanan HTTP (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), dapat diklik untuk melihat nilai header dan penjelasan risikonya.
  - Skor keamanan situs (0-100).
  - Audit cookie situs aktif beserta flag `HttpOnly`, `Secure`, `SameSite`, dan penanda cookie indikasi sesi/token.
  - Audit `localStorage` & `sessionStorage` untuk mendeteksi token/JWT yang rentan terhadap XSS, beserta tombol hapus satuan atau bersihkan semua.
  - Audit **Skrip Eksternal (Third-Party)** untuk melihat domain JavaScript pihak ketiga yang dimuat halaman dan mendeteksi *mixed content* (`HTTP`).
  - Tombol **Salin Laporan (MD)** untuk menyalin ringkasan audit situs dalam format Markdown.
- **Semua Cookie**:
  - Ringkasan total cookie, cookie tanpa `HttpOnly`, dan cookie tanpa `Secure`.
  - Pencarian berdasarkan domain atau nama cookie, filter risiko, deteksi **Tracker / Analytics** beserta tombol **Hapus Tracker**, mode **Grup Domain**, hapus hasil filter, dan **Export Laporan JSON** (nilai cookie/token tidak disertakan demi keamanan).
- **Ekstensi**:
  - Audit seluruh extension yang terpasang di browser untuk mendeteksi izin berisiko (`cookies`, `webRequest`, `scripting`, `<all_urls>`), lengkap dengan tombol **Nonaktifkan / Aktifkan** langsung.
- **Proteksi & Preferensi**:
  - **Auto-Clean Cookie saat Tab Ditutup**: otomatis menghapus cookie domain saat semua tab domain tersebut ditutup (kecuali domain di Whitelist).
  - **Badge Peringatan Ikon**: menampilkan tanda `!` di ikon toolbar jika situs memakai HTTP tanpa enkripsi atau memiliki cookie sesi tanpa `HttpOnly`.
  - **Whitelist Domain**: daftar domain tepercaya agar tidak ikut terhapus oleh Auto-Clean.
  - Toggle **Bahasa (ID / EN)** dan **Tema (Terang / Gelap)**.

## Cara Memasang di Chrome / Edge / Brave
1. Clone repositori ini atau download sebagai ZIP lalu ekstrak.
2. Buka `chrome://extensions` (atau `edge://extensions` / `brave://extensions`).
3. Aktifkan **Developer mode** di pojok kanan atas.
4. Klik **Load unpacked** dan pilih folder hasil ekstrak (`browser-audit-ext`).
5. Jika memperbarui dari versi sebelumnya, klik tombol **Reload** pada kartu extension.

## Privasi
Lihat [PRIVACY.md](PRIVACY.md) — seluruh proses audit berjalan secara lokal di perangkat Anda.
