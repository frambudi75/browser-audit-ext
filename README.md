# Cookie & Security Auditor (Browser Extension)

Extension **Manifest V3** (100% lokal, tanpa mengirim data keluar) untuk mengaudit keamanan cookie, `localStorage`/`sessionStorage`, header HTTP, ekstensi terpasang, serta Protection Mode pada browser berbasis Chromium (Microsoft Edge, Google Chrome, Brave).

> **Pasang Resmi di Microsoft Edge Add-ons:** [Cookie & Security Auditor — Edge Add-ons Store](https://microsoftedge.microsoft.com/addons/detail/mhlkoeoacfjffoddgdckdbjhcnobiiai)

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
  - **Protection Policy**: pilihan mode **Balanced**, **Strict**, dan **Custom**.
  - **Deteksi Link Phishing & Domain Berbahaya**: mendeteksi domain Punycode (`xn--`), spoofing `@`, tiruan brand, dan custom blocklist, lalu menampilkan halaman peringatan lokal dengan opsi kembali aman atau lanjutkan untuk sesi tersebut.
  - **Network Tracker Blocker (DNR)**: memblokir request ke domain pelacak pihak ketiga dan custom blocklist langsung di level jaringan melalui `declarativeNetRequest` (dikecualikan untuk domain Whitelist).
  - **Smart Auto-Clean Cookie**: menghapus cookie saat tab ditutup hanya jika tidak ada tab subdomain lain yang masih memakainya (kecuali domain di Whitelist).
  - **Badge Indikator 4-Level**: Hijau (`OK`), Kuning (`!` risiko rendah), Oranye (`!` risiko tinggi), Merah (`!!` ancaman kritis).
  - **Whitelist, Blocklist & Backup Config**: kelola domain tepercaya/blokir serta **Export / Import Config JSON**.
  - Toggle **Bahasa (ID / EN)** dan **Tema (Terang / Gelap)**.
- **Security Events**:
  - Riwayat lokal aktivitas proteksi (blokir phishing, pembersihan Auto-Clean) tanpa menyimpan nilai cookie/token, lengkap dengan **Export Events JSON**.

## Cara Memasang di Chrome / Edge / Brave
1. Clone repositori ini atau download sebagai ZIP lalu ekstrak.
2. Buka `chrome://extensions` (atau `edge://extensions` / `brave://extensions`).
3. Aktifkan **Developer mode** di pojok kanan atas.
4. Klik **Load unpacked** dan pilih folder hasil ekstrak (`browser-audit-ext`).
5. Jika memperbarui dari versi sebelumnya, klik tombol **Reload** pada kartu extension.

## Privasi
Lihat [PRIVACY.md](PRIVACY.md) — seluruh proses audit berjalan secara lokal di perangkat Anda.

## Catatan Skor Keamanan (0–100)
Skor pada tab **Situs Aktif** menilai konfigurasi teknis halaman (bukan jaminan bahwa situs bebas phishing/malware):
- **Protokol HTTPS**: maks 30 poin.
- **Kualitas Header Keamanan HTTP**: maks 40 poin (`CSP` 12, `HSTS` 10, `X-Frame-Options` 6, `X-Content-Type-Options` 4, `Referrer-Policy` 4, `Permissions-Policy` 4).
- **Flag Cookie (`HttpOnly` + `Secure`)**: maks 30 poin (baseline netral 15 poin jika situs tidak menyimpan cookie).
- **Penalti**: -10 poin jika terdeteksi JWT di `localStorage`/`sessionStorage`, -10 poin jika ada skrip pihak ketiga `HTTP` (*mixed content*).
