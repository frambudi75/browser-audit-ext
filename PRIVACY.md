# Kebijakan Privasi — Cookie & Security Auditor

**Cookie & Security Auditor** berjalan **100% secara lokal** di browser Anda.

## 1. Pengumpulan Data
Extension ini **tidak** mengumpulkan, menyimpan di server eksternal, menjual, atau mengirimkan data pribadi maupun data penjelajahan Anda ke pihak ketiga mana pun.

## 2. Penggunaan Izin Browser
Setiap izin yang diminta di `manifest.json` hanya digunakan untuk fungsi audit di perangkat Anda sendiri:
- **`cookies`**: membaca atribut keamanan cookie (`HttpOnly`, `Secure`, `SameSite`, `session`) dan menghapus cookie atas perintah Anda atau melalui fitur Auto-Clean.
- **`webRequest` & `webNavigation`**: memeriksa header keamanan HTTP pada tab aktif dan mengevaluasi indikasi URL phishing sebelum halaman dimuat secara lokal.
- **`scripting` & `activeTab`**: memindai key pada `localStorage` dan `sessionStorage` di tab aktif untuk mendeteksi indikasi token/JWT. Nilai token tidak pernah dikirim keluar atau disertakan dalam laporan ekspor JSON.
- **`management`**: membaca daftar extension yang terpasang beserta izinnya untuk fitur audit risiko extension di tab Ekstensi, serta mengaktifkan/menonaktifkannya atas perintah Anda.
- **`declarativeNetRequest`**: memblokir request ke domain pelacak pihak ketiga dan domain di custom blocklist Anda secara lokal di browser ketika fitur Network Tracker Blocker diaktifkan.
- **`storage`**: menyimpan preferensi lokal Anda (tema terang/gelap, status Auto-Clean, badge peringatan, dan daftar Whitelist domain) menggunakan `chrome.storage.local` dan `chrome.storage.session`.
- **`<all_urls>`**: memungkinkan audit pada situs apa pun yang Anda buka.

## 3. Laporan Ekspor (JSON)
Saat Anda menekan tombol **Export Laporan JSON**, file dibuat secara lokal di perangkat Anda dan **sengaja tidak menyertakan nilai (value) cookie atau token**.
