# E.L.I.M.I.N.A.T.E.

Aplikasi desktop Rust untuk menemukan kandidat URL dari halaman dan arsip publik. URL, sumber, waktu pengamatan, dan alasan pencocokan disimpan untuk tahap validasi.

## Menjalankan aplikasi

Buka pintasan **E.L.I.M.I.N.A.T.E.** atau `eliminate-gui.exe` untuk menjalankan aplikasi Windows tanpa jendela terminal. Gunakan `eliminate.exe` di PowerShell untuk perintah CLI. Dari checkout, GUI juga tersedia melalui `cargo run --release --locked --bin eliminate-gui`.

### Sumber pencarian

- **Umpan domain publik.** Aktif otomatis pada profil yang sebelumnya hanya memakai urlscan. Aplikasi membaca daftar komunitas judol Indonesia dari `anti-gambling-domains` (BSD-3-Clause, arfshl) dan daftar domain DNS PhishDestroy (CC0 1.0). Tiap entri disimpan sebagai URL akar dengan sumber aslinya, lalu diteruskan sebagai kandidat. Snapshot dipakai ulang dari cache dan diperbarui paling sering setiap 12 jam. Pengaturan pencarian menyediakan pilihan untuk mengaktifkan atau menonaktifkan sumber ini. [anti-gambling-domains](https://github.com/arfshl/anti-gambling-domains) · [PhishDestroy](https://phishdestroy.io/dataset)
- **Crawler HTML dan sitemap.** Isi **URL awal** dengan halaman atau sitemap pada hostname publik yang mengizinkan crawling, satu URL per baris. Aplikasi membaca HTML, sitemap XML, dan sitemap gzip dalam batas ukuran respons. Antrean mengikuti tautan HTTP(S) pada hostname yang diaktifkan melalui URL awal. Tautan keluar dapat disimpan sebagai kandidat beserta halaman asalnya. Secara bawaan pencocokan memakai frasa spesifik pada URL, judul, atau teks tautan. Centang **Sertakan tautan keluar tanpa kecocokan frasa** untuk memperluas penemuan. [Standar robots.txt](https://www.rfc-editor.org/rfc/rfc9309.html)
- **Arsip publik urlscan.** Katalog bawaan mencakup judol, phishing, dan penipuan. Tambahkan katalog ke kueri kustom dari Pengaturan. Kueri diambil bergiliran dengan posisi terpisah untuk setiap kueri. Ukuran halaman dibatasi oleh pengaturan halaman dan batch. `URLSCAN_API_KEY` bersifat opsional. Waktu reset kuota disimpan agar tetap berlaku setelah aplikasi dibuka lagi. [Referensi kueri](https://docs.urlscan.io/pages/search-api-reference) · [Kuota urlscan.io](https://docs.urlscan.io/pages/api-rate-limits)
- **Arsip dan feed lokal.** Isi lokasi file atau folder `.parquet`, `.jsonl`, `.ndjson`, atau `.csv`. Format mendukung kolom wajib `url` dan kolom opsional `observed_at`, `evidence_url`, dan `title`. Shard Common Crawl memakai `fetch_time` dan `content_languages`. CSV PhishTank bisa diimpor dengan waktu `submission_time` dan bukti `phish_detail_url`. Filter bahasa dan istilah bersifat opsional. Untuk volume besar, masukkan beberapa bagian terpilih dari arsip. [Common Crawl URL Index](https://www.commoncrawl.org/url-index) · [PhishTank](https://www.phishtank.org/developer_info.php)

### Mode kontinu

Centang **Jalankan secara kontinu** untuk mengumpulkan kandidat sampai dihentikan. Pencarian berpindah di antara sumber yang siap, memeriksa folder arsip secara berkala, dan mengecek ulang URL awal serta sitemap yang diantrekan untuk kunjungan berkala. Crawler memakai 1–4 pekerja pada host yang berbeda, maksimal satu permintaan aktif per host, dan mengikuti `robots.txt` serta jeda dari server. Anggaran permintaan urlscan berlaku per jam dalam mode kontinu. Hasil baru tampil di pratinjau dan bisa diekspor saat pencarian berjalan.

Pada run bertarget, pencarian berhenti setelah batch mencapai target atau batas asal data. Saat semua sumber hanya menyediakan entri lama, run dapat menghasilkan nol kandidat baru. Jumlah **Domain unik** memakai domain yang dapat didaftarkan dengan Public Suffix List, dihitung dari kandidat pada run tersebut. [Public Suffix List](https://publicsuffix.org/)

## Riwayat dan ekspor

SQLite menyimpan antrean, posisi pencarian per sumber, dan riwayat URL. Secara bawaan, database berada di `%LOCALAPPDATA%\ELIMINATE\discovery.sqlite3`. Kunci URL mengikuti format deduplikasi hackathon. URL asli dan metadata arsip tetap tersedia untuk validator. Saat target satu run tercapai, kandidat yang sudah terbaca di batch terakhir masih tersedia untuk run berikutnya. Jika tak ada link baru dalam sumber dan batas yang dipilih, hasilnya nol. [Aturan pencatatan URL](https://imphnen.dev/hackaton-anti-judol/info#duplikat)

Di riwayat, pilih run dan format **CSV**, **JSON**, atau **Parquet**. Ketiganya menyediakan URL, kunci URL, nama sumber, alasan pencocokan, waktu arsip, tautan bukti bila tersedia, dan waktu ditemukan. Ekspor JSON berupa array objek. CSV mengamankan nilai yang dapat dibaca sebagai formula spreadsheet. Arsip hasil disimpan sebagai file lokal per run.

## Contoh penggunaan dari PowerShell

```powershell
.\eliminate.exe discover --archive 'D:\Arsip\commoncrawl.parquet' --no-urlscan --target 100000 --max-rows 200000 --batch-size 1024 --pause-ms 25
.\eliminate.exe discover --public-feeds --no-urlscan --target 100000 --max-rows 200000 --batch-size 1024
.\eliminate.exe discover --seeds-file 'D:\Arsip\sumber-publik.txt' --no-urlscan --continuous
.\eliminate.exe history
.\eliminate.exe export --run 1 --format parquet --output 'candidates.parquet'
```

Untuk database yang terpisah, tambahkan `--database 'lokasi\discovery.sqlite3'`. Gunakan `--seed` beberapa kali untuk memberi URL awal langsung. Di CLI, tekan Ctrl+C untuk mengakhiri mode kontinu. Pencarian berikutnya melanjutkan antrean dan posisi yang telah tersimpan.

Notebook Python lama tetap tersedia sebagai benchmark pencarian. Aplikasi Rust memakai profil pencariannya sendiri dan mengeluarkan kandidat untuk ditinjau oleh validator.
