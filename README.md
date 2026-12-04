# E.L.I.M.I.N.A.T.E.

Aplikasi desktop Rust untuk menemukan kandidat URL dari arsip publik dan memberi hasil yang dapat diteruskan ke validator. Pencarian online membaca indeks pemindaian publik urlscan.io. Untuk volume lebih besar, aplikasi dapat membaca shard Common Crawl URL Index atau daftar URL dari berkas lokal. URL kandidat, asal temuan, dan waktu arsip disimpan agar validator dapat menelusurinya kembali.

## Menjalankan aplikasi

Buka `eliminate.exe`, atau jalankan `cargo run --release --locked` dari checkout. Jalankan pencarian dari halaman utama. Panel pengaturan menerima kueri urlscan per baris, sumber arsip lokal, target URL baru, batas baris mentah dan permintaan, ukuran batch, serta jeda antarbatch. Untuk pencarian publik, `URLSCAN_API_KEY` bersifat opsional dan dibaca dari lingkungan proses.

Dengan 500 permintaan dan maksimal 100 hasil per halaman, urlscan dapat menyumbang hingga 50.000 entri mentah per run. Kuota layanan dan deduplikasi dapat mengurangi jumlah URL baru. Saat urlscan mengirim HTTP 429 dengan jeda singkat, aplikasi menunggu sesuai waktu dari layanan lalu mencoba halaman yang sama, hingga tiga kali dengan total jeda maksimal 60 detik per run. Untuk target 100.000 URL baru, gunakan arsip lokal dengan batas entri mentah yang menyisakan ruang untuk duplikat dan entri yang tersaring. [Kuota urlscan.io](https://docs.urlscan.io/pages/api-rate-limits)

Untuk impor, pilih berkas `.parquet`, `.jsonl`, `.ndjson`, atau `.csv`, atau isi lokasi folder yang memuat berkas tersebut. Kolom wajib `url`. Kolom `observed_at`, `evidence_url`, dan `title` bisa disertakan bila tersedia. Shard Common Crawl memakai kolom waktu `fetch_time` dan bahasa `content_languages`. Filter bahasa dan istilah bersifat opsional. Bahasa menerima kode seperti `id` atau `ind`. Kosongkan filter bahasa jika berkas tidak memiliki metadata bahasa. [Common Crawl URL Index](https://www.commoncrawl.org/url-index)

## Riwayat dan ekspor

SQLite menyimpan antrean, posisi pencarian per sumber, dan riwayat URL. Secara bawaan, database berada di `%LOCALAPPDATA%\ELIMINATE\discovery.sqlite3`. Kunci URL mengikuti format deduplikasi hackathon. URL asli dan metadata arsip tetap tersedia untuk validator. Saat target satu run tercapai, kandidat yang sudah terbaca di batch terakhir masih tersedia untuk run berikutnya. Jika tak ada link baru dalam sumber dan batas yang dipilih, hasilnya nol. [Aturan pencatatan URL](https://imphnen.dev/hackaton-anti-judol/info#duplikat)

Di riwayat, pilih run dan format **CSV**, **JSON**, atau **Parquet**. Ketiganya menyediakan URL, kunci URL, nama sumber, alasan pencocokan, waktu arsip, tautan bukti bila tersedia, dan waktu ditemukan. Ekspor JSON berupa array objek. CSV mengamankan nilai yang dapat dibaca sebagai formula spreadsheet. Arsip hasil disimpan sebagai file lokal per run.

## Contoh penggunaan dari PowerShell

```powershell
.\eliminate.exe discover --archive 'D:\Arsip\commoncrawl.parquet' --no-urlscan --target 100000 --max-rows 200000 --batch-size 1024 --pause-ms 25
.\eliminate.exe history
.\eliminate.exe export --run 1 --format parquet --output 'candidates.parquet'
```

Untuk database yang terpisah, tambahkan `--database 'lokasi\discovery.sqlite3'`. Jalur arsip membaca data per batch. Akses online mematuhi kuota provider dan mencatat kegagalan per sumber. [Paginasi urlscan.io](https://docs.urlscan.io/apis/urlscan-openapi/search/searchdatasource) · [Batas permintaan](https://docs.urlscan.io/pages/api-rate-limits)

Notebook Python lama tetap tersedia sebagai benchmark pencarian. Aplikasi Rust memakai profil pencariannya sendiri dan mengeluarkan kandidat untuk ditinjau oleh validator.
