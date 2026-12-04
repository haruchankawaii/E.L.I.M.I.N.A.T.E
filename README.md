# Patroli Crawler (`E.L.I.M.I.N.A.T.E` — Branch `patroli-crawler`)

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/Patroli_Crawler_Colab.ipynb)

**Patroli Crawler** adalah *high-throughput hybrid active crawler* dan *strict multi-signal validator* berbasis Python untuk menemukan, memverifikasi, dan mendokumentasikan situs **judi online (judol)**, **halaman sisipan/deface `.go.id`/`.ac.id`**, serta **phishing/penipuan konteks Indonesia** secara langsung dari internet — **tanpa mengambil daftar blocklist statis dari sumber terbuka**.

> [!NOTE]
> Branch `patroli-crawler` adalah implementasi mandiri berbasis Python 3.12 (`uv` + FastAPI + `httpx` + Playwright + SQLite WAL), terpisah dari implementasi Rust pada branch `main`.

---

## Arsitektur & Fitur Utama

1. **Direct Multi-CT Log Discovery (Static CT + RFC 6962):**
   - Mengambil daftar resmi server Certificate Transparency (`log_list.json`), mengukur **kecepatan *live* 2 detik**, lalu otomatis mengunci 6 log tercepat saat ini (Google Static CT Tiled Logs, IPng, Geomys, DigiCert RFC 6962).
   - **Dual-Mode Tail + Continuous Historical Sweep:** selain menangkap sertifikat HTTPS baru secara *real-time*, saat antrean Stage 1 turun di bawah ambang (`400`), crawler otomatis menyisir mundur tile sertifikat terbaru hari ini/kemarin (dengan kursor persisten di SQLite) sehingga crawler terus aktif tanpa *stuck*.
2. **Web-Graph, Cluster Spidering, & TLS SAN Pivoting:**
   - Memanen *outbound link*, *shortlink* (`heylink.me`, `linktr.ee`, `bit.ly`, `s.id`, dll.), rantai *redirect*, **TLS SAN Pivoting** (membongkar domain klon yang berbagi sertifikat SSL), serta `sitemap.xml` & tautan internal terbatas (maks 15 link/domain) khusus untuk `.go.id`/`.ac.id`.
   - Mendukung deteksi subdomain PaaS yang sering disalahgunakan (`pages.dev`, `workers.dev`, `vercel.app`, `netlify.app`, dll.).
3. **High-Throughput Two-Stage Pipeline + Anti-Cloaking:**
   - **Stage 1 (`httpx` Async, default 120 worker):** Penyaringan cepat dengan *per-host rate limiting* (1 req/detik/host), *anti-SSRF redirect loop*, dan *Lightweight Dual-Persona Probe* (*Desktop* vs *Mobile Indonesia + Referer Google*).
   - **Stage 2 (Selective Sandboxed Playwright Chromium):** Terpicu otomatis untuk kasus skor abu-abu, *JS-redirect*, indikasi *cloaking*, atau sisipan `.go.id`/`.ac.id`, serta **On-Demand Screenshot** format **WebP terkompresi** dengan batas kuota disk (default 2 GB).
4. **Strict Multi-Signal Validation (Presisi Tinggi):**
   - URL hanya berstatus **`VERIFIED_ILLEGAL`** jika memiliki skor risiko `>= 70` **dan** minimal **2 kelompok bukti independen** (mis. `content_judol` + `dom_action`, `hijack`, `cloaking`, atau `domain_brand` + `dom_action`), serta lolos *guard* anti-berita/edukasi, *allowlist* brand resmi Indonesia, dan filter *parked domain*.
   - Kasus skor abu-abu dipisahkan ke tab **`NEEDS_REVIEW`** untuk verifikasi Stage 2 / tinjauan manual.
   - Mendukung plugin opsional **Vision/LLM Verifier** (**Gemini API** atau **Ollama** lokal, default mati).
5. **Dual-DNS Indonesia (`ACTIVE_UNBLOCKED` vs `BLOCKED_BY_ISP`):**
   - Meng-crawl isi asli lewat **DNS-over-HTTPS (DoH)** sambil membandingkannya dengan DNS lokal ISP sehingga tiap temuan otomatis dilabeli apakah **masih lolos blokir** atau **sudah diblokir ISP**.
6. **Auto-Convert CSV Setiap 19 Link + Auto-ZIP Setiap 50 File CSV:**
   - Setiap kali terkumpul **19 link `VERIFIED_ILLEGAL` baru** (persisten lintas restart, tanpa duplikat antar batch), sistem otomatis menulis file CSV atomik berformat **UTF-8 BOM** (rapi dibuka di Excel & aman dari *formula injection*) di `data/exports/{worker}_batch_XXXX_19links_*.csv`.
   - Setiap kali terkumpul **50 file CSV** (= **950 link tervalidasi**), sistem otomatis membungkusnya menjadi 1 file arsip terkompresi `.zip` di `data/exports/zips/{worker}_archive_XXXX_50csv_950links_*.zip` (dan otomatis di-mirror ke Google Drive jika `--drive-sync-dir` aktif).
7. **Anti-Duplikat Multi-Mesin (PC Lokal + Google Colab Paralel):**
   - Mendukung **Deterministic Hash Partitioning (`--partition 0/2` di Lokal, `--partition 1/2` di Colab)** + sharding tile CT Log genap/ganjil sehingga **0% overlap** tanpa butuh server koordinasi, dilengkapi **Shared Dedup Import (`--dedup-dir`)** dan perintah `patroli merge-exports`.

---

## Prasyarat

- **Python 3.12+** ([python.org](https://www.python.org/downloads/))
- **Git** (mendukung repo SHA-256 — Git 2.42+ direkomendasikan)
- **`uv`** (package manager Python ultra-cepat)
- *(Opsional)* **Docker & Docker Compose** untuk deploy 24/7 di VPS Linux

### Install `uv` (jika belum ada)

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

**Linux / macOS:**
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

---

## Panduan Instalasi

### 1. Clone Branch `patroli-crawler`

Menggunakan SSH:
```bash
git clone -b patroli-crawler git@github.com:haruchankawaii/E.L.I.M.I.N.A.T.E.git patroli-crawler
cd patroli-crawler
```

Atau menggunakan HTTPS:
```bash
git clone -b patroli-crawler https://github.com/haruchankawaii/E.L.I.M.I.N.A.T.E.git patroli-crawler
cd patroli-crawler
```

### 2. Install Dependencies Python

```bash
uv sync
```
*(Tambahkan `--extra dev` jika ingin menjalankan unit test dengan `pytest`: `uv sync --extra dev`)*

### 3. Install Browser Chromium untuk Stage 2 (Playwright)

**Windows / macOS:**
```bash
uv run playwright install chromium
```

**Linux (VPS Ubuntu/Debian — sekaligus install dependency OS Chromium):**
```bash
uv run playwright install --with-deps chromium
```

### 4. *(Opsional)* Buat File Konfigurasi `.env`

Salin `.env.example` menjadi `.env` jika ingin mengubah pengaturan default (proxy, jumlah worker, ukuran batch CSV, atau mengaktifkan Vision/LLM):

```powershell
# Windows PowerShell
Copy-Item .env.example .env
```
```bash
# Linux / macOS
cp .env.example .env
```

---

## Panduan Penggunaan

### 1. Menjalankan Crawler + Web Dashboard (Direkomendasikan)

```bash
uv run patroli run
```

- Buka Web Dashboard di browser: **http://127.0.0.1:8765**
- Dalam ~10–30 detik pertama, crawler akan otomatis terhubung ke 6 server CT Log tercepat, mulai memindai ribuan sertifikat SSL, memvalidasi situs aktif, dan memperbarui dashboard secara *real-time* (SSE).
- Setiap **19 link `VERIFIED_ILLEGAL`** tervalidasi, file CSV batch otomatis dibuat di folder `data/exports/` dan langsung muncul di panel **Auto-CSV Batches** untuk diunduh.
- Tekan **`Ctrl + C`** di terminal untuk berhenti secara aman (*graceful shutdown*; progres kursor CT dan hitungan sisa batch `< 19` otomatis tersimpan di SQLite).

### 2. Menggunakan Web Dashboard (`http://127.0.0.1:8765`)

- **Top Bar:** Tombol **Start Patrol / Stop**, indikator jumlah CT Logs aktif, dan ukuran antrean Stage 1 & Stage 2.
- **Kartu KPI:**
  - *Verified Illegal* (disertai pecahan `Unblocked` vs `Blocked ISP`)
  - *Auto-CSV Batch* (progres bar live `X / 19` dan jumlah file CSV batch yang sudah dibuat)
  - *Needs Review*, *CT Certificates Scanned*, dan *Active Crawls (S1 / S2)*
- **Tabel Temuan & Filter:** Filter berdasarkan tab Verdict (`Verified Illegal` / `Needs Review` / `Semua`), Kategori (`JUDOL`, `SISIPAN_JUDOL`, `PHISHING_SCAM`, `APK_SCAM`), Status ISP (`ACTIVE_UNBLOCKED` / `BLOCKED_BY_ISP`), pencarian domain/URL, serta **Export All CSV / JSONL** (streaming, aman untuk 100.000+ baris).
- **Inspeksi Bukti (tombol `Inspect`):** Lihat bukti screenshot WebP, rantai *redirect*, rincian bobot sinyal validasi, catatan *cloaking*, tombol **Capture Screenshot Now** (on-demand), dan tombol review manusia (**Confirm Illegal** / **Mark False Positive**).
- **Manual Seed Injector (panel kanan):** Paste daftar domain/URL (mis. portal `.go.id`/`.ac.id`, shortlink `heylink.me`/`bit.ly`, atau domain mencurigakan) 1 per baris lalu klik **Inject & Crawl**.
- **Auto-CSV Batches (panel kanan):** Unduh file batch 19 link langsung lewat tombol **CSV**, atau klik **Flush Sisa** untuk mengekspor sisa link yang belum genap 19 kapan saja.

---

### 3. Referensi Lengkap Perintah CLI

#### a. `patroli run` — Jalankan Crawler + Dashboard
```bash
# Jalankan dengan default (120 worker, auto-CSV 19 link, dashboard di port 8765)
uv run patroli run

# Jalankan dengan seed manual + backfill 25.000 sertifikat terbaru + 150 worker
uv run patroli run --seed-file seeds.txt --backfill 25000 --workers 150

# Ubah jumlah link per file Auto-CSV (default: 19)
uv run patroli run --auto-csv-batch 19

# Jalankan melewati proxy HTTP/SOCKS5 tunggal atau file rotasi proxy
uv run patroli run --proxy socks5://127.0.0.1:1080
uv run patroli run --proxy-file proxies.txt

# Mode headless terminal saja (tanpa web dashboard, cocok untuk server)
uv run patroli run --no-dashboard --workers 150

# Hanya crawl daftar seed manual & spider (tanpa CT Log)
uv run patroli run --no-ct --seed-file seeds.txt
```

#### b. `patroli dashboard` — Buka Dashboard Tanpa Auto-Start Crawler
```bash
uv run patroli dashboard --host 127.0.0.1 --port 8765
```
*(Kamu bisa menekan tombol **Start Patrol** dan **Stop** kapan saja dari UI.)*

#### c. `patroli scan-url` — Uji Validasi & Crawl 1 URL Langsung
```bash
# Scan lengkap (Stage 1 HTTP + Dual-DNS + Stage 2 Playwright Screenshot & Anti-Cloaking)
uv run patroli scan-url https://contoh-domain.xyz

# Scan cepat Stage 1 saja tanpa membuka browser
uv run patroli scan-url https://contoh-domain.xyz --no-browser

# Output JSON terstruktur
uv run patroli scan-url https://contoh-domain.xyz --json
```

#### d. `patroli status` — Lihat Ringkasan Database & Daftar Batch CSV
```bash
uv run patroli status
```

#### e. `patroli export` — Ekspor Streaming CSV / JSONL atau Flush Batch
```bash
# Ekspor seluruh temuan VERIFIED_ILLEGAL ke 1 file CSV (aman untuk 100k+ baris)
uv run patroli export --out data/exports/semua_ilegal.csv --verdict VERIFIED_ILLEGAL

# Ekspor dalam format JSONL
uv run patroli export --out data/exports/semua_ilegal.jsonl --fmt jsonl --verdict ALL

# Paksa flush sisa temuan (< 19 link) menjadi file CSV batch sekarang
uv run patroli export --flush-batch
```

#### f. Perintah Hackathon 303 (OSINT Enrichment, Klasterisasi, Dossier, Abuse Report, & Verifikasi Takedown)
```bash
# 1. Impor & perkaya OSINT dari ratusan CSV/ZIP yang sudah ada (Lokal + Colab Drive) lalu langsung buat laporan
uv run patroli enrich-csv data/exports "G:\My Drive\PatroliCrawler\zips" --max-domains 500 --report-out data/reports

# 2. Bangun / perbarui klaster korelasi jaringan (tracker, WA/TG/LiveChat, cert, favicon, tema, origin IP non-CDN)
uv run patroli cluster

# 3. Buat Dossier per Klaster (MD/JSON/HTML) + Draft Abuse Report (Registrar RDAP, Hosting/CDN, Komdigi)
uv run patroli report --out data/reports --top-clusters 40

# 4. Cek ulang pasif domain tervalidasi untuk membuktikan Takedown Terverifikasi (before vs after)
uv run patroli verify-takedown --limit 200 --out data/reports
```

---

## Struktur File Output & Auto-CSV 19 Link

Seluruh data runtime tersimpan rapi di folder `data/` (diabaikan oleh `.gitignore`):
- `data/patroli.db` — Database SQLite WAL (temuan, `seen_urls`, kursor CT log, riwayat batch CSV).
- `data/exports/ilegal_batch_0001_19links_YYYYMMDD_HHMMSS.csv` — File CSV batch otomatis setiap 19 link tervalidasi.
- `data/screenshots/*.webp` — Bukti visual halaman Stage 2 terkompresi (kuota default 2 GB).

**Kolom CSV:**
`no`, `batch_no`, `finding_id`, `url`, `final_url`, `domain`, `registered_domain`, `category`, `verdict`, `review_status`, `risk_score`, `confidence_groups`, `isp_status`, `isp_block_reason`, `cloaking_detected`, `cloaking_notes`, `title`, `http_status`, `resolved_ip`, `matched_signals`, `redirect_chain`, `discovered_via`, `screenshot_file`, `first_seen_utc`, `last_checked_utc`.

---

## Mengaktifkan Plugin Vision/LLM Verifier (Opsional)

Secara default deteksi berjalan **100% lokal & gratis** (`PATROLI_VISION_PROVIDER=none`). Jika ingin memverifikasi screenshot kasus skor abu-abu (*banner* judol tanpa teks HTML atau tiruan visual login bank) secara otomatis, atur di `.env`:

**Menggunakan Gemini API:**
```env
PATROLI_VISION_PROVIDER=gemini
PATROLI_GEMINI_API_KEY=your-gemini-api-key
PATROLI_GEMINI_MODEL=gemini-2.5-flash
```

**Menggunakan Ollama Lokal:**
```env
PATROLI_VISION_PROVIDER=ollama
PATROLI_OLLAMA_BASE_URL=http://127.0.0.1:11434
PATROLI_OLLAMA_MODEL=llava
```

---

## Menjalankan di Google Colab (Auto-Drive Sync + Auto-ZIP 50 CSV + Anti-Duplikat)

### Mode Full Colab 5-Worker Paralel (Tanpa PC Lokal — 5x Kecepatan, 0% Duplikat)

Cukup buka **5 link di bawah ini pada 5 tab berbeda** (Colab Pro), pastikan **Runtime → CPU**, lalu jalankan **Cell 1 → Cell 2 → Cell 3** (tidak perlu mengubah konfigurasi apa pun):

| Worker | Partisi | File | Buka di Google Colab |
| :--- | :--- | :--- | :--- |
| **Worker 1 (`colab1`)** | `0/5` | `colab/Patroli_Colab_Worker1.ipynb` | [![Open Worker 1](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/colab/Patroli_Colab_Worker1.ipynb) |
| **Worker 2 (`colab2`)** | `1/5` | `colab/Patroli_Colab_Worker2.ipynb` | [![Open Worker 2](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/colab/Patroli_Colab_Worker2.ipynb) |
| **Worker 3 (`colab3`)** | `2/5` | `colab/Patroli_Colab_Worker3.ipynb` | [![Open Worker 3](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/colab/Patroli_Colab_Worker3.ipynb) |
| **Worker 4 (`colab4`)** | `3/5` | `colab/Patroli_Colab_Worker4.ipynb` | [![Open Worker 4](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/colab/Patroli_Colab_Worker4.ipynb) |
| **Worker 5 (`colab5`)** | `4/5` | `colab/Patroli_Colab_Worker5.ipynb` | [![Open Worker 5](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/colab/Patroli_Colab_Worker5.ipynb) |

Kelimanya aman menyimpan ke folder Google Drive yang sama (`/content/drive/MyDrive/PatroliCrawler/`) tanpa bentrok file maupun duplikat domain.

### Mode 1 Notebook / Gabung dengan PC Lokal

Klik tombol **Open In Colab** di bagian paling atas README ini (atau buka langsung [Patroli_Crawler_Colab.ipynb](https://colab.research.google.com/github/haruchankawaii/E.L.I.M.I.N.A.T.E/blob/patroli-crawler/Patroli_Crawler_Colab.ipynb)):

1. **Jalankan Cell 1:** Mount Google Drive (hasil otomatis disimpan ke `/content/drive/MyDrive/PatroliCrawler/csv/` dan `/content/drive/MyDrive/PatroliCrawler/zips/`).
2. **Jalankan Cell 2:** Otomatis mengunduh branch `patroli-crawler` dan menginstal dependency dalam ~15 detik.
3. **Jalankan Cell 3:** Memulihkan checkpoint DB sebelumnya dari Drive ke SSD lokal Colab (aman dari korup FUSE Google Drive), mengimpor dedup dari semua CSV/ZIP yang sudah ada di Drive, lalu mulai crawling 200 worker paralel!
   - Setiap **19 link ilegal tervalidasi** → otomatis bikin 1 file CSV di Google Drive.
   - Setiap **50 file CSV (= 950 link)** → otomatis dibungkus menjadi 1 file `.zip` di `PatroliCrawler/zips/`.
   - Setiap 60 detik → checkpoint SQLite di-backup aman ke `PatroliCrawler/state/`.

### Cara Supaya PC Lokal dan Google Colab Tidak Pernah Duplikat

Gunakan pembagian partisi deterministik (`--partition INDEX/TOTAL`):

| Skenario | Perintah PC Lokal (Windows) | Setting di Google Colab |
| :--- | :--- | :--- |
| **1 Lokal + 1 Colab** | `uv run patroli run --worker-name local --partition 0/2` | `WORKER_NAME = "colab"`, `PARTITION = "1/2"` |
| **1 Lokal + 2 Colab** | `uv run patroli run --worker-name local --partition 0/3` | Colab 1: `colab1` / `1/3` • Colab 2: `colab2` / `2/3` |

- **Cara kerjanya:** setiap domain di-hash deterministik (`sha256(registered_domain) % total == index`) dan tile historis CT Log dibagi genap/ganjil. Artinya Lokal dan Colab bekerja di wilayah domain yang **100% terpisah (0% irisan)** sekaligus mempercepat akumulasi hingga **2x–3x lipat**!
- *(Opsional)* Jika kamu memasang **Google Drive for Desktop** di PC Windows (mis. `G:\My Drive\PatroliCrawler`), kamu juga bisa menyinkronkan langsung hasil Lokal ke folder Drive yang sama:
  ```powershell
  uv run patroli run --worker-name local --partition 0/2 --drive-sync-dir "G:\My Drive\PatroliCrawler" --dedup-dir "G:\My Drive\PatroliCrawler"
  ```
- Kapan pun ingin menggabungkan semua CSV & ZIP dari Lokal + Colab menjadi 1 master CSV bebas duplikat:
  ```powershell
  uv run patroli merge-exports data/exports "G:\My Drive\PatroliCrawler\zips" --out master_ilegal.csv
  ```

> [!IMPORTANT]
> **Catatan Teknis Google Colab:** Karena server Colab memakai IP datacenter Google Cloud (bukan ISP Indonesia), label `BLOCKED_BY_ISP` pada hasil Colab tidak mencerminkan blokir DNS IndiHome/Telkomsel (kecuali kamu mengisi `PROXY_URL` Indonesia). Keunggulan terbaiknya adalah mengombinasikan **Lokal (`0/2`)** untuk cek blokir ISP Indonesia + **Colab (`1/2`)** untuk kecepatan panen massal!

---

## Deploy 24/7 di VPS Linux (Docker Compose)

```bash
git clone -b patroli-crawler git@github.com:haruchankawaii/E.L.I.M.I.N.A.T.E.git patroli-crawler
cd patroli-crawler
cp .env.example .env
docker compose up -d --build
```

- Dashboard berjalan di `http://<IP-VPS>:8765` (disarankan pasang *reverse proxy* + autentikasi/firewall jika diekspos ke publik).
- Semua database, screenshot, dan file Auto-CSV 19 link persisten di `./data`.
- Pantau log container: `docker compose logs -f`

---

## Menjalankan Pengujian Otomatis

```bash
uv sync --extra dev
uv run pytest -v
```

---

## Guardrails Keamanan & Etika Penggunaan

Tool ini dirancang **khusus untuk patroli siber defensif, riset ancaman, dan pelaporan konten ilegal**:
- **Murni pasif (*read-only*):** hanya melakukan HTTP `GET` dan render browser tanpa eksploitasi, tanpa *directory brute-forcing* agresif, dan membatasi laju `1 req/detik` per host.
- **Isolasi mesin lokal:** Playwright memblokir total *auto-download* file berbahaya (`.apk`, `.exe`, `.zip`, dll.), menolak akses ke IP privat/LAN (*anti-SSRF*), dan dashboard dilindungi header `Content-Security-Policy` ketat + *DOM escaping* (*anti-XSS*).
- **Verifikasi manusia:** meskipun menggunakan validasi multi-sinyal ketat, tetap disarankan meninjau temuan `NEEDS_REVIEW` atau menandai status `HUMAN_CONFIRMED` sebelum pelaporan resmi.

---

## Troubleshooting

- **Error `fatal: mismatched algorithms: client sha1; server sha256` saat git init manual:**
  Pastikan memakai `git clone -b patroli-crawler ...` atau `git init --object-format=sha256` (Git versi 2.42+).
- **Playwright gagal mengambil screenshot (`Executable doesn't exist`):**
  Jalankan ulang `uv run playwright install chromium` (atau `uv run playwright install --with-deps chromium` di Linux).
- **Koneksi terkena rate-limit WAF saat volume sangat tinggi:**
  Gunakan `--proxy` atau `--proxy-file proxies.txt` (HTTP/SOCKS5) atau turunkan `--workers 60`.
