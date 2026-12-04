use std::{path::PathBuf, sync::atomic::AtomicBool};

use crate::{
    default_database, engine, launch_gui,
    model::{ExportFormat, Settings},
    store::Store,
};
use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "E.L.I.M.I.N.A.T.E. — Penemuan kandidat URL dari halaman dan arsip publik"
)]
struct Arguments {
    /// Lokasi SQLite. Bawaan menggunakan direktori data aplikasi lokal.
    #[arg(long, global = true)]
    database: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Jalankan pencarian tanpa membuka antarmuka desktop.
    Discover {
        #[arg(long)]
        archive: Option<PathBuf>,
        #[arg(long)]
        no_urlscan: bool,
        /// Baca umpan domain publik judol Indonesia dan phishing.
        #[arg(long)]
        public_feeds: bool,
        /// Ambil kueri urlscan dari berkas teks, satu ekspresi per baris.
        #[arg(long)]
        queries_file: Option<PathBuf>,
        /// Satu URL awal dari host yang mengizinkan crawling. Ulangi opsi untuk host lain.
        #[arg(long)]
        seed: Vec<String>,
        /// Berkas URL awal, satu URL per baris.
        #[arg(long)]
        seeds_file: Option<PathBuf>,
        /// Jalan terus selama sumber tersedia. Ctrl+C menghentikan proses CLI.
        #[arg(long)]
        continuous: bool,
        /// Sertakan tautan keluar tanpa kecocokan frasa untuk ditinjau.
        #[arg(long)]
        collect_all_links: bool,
        #[arg(long, default_value_t = 2)]
        crawl_workers: usize,
        #[arg(long, default_value_t = 2000)]
        crawl_delay_ms: u64,
        #[arg(long, default_value_t = 500)]
        max_crawl_requests: usize,
        #[arg(long, default_value_t = 100)]
        urlscan_page: usize,
        #[arg(long, default_value = "")]
        archive_languages: String,
        #[arg(long, default_value = "")]
        archive_terms: String,
        #[arg(long, default_value_t = 500)]
        target: usize,
        #[arg(long, default_value_t = 256)]
        batch_size: usize,
        #[arg(long, default_value_t = 10_000)]
        max_rows: usize,
        #[arg(long, default_value_t = 12)]
        max_requests: usize,
        #[arg(long, default_value_t = 600)]
        pause_ms: u64,
    },
    /// Ekspor hasil yang sudah disimpan menggunakan ID run.
    Export {
        #[arg(long)]
        run: i64,
        #[arg(long, value_enum)]
        format: ExportFormat,
        #[arg(long)]
        output: PathBuf,
    },
    /// Tampilkan ringkasan sejumlah run terakhir sebagai JSON.
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

pub fn run_cli() -> Result<()> {
    let args = Arguments::parse();
    let database = match args.database {
        Some(path) => path,
        None => default_database()?,
    };
    match args.command {
        Some(Command::Discover {
            archive,
            no_urlscan,
            public_feeds,
            queries_file,
            seed,
            seeds_file,
            continuous,
            collect_all_links,
            crawl_workers,
            crawl_delay_ms,
            max_crawl_requests,
            urlscan_page,
            archive_languages,
            archive_terms,
            target,
            batch_size,
            max_rows,
            max_requests,
            pause_ms,
        }) => {
            let mut settings = Settings {
                use_urlscan: !no_urlscan,
                use_public_feeds: Some(public_feeds),
                crawl_seeds: seed.join("\n"),
                crawl_all_links: collect_all_links,
                continuous,
                crawl_workers,
                crawl_delay_ms,
                max_crawl_requests,
                urlscan_page,
                archive_path: archive
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                archive_languages,
                archive_terms,
                target,
                batch_size,
                max_rows,
                max_requests,
                pause_ms,
                ..Settings::default()
            };
            if let Some(path) = queries_file {
                settings.queries = std::fs::read_to_string(&path)
                    .with_context(|| format!("Kueri tidak dapat dibaca dari {}", path.display()))?;
            }
            if let Some(path) = seeds_file {
                let entries = std::fs::read_to_string(&path).with_context(|| {
                    format!("URL awal tidak dapat dibaca dari {}", path.display())
                })?;
                settings.crawl_seeds.push('\n');
                settings.crawl_seeds.push_str(&entries);
            }
            let summary = engine::run(settings, &database, &AtomicBool::new(false), |_| {})?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if summary.status == "failed" {
                return Err(anyhow!(summary.note));
            }
        }
        Some(Command::Export {
            run,
            format,
            output,
        }) => {
            let count = Store::open(&database)?.export(run, format, &output)?;
            println!("{count} kandidat diekspor ke {}", output.display());
        }
        Some(Command::History { limit }) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&Store::open(&database)?.history(limit.min(1000))?)?
            );
        }
        None => launch_gui(Some(database))?,
    }
    Ok(())
}
