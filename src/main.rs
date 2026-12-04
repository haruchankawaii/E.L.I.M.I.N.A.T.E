mod engine;
mod model;
mod sources;
mod store;
mod ui;

use std::{path::PathBuf, sync::atomic::AtomicBool};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use model::{ExportFormat, Settings};
use store::Store;

#[derive(Parser)]
#[command(
    version,
    about = "E.L.I.M.I.N.A.T.E. — Penemuan kandidat URL dari arsip publik"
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
        /// Ambil kueri urlscan dari berkas teks, satu ekspresi per baris.
        #[arg(long)]
        queries_file: Option<PathBuf>,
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

fn default_database() -> Result<PathBuf> {
    let root = match std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("XDG_DATA_HOME"))
    {
        Some(path) => PathBuf::from(path),
        None => std::env::current_dir().context("Tidak bisa menentukan folder data lokal.")?,
    };
    Ok(root.join("ELIMINATE").join("discovery.sqlite3"))
}

fn main() -> Result<()> {
    let args = Arguments::parse();
    let database = match args.database {
        Some(path) => path,
        None => default_database()?,
    };
    match args.command {
        Some(Command::Discover {
            archive,
            no_urlscan,
            queries_file,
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
        None => {
            eframe::run_native(
                "E.L.I.M.I.N.A.T.E. — Penemuan URL",
                eframe::NativeOptions {
                    viewport: eframe::egui::ViewportBuilder::default()
                        .with_inner_size([1280.0, 820.0])
                        .with_min_inner_size([800.0, 600.0]),
                    ..Default::default()
                },
                Box::new(move |context| Ok(Box::new(ui::DesktopApp::new(context, database)))),
            )
            .map_err(|error| anyhow!("Jendela aplikasi tidak dapat dibuka: {error}"))?;
        }
    }
    Ok(())
}
