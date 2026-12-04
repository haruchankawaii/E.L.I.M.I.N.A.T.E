mod cli;
mod crawl;
mod engine;
mod feeds;
mod model;
mod signals;
mod sources;
mod store;
mod ui;

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};

pub use cli::run_cli;

fn default_database() -> Result<PathBuf> {
    let root = match std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("XDG_DATA_HOME"))
    {
        Some(path) => PathBuf::from(path),
        None => std::env::current_dir().context("Tidak bisa menentukan folder data lokal.")?,
    };
    Ok(root.join("ELIMINATE").join("discovery.sqlite3"))
}

pub fn launch_gui(database: Option<PathBuf>) -> Result<()> {
    let database = match database {
        Some(path) => path,
        None => default_database()?,
    };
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
    .map_err(|error| anyhow!("Jendela aplikasi tidak dapat dibuka · {error}"))
}
