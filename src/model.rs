use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const URLSCAN_PAGE_LIMIT: usize = 100;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub use_urlscan: bool,
    pub queries: String,
    pub archive_path: String,
    pub archive_languages: String,
    pub archive_terms: String,
    pub target: usize,
    pub batch_size: usize,
    pub max_rows: usize,
    pub max_requests: usize,
    pub pause_ms: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            use_urlscan: true,
            queries: concat!(
                "page.title:\"slot gacor\"\n",
                "page.title:\"bandar togel\"\n",
                "page.title:(\"klaim hadiah\" OR \"login palsu\")\n",
                "task.source:(openphish OR phishtank) AND page.language:id",
            )
            .into(),
            archive_path: String::new(),
            archive_languages: String::new(),
            archive_terms: String::new(),
            target: 500,
            batch_size: 256,
            max_rows: 10_000,
            max_requests: 12,
            pause_ms: 600,
        }
    }
}

impl Settings {
    pub fn urlscan_page_size(&self) -> usize {
        self.batch_size.min(URLSCAN_PAGE_LIMIT)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.use_urlscan || !self.archive_path.trim().is_empty(),
            "Pilih urlscan atau isi lokasi arsip lokal."
        );
        ensure!(
            (1..=100_000).contains(&self.target),
            "Target kandidat harus antara 1 dan 100.000."
        );
        ensure!(
            (1..=4096).contains(&self.batch_size),
            "Ukuran batch harus antara 1 dan 4.096."
        );
        ensure!(
            (1..=2_000_000).contains(&self.max_rows),
            "Batas baris harus antara 1 dan 2.000.000."
        );
        ensure!(
            (1..=500).contains(&self.max_requests),
            "Batas permintaan harus antara 1 dan 500."
        );
        ensure!(
            self.pause_ms <= 5000,
            "Jeda antarbatch paling lama 5.000 ms."
        );
        if self.use_urlscan {
            let queries = self.query_list();
            ensure!(!queries.is_empty(), "Isi sedikitnya satu kueri urlscan.");
            ensure!(
                queries.len() <= 50 && queries.iter().all(|query| query.len() <= 512),
                "Gunakan maksimal 50 kueri dengan maksimal 512 byte per kueri."
            );
        }
        Ok(())
    }

    pub fn query_list(&self) -> Vec<&str> {
        let mut queries = Vec::new();
        for query in self
            .queries
            .lines()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            if !queries.contains(&query) {
                queries.push(query);
            }
        }
        queries
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub url: String,
    pub source: String,
    pub matched_by: String,
    pub observed_at: Option<String>,
    pub evidence_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredCandidate {
    pub url_key: String,
    pub discovered_at: String,
    pub candidate: Candidate,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RunSummary {
    pub id: i64,
    pub started_at: String,
    pub status: String,
    pub raw: usize,
    pub new: usize,
    pub duplicates: usize,
    pub invalid: usize,
    pub requests: usize,
    pub note: String,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum ExportFormat {
    Csv,
    Json,
    Parquet,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Parquet => "parquet",
        }
    }
}
