use std::collections::HashSet;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::signals;

pub const URLSCAN_PAGE_LIMIT: usize = 500;
pub const QUERY_LIMIT: usize = 512;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub use_urlscan: bool,
    pub use_public_feeds: Option<bool>,
    pub queries: String,
    pub urlscan_page: usize,
    pub crawl_seeds: String,
    pub crawl_workers: usize,
    pub crawl_delay_ms: u64,
    pub max_crawl_requests: usize,
    pub crawl_all_links: bool,
    pub continuous: bool,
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
            use_public_feeds: None,
            queries: signals::default_queries(),
            urlscan_page: 100,
            crawl_seeds: String::new(),
            crawl_workers: 2,
            crawl_delay_ms: 2_000,
            max_crawl_requests: 500,
            crawl_all_links: false,
            continuous: false,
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
    pub fn public_feeds_enabled(&self) -> bool {
        self.use_public_feeds.unwrap_or_else(|| {
            self.use_urlscan && self.archive_path.trim().is_empty() && !self.has_crawl_input()
        })
    }

    pub fn has_crawl_input(&self) -> bool {
        self.crawl_seeds
            .lines()
            .map(str::trim)
            .any(|line| !line.is_empty() && !line.starts_with('#'))
    }

    pub fn urlscan_page_size(&self) -> usize {
        self.urlscan_page.min(self.batch_size)
    }

    pub fn upgrade_catalog(&mut self) {
        if self
            .query_list()
            .into_iter()
            .eq(signals::LEGACY_QUERIES.lines())
        {
            self.queries = signals::default_queries();
        }
    }

    pub fn add_default_queries(&mut self) {
        let defaults = signals::default_queries();
        let mut queries = self.query_list();
        let free = QUERY_LIMIT.saturating_sub(queries.len());
        let mut seen: HashSet<_> = queries.iter().copied().collect();
        queries.extend(
            defaults
                .lines()
                .filter(|line| seen.insert(*line))
                .take(free),
        );
        self.queries = queries.join("\n");
    }

    pub fn validate(&self) -> Result<()> {
        let seeds = crate::crawl::parse_seeds(&self.crawl_seeds)?;
        ensure!(
            self.use_urlscan
                || self.public_feeds_enabled()
                || !self.archive_path.trim().is_empty()
                || !seeds.is_empty(),
            "Pilih umpan publik, urlscan, arsip lokal, atau URL awal crawler."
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
            (1..=URLSCAN_PAGE_LIMIT).contains(&self.urlscan_page),
            "Ukuran halaman urlscan harus antara 1 dan {URLSCAN_PAGE_LIMIT}."
        );
        ensure!(
            (1..=4).contains(&self.crawl_workers),
            "Gunakan 1 sampai 4 pekerja crawler."
        );
        ensure!(
            (1000..=60_000).contains(&self.crawl_delay_ms),
            "Jeda crawler per host harus antara 1.000 dan 60.000 ms."
        );
        ensure!(
            (1..=100_000).contains(&self.max_crawl_requests),
            "Batas permintaan crawler harus antara 1 dan 100.000."
        );
        ensure!(
            self.pause_ms <= 5000,
            "Jeda antarbatch paling lama 5.000 ms."
        );
        if self.use_urlscan {
            let queries = self.query_list();
            ensure!(!queries.is_empty(), "Isi sedikitnya satu kueri urlscan.");
            ensure!(
                queries.len() <= QUERY_LIMIT && queries.iter().all(|query| query.len() <= 512),
                "Gunakan maksimal {QUERY_LIMIT} kueri dengan maksimal 512 byte per kueri."
            );
        }
        Ok(())
    }

    pub fn query_list(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        self.queries
            .lines()
            .map(str::trim)
            .filter(|query| !query.is_empty() && seen.insert(*query))
            .collect()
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
    #[serde(default)]
    pub crawl_requests: usize,
    #[serde(default)]
    pub domains: usize,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlscan_only_preferences_gain_public_feeds_with_an_explicit_opt_out() {
        let settings: Settings =
            serde_json::from_str(r#"{"use_urlscan":true,"target":100000}"#).unwrap();
        assert!(settings.public_feeds_enabled());
        let settings = Settings {
            use_public_feeds: Some(false),
            ..settings
        };
        assert!(!settings.public_feeds_enabled());
        let settings: Settings =
            serde_json::from_str(r#"{"use_urlscan":true,"archive_path":"archive.csv"}"#).unwrap();
        assert!(!settings.public_feeds_enabled());
    }
}
