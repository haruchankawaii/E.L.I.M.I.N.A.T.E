use std::{
    borrow::Cow,
    fs::{self, File},
    io::{BufWriter, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use arrow_array::{ArrayRef, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use chrono::{SecondsFormat, Utc};
use parquet::arrow::ArrowWriter;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::Serialize;
use tempfile::NamedTempFile;
use url::Url;

use crate::model::{Candidate, ExportFormat, RunSummary, StoredCandidate};

mod crawl_queue;

const EXPORT_BATCH_SIZE: usize = 1024;
const EXPORT_FIELDS: [&str; 7] = [
    "url_key",
    "url",
    "source",
    "matched_by",
    "observed_at",
    "evidence_url",
    "discovered_at",
];

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    status TEXT NOT NULL,
    raw INTEGER NOT NULL DEFAULT 0,
    new_count INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0,
    invalid INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY,
    url_key TEXT NOT NULL UNIQUE,
    url TEXT NOT NULL,
    source TEXT NOT NULL,
    matched_by TEXT NOT NULL,
    observed_at TEXT,
    evidence_url TEXT,
    discovered_at TEXT NOT NULL,
    run_id INTEGER REFERENCES runs(id)
);

CREATE INDEX IF NOT EXISTS candidates_run_order ON candidates(run_id, id);

CREATE TABLE IF NOT EXISTS checkpoints (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run_domains (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    domain TEXT NOT NULL,
    PRIMARY KEY (run_id, domain)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS run_activity (
    run_id INTEGER PRIMARY KEY REFERENCES runs(id),
    domains INTEGER NOT NULL,
    crawl_requests INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS crawl_hosts (
    host TEXT PRIMARY KEY,
    ready_ms INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS crawl_queue (
    url TEXT PRIMARY KEY,
    host TEXT NOT NULL REFERENCES crawl_hosts(host),
    sitemap INTEGER NOT NULL,
    periodic INTEGER NOT NULL,
    due_ms INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS crawl_queue_ready ON crawl_queue(host, due_ms, url) WHERE due_ms IS NOT NULL;
";

const RUN_CANDIDATES: &str = "SELECT url_key, url, source, matched_by, observed_at,
    evidence_url, discovered_at FROM candidates WHERE run_id = ?1 ORDER BY id";

pub struct Store {
    connection: Connection,
}

#[derive(Debug, Default)]
pub struct IngestStats {
    pub duplicates: usize,
    pub invalid: usize,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("Gagal membuat folder data {}", parent.display()))?;
        }

        let connection = Connection::open(path)
            .with_context(|| format!("Gagal membuka database lokal {}", path.display()))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self { connection })
    }

    pub fn begin_run(&self) -> Result<RunSummary> {
        let started_at = timestamp();
        let status = "running";
        self.connection.execute(
            "INSERT INTO runs (started_at, status) VALUES (?1, ?2)",
            params![started_at, status],
        )?;
        Ok(RunSummary {
            id: self.connection.last_insert_rowid(),
            started_at,
            status: status.to_owned(),
            ..RunSummary::default()
        })
    }

    pub fn save_run(&self, run: &RunSummary) -> Result<()> {
        // The assignment transaction is the source of truth for new_count.
        let transaction = self.connection.unchecked_transaction()?;
        let affected = transaction.execute(
            "UPDATE runs SET status = ?2, raw = ?3, duplicates = ?4, invalid = ?5,
                requests = ?6, note = ?7 WHERE id = ?1",
            params![
                run.id,
                run.status,
                i64::try_from(run.raw)?,
                i64::try_from(run.duplicates)?,
                i64::try_from(run.invalid)?,
                i64::try_from(run.requests)?,
                run.note,
            ],
        )?;
        ensure!(affected == 1, "Run {} tidak ditemukan", run.id);
        transaction.execute(
            "INSERT INTO run_activity(run_id, domains, crawl_requests) VALUES (?1, ?2, ?3)
              ON CONFLICT(run_id) DO UPDATE SET crawl_requests = excluded.crawl_requests",
            params![
                run.id,
                i64::try_from(run.domains)?,
                i64::try_from(run.crawl_requests)?
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn cursor(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .connection
            .query_row(
                "SELECT value FROM checkpoints WHERE key = ?1",
                [key],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn ingest(
        &mut self,
        candidates: &[Candidate],
        checkpoint: Option<(&str, &str)>,
    ) -> Result<IngestStats> {
        let transaction = self.connection.transaction()?;
        let stats = insert_candidates(&transaction, candidates)?;
        if let Some((key, value)) = checkpoint {
            write_checkpoint(&transaction, key, value)?;
        }

        transaction.commit()?;
        Ok(stats)
    }

    pub fn claim(&mut self, run_id: i64, limit: usize) -> Result<(usize, usize)> {
        if limit == 0 {
            return Ok((0, 0));
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let keys = {
            let mut statement = transaction.prepare_cached(
                "UPDATE candidates SET run_id = ?1
                    WHERE id IN (SELECT id FROM candidates WHERE run_id IS NULL ORDER BY id LIMIT ?2)
                    RETURNING url_key",
            )?;
            statement
                .query_map(params![run_id, i64::try_from(limit)?], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let claimed = keys.len();
        let domains = {
            let mut statement = transaction.prepare_cached(
                "INSERT OR IGNORE INTO run_domains(run_id, domain) VALUES (?1, ?2)",
            )?;
            let mut distinct = std::collections::HashSet::new();
            let mut count = 0;
            for key in &keys {
                let host = key.split('/').next().unwrap_or(key);
                let domain = psl::domain_str(host).unwrap_or(host);
                if distinct.insert(domain) {
                    count += statement.execute(params![run_id, domain])?;
                }
            }
            count
        };
        let affected = transaction.execute(
            "UPDATE runs SET new_count = new_count + ?2 WHERE id = ?1",
            params![run_id, i64::try_from(claimed)?],
        )?;
        ensure!(affected == 1, "Run {run_id} tidak ditemukan");
        if domains != 0 {
            transaction.execute(
                "INSERT INTO run_activity(run_id, domains, crawl_requests) VALUES (?1, ?2, 0)
                 ON CONFLICT(run_id) DO UPDATE SET domains = run_activity.domains + excluded.domains",
                params![run_id, i64::try_from(domains)?],
            )?;
        }
        transaction.commit()?;
        Ok((claimed, domains))
    }

    pub fn history(&self, limit: usize) -> Result<Vec<RunSummary>> {
        let mut statement = self.connection.prepare(
            "SELECT runs.id, started_at, status, raw, new_count, duplicates, invalid,
                requests, note, COALESCE(activity.crawl_requests, 0),
                COALESCE(activity.domains, 0) FROM runs
                LEFT JOIN run_activity activity ON activity.run_id = runs.id
                ORDER BY runs.id DESC LIMIT ?1",
        )?;
        let summaries = statement.query_map([i64::try_from(limit)?], |row| {
            Ok(RunSummary {
                id: row.get(0)?,
                started_at: row.get(1)?,
                status: row.get(2)?,
                raw: row.get(3)?,
                new: row.get(4)?,
                duplicates: row.get(5)?,
                invalid: row.get(6)?,
                requests: row.get(7)?,
                note: row.get(8)?,
                crawl_requests: row.get(9)?,
                domains: row.get(10)?,
            })
        })?;
        Ok(summaries.collect::<rusqlite::Result<_>>()?)
    }

    pub fn preview(&self, run_id: i64, limit: usize) -> Result<Vec<StoredCandidate>> {
        let sql = format!("{RUN_CANDIDATES} LIMIT ?2");
        let mut statement = self.connection.prepare(&sql)?;
        let results = statement.query_map(
            params![run_id, i64::try_from(limit)?],
            stored_candidate_from_row,
        )?;
        Ok(results.collect::<rusqlite::Result<_>>()?)
    }

    pub fn export(&self, run_id: i64, format: ExportFormat, path: &Path) -> Result<usize> {
        let run_exists: bool = self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM runs WHERE id = ?1)",
            [run_id],
            |row| row.get(0),
        )?;
        ensure!(run_exists, "Run {run_id} tidak ditemukan");

        let directory = export_directory(path)?;
        let mut temporary = NamedTempFile::new_in(directory)
            .with_context(|| format!("Gagal membuat file sementara di {}", directory.display()))?;

        let count = match format {
            ExportFormat::Csv => self.write_csv(run_id, temporary.as_file_mut())?,
            ExportFormat::Json => self.write_json(run_id, temporary.as_file_mut())?,
            ExportFormat::Parquet => self.write_parquet(run_id, temporary.as_file_mut())?,
        };
        temporary.as_file().sync_all()?;
        temporary
            .persist_noclobber(path)
            .with_context(|| format!("Gagal menyimpan ekspor ke {}", path.display()))?;
        Ok(count)
    }

    fn for_each_candidate(
        &self,
        run_id: i64,
        mut accept: impl FnMut(StoredCandidate) -> Result<()>,
    ) -> Result<usize> {
        let mut statement = self.connection.prepare(RUN_CANDIDATES)?;
        let rows = statement.query_map([run_id], stored_candidate_from_row)?;
        let mut count = 0;
        for row in rows {
            accept(row?)?;
            count += 1;
        }
        Ok(count)
    }

    fn write_csv(&self, run_id: i64, file: &mut File) -> Result<usize> {
        let mut writer = csv::Writer::from_writer(file);
        writer.write_record(EXPORT_FIELDS)?;
        let count = self.for_each_candidate(run_id, |record| {
            let row = ExportRow::from(&record);
            let fields = [
                row.url_key,
                row.url,
                row.source,
                row.matched_by,
                row.observed_at.unwrap_or_default(),
                row.evidence_url.unwrap_or_default(),
                row.discovered_at,
            ];
            let fields = fields.map(csv_text);
            writer.write_record(fields.iter().map(|field| field.as_bytes()))?;
            Ok(())
        })?;
        writer.flush()?;
        Ok(count)
    }

    fn write_json(&self, run_id: i64, file: &mut File) -> Result<usize> {
        let mut writer = BufWriter::new(file);
        writer.write_all(b"[\n")?;
        let mut first = true;
        let count = self.for_each_candidate(run_id, |record| {
            if !first {
                writer.write_all(b",\n")?;
            }
            first = false;
            serde_json::to_writer(&mut writer, &ExportRow::from(&record))?;
            Ok(())
        })?;
        writer.write_all(b"\n]\n")?;
        writer.flush()?;
        Ok(count)
    }

    fn write_parquet(&self, run_id: i64, file: &mut File) -> Result<usize> {
        let schema = Arc::new(Schema::new(
            EXPORT_FIELDS
                .into_iter()
                .map(|name| {
                    let nullable = matches!(name, "observed_at" | "evidence_url");
                    Field::new(name, DataType::Utf8, nullable)
                })
                .collect::<Vec<_>>(),
        ));
        let mut writer = ArrowWriter::try_new(file, Arc::clone(&schema), None)?;
        let mut buffer = Vec::with_capacity(EXPORT_BATCH_SIZE);
        let count = self.for_each_candidate(run_id, |record| {
            buffer.push(record);
            if buffer.len() == EXPORT_BATCH_SIZE {
                writer.write(&parquet_batch(&schema, &buffer)?)?;
                writer.flush()?;
                buffer.clear();
            }
            Ok(())
        })?;
        if !buffer.is_empty() {
            writer.write(&parquet_batch(&schema, &buffer)?)?;
        }
        writer.close()?;
        Ok(count)
    }
}

fn insert_candidates(
    transaction: &Transaction<'_>,
    candidates: &[Candidate],
) -> Result<IngestStats> {
    let captured_at = timestamp();
    let mut stats = IngestStats::default();
    let mut insert = transaction.prepare_cached(
        "INSERT INTO candidates
            (url_key, url, source, matched_by, observed_at, evidence_url, discovered_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(url_key) DO NOTHING",
    )?;
    for candidate in candidates {
        let Some(key) = canonical_key(&candidate.url) else {
            stats.invalid += 1;
            continue;
        };
        if insert.execute(params![
            key,
            candidate.url,
            candidate.source,
            candidate.matched_by,
            candidate.observed_at,
            candidate.evidence_url,
            captured_at
        ])? == 0
        {
            stats.duplicates += 1;
        }
    }
    Ok(stats)
}

fn write_checkpoint(transaction: &Transaction<'_>, key: &str, value: &str) -> Result<()> {
    transaction.execute(
        "INSERT INTO checkpoints (key, value) VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn canonical_key(original: &str) -> Option<String> {
    if original.chars().count() > 300
        || original.contains('\\')
        || original
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }

    let (scheme, rest) = original.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }

    // Inspect the original authority because the URL parser erases an explicit default port.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest[..authority_end].contains([':', '@']) || authority_end == 0 {
        return None;
    }

    let parsed = Url::parse(original).ok()?;
    let host = parsed.domain()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if !valid_public_host(host) {
        return None;
    }

    let host = host.strip_prefix("www.").unwrap_or(host);
    Some(format!("{host}{}", parsed.path().trim_end_matches('/')))
}

fn valid_public_host(host: &str) -> bool {
    if host.len() > 253 || !host.contains('.') {
        return false;
    }
    let excluded = [
        ".localhost",
        ".local",
        ".lan",
        ".internal",
        ".invalid",
        ".test",
        ".onion",
        ".home.arpa",
    ];
    if excluded.iter().any(|suffix| host.ends_with(suffix)) || host == "home.arpa" {
        return false;
    }

    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn stored_candidate_from_row(row: &Row<'_>) -> rusqlite::Result<StoredCandidate> {
    Ok(StoredCandidate {
        url_key: row.get(0)?,
        candidate: Candidate {
            url: row.get(1)?,
            source: row.get(2)?,
            matched_by: row.get(3)?,
            observed_at: row.get(4)?,
            evidence_url: row.get(5)?,
        },
        discovered_at: row.get(6)?,
    })
}

fn export_directory(path: &Path) -> Result<&Path> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure!(path.file_name().is_some(), "Nama file ekspor tidak valid");
    fs::create_dir_all(directory)
        .with_context(|| format!("Gagal membuat folder ekspor {}", directory.display()))?;
    Ok(directory)
}

#[derive(Serialize)]
struct ExportRow<'a> {
    url_key: &'a str,
    url: &'a str,
    source: &'a str,
    matched_by: &'a str,
    observed_at: Option<&'a str>,
    evidence_url: Option<&'a str>,
    discovered_at: &'a str,
}

impl<'a> From<&'a StoredCandidate> for ExportRow<'a> {
    fn from(record: &'a StoredCandidate) -> Self {
        let candidate = &record.candidate;
        Self {
            url_key: &record.url_key,
            url: &candidate.url,
            source: &candidate.source,
            matched_by: &candidate.matched_by,
            observed_at: candidate.observed_at.as_deref(),
            evidence_url: candidate.evidence_url.as_deref(),
            discovered_at: &record.discovered_at,
        }
    }
}

fn csv_text(value: &str) -> Cow<'_, str> {
    let prefix = value.trim_start_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}');
    if prefix.starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
        || value.starts_with(['\t', '\r', '\n'])
    {
        Cow::Owned(format!("'{value}"))
    } else {
        Cow::Borrowed(value)
    }
}

fn parquet_batch(schema: &Arc<Schema>, records: &[StoredCandidate]) -> Result<RecordBatch> {
    let columns: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            records.iter().map(|row| row.url_key.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            records.iter().map(|row| row.candidate.url.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            records.iter().map(|row| row.candidate.source.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            records.iter().map(|row| row.candidate.matched_by.as_str()),
        )),
        Arc::new(StringArray::from_iter(
            records
                .iter()
                .map(|row| row.candidate.observed_at.as_deref()),
        )),
        Arc::new(StringArray::from_iter(
            records
                .iter()
                .map(|row| row.candidate.evidence_url.as_deref()),
        )),
        Arc::new(StringArray::from_iter_values(
            records.iter().map(|row| row.discovered_at.as_str()),
        )),
    ];
    Ok(RecordBatch::try_new(Arc::clone(schema), columns)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use parquet::file::reader::{FileReader, SerializedFileReader};

    fn candidate(url: &str) -> Candidate {
        Candidate {
            url: url.to_owned(),
            source: "arsip-uji".to_owned(),
            matched_by: "=1+1".to_owned(),
            observed_at: Some("2026-12-04T10:00:00Z".to_owned()),
            evidence_url: None,
        }
    }

    #[test]
    fn canonical_link_preserves_path_case_and_ignores_variants() {
        assert_eq!(
            canonical_key("HTTPS://WWW.Example.test-fixture/Promo/?ref=a#section").as_deref(),
            Some("example.test-fixture/Promo"),
        );
        assert_ne!(
            canonical_key("https://demo.example/Promo"),
            canonical_key("https://demo.example/promo"),
        );
        for invalid in [
            "file:///private/path",
            "https://127.0.0.1/example",
            "https://[::1]/",
            "http://someone@demo.example/",
            "https://demo.example:443/",
            "https://localhost/",
            "https://demo.localhost/",
            "https://demo.example/unsafe\nurl",
        ] {
            assert!(canonical_key(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn pending_candidates_are_assigned_once_and_exports_are_readable() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("test.sqlite");
        let mut store = Store::open(&database)?;
        let first = store.begin_run()?;
        let stats = store.ingest(
            &[
                candidate("https://www.demo.example/A?q=1"),
                candidate("http://demo.example/A/"),
                candidate("https://demo.example/B"),
                candidate("https://127.0.0.1/"),
            ],
            Some(("fixture", "4")),
        )?;
        assert_eq!((stats.duplicates, stats.invalid), (1, 1));
        assert_eq!(store.claim(first.id, 1)?, (1, 1));
        drop(store);

        let mut store = Store::open(&database)?;
        assert_eq!(store.cursor("fixture")?.as_deref(), Some("4"));
        let second = store.begin_run()?;
        assert_eq!(store.claim(second.id, 50)?, (1, 1));
        assert_eq!(store.claim(second.id, 50)?, (0, 0));
        assert_eq!(store.preview(first.id, 5)?[0].url_key, "demo.example/A");
        assert_eq!(store.preview(second.id, 5)?[0].url_key, "demo.example/B");
        assert_eq!(store.history(2)?[0].new, 1);

        let csv_path = directory.path().join("first.csv");
        let json_path = directory.path().join("first.json");
        let parquet_path = directory.path().join("first.parquet");
        assert_eq!(store.export(first.id, ExportFormat::Csv, &csv_path)?, 1);
        assert!(
            store
                .export(first.id, ExportFormat::Csv, &csv_path)
                .is_err()
        );
        let mut csv_reader = csv::Reader::from_path(csv_path)?;
        let csv_rows = csv_reader.records().collect::<csv::Result<Vec<_>>>()?;
        assert_eq!(csv_rows[0].get(3), Some("'=1+1"));

        assert_eq!(store.export(first.id, ExportFormat::Json, &json_path)?, 1);
        let contents: serde_json::Value = serde_json::from_reader(File::open(json_path)?)?;
        assert_eq!(contents[0]["url"], "https://www.demo.example/A?q=1");
        assert_eq!(contents[0]["matched_by"], "=1+1");
        assert!(contents[0]["evidence_url"].is_null());

        assert_eq!(
            store.export(first.id, ExportFormat::Parquet, &parquet_path)?,
            1
        );
        let parquet = SerializedFileReader::new(File::open(parquet_path)?)?;
        assert_eq!(parquet.metadata().file_metadata().num_rows(), 1);
        Ok(())
    }

    #[test]
    fn parquet_flushes_full_batches_and_handles_an_empty_run() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = Store::open(&directory.path().join("test.sqlite"))?;
        let run = store.begin_run()?;
        let total = EXPORT_BATCH_SIZE + 1;
        let rows = (0..total)
            .map(|index| candidate(&format!("https://demo.example/{index}")))
            .collect::<Vec<_>>();
        store.ingest(&rows, None)?;
        assert_eq!(store.claim(run.id, total)?.0, total);
        let path = directory.path().join("multiple.parquet");
        assert_eq!(store.export(run.id, ExportFormat::Parquet, &path)?, total);
        let parquet = SerializedFileReader::new(File::open(path)?)?;
        assert_eq!(parquet.num_row_groups(), 2);
        assert_eq!(
            parquet.metadata().file_metadata().num_rows(),
            i64::try_from(total)?
        );

        let empty = store.begin_run()?;
        let path = directory.path().join("empty.parquet");
        assert_eq!(store.export(empty.id, ExportFormat::Parquet, &path)?, 0);
        let parquet = SerializedFileReader::new(File::open(path)?)?;
        assert_eq!(parquet.metadata().file_metadata().num_rows(), 0);
        Ok(())
    }
}
