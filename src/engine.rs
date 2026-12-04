use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    model::{Candidate, RunSummary, Settings},
    sources::{ArchiveReader, UrlscanClient, UrlscanHttpError, archive_files},
    store::Store,
};

pub enum Event {
    Update(RunSummary),
    Finished(RunSummary),
    Failed(String),
}

pub struct Job {
    pub events: Receiver<Event>,
    pub cancel: Arc<AtomicBool>,
}

pub fn start(settings: Settings, database: PathBuf) -> Job {
    let (sender, events) = mpsc::sync_channel(16);
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);
    thread::spawn(move || {
        let completed = run(settings, &database, &worker_cancel, |summary| {
            let _ = sender.try_send(Event::Update(summary.clone()));
        });
        let event = match completed {
            Ok(summary) => Event::Finished(summary),
            Err(error) => Event::Failed(format!("{error:#}")),
        };
        let _ = sender.send(event);
    });
    Job { events, cancel }
}

pub fn run(
    settings: Settings,
    database: &Path,
    cancel: &AtomicBool,
    notify: impl FnMut(&RunSummary),
) -> Result<RunSummary> {
    settings.validate()?;
    let store = Store::open(database)?;
    let summary = store.begin_run()?;
    let mut discovery = Discovery {
        settings: &settings,
        store,
        summary,
        cancel,
        notify,
        source_notes: Vec::new(),
        source_succeeded: false,
    };
    (discovery.notify)(&discovery.summary);

    if let Err(error) = discovery.collect() {
        discovery.summary.status = "failed".into();
        discovery.summary.note = format!("{error:#}");
    } else {
        let summary = &mut discovery.summary;
        let detail = if cancel.load(Ordering::Relaxed) {
            summary.status = "stopped".into();
            "Pencarian dihentikan. Posisi terakhir tersimpan."
        } else if !discovery.source_succeeded
            && !discovery.source_notes.is_empty()
            && summary.new == 0
        {
            summary.status = "failed".into();
            "Sumber pencarian tidak dapat diambil."
        } else {
            summary.status = "completed".into();
            if summary.new >= settings.target {
                "Target link baru tercapai."
            } else if summary.raw >= settings.max_rows {
                "Batas baris mentah tercapai."
            } else if summary.requests >= settings.max_requests {
                "Batas permintaan urlscan tercapai."
            } else if summary.new == 0 {
                "Pencarian selesai. Belum ada link baru."
            } else {
                "Pencarian selesai. Kandidat baru siap diekspor."
            }
        };
        summary.note = std::iter::once(detail)
            .chain(discovery.source_notes.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
    }
    discovery.store.save_run(&discovery.summary)?;
    Ok(discovery.summary)
}

struct Discovery<'a, F> {
    settings: &'a Settings,
    store: Store,
    summary: RunSummary,
    cancel: &'a AtomicBool,
    notify: F,
    source_notes: Vec<String>,
    source_succeeded: bool,
}

impl<F: FnMut(&RunSummary)> Discovery<'_, F> {
    fn collect(&mut self) -> Result<()> {
        self.claim_pending()?;
        if self.running() && self.settings.use_urlscan {
            self.collect_urlscan()?;
        }
        let archive_path = self.settings.archive_path.trim();
        if self.running() && !archive_path.is_empty() {
            let files = match archive_files(Path::new(archive_path)) {
                Ok(files) => files,
                Err(error) => {
                    self.source_notes.push(format!("Arsip lokal: {error:#}."));
                    return Ok(());
                }
            };
            for path in files {
                if !self.running() {
                    break;
                }
                self.collect_archive(&path)?;
            }
        }
        Ok(())
    }

    fn running(&self) -> bool {
        self.summary.new < self.settings.target
            && self.remaining_rows() > 0
            && !self.cancel.load(Ordering::Relaxed)
    }

    fn remaining_rows(&self) -> usize {
        self.settings.max_rows.saturating_sub(self.summary.raw)
    }

    fn claim_pending(&mut self) -> Result<()> {
        let remaining = self.settings.target.saturating_sub(self.summary.new);
        self.summary.new += self.store.claim(self.summary.id, remaining)?;
        (self.notify)(&self.summary);
        Ok(())
    }

    fn save_batch(
        &mut self,
        raw_count: usize,
        records: &[Candidate],
        checkpoint: (&str, &str),
    ) -> Result<()> {
        let stats = self.store.ingest(records, Some(checkpoint))?;
        self.summary.raw += raw_count;
        self.summary.duplicates += stats.duplicates;
        self.summary.invalid += stats.invalid;
        self.claim_pending()?;
        self.store.save_run(&self.summary)?;
        Ok(())
    }

    fn pause(&self) {
        if !self.running() {
            return;
        }
        let until = Instant::now() + Duration::from_millis(self.settings.pause_ms);
        while !self.cancel.load(Ordering::Relaxed) {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }

    fn collect_urlscan(&mut self) -> Result<()> {
        let client = match UrlscanClient::new() {
            Ok(client) => client,
            Err(error) => {
                self.source_notes.push(format!("urlscan: {error:#}."));
                return Ok(());
            }
        };
        let now = Utc::now();
        let mut searches = Vec::new();
        let queries = self.settings.query_list();
        let order_key = serde_json::to_string(&("urlscan-order-v1", &queries))?;
        let starting_index = self
            .store
            .cursor(&order_key)?
            .map(|value| value.parse::<usize>())
            .transpose()?
            .unwrap_or(0)
            % queries.len();
        for (index, query) in queries.into_iter().enumerate() {
            let key = format!("urlscan:v1:{query}");
            let saved = self
                .store
                .cursor(&key)?
                .map(|value| serde_json::from_str::<SearchWindow>(&value))
                .transpose()?;
            let window = SearchWindow::resume(saved, now);
            searches.push((index, query, key, window));
        }
        searches.rotate_left(starting_index);

        while self.running() && self.summary.requests < self.settings.max_requests {
            let mut requested = false;
            for (index, query, key, window) in &mut searches {
                if !self.running() || self.summary.requests >= self.settings.max_requests {
                    break;
                }
                if window.exhausted {
                    continue;
                }
                let limit = self.remaining_rows().min(self.settings.batch_size).min(100);
                let expression = window.expression(query);
                self.summary.requests += 1;
                requested = true;
                self.store
                    .ingest(&[], Some((&order_key, &(*index + 1).to_string())))?;
                match client.search(&expression, limit, window.cursor.as_deref()) {
                    Ok(page) => {
                        self.source_succeeded = true;
                        let advanced =
                            page.next_cursor.is_some() && page.next_cursor != window.cursor;
                        if page.next_cursor.is_some() && !advanced {
                            self.source_notes
                                .push("Kursor urlscan berulang pada salah satu kueri.".into());
                        }
                        window.cursor = page.next_cursor;
                        window.exhausted = !advanced;
                        let serialized = serde_json::to_string(window)?;
                        self.save_batch(page.raw_count, &page.records, (key, &serialized))?;
                    }
                    Err(error) => {
                        self.source_notes.push(format!("urlscan: {error:#}."));
                        window.exhausted = true;
                        if error
                            .downcast_ref::<UrlscanHttpError>()
                            .is_some_and(|error| matches!(error.status, 401 | 403 | 429))
                        {
                            self.store.save_run(&self.summary)?;
                            return Ok(());
                        }
                    }
                }
                self.pause();
            }
            if !requested {
                break;
            }
        }
        Ok(())
    }

    fn collect_archive(&mut self, path: &Path) -> Result<()> {
        let attributes = path
            .metadata()
            .with_context(|| format!("Tidak bisa membaca {}", path.display()))?;
        let modified = attributes
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |time| time.as_nanos());
        let key = serde_json::to_string(&(
            "archive-v1",
            path,
            attributes.len(),
            modified,
            &self.settings.archive_languages,
            &self.settings.archive_terms,
        ))?;
        let offset = self.store.cursor(&key)?;
        if offset.as_deref() == Some("eof") {
            self.source_succeeded = true;
            return Ok(());
        }
        let mut offset = offset
            .map(|value| value.parse::<usize>())
            .transpose()?
            .unwrap_or(0);
        let mut active_size = self.settings.batch_size.min(self.remaining_rows());
        let open = |offset, batch_size| {
            ArchiveReader::open(
                path,
                offset,
                batch_size,
                &self.settings.archive_languages,
                &self.settings.archive_terms,
            )
        };
        let mut reader = match open(offset, active_size) {
            Ok(reader) => reader,
            Err(error) => {
                self.source_notes
                    .push(format!("Arsip {}: {error:#}.", path.display()));
                return Ok(());
            }
        };
        let languages = self.settings.archive_languages.clone();
        let terms = self.settings.archive_terms.clone();
        while self.running() {
            if self.remaining_rows() < active_size {
                active_size = self.remaining_rows();
                reader = ArchiveReader::open(path, offset, active_size, &languages, &terms)?;
            }
            match reader.next_batch() {
                Ok(Some(batch)) => {
                    ensure!(
                        (1..=active_size).contains(&batch.raw_count),
                        "Pembaca arsip mengembalikan ukuran batch di luar batas."
                    );
                    self.source_succeeded = true;
                    offset += batch.raw_count;
                    self.save_batch(batch.raw_count, &batch.records, (&key, &offset.to_string()))?;
                    self.pause();
                }
                Ok(None) => {
                    self.source_succeeded = true;
                    self.store.ingest(&[], Some((&key, "eof")))?;
                    break;
                }
                Err(error) => {
                    self.source_notes
                        .push(format!("Arsip {}: {error:#}.", path.display()));
                    break;
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct SearchWindow {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    cursor: Option<String>,
    exhausted: bool,
}

impl SearchWindow {
    fn resume(saved: Option<Self>, now: DateTime<Utc>) -> Self {
        let oldest = now - ChronoDuration::days(14);
        let from = match saved {
            Some(window) if !window.exhausted => return window,
            Some(window) => oldest.max((window.to - ChronoDuration::minutes(5)).min(now)),
            None => oldest,
        };
        Self {
            from,
            to: now,
            cursor: None,
            exhausted: false,
        }
    }

    fn expression(&self, query: &str) -> String {
        let from = self.from.to_rfc3339_opts(SecondsFormat::Secs, true);
        let to = self.to.to_rfc3339_opts(SecondsFormat::Secs, true);
        format!("({query}) AND date:[{from} TO {to}]")
    }
}
