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
    sources::{ArchiveReader, UrlscanClient, UrlscanHttpError, UrlscanPage, archive_files},
    store::Store,
};

const URLSCAN_WAIT_BUDGET: Duration = Duration::from_secs(60);
const URLSCAN_MAX_RETRIES: usize = 3;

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
        urlscan_quota_exhausted: false,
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
        } else if summary.new >= settings.target {
            summary.status = "completed".into();
            "Target link baru tercapai."
        } else if !discovery.source_succeeded
            && !discovery.source_notes.is_empty()
            && summary.new == 0
        {
            summary.status = "failed".into();
            "Sumber pencarian tidak dapat diambil."
        } else if discovery.urlscan_quota_exhausted {
            summary.status = "limited".into();
            "Target belum tercapai. Posisi pencarian tersimpan."
        } else {
            summary.status = "completed".into();
            if summary.raw >= settings.max_rows {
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
    urlscan_quota_exhausted: bool,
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

    fn pause(&self, duration: Duration) {
        let until = Instant::now() + duration;
        while self.running() {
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
        self.collect_urlscan_pages(|query, limit, cursor| client.search(query, limit, cursor))
    }

    fn collect_urlscan_pages(
        &mut self,
        mut search: impl FnMut(&str, usize, Option<&str>) -> Result<UrlscanPage>,
    ) -> Result<()> {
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
        let mut wait_left = URLSCAN_WAIT_BUDGET;
        let mut retries_left = URLSCAN_MAX_RETRIES;

        while self.running() && self.summary.requests < self.settings.max_requests {
            let mut requested = false;
            for (index, query, key, window) in &mut searches {
                if !self.running() || self.summary.requests >= self.settings.max_requests {
                    break;
                }
                if window.exhausted {
                    continue;
                }
                let limit = self.remaining_rows().min(self.settings.urlscan_page_size());
                let expression = window.expression(query);
                requested = true;
                self.store
                    .ingest(&[], Some((&order_key, &(*index + 1).to_string())))?;
                let response = loop {
                    self.summary.requests += 1;
                    let response = search(&expression, limit, window.cursor.as_deref());
                    let retry_after = response
                        .as_ref()
                        .err()
                        .and_then(|error| error.downcast_ref::<UrlscanHttpError>())
                        .filter(|error| error.status == 429)
                        .and_then(|error| error.retry_after_seconds)
                        .map(|seconds| Duration::from_secs(seconds.max(1)));
                    let Some(delay) = retry_after else {
                        break response;
                    };
                    if retries_left == 0
                        || delay > wait_left
                        || self.summary.requests >= self.settings.max_requests
                    {
                        break response;
                    }
                    retries_left -= 1;
                    wait_left -= delay;
                    self.summary.note = format!(
                        "Kuota urlscan tercapai. Melanjutkan dalam {} detik.",
                        delay.as_secs()
                    );
                    (self.notify)(&self.summary);
                    self.pause(delay);
                    if !self.running() {
                        return Ok(());
                    }
                    self.summary.note.clear();
                };
                match response {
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
                        let detail = format!("{error:#}");
                        self.source_notes
                            .push(format!("urlscan: {}.", detail.trim_end_matches('.')));
                        window.exhausted = true;
                        let status = error
                            .downcast_ref::<UrlscanHttpError>()
                            .map(|error| error.status);
                        if matches!(status, Some(401 | 403 | 429)) {
                            self.urlscan_quota_exhausted = status == Some(429);
                            return Ok(());
                        }
                    }
                }
                self.pause(Duration::from_millis(self.settings.pause_ms));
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
                    self.pause(Duration::from_millis(self.settings.pause_ms));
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

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &str = "domain:archive.example";

    fn offline_discovery<'a, F: FnMut(&RunSummary)>(
        settings: &'a Settings,
        cancel: &'a AtomicBool,
        notify: F,
    ) -> Result<Discovery<'a, F>> {
        let store = Store::open(Path::new(":memory:"))?;
        let summary = store.begin_run()?;
        Ok(Discovery {
            settings,
            store,
            summary,
            cancel,
            notify,
            source_notes: Vec::new(),
            source_succeeded: false,
            urlscan_quota_exhausted: false,
        })
    }

    fn page(url: &str, cursor: Option<&str>) -> UrlscanPage {
        UrlscanPage {
            records: vec![Candidate {
                url: url.into(),
                source: "urlscan".into(),
                matched_by: QUERY.into(),
                observed_at: None,
                evidence_url: None,
            }],
            raw_count: 1,
            next_cursor: cursor.map(str::to_owned),
        }
    }

    fn rate_limited(retry_after_seconds: Option<u64>) -> anyhow::Error {
        UrlscanHttpError {
            status: 429,
            retry_after_seconds,
        }
        .into()
    }

    #[test]
    fn urlscan_retries_the_same_page_after_a_short_quota_reset() -> Result<()> {
        let settings = Settings {
            queries: QUERY.into(),
            target: 2,
            max_requests: 3,
            pause_ms: 0,
            ..Settings::default()
        };
        let cancel = AtomicBool::new(false);
        let mut progress = Vec::new();
        let mut discovery = offline_discovery(&settings, &cancel, |summary| {
            progress.push((summary.requests, summary.note.clone()));
        })?;
        let mut requests = Vec::new();
        discovery.collect_urlscan_pages(|query, limit, cursor| {
            requests.push((query.to_owned(), limit, cursor.map(str::to_owned)));
            match requests.len() {
                1 => Ok(page("https://archive.example/one", Some("next"))),
                2 => Err(rate_limited(Some(1))),
                3 => Ok(page("https://archive.example/two", None)),
                _ => panic!("Unexpected request"),
            }
        })?;

        assert_eq!(requests[1].2.as_deref(), Some("next"));
        assert_eq!(requests[1], requests[2]);
        assert_eq!(discovery.summary.requests, 3);
        assert_eq!((discovery.summary.raw, discovery.summary.new), (2, 2));
        assert!(!discovery.urlscan_quota_exhausted);
        assert!(discovery.summary.note.is_empty());
        assert!(
            progress
                .iter()
                .any(|(count, note)| *count == 2 && note.contains("1 detik"))
        );
        Ok(())
    }

    #[test]
    fn urlscan_keeps_the_cursor_when_it_cannot_retry() -> Result<()> {
        for (max_requests, retry_after) in [(3, Some(61)), (2, Some(1)), (3, None)] {
            let settings = Settings {
                queries: QUERY.into(),
                max_requests,
                pause_ms: 0,
                ..Settings::default()
            };
            let cancel = AtomicBool::new(false);
            let mut discovery = offline_discovery(&settings, &cancel, |_| {})?;
            discovery.collect_urlscan_pages(|_, _, cursor| match cursor {
                None => Ok(page("https://archive.example/one", Some("next"))),
                Some("next") => Err(rate_limited(retry_after)),
                _ => panic!("Unexpected cursor"),
            })?;

            let saved = discovery
                .store
                .cursor(&format!("urlscan:v1:{QUERY}"))?
                .unwrap();
            let window: SearchWindow = serde_json::from_str(&saved)?;
            assert_eq!(window.cursor.as_deref(), Some("next"));
            assert!(!window.exhausted);
            assert!(discovery.urlscan_quota_exhausted);
            assert_eq!(discovery.summary.requests, 2);
            assert_eq!((discovery.summary.raw, discovery.summary.new), (1, 1));
        }
        Ok(())
    }

    #[test]
    fn urlscan_can_be_cancelled_during_the_quota_wait() -> Result<()> {
        let settings = Settings::default();
        let cancel = AtomicBool::new(false);
        let mut discovery = offline_discovery(&settings, &cancel, |summary| {
            if !summary.note.is_empty() {
                cancel.store(true, Ordering::Relaxed);
            }
        })?;
        discovery.collect_urlscan_pages(|_, _, _| Err(rate_limited(Some(7))))?;

        assert!(cancel.load(Ordering::Relaxed));
        assert_eq!(discovery.summary.requests, 1);
        assert_eq!(discovery.summary.raw, 0);
        Ok(())
    }
}
