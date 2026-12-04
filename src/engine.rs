use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant, UNIX_EPOCH},
};

use anyhow::{Result, ensure};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    crawl::{CrawlBatch, Crawler},
    feeds::{Feed, PublicFeeds},
    model::{Candidate, RunSummary, Settings},
    sources::{ArchiveReader, UrlscanClient, UrlscanHttpError, UrlscanPage, archive_files},
    store::{IngestStats, Store},
};

const URLSCAN_WAIT_BUDGET: Duration = Duration::from_secs(60);
const URLSCAN_MAX_RETRIES: usize = 3;
const URLSCAN_COOLDOWN: &str = "urlscan:paused-until-v1";
const HOUR_MS: i64 = 3_600_000;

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

    if let Err(error) = discovery.collect(database) {
        discovery.summary.status = "failed".into();
        discovery.summary.note = format!("{error:#}");
    } else {
        let summary = &mut discovery.summary;
        let detail = if cancel.load(Ordering::Relaxed) {
            summary.status = "stopped".into();
            "Pencarian dihentikan. Posisi terakhir tersimpan."
        } else if !settings.continuous && summary.new >= settings.target {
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
    fn collect(&mut self, database: &Path) -> Result<()> {
        self.claim_pending()?;
        let crawler = Crawler::open(self.settings, &mut self.store)?;
        let feeds = if self.settings.public_feeds_enabled() {
            match PublicFeeds::open(database) {
                Ok(feeds) => Some(feeds),
                Err(error) => {
                    self.record_note(format!("Umpan publik · {error:#}."));
                    None
                }
            }
        } else {
            None
        };
        if self.settings.continuous {
            return self.collect_continuously(crawler.as_ref(), feeds.as_ref());
        }
        if let Some(crawler) = &crawler {
            self.collect_crawler(crawler)?;
        }
        if self.running()
            && let Some(feeds) = &feeds
        {
            self.collect_public_feeds(feeds)?;
        }
        if self.running() && self.settings.use_urlscan {
            self.collect_urlscan()?;
        }
        self.collect_archives()
    }

    fn collect_archives(&mut self) -> Result<()> {
        if !self.running() {
            return Ok(());
        }
        for path in self.archive_paths() {
            if !self.running() {
                break;
            }
            if let Some(mut archive) = self.open_archive(path, None)? {
                while self.running() && self.archive_step(&mut archive)? {
                    self.pause(Duration::from_millis(self.settings.pause_ms));
                }
            }
        }
        Ok(())
    }

    fn collect_public_feeds(&mut self, feeds: &PublicFeeds) -> Result<i64> {
        self.summary.status = "running".into();
        self.summary.note = "Menyiapkan umpan domain publik.".into();
        (self.notify)(&self.summary);
        let poll = feeds.poll(&mut self.store)?;
        for note in poll.notes {
            self.record_note(note);
        }
        let mut ready = VecDeque::new();
        for (path, feed) in poll.archives {
            if let Some(archive) = self.open_archive(path, Some(feed))? {
                ready.push_back(archive);
            }
        }
        let before = self.summary.new;
        while self.running()
            && let Some(mut archive) = ready.pop_front()
        {
            self.summary.note = "Membaca umpan domain publik.".into();
            if self.archive_step(&mut archive)? {
                ready.push_back(archive);
            }
        }
        if self.summary.new > before {
            self.record_note(format!(
                "Umpan publik menyumbang {} URL akar kandidat.",
                self.summary.new - before
            ));
        }
        Ok(poll.refresh_at)
    }

    fn archive_paths(&mut self) -> Vec<PathBuf> {
        let path = self.settings.archive_path.trim();
        if path.is_empty() {
            return Vec::new();
        }
        match archive_files(Path::new(path)) {
            Ok(paths) => paths,
            Err(error) => {
                self.record_note(format!("Arsip lokal · {error:#}."));
                Vec::new()
            }
        }
    }

    fn collect_crawler(&mut self, crawler: &Crawler) -> Result<()> {
        while self.running() && self.summary.crawl_requests < self.settings.max_crawl_requests {
            let available = self.settings.max_crawl_requests - self.summary.crawl_requests;
            if let Some(batch) = crawler.step(&mut self.store, available)? {
                self.record_crawl(batch)?;
                continue;
            }
            let Some(due) = crawler.next_due(&self.store)? else {
                break;
            };
            let delay = due.saturating_sub(now_ms());
            if delay > 60_000 {
                break;
            }
            self.pause(Duration::from_millis(delay.max(25) as u64));
        }
        Ok(())
    }

    fn collect_continuously(
        &mut self,
        crawler: Option<&Crawler>,
        feeds: Option<&PublicFeeds>,
    ) -> Result<()> {
        let client = self
            .settings
            .use_urlscan
            .then(|| self.open_urlscan())
            .flatten();
        let mut paid_requests = 0;
        let mut window_until = now_ms() + HOUR_MS;
        let mut archive_files = VecDeque::new();
        let mut archive = None;
        let mut archive_due = 0;
        let mut feed_due = 0;
        let use_archive = !self.settings.archive_path.trim().is_empty();
        let mut search_due = self.urlscan_cooldown()?.unwrap_or_default();
        while self.running() {
            let mut worked = false;
            if let Some(crawler) = crawler
                && let Some(batch) = crawler.step(&mut self.store, usize::MAX)?
            {
                self.summary.status = "running".into();
                self.record_crawl(batch)?;
                worked = true;
            }
            if self.running()
                && let Some(feeds) = feeds
                && now_ms() >= feed_due
            {
                let before = self.summary.raw;
                feed_due = self.collect_public_feeds(feeds)?;
                worked |= self.summary.raw > before;
            }
            let now = now_ms();
            if now >= window_until {
                window_until = now + HOUR_MS;
                paid_requests = 0;
            }
            if let Some(client) = &client
                && self.running()
                && now >= search_due
                && paid_requests < self.settings.max_requests
            {
                let before = self.summary.requests;
                self.summary.status = "running".into();
                self.summary.note.clear();
                self.collect_urlscan_pages(
                    |query, limit, cursor| client.search(query, limit, cursor),
                    before.saturating_add(1),
                    false,
                )?;
                paid_requests += self.summary.requests - before;
                search_due = (now_ms() + self.settings.pause_ms.max(1_000) as i64)
                    .max(self.urlscan_cooldown()?.unwrap_or_default());
                if paid_requests >= self.settings.max_requests {
                    search_due = search_due.max(window_until);
                }
                self.store.save_run(&self.summary)?;
                worked = true;
            }
            if self.running() && now >= archive_due && use_archive {
                if archive.is_none() && archive_files.is_empty() {
                    archive_files = self.archive_paths().into();
                }
                while archive.is_none()
                    && let Some(path) = archive_files.pop_front()
                {
                    archive = self.open_archive(path, None)?;
                }
                if let Some(active) = &mut archive {
                    self.summary.status = "running".into();
                    self.summary.note = "Membaca batch arsip lokal.".into();
                    if !self.archive_step(active)? {
                        archive = None;
                    }
                    archive_due = now_ms() + self.settings.pause_ms as i64;
                    worked = true;
                } else {
                    archive_due = now_ms() + 60_000;
                }
            }
            if !worked && self.running() {
                self.summary.status = "waiting".into();
                let remaining = search_due.saturating_sub(now_ms());
                self.summary.note = if client.is_some() && remaining > 1_000 {
                    format!(
                        "Permintaan urlscan berikutnya dalam {} detik. Menunggu sumber siap.",
                        remaining.saturating_add(999) / 1_000
                    )
                } else {
                    "Menunggu jadwal sumber atau arsip baru.".into()
                };
                (self.notify)(&self.summary);
                let mut delay = 1_000;
                if use_archive {
                    delay = delay.min(archive_due.saturating_sub(now_ms()));
                }
                if feeds.is_some() {
                    delay = delay.min(feed_due.saturating_sub(now_ms()));
                }
                if client.is_some() {
                    delay = delay.min(search_due.saturating_sub(now_ms()));
                }
                if let Some(crawler) = crawler
                    && let Some(due) = crawler.next_due(&self.store)?
                {
                    delay = delay.min(due.saturating_sub(now_ms()));
                }
                self.pause(Duration::from_millis(delay.max(25) as u64));
            }
        }
        Ok(())
    }

    fn record_crawl(&mut self, batch: CrawlBatch) -> Result<()> {
        self.summary.crawl_requests += batch.requests;
        self.source_succeeded |= batch.raw_count > 0 || batch.note.is_none();
        if let Some(note) = &batch.note {
            self.record_note(note.clone());
        }
        self.summary.note = batch
            .note
            .unwrap_or_else(|| "Crawler sedang membaca halaman publik.".into());
        self.add_batch_stats(batch.raw_count, batch.stats)
    }

    fn record_note(&mut self, note: String) {
        if self.source_notes.contains(&note) {
            return;
        }
        if self.source_notes.len() == 6 {
            self.source_notes.remove(0);
        }
        self.source_notes.push(note);
    }

    fn running(&self) -> bool {
        !self.cancel.load(Ordering::Relaxed)
            && (self.settings.continuous
                || (self.summary.new < self.settings.target && self.remaining_rows() > 0))
    }

    fn remaining_rows(&self) -> usize {
        if self.settings.continuous {
            return usize::MAX;
        }
        self.settings.max_rows.saturating_sub(self.summary.raw)
    }

    fn claim_pending(&mut self) -> Result<()> {
        while !self.cancel.load(Ordering::Relaxed) {
            let remaining = if self.settings.continuous {
                self.settings.batch_size
            } else {
                self.settings
                    .target
                    .saturating_sub(self.summary.new)
                    .min(self.settings.batch_size)
            };
            if remaining == 0 {
                break;
            }
            let (urls, domains) = self.store.claim(self.summary.id, remaining)?;
            self.summary.new += urls;
            self.summary.domains += domains;
            if urls < remaining {
                break;
            }
        }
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
        self.add_batch_stats(raw_count, stats)
    }

    fn add_batch_stats(&mut self, raw_count: usize, stats: IngestStats) -> Result<()> {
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
        if let Some(until) = self.urlscan_cooldown()?.filter(|until| *until > now_ms()) {
            self.urlscan_quota_exhausted = true;
            self.record_note(format!(
                "Kuota urlscan aktif lagi dalam {} detik.",
                until.saturating_sub(now_ms()).saturating_add(999) / 1_000
            ));
            return Ok(());
        }
        if let Some(client) = self.open_urlscan() {
            self.collect_urlscan_pages(
                |query, limit, cursor| client.search(query, limit, cursor),
                self.settings.max_requests,
                true,
            )?;
        }
        Ok(())
    }

    fn urlscan_cooldown(&self) -> Result<Option<i64>> {
        Ok(self
            .store
            .cursor(URLSCAN_COOLDOWN)?
            .map(|value| value.parse())
            .transpose()?)
    }

    fn open_urlscan(&mut self) -> Option<UrlscanClient> {
        match UrlscanClient::new() {
            Ok(client) => Some(client),
            Err(error) => {
                self.record_note(format!("urlscan · {error:#}."));
                None
            }
        }
    }

    fn collect_urlscan_pages(
        &mut self,
        mut search: impl FnMut(&str, usize, Option<&str>) -> Result<UrlscanPage>,
        requests_end: usize,
        wait_for_quota: bool,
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

        while self.running() && self.summary.requests < requests_end {
            let mut requested = false;
            for (index, query, key, window) in &mut searches {
                if !self.running() || self.summary.requests >= requests_end {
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
                    let rate_limit = response
                        .as_ref()
                        .err()
                        .and_then(|error| error.downcast_ref::<UrlscanHttpError>())
                        .filter(|error| error.status == 429);
                    let Some(rate_limit) = rate_limit else {
                        break response;
                    };
                    let seconds = rate_limit.retry_after_seconds.unwrap_or(300).max(1);
                    let deadline = now_ms().saturating_add(
                        i64::try_from(seconds.saturating_mul(1_000)).unwrap_or(i64::MAX),
                    );
                    self.store
                        .ingest(&[], Some((URLSCAN_COOLDOWN, &deadline.to_string())))?;
                    let delay = Duration::from_secs(seconds);
                    if !wait_for_quota
                        || rate_limit.retry_after_seconds.is_none()
                        || retries_left == 0
                        || delay > wait_left
                        || self.summary.requests >= requests_end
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
                            self.record_note(
                                "Kursor urlscan berulang pada salah satu kueri.".into(),
                            );
                        }
                        window.cursor = page.next_cursor;
                        window.exhausted = !advanced;
                        let serialized = serde_json::to_string(window)?;
                        self.save_batch(page.raw_count, &page.records, (key, &serialized))?;
                    }
                    Err(error) => {
                        let detail = format!("{error:#}");
                        self.summary.note = format!("urlscan · {}.", detail.trim_end_matches('.'));
                        window.exhausted = true;
                        let status = error
                            .downcast_ref::<UrlscanHttpError>()
                            .map(|error| error.status);
                        if status == Some(429) {
                            self.source_notes.retain(|note| note != &self.summary.note);
                            self.source_notes.insert(0, self.summary.note.clone());
                            self.source_notes.truncate(6);
                        } else {
                            self.record_note(self.summary.note.clone());
                        }
                        if matches!(status, Some(401 | 403 | 429)) {
                            if matches!(status, Some(401 | 403)) && !wait_for_quota {
                                let deadline = now_ms() + HOUR_MS;
                                self.store
                                    .ingest(&[], Some((URLSCAN_COOLDOWN, &deadline.to_string())))?;
                            }
                            self.urlscan_quota_exhausted = status == Some(429);
                            return Ok(());
                        }
                    }
                }
                if wait_for_quota {
                    self.pause(Duration::from_millis(self.settings.pause_ms));
                }
            }
            if !requested {
                break;
            }
        }
        Ok(())
    }

    fn open_archive(&mut self, path: PathBuf, feed: Option<Feed>) -> Result<Option<ActiveArchive>> {
        let attributes = match path.metadata() {
            Ok(attributes) => attributes,
            Err(error) => {
                self.record_note(format!("Arsip {} · {error}.", path.display()));
                return Ok(None);
            }
        };
        let modified = attributes
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |time| time.as_nanos());
        let (languages, terms) = self.archive_filters(feed);
        let key = serde_json::to_string(&(
            "archive-v1",
            &path,
            attributes.len(),
            modified,
            languages,
            terms,
        ))?;
        let offset = self.store.cursor(&key)?;
        if offset.as_deref() == Some("eof") {
            self.source_succeeded = true;
            return Ok(None);
        }
        let offset = offset
            .map(|value| value.parse::<usize>())
            .transpose()?
            .unwrap_or(0);
        let size = self.settings.batch_size.min(self.remaining_rows());
        let reader = match ArchiveReader::open(&path, offset, size, languages, terms) {
            Ok(reader) => reader,
            Err(error) => {
                self.record_note(format!("Arsip {} · {error:#}.", path.display()));
                return Ok(None);
            }
        };
        Ok(Some(ActiveArchive {
            path,
            key,
            offset,
            size,
            reader,
            feed,
        }))
    }

    fn archive_filters(&self, feed: Option<Feed>) -> (&str, &str) {
        if feed.is_some() {
            ("", "")
        } else {
            (
                &self.settings.archive_languages,
                &self.settings.archive_terms,
            )
        }
    }

    fn archive_step(&mut self, archive: &mut ActiveArchive) -> Result<bool> {
        if self.remaining_rows() < archive.size {
            archive.size = self.remaining_rows();
            let (languages, terms) = self.archive_filters(archive.feed);
            archive.reader = ArchiveReader::open(
                &archive.path,
                archive.offset,
                archive.size,
                languages,
                terms,
            )?;
        }
        match archive.reader.next_batch() {
            Ok(Some(mut batch)) => {
                ensure!(
                    (1..=archive.size).contains(&batch.raw_count),
                    "Pembaca arsip mengembalikan ukuran batch di luar batas."
                );
                self.source_succeeded = true;
                if let Some(feed) = archive.feed {
                    for record in &mut batch.records {
                        record.source = feed.id.into();
                        record.matched_by = feed.label.into();
                    }
                }
                archive.offset += batch.raw_count;
                self.save_batch(
                    batch.raw_count,
                    &batch.records,
                    (&archive.key, &archive.offset.to_string()),
                )?;
                Ok(true)
            }
            Ok(None) => {
                self.source_succeeded = true;
                self.store.ingest(&[], Some((&archive.key, "eof")))?;
                Ok(false)
            }
            Err(error) => {
                self.record_note(format!("Arsip {} · {error:#}.", archive.path.display()));
                Ok(false)
            }
        }
    }
}

struct ActiveArchive {
    path: PathBuf,
    key: String,
    offset: usize,
    size: usize,
    reader: ArchiveReader,
    feed: Option<Feed>,
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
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
        discovery.collect_urlscan_pages(
            |query, limit, cursor| {
                requests.push((query.to_owned(), limit, cursor.map(str::to_owned)));
                match requests.len() {
                    1 => Ok(page("https://archive.example/one", Some("next"))),
                    2 => Err(rate_limited(Some(1))),
                    3 => Ok(page("https://archive.example/two", None)),
                    _ => panic!("Unexpected request"),
                }
            },
            settings.max_requests,
            true,
        )?;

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
            discovery.collect_urlscan_pages(
                |_, _, cursor| match cursor {
                    None => Ok(page("https://archive.example/one", Some("next"))),
                    Some("next") => Err(rate_limited(retry_after)),
                    _ => panic!("Unexpected cursor"),
                },
                settings.max_requests,
                true,
            )?;

            let saved = discovery
                .store
                .cursor(&format!("urlscan:v1:{QUERY}"))?
                .unwrap();
            let window: SearchWindow = serde_json::from_str(&saved)?;
            assert_eq!(window.cursor.as_deref(), Some("next"));
            assert!(!window.exhausted);
            assert!(discovery.urlscan_quota_exhausted);
            assert!(
                discovery
                    .urlscan_cooldown()?
                    .is_some_and(|until| until >= now_ms())
            );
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
        discovery.collect_urlscan_pages(
            |_, _, _| Err(rate_limited(Some(7))),
            settings.max_requests,
            true,
        )?;

        assert!(cancel.load(Ordering::Relaxed));
        assert_eq!(discovery.summary.requests, 1);
        assert_eq!(discovery.summary.raw, 0);
        Ok(())
    }

    #[test]
    fn continuous_ingestion_passes_per_run_target_until_cancelled() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let archive = directory.path().join("fixture.csv");
        std::fs::write(
            &archive,
            "url\nhttps://sub.a.example/1\nhttps://a.example/2\nhttps://b.example/3\n",
        )?;
        let settings = Settings {
            use_urlscan: false,
            continuous: true,
            archive_path: archive.to_string_lossy().into_owned(),
            target: 1,
            max_rows: 1,
            batch_size: 1,
            pause_ms: 0,
            ..Settings::default()
        };
        let cancel = AtomicBool::new(false);
        let summary = run(
            settings,
            &directory.path().join("continuous.sqlite3"),
            &cancel,
            |progress| {
                if progress.new == 3 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        )?;
        assert_eq!(summary.status, "stopped");
        assert_eq!((summary.raw, summary.new, summary.domains), (3, 3, 2));
        Ok(())
    }

    #[test]
    fn cached_public_feeds_supply_new_candidates_while_urlscan_is_paused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("feeds.sqlite3");
        let caches = database.with_extension("public-feeds");
        std::fs::create_dir(&caches)?;
        std::fs::write(
            caches.join("judol-id.csv"),
            "url,evidence_url\nhttps://first.example/,https://source.example/list\n",
        )?;
        std::fs::write(
            caches.join("phishdestroy.csv"),
            "url,evidence_url\nhttps://second.example/,https://source.example/report\n",
        )?;
        let mut store = Store::open(&database)?;
        let future = now_ms() + HOUR_MS;
        let cached = serde_json::json!({"refresh_at": future, "etag": null}).to_string();
        for source in ["judol-id", "phishdestroy"] {
            store.ingest(&[], Some((&format!("public-feed-v1:{source}"), &cached)))?;
        }
        store.ingest(&[], Some((URLSCAN_COOLDOWN, &future.to_string())))?;
        drop(store);

        let settings = Settings {
            target: 20,
            max_rows: 20,
            pause_ms: 0,
            ..Settings::default()
        };
        let cancel = AtomicBool::new(false);
        let first = run(settings.clone(), &database, &cancel, |_| {})?;
        assert_eq!(
            (first.raw, first.new, first.requests, first.crawl_requests),
            (2, 2, 0, 0)
        );
        assert_eq!(first.status, "limited");
        let rows = Store::open(&database)?.preview(first.id, 2)?;
        assert_eq!(rows[0].candidate.source, "judol-id");
        assert_eq!(rows[1].candidate.source, "phishdestroy");
        let next = run(settings, &database, &cancel, |_| {})?;
        assert_eq!((next.raw, next.new, next.requests), (0, 0, 0));
        Ok(())
    }
}
