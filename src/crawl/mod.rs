mod document;
mod http;

use std::{collections::HashSet, thread};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    model::{Candidate, Settings},
    store::{IngestStats, Store, canonical_key},
};

const DAY_MS: i64 = 86_400_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Page,
    Sitemap,
}

pub(crate) struct Item {
    pub url: Url,
    pub kind: Kind,
    pub periodic: bool,
}

pub(crate) struct Task {
    pub item: Item,
    pub attempts: u32,
    pub lease_until: i64,
}

#[derive(Serialize, Deserialize)]
struct RobotRules {
    text: String,
    until: i64,
    delay_ms: u64,
}

pub(crate) struct Outcome {
    pub candidates: Vec<Candidate>,
    pub enqueue: Vec<Item>,
    pub checkpoint: Option<(String, String)>,
    pub requests: usize,
    pub raw_count: usize,
    pub host_ready: i64,
    pub next_at: Option<i64>,
    pub attempts: u32,
    pub note: Option<String>,
}

pub(crate) struct CrawlBatch {
    pub requests: usize,
    pub raw_count: usize,
    pub stats: IngestStats,
    pub note: Option<String>,
}

pub(crate) struct Crawler {
    web: http::PublicWeb,
    workers: usize,
}

impl Crawler {
    pub fn open(settings: &Settings, store: &mut Store) -> Result<Option<Self>> {
        let seeds = parse_seeds(&settings.crawl_seeds)?;
        if seeds.is_empty() {
            return Ok(None);
        }
        store.set_crawl_seeds(&seeds)?;
        let web = http::PublicWeb::new(settings.crawl_delay_ms, settings.crawl_all_links)?;
        Ok(Some(Self {
            web,
            workers: settings.crawl_workers,
        }))
    }

    pub fn next_due(&self, store: &Store) -> Result<Option<i64>> {
        store.next_crawl_due()
    }

    pub fn step(&self, store: &mut Store, available_requests: usize) -> Result<Option<CrawlBatch>> {
        let now = Utc::now().timestamp_millis();
        let tasks = store.claim_crawl_tasks(now, self.workers.min(available_requests))?;
        if tasks.is_empty() {
            return Ok(None);
        }
        let jobs = tasks
            .into_iter()
            .map(|task| {
                let rules = store
                    .cursor(&robots_key(&task.item.url))?
                    .map(|saved| serde_json::from_str::<RobotRules>(&saved))
                    .transpose()?
                    .filter(|rules| rules.until > now);
                Ok((task, rules))
            })
            .collect::<Result<Vec<_>>>()?;

        let outcomes = thread::scope(|scope| {
            let handles = jobs
                .into_iter()
                .map(|(task, rules)| {
                    scope.spawn(move || {
                        let outcome = self.web.visit(&task, rules.as_ref());
                        (task, outcome)
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| anyhow::anyhow!("Pekerja crawler terhenti"))
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut batch = CrawlBatch {
            requests: 0,
            raw_count: 0,
            stats: IngestStats::default(),
            note: None,
        };
        for (task, outcome) in outcomes {
            batch.requests += outcome.requests;
            if let Some(stats) = store.finish_crawl_task(&task, &outcome)? {
                batch.raw_count += outcome.raw_count;
                batch.stats.duplicates += stats.duplicates;
                batch.stats.invalid += stats.invalid;
                if outcome.note.is_some() {
                    batch.note = outcome.note;
                }
            }
        }
        Ok(Some(batch))
    }
}

fn robots_key(url: &Url) -> String {
    format!("crawl-robots:v1:{}", url.origin().ascii_serialization())
}

pub(crate) fn parse_seeds(value: &str) -> Result<Vec<Item>> {
    let mut seen = HashSet::new();
    let mut seeds = Vec::new();
    for (index, line) in value.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let url = Url::parse(line)
            .ok()
            .and_then(public_url)
            .with_context(|| {
                format!(
                    "URL awal crawler baris {} harus berupa URL HTTP(S) dengan hostname publik",
                    index + 1
                )
            })?;
        if seen.insert(url.clone()) {
            let kind = if looks_like_sitemap(&url) {
                Kind::Sitemap
            } else {
                Kind::Page
            };
            seeds.push(Item {
                url,
                kind,
                periodic: true,
            });
        }
    }
    ensure!(
        seeds.len() <= 2048,
        "Tambahkan paling banyak 2.048 URL awal crawler."
    );
    Ok(seeds)
}

fn public_url(mut url: Url) -> Option<Url> {
    url.set_fragment(None);
    if let Some(host) = url.domain().and_then(|name| name.strip_suffix('.')) {
        let host = host.to_owned();
        url.set_host(Some(&host)).ok()?;
    }
    // An explicit port that survives parsing is not an HTTP(S) default port.
    canonical_key(url.as_str())?;
    Some(url)
}

fn crawl_item(mut url: Url, within: &Url, kind: Kind, periodic: bool) -> Option<Item> {
    if url.host_str() != within.host_str()
        || (within.scheme() == "https" && url.scheme() != "https")
    {
        return None;
    }
    url.set_query(None);
    if kind == Kind::Page && !document::ordinary_page(url.path()) {
        return None;
    }
    Some(Item {
        url,
        kind,
        periodic,
    })
}

fn looks_like_sitemap(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    path.ends_with(".xml") || path.ends_with(".xml.gz")
}
