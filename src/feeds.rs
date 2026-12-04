use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use reqwest::{
    StatusCode,
    blocking::Client,
    header::{ETAG, HeaderValue, IF_NONE_MATCH},
};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use url::Url;

use crate::{
    sources::quota_retry_after,
    store::{Store, canonical_key},
};

const REFRESH_MS: i64 = 12 * 60 * 60 * 1000;
const RECOVERY_MS: i64 = 15 * 60 * 1000;
const MAX_BYTES: u64 = 12 * 1024 * 1024;

const FEEDS: [Feed; 2] = [
    Feed {
        id: "judol-id",
        label: "Daftar komunitas judol Indonesia · URL akar domain",
        url: "https://raw.githubusercontent.com/arfshl/anti-gambling-domains/main/domains.txt",
        evidence: "https://github.com/arfshl/anti-gambling-domains",
        format: Format::Lines,
    },
    Feed {
        id: "phishdestroy",
        label: "Daftar DNS PhishDestroy · URL akar domain",
        url: "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.json",
        evidence: "https://phishdestroy.io/dataset",
        format: Format::Json,
    },
];

#[derive(Clone, Copy)]
enum Format {
    Lines,
    Json,
}

#[derive(Clone, Copy)]
pub(crate) struct Feed {
    pub id: &'static str,
    pub label: &'static str,
    url: &'static str,
    evidence: &'static str,
    format: Format,
}

#[derive(Default, Deserialize, Serialize)]
struct CacheState {
    refresh_at: i64,
    etag: Option<String>,
}

pub(crate) struct PublicFeeds {
    directory: PathBuf,
    client: Client,
}

pub(crate) struct FeedPoll {
    pub archives: Vec<(PathBuf, Feed)>,
    pub notes: Vec<String>,
    pub refresh_at: i64,
}

impl PublicFeeds {
    pub fn open(database: &Path) -> Result<Self> {
        let directory = database.with_extension("public-feeds");
        fs::create_dir_all(&directory).context("Gagal menyiapkan folder umpan publik")?;
        let client = Client::builder()
            .user_agent(concat!(
                "ELIMINATE/",
                env!("CARGO_PKG_VERSION"),
                " (public abuse-list import)"
            ))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(18))
            .build()
            .context("Gagal menyiapkan koneksi umpan publik")?;
        Ok(Self { directory, client })
    }

    pub fn poll(&self, store: &mut Store) -> Result<FeedPoll> {
        let mut out = FeedPoll {
            archives: Vec::new(),
            notes: Vec::new(),
            refresh_at: i64::MAX,
        };
        for feed in FEEDS {
            let key = format!("public-feed-v1:{}", feed.id);
            let file = self.directory.join(format!("{}.csv", feed.id));
            let mut state: CacheState = store
                .cursor(&key)?
                .map(|saved| serde_json::from_str(&saved))
                .transpose()?
                .unwrap_or_default();
            if state.refresh_at <= now_ms() {
                state.refresh_at = now_ms() + RECOVERY_MS;
                if let Err(error) = self.refresh(feed, &file, &mut state) {
                    let detail = if file.is_file() {
                        "cache terakhir dipakai"
                    } else {
                        "belum ada cache"
                    };
                    out.notes
                        .push(format!("Umpan {} · {error:#} · {detail}.", feed.id));
                }
                store.ingest(&[], Some((&key, &serde_json::to_string(&state)?)))?;
            }
            if file.is_file() {
                out.archives.push((file, feed));
            }
            out.refresh_at = out.refresh_at.min(state.refresh_at);
        }
        Ok(out)
    }

    fn refresh(&self, feed: Feed, path: &Path, state: &mut CacheState) -> Result<()> {
        let mut request = self.client.get(feed.url);
        if path.is_file()
            && let Some(etag) = state
                .etag
                .as_deref()
                .and_then(|value| HeaderValue::from_str(value).ok())
        {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let response = request
            .send()
            .map_err(|error| error.without_url())
            .context("unduhan gagal")?;
        let status = response.status();
        if status == StatusCode::NOT_MODIFIED && path.is_file() {
            state.refresh_at = now_ms() + REFRESH_MS;
            return Ok(());
        }
        if status != StatusCode::OK {
            if let Some(seconds) = quota_retry_after(response.headers(), Utc::now()) {
                let delay = i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
                state.refresh_at = state.refresh_at.max(now_ms().saturating_add(delay));
            }
            anyhow::bail!("server mengembalikan HTTP {}", status.as_u16());
        }
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let mut bytes = Vec::new();
        response.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            (1..=MAX_BYTES).contains(&(bytes.len() as u64)),
            "ukuran umpan di luar batas"
        );
        let mut temporary = NamedTempFile::new_in(&self.directory)?;
        let rows = convert_snapshot(feed, &bytes, temporary.as_file_mut())?;
        ensure!(rows > 0, "umpan tidak berisi domain yang valid");
        temporary.as_file().sync_all()?;
        temporary
            .persist(path)
            .context("gagal menyimpan snapshot umpan")?;
        state.etag = etag;
        state.refresh_at = now_ms() + REFRESH_MS;
        Ok(())
    }
}

fn convert_snapshot(feed: Feed, bytes: &[u8], target: impl Write) -> Result<usize> {
    let mut csv = csv::Writer::from_writer(target);
    csv.write_record(["url", "evidence_url"])?;
    let mut rows = 0;
    let mut emit = |host: &str| -> Result<()> {
        if let Some(url) = root_url(host) {
            csv.write_record([url.as_str(), feed.evidence])?;
            rows += 1;
        }
        Ok(())
    };
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    match feed.format {
        Format::Lines => {
            for line in std::str::from_utf8(bytes)?.lines() {
                emit(line)?;
            }
        }
        Format::Json => {
            for host in serde_json::from_slice::<Vec<String>>(bytes)? {
                emit(&host)?;
            }
        }
    }
    csv.flush()?;
    Ok(rows)
}

fn root_url(host: &str) -> Option<Url> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || "/\\:@?#%".contains(ch))
    {
        return None;
    }
    let url = Url::parse(&format!("https://{host}/")).ok()?;
    canonical_key(url.as_str())?;
    Some(url)
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_feeds_emit_normalized_roots_with_evidence() -> Result<()> {
        for (feed, fixture) in [
            (
                FEEDS[0],
                b"# sample\nOne.Example\n127.0.0.1\nexample.com/path\n".as_slice(),
            ),
            (
                FEEDS[1],
                br#"["One.Example","127.0.0.1","example.com/path"]"#.as_slice(),
            ),
        ] {
            let mut bytes = Vec::new();
            assert_eq!(convert_snapshot(feed, fixture, &mut bytes)?, 1);
            let records = csv::Reader::from_reader(bytes.as_slice())
                .records()
                .collect::<csv::Result<Vec<_>>>()?;
            assert_eq!(records[0].get(0), Some("https://one.example/"));
            assert_eq!(records[0].get(1), Some(feed.evidence));
        }
        Ok(())
    }
}
