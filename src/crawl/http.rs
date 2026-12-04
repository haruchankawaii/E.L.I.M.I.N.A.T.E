use std::{
    io::{self, Read},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use flate2::read::MultiGzDecoder;
use reqwest::{
    StatusCode,
    blocking::{Client, Response},
    dns::{Addrs, Name, Resolve, Resolving},
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, LOCATION},
};
use robotstxt::DefaultMatcher;
use url::Url;

use crate::sources::quota_retry_after;

use super::{
    DAY_MS, Kind, Outcome, RobotRules, Task, crawl_item, document, public_url, robots_key,
};

const BOT: &str = "ELIMINATEBot";
const ROBOTS_BYTES: usize = 512 * 1024;
const HTML_BYTES: usize = 2 * 1024 * 1024;
const SITEMAP_BYTES: usize = 8 * 1024 * 1024;

pub(super) struct PublicWeb {
    client: Client,
    delay_ms: u64,
    collect_external: bool,
}

impl PublicWeb {
    pub fn new(delay_ms: u64, collect_external: bool) -> Result<Self> {
        let client = Client::builder()
            .user_agent(concat!(
                "ELIMINATEBot/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/haruchankawaii/E.L.I.M.I.N.A.T.E)"
            ))
            .no_proxy()
            .dns_resolver(Arc::new(PublicDns))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(7))
            .timeout(Duration::from_secs(18))
            .pool_max_idle_per_host(1)
            .build()
            .context("Gagal menyiapkan koneksi crawler")?;
        Ok(Self {
            client,
            delay_ms,
            collect_external,
        })
    }

    pub fn visit(&self, task: &Task, rules: Option<&RobotRules>) -> Outcome {
        let url = &task.item.url;
        let now = Utc::now().timestamp_millis();
        let mut out = Outcome {
            candidates: Vec::new(),
            enqueue: Vec::new(),
            checkpoint: None,
            requests: 0,
            raw_count: 0,
            host_ready: now,
            next_at: task.item.periodic.then_some(now + DAY_MS),
            attempts: 0,
            note: None,
        };
        if let Some(rules) = rules
            && !DefaultMatcher::default().one_agent_allowed_by_robots(
                &rules.text,
                BOT,
                url.as_str(),
            )
        {
            return out;
        }

        let (request_url, accept) = match (rules.is_some(), task.item.kind) {
            (false, _) => (
                url.join("/robots.txt")
                    .expect("URL crawler harus memiliki origin"),
                "text/plain, */*;q=0.1",
            ),
            (true, Kind::Page) => (url.clone(), "text/html, application/xhtml+xml;q=0.9"),
            (true, Kind::Sitemap) => (
                url.clone(),
                "application/xml, text/xml, application/gzip, */*;q=0.1",
            ),
        };
        out.requests = 1;
        let result = self
            .client
            .get(request_url.clone())
            .header(ACCEPT, accept)
            .header(ACCEPT_ENCODING, "identity")
            .send()
            .map_err(|error| error.without_url());
        match result {
            Ok(response) => self.handle(task, rules, &request_url, response, &mut out),
            Err(_) => defer(task, &mut out, None, "Koneksi gagal"),
        }
        let delay = rules.map_or(self.delay_ms, |rules| self.delay_ms.max(rules.delay_ms));
        out.host_ready = out.host_ready.max(after(delay));
        out
    }

    fn handle(
        &self,
        task: &Task,
        rules: Option<&RobotRules>,
        request_url: &Url,
        response: Response,
        out: &mut Outcome,
    ) {
        let status = response.status();
        let wait = quota_retry_after(response.headers(), Utc::now());
        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
            defer(
                task,
                out,
                Some(wait.unwrap_or(300).max(1)),
                "Server meminta jeda",
            );
            return;
        }
        if status.is_server_error() {
            defer(task, out, wait, "Server tidak tersedia");
            return;
        }
        if let Some(seconds) = wait {
            out.host_ready = after(seconds.saturating_mul(1000));
        }

        if rules.is_none() {
            let robots = match status {
                StatusCode::OK => read_text(response, ROBOTS_BYTES),
                StatusCode::NOT_FOUND | StatusCode::GONE => Ok(String::new()),
                _ => {
                    out.host_ready = out.host_ready.max(after(3_600_000));
                    out.next_at = Some(out.host_ready);
                    out.note = Some(host_note(request_url, "robots.txt belum dapat dibaca"));
                    return;
                }
            };
            match robots {
                Ok(text) => {
                    if let Err(error) = save_robots(request_url, text, out) {
                        defer(task, out, None, &error.to_string());
                    }
                }
                Err(_) => defer(task, out, None, "robots.txt gagal dibaca"),
            }
            return;
        }

        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if let Some(item) = response
                .headers()
                .get(LOCATION)
                .and_then(|value| request_url.join(value.to_str().ok()?).ok())
                .and_then(public_url)
                .and_then(|target| {
                    crawl_item(target, request_url, task.item.kind, task.item.periodic)
                })
                .filter(|item| &item.url != request_url)
            {
                out.enqueue.push(item);
            }
            return;
        }
        if !status.is_success() {
            return;
        }
        let html = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_none_or(|value| {
                value.split(';').next().is_some_and(|mime| {
                    matches!(
                        mime.trim().to_ascii_lowercase().as_str(),
                        "text/html" | "application/xhtml+xml"
                    )
                })
            });
        let result = match task.item.kind {
            Kind::Page if html => read_text(response, HTML_BYTES)
                .map(|body| document::html(request_url, &body, self.collect_external, out)),
            Kind::Page => Ok(()),
            Kind::Sitemap => read_text(response, SITEMAP_BYTES)
                .and_then(|body| document::sitemap(request_url, &body, out)),
        };
        if result.is_err() {
            out.note = Some(host_note(
                request_url,
                "Dokumen terlalu besar atau tidak dapat dibaca",
            ));
        }
    }
}

fn save_robots(url: &Url, text: String, out: &mut Outcome) -> Result<()> {
    let mut delay_ms = 0;
    for line in text.lines() {
        let directive = line.split('#').next().unwrap_or_default();
        let Some((key, value)) = directive.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("sitemap")
            && out.enqueue.len() < 64
            && let Some(item) = Url::parse(value.trim())
                .ok()
                .and_then(public_url)
                .and_then(|target| crawl_item(target, url, Kind::Sitemap, true))
        {
            out.enqueue.push(item);
        }
        if key.trim().eq_ignore_ascii_case("crawl-delay")
            && let Ok(seconds) = value.trim().parse::<f64>()
            && seconds.is_finite()
            && seconds > 0.0
        {
            delay_ms = delay_ms.max((seconds * 1000.0).ceil() as u64);
        }
    }
    let rules = RobotRules {
        text,
        until: after(DAY_MS as u64),
        delay_ms,
    };
    out.checkpoint = Some((robots_key(url), serde_json::to_string(&rules)?));
    out.host_ready = out.host_ready.max(after(delay_ms));
    out.next_at = Some(Utc::now().timestamp_millis());
    Ok(())
}

fn read_text(response: Response, limit: usize) -> Result<String> {
    let mut bytes = Vec::new();
    response.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "Respons crawler melewati batas ukuran"
    );
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut decoded = Vec::new();
        MultiGzDecoder::new(bytes.as_slice())
            .take(limit as u64 + 1)
            .read_to_end(&mut decoded)?;
        ensure!(
            decoded.len() <= limit,
            "Respons crawler melewati batas setelah dekompresi"
        );
        bytes = decoded;
    }
    Ok(
        String::from_utf8_lossy(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes))
            .into_owned(),
    )
}

fn defer(task: &Task, out: &mut Outcome, wait_seconds: Option<u64>, reason: &str) {
    let seconds = wait_seconds.unwrap_or_else(|| 30u64 << task.attempts.min(6));
    let until = after(seconds.max(1).saturating_mul(1000));
    out.host_ready = out.host_ready.max(until);
    out.attempts = task.attempts.saturating_add(1);
    if wait_seconds.is_some() || out.attempts < 5 {
        out.next_at = Some(until);
    }
    out.note = Some(host_note(&task.item.url, reason));
}

fn host_note(url: &Url, reason: &str) -> String {
    format!(
        "Crawler · {} · {reason}",
        url.host_str().unwrap_or_default()
    )
}

fn after(delay_ms: u64) -> i64 {
    Utc::now()
        .timestamp_millis()
        .saturating_add(i64::try_from(delay_ms).unwrap_or(i64::MAX))
}

struct PublicDns;

impl Resolve for PublicDns {
    fn resolve(&self, name: Name) -> Resolving {
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if addresses.is_empty() || addresses.iter().any(|address| !public_ip(address.ip())) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Crawler memerlukan DNS publik",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn public_ip(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                && !(a == 198 && matches!(b, 18 | 19))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && !(a == 0x2001 && (b < 0x200 || b == 0x0db8))
                && !matches!(a, 0x2002 | 0x3fff)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::atomic::{AtomicBool, Ordering},
        thread,
        time::Instant,
    };

    use crate::{
        crawl::{Crawler, parse_seeds},
        store::Store,
    };

    #[test]
    fn crawler_dns_refuses_private_and_special_addresses() {
        for address in [
            "127.0.0.1",
            "10.2.3.4",
            "100.64.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:192.168.1.1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(!public_ip(address.parse().unwrap()), "{address}");
        }
        assert!(public_ip("1.1.1.1".parse().unwrap()));
        assert!(public_ip("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn crawler_resumes_persisted_frontier_and_keeps_outbound_links_as_evidence() -> Result<()> {
        let server = TcpListener::bind(("127.0.0.1", 0))?;
        server.set_nonblocking(true)?;
        let address = server.local_addr()?;
        let done = AtomicBool::new(false);
        thread::scope(|scope| {
            let server = scope.spawn(|| -> Result<Vec<String>> {
                let deadline = Instant::now() + Duration::from_secs(6);
                let mut visits = Vec::new();
                while !done.load(Ordering::Relaxed) && Instant::now() < deadline {
                    let (mut stream, _) = match server.accept() {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    };
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut request = String::new();
                    let mut reader = BufReader::new(&mut stream);
                    reader.read_line(&mut request)?;
                    let path = request.split_whitespace().nth(1).unwrap_or_default().to_owned();
                    loop {
                        request.clear();
                        if reader.read_line(&mut request)? == 0 || request == "\r\n" {break;}
                    }
                    let (mime, body) = match path.as_str() {
                        "/robots.txt" => ("text/plain", "User-agent: ELIMINATEBot\nDisallow: /private\nSitemap: http://fixture.example/sitemap.xml\n"),
                        "/" => ("text/html", r#"<a href='/private'>Private</a><a href='https://candidate.example/slot-gacor'>Slot Gacor</a><a href='https://quiet.example/'>Ordinary link</a>"#),
                        "/sitemap.xml" => ("application/xml", r#"<urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'><url><loc>http://fixture.example/news</loc></url></urlset>"#),
                        "/news" => ("text/html", "<title>Local news</title>"),
                        _ => ("text/plain", "Unexpected route"),
                    };
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
                    visits.push(path);
                }
                Ok(visits)
            });
            let crawler = Crawler {
                web: PublicWeb {
                    client: Client::builder()
                        .no_proxy()
                        .timeout(Duration::from_secs(2))
                        .redirect(reqwest::redirect::Policy::none())
                        .resolve("fixture.example", address)
                        .build()?,
                    delay_ms: 0,
                    collect_external: false,
                },
                workers: 2,
            };
            let seeds = parse_seeds("http://fixture.example/")?;
            let directory = tempfile::tempdir()?;
            let database = directory.path().join("crawler.sqlite3");
            let mut store = Store::open(&database)?;
            store.set_crawl_seeds(&seeds)?;
            assert_eq!(crawler.step(&mut store, 10)?.unwrap().requests, 1);
            drop(store);

            let mut store = Store::open(&database)?;
            store.set_crawl_seeds(&seeds)?;
            let run = store.begin_run()?;
            let mut requests = 0;
            for _ in 0..8 {
                if let Some(batch) = crawler.step(&mut store, 10)? {
                    requests += batch.requests;
                } else {
                    break;
                }
            }
            done.store(true, Ordering::Relaxed);
            let visits = server.join().unwrap()?;
            assert_eq!(requests, 3);
            assert_eq!(visits.len(), 4);
            assert!(visits.iter().any(|path| path == "/sitemap.xml"));
            assert!(visits.iter().any(|path| path == "/news"));
            assert!(!visits.iter().any(|path| path == "/private"));
            assert_eq!(store.claim(run.id, 10)?, (1, 1));
            let rows = store.preview(run.id, 10)?;
            assert_eq!(
                rows[0].candidate.url,
                "https://candidate.example/slot-gacor"
            );
            assert_eq!(
                rows[0].candidate.evidence_url.as_deref(),
                Some("http://fixture.example/")
            );
            Ok(())
        })
    }
}
