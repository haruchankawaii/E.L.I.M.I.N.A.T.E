use std::collections::HashSet;

use chrono::Utc;
use scraper::{ElementRef, Html, Selector};
use url::Url;

use crate::{model::Candidate, signals};

use super::{Kind, Outcome, crawl_item, public_url};

const MAX_HTML_LINKS: usize = 4_096;
const MAX_SITEMAP_LINKS: usize = 50_000;

pub fn ordinary_page(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let static_file = lower
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .is_some_and(|(_, ext)| {
            matches!(
                ext,
                "jpg"
                    | "jpeg"
                    | "png"
                    | "webp"
                    | "gif"
                    | "svg"
                    | "ico"
                    | "pdf"
                    | "css"
                    | "js"
                    | "json"
                    | "xml"
                    | "zip"
                    | "gz"
                    | "mp4"
                    | "mp3"
                    | "woff"
                    | "woff2"
                    | "exe"
                    | "apk"
            )
        });
    !static_file
        && !lower.split('/').any(|segment| {
            matches!(
                segment,
                "logout" | "signout" | "sign-out" | "checkout" | "unsubscribe" | "delete"
            )
        })
}

fn text(element: ElementRef<'_>) -> String {
    element
        .text()
        .take(16)
        .flat_map(|part| part.chars().chain([' ']))
        .take(350)
        .collect()
}

fn has_token(value: &str, token: &str) -> bool {
    value
        .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
        .any(|part| part.eq_ignore_ascii_case(token))
}

fn candidate(url: &Url, source: &Url, matched_by: String) -> Candidate {
    Candidate {
        url: url.as_str().to_owned(),
        source: "crawler".into(),
        matched_by,
        observed_at: Some(Utc::now().to_rfc3339()),
        evidence_url: Some(source.as_str().to_owned()),
    }
}

pub fn html(source: &Url, body: &str, collect_external: bool, outcome: &mut Outcome) {
    let tree = Html::parse_document(body);
    let titles = Selector::parse("title").expect("Selector judul harus valid");
    let bases = Selector::parse("base[href]").expect("Selector base harus valid");
    let meta = Selector::parse("meta[name][content]").expect("Selector meta harus valid");
    let links = Selector::parse("a[href], area[href]").expect("Selector tautan harus valid");
    let base = tree
        .select(&bases)
        .next()
        .and_then(|entry| source.join(entry.attr("href")?).ok())
        .and_then(public_url)
        .unwrap_or_else(|| source.clone());

    let own_signal = signals::matches_url(source)
        .map(|signal| format!("URL · {signal}"))
        .or_else(|| {
            tree.select(&titles)
                .next()
                .and_then(|node| signals::matches(&text(node)))
                .map(|signal| format!("Judul halaman · {signal}"))
        });
    outcome.raw_count += 1;
    if let Some(signal) = own_signal {
        outcome.candidates.push(candidate(source, source, signal));
    }
    let follow = !tree.select(&meta).any(|entry| {
        entry.attr("name").is_some_and(|name| {
            name.eq_ignore_ascii_case("robots") || name.eq_ignore_ascii_case("eliminatebot")
        }) && entry
            .attr("content")
            .is_some_and(|content| has_token(content, "nofollow") || has_token(content, "none"))
    });
    let mut seen = HashSet::new();
    for node in tree.select(&links).take(MAX_HTML_LINKS) {
        let Some(url) = node
            .attr("href")
            .and_then(|href| base.join(href.trim()).ok())
            .and_then(public_url)
        else {
            continue;
        };
        if !seen.insert(url.clone()) || &url == source {
            continue;
        }
        outcome.raw_count += 1;
        let signal = signals::matches_url(&url)
            .map(|signal| format!("URL · {signal}"))
            .or_else(|| {
                signals::matches(&text(node)).map(|signal| format!("Teks tautan · {signal}"))
            })
            .or_else(|| {
                (collect_external && url.host_str() != source.host_str())
                    .then(|| "Tautan keluar · tanpa kecocokan frasa".into())
            });
        if let Some(signal) = signal {
            outcome.candidates.push(candidate(&url, source, signal));
        }
        if follow
            && !node
                .attr("rel")
                .is_some_and(|rel| has_token(rel, "nofollow"))
            && let Some(item) = crawl_item(url, source, Kind::Page, false)
        {
            outcome.enqueue.push(item);
        }
    }
}

pub fn sitemap(source: &Url, body: &str, outcome: &mut Outcome) -> anyhow::Result<()> {
    let options = roxmltree::ParsingOptions {
        nodes_limit: 350_000,
        ..roxmltree::ParsingOptions::default()
    };
    let tree = roxmltree::Document::parse_with_options(body, options)?;
    let root = tree.root_element();
    let (element, kind) = match root.tag_name().name() {
        "sitemapindex" => ("sitemap", Kind::Sitemap),
        "urlset" => ("url", Kind::Page),
        _ => return Ok(()),
    };
    for entry in root
        .children()
        .filter(|node| node.has_tag_name(element))
        .take(MAX_SITEMAP_LINKS)
    {
        let loc = entry
            .children()
            .find(|child| child.has_tag_name("loc"))
            .and_then(|child| child.text());
        let Some(url) = loc
            .and_then(|loc| Url::parse(loc.trim()).ok())
            .and_then(public_url)
        else {
            continue;
        };
        if kind == Kind::Page {
            outcome.raw_count += 1;
            if let Some(signal) = signals::matches_url(&url) {
                outcome
                    .candidates
                    .push(candidate(&url, source, format!("Sitemap · {signal}")));
            }
        }
        if let Some(item) = crawl_item(url, source, kind, kind == Kind::Sitemap) {
            outcome.enqueue.push(item);
        }
    }
    Ok(())
}
