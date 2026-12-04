use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

const PHRASES: &str = include_str!("discovery_phrases.txt");
pub const LEGACY_QUERIES: &str = concat!(
    "page.title:\"slot gacor\"\n",
    "page.title:\"bandar togel\"\n",
    "page.title:(\"klaim hadiah\" OR \"login palsu\")\n",
    "task.source:(openphish OR phishtank) AND page.language:id",
);

fn phrases() -> impl Iterator<Item = (&'static str, &'static str)> {
    PHRASES.lines().filter_map(|line| line.split_once('|'))
}

pub fn default_queries() -> String {
    let phrases: Vec<_> = phrases().collect();
    let mut varied = [
        "task.source:openphish AND page.language:id",
        "task.source:phishtank AND page.language:id",
        "task.source:openphish",
        "task.source:phishtank",
        "task.source:urlhaus",
        "page.url:\"slot gacor\"",
        "page.url:\"togel online\"",
        "page.url:\"bonus slot\"",
        "page.url:\"rtp live\"",
        "page.url:\"klaim hadiah\"",
        "page.url:\"verifikasi rekening\"",
        "page.url:\"deposit qris\" AND page.title:slot",
    ]
    .into_iter();
    let mut queries = Vec::with_capacity(phrases.len() + varied.len());
    let mut judol = phrases.iter().filter(|(category, _)| *category == "Judol");
    let mut phishing = phrases
        .iter()
        .filter(|(category, _)| *category == "Phishing");
    let mut fraud = phrases
        .iter()
        .filter(|(category, _)| *category == "Penipuan");
    loop {
        let next = [judol.next(), phishing.next(), fraud.next()];
        if next.iter().all(|entry| entry.is_none()) {
            break;
        }
        queries.extend(varied.next().map(str::to_owned));
        queries.extend(
            next.into_iter()
                .flatten()
                .map(|(_, phrase)| format!("page.title:\"{phrase}\"")),
        );
    }
    queries.join("\n")
}

struct Matcher {
    exact: AhoCorasick,
    compact: AhoCorasick,
    labels: Vec<(&'static str, &'static str)>,
}

fn matcher() -> &'static Matcher {
    static MATCHER: OnceLock<Matcher> = OnceLock::new();
    MATCHER.get_or_init(|| {
        let labels: Vec<_> = phrases().collect();
        let exact = AhoCorasick::new(labels.iter().map(|(_, phrase)| format!(" {phrase} ")))
            .expect("Frasa deteksi bawaan harus valid");
        let compact = AhoCorasick::new(labels.iter().map(|(_, phrase)| phrase.replace(' ', "")))
            .expect("Frasa deteksi bawaan harus valid");
        Matcher {
            exact,
            compact,
            labels,
        }
    })
}

fn normalize(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push(' ');
    for ch in value.chars() {
        if ch.is_alphanumeric() {
            result.extend(ch.to_lowercase());
        } else if !result.ends_with(' ') {
            result.push(' ');
        }
    }
    if !result.ends_with(' ') {
        result.push(' ');
    }
    result
}

pub fn matches(value: &str) -> Option<String> {
    let matcher = matcher();
    let tokens = normalize(value);
    if [
        " cara melaporkan ",
        " waspada terhadap ",
        " tips menghindari ",
        " report a ",
        " warning about ",
    ]
    .iter()
    .any(|phrase| tokens.contains(phrase))
    {
        return None;
    }
    let found = matcher.exact.find(&tokens)?;
    let (category, phrase) = matcher.labels[found.pattern().as_usize()];
    Some(format!("{category} · {phrase}"))
}

pub fn matches_url(url: &url::Url) -> Option<String> {
    let matcher = matcher();
    let path = percent_encoding::percent_decode_str(url.path()).decode_utf8_lossy();
    let tokens = normalize(&format!("{} {path}", url.host_str().unwrap_or_default()));
    if let Some(found) = matcher.exact.find(&tokens) {
        let (category, phrase) = matcher.labels[found.pattern().as_usize()];
        return Some(format!("{category} · {phrase}"));
    }
    let found = tokens
        .split_whitespace()
        .find_map(|token| matcher.compact.find(token))?;
    let (category, phrase) = matcher.labels[found.pattern().as_usize()];
    Some(format!("{category} · {phrase}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_large_and_uses_specific_phrases() {
        assert!(default_queries().lines().count() >= 120);
        assert!(matches("Cara mengubah slot RAM").is_none());
        assert!(matches("Cara melaporkan situs togel").is_none());
        assert!(matches("Daftar SLOT-GACOR hari ini").is_some());
        assert!(
            matches_url(&url::Url::parse("https://sample.example/slotgacor77").unwrap()).is_some()
        );
    }
}
