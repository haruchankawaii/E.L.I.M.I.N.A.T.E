use crate::model::Candidate;
use anyhow::{Context, Result, bail};
use arrow_array::{
    Array, LargeStringArray, RecordBatch, StringArray, StringViewArray, TimestampMicrosecondArray,
    TimestampMillisecondArray, TimestampNanosecondArray, TimestampSecondArray,
};
use chrono::{DateTime, SecondsFormat, Utc};
use parquet::arrow::{
    ProjectionMask,
    arrow_reader::{ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder},
};
use reqwest::blocking::Client;
use reqwest::{
    StatusCode, Url,
    header::{HeaderMap, HeaderValue, RETRY_AFTER},
};
use serde::Deserialize;
use serde_json::Value;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

const URLSCAN_SEARCH: &str = "https://urlscan.io/api/v1/search/";
const MAX_RESPONSE_BYTES: u64 = 24 * 1024 * 1024;
const MAX_JSONL_LINE_BYTES: u64 = 1024 * 1024;

pub struct UrlscanClient {
    client: Client,
    key: Option<HeaderValue>,
}

pub struct UrlscanPage {
    pub records: Vec<Candidate>,
    pub raw_count: usize,
    pub next_cursor: Option<String>,
}

#[derive(Debug)]
pub struct UrlscanHttpError {
    pub status: u16,
    pub retry_after_seconds: Option<u64>,
}

impl fmt::Display for UrlscanHttpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "urlscan.io menjawab HTTP {}.", self.status)?;
        match self.status {
            429 => {
                if let Some(seconds) = self.retry_after_seconds {
                    write!(formatter, " Kuota habis. Coba lagi dalam {seconds} detik.")
                } else {
                    write!(formatter, " Kuota habis. Coba lagi setelah kuota direset.")
                }
            }
            401 | 403 => write!(
                formatter,
                " Periksa akses publik atau variabel URLSCAN_API_KEY."
            ),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for UrlscanHttpError {}

#[derive(Deserialize)]
struct SearchResponse {
    results: Vec<SearchEntry>,
}

#[derive(Deserialize)]
struct SearchEntry {
    #[serde(rename = "_id")]
    id: Option<String>,
    page: Option<SearchPage>,
    task: Option<SearchTask>,
    sort: Option<Vec<Value>>,
}

#[derive(Deserialize)]
struct SearchPage {
    url: Option<String>,
}

#[derive(Deserialize)]
struct SearchTask {
    url: Option<String>,
    uuid: Option<String>,
    time: Option<String>,
    visibility: Option<String>,
}

impl UrlscanClient {
    pub fn new() -> Result<Self> {
        let client = Client::builder()
            .user_agent("ELIMINATE/0.1 (public archive lookup)")
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(25))
            .build()
            .context("Gagal menyiapkan koneksi HTTPS ke arsip publik")?;

        let key = match std::env::var("URLSCAN_API_KEY") {
            Ok(raw) if !raw.trim().is_empty() => {
                let mut value = HeaderValue::from_str(raw.trim())
                    .context("URLSCAN_API_KEY mengandung karakter yang tidak valid")?;
                value.set_sensitive(true);
                Some(value)
            }
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("URLSCAN_API_KEY harus berisi teks yang valid");
            }
        };
        Ok(Self { client, key })
    }

    pub fn search(&self, query: &str, limit: usize, cursor: Option<&str>) -> Result<UrlscanPage> {
        if query.trim().is_empty() {
            bail!("Kueri urlscan.io harus diisi");
        }
        if !(1..=10_000).contains(&limit) {
            bail!("Batas hasil urlscan.io harus antara 1 dan 10.000");
        }

        let public_query = format!("({}) AND task.visibility:public", query.trim());
        let limit_value = limit.to_string();
        let mut endpoint = url::Url::parse(URLSCAN_SEARCH)?;
        {
            let mut parameters = endpoint.query_pairs_mut();
            parameters
                .append_pair("q", &public_query)
                .append_pair("size", &limit_value);
            if let Some(cursor) = cursor {
                parameters.append_pair("search_after", cursor);
            }
        }
        let mut request = self
            .client
            .get(endpoint)
            .header("accept", "application/json");
        if let Some(key) = &self.key {
            request = request.header("api-key", key.clone());
        }

        let response = request
            .send()
            .map_err(|error| error.without_url())
            .context("Permintaan ke arsip publik urlscan.io gagal")?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(UrlscanHttpError {
                status: status.as_u16(),
                retry_after_seconds: (status == StatusCode::TOO_MANY_REQUESTS)
                    .then(|| quota_retry_after(response.headers(), Utc::now()))
                    .flatten(),
            }
            .into());
        }

        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow::anyhow!("Gagal membaca respons urlscan.io"))?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            bail!("Respons urlscan.io melebihi 24 MiB. Perkecil ukuran batch.");
        }
        let response: SearchResponse = serde_json::from_slice(&bytes)
            .context("Respons urlscan.io tidak sesuai format hasil pencarian")?;
        response.into_page(query, limit)
    }
}

pub(crate) fn quota_retry_after(headers: &HeaderMap, now: DateTime<Utc>) -> Option<u64> {
    let reset_seconds = headers
        .get("x-rate-limit-reset-after")
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let retry_seconds = headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            if let Ok(seconds) = value.parse() {
                return Some(seconds);
            }
            let deadline = DateTime::parse_from_rfc2822(value).ok()?;
            let wait = (deadline.to_utc() - now).to_std().unwrap_or_default();
            Some(wait.as_secs() + u64::from(wait.subsec_nanos() != 0))
        });
    reset_seconds.max(retry_seconds)
}

impl SearchResponse {
    fn into_page(self, query: &str, limit: usize) -> Result<UrlscanPage> {
        let raw_count = self.results.len();
        if raw_count > limit {
            bail!("urlscan.io mengirim hasil di luar batas batch");
        }
        let next_cursor = if raw_count == limit {
            let sort = self
                .results
                .last()
                .and_then(|entry| entry.sort.as_deref())
                .context("Respons penuh urlscan.io tidak menyertakan posisi halaman")?;
            Some(serialize_cursor(sort)?)
        } else {
            None
        };

        let records = self
            .results
            .into_iter()
            .filter_map(|entry| {
                let task = entry.task?;
                if task.visibility.as_deref() != Some("public") {
                    return None;
                }
                let page_url = entry.page.and_then(|page| page.url);
                let url = page_url
                    .filter(|value| non_empty(value).is_some())
                    .or(task.url)?;
                let evidence_url = task
                    .uuid
                    .filter(|value| is_uuid(value))
                    .or_else(|| entry.id.filter(|value| is_uuid(value)))
                    .map(|uuid| format!("https://urlscan.io/result/{uuid}/"));
                Some(Candidate {
                    url,
                    source: "urlscan".into(),
                    matched_by: query.to_owned(),
                    observed_at: task.time,
                    evidence_url,
                })
            })
            .collect();

        Ok(UrlscanPage {
            records,
            raw_count,
            next_cursor,
        })
    }
}

fn serialize_cursor(sort: &[Value]) -> Result<String> {
    if sort.is_empty() {
        bail!("Posisi halaman urlscan.io kosong");
    }
    let parts: Result<Vec<_>> = sort
        .iter()
        .map(|part| match part {
            Value::Number(number) => Ok(number.to_string()),
            Value::String(value) if !value.is_empty() && !value.contains(',') => Ok(value.clone()),
            _ => bail!("Posisi halaman urlscan.io tidak valid"),
        })
        .collect();
    Ok(parts?.join(","))
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

const URL_NAMES: &[&str] = &[
    "url",
    "url_original",
    "original_url",
    "candidate_url",
    "page_url",
    "link",
    "uri",
];
const TITLE_NAMES: &[&str] = &["title", "page_title", "judul"];
const TEXT_NAMES: &[&str] = &["snippet", "description", "cuplikan"];
const LANGUAGE_NAMES: &[&str] = &["content_languages", "languages", "language", "lang"];
const TIME_NAMES: &[&str] = &[
    "observed_at",
    "waktu_pindai_utc",
    "fetch_time",
    "scan_time",
    "submission_time",
    "timestamp",
    "date",
];
const EVIDENCE_NAMES: &[&str] = &[
    "evidence_url",
    "url_arsip",
    "archive_url",
    "phish_detail_url",
];

#[derive(Clone, Copy)]
enum ArchiveFormat {
    Parquet,
    Csv,
    Jsonl,
}

impl ArchiveFormat {
    fn from_path(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "parquet" => Some(Self::Parquet),
            "csv" => Some(Self::Csv),
            "jsonl" | "ndjson" => Some(Self::Jsonl),
            _ => None,
        }
    }
}

pub fn archive_files(input: &Path) -> Result<Vec<PathBuf>> {
    let metadata = fs::metadata(input)
        .with_context(|| format!("Tidak dapat membuka arsip {}", input.display()))?;
    if metadata.is_file() {
        if ArchiveFormat::from_path(input).is_none() {
            bail!("Format arsip harus Parquet, CSV, atau JSONL");
        }
        return Ok(vec![input.to_path_buf()]);
    }
    if !metadata.is_dir() {
        bail!("Input arsip harus berupa file atau folder");
    }
    let mut files = Vec::new();
    for item in fs::read_dir(input)
        .with_context(|| format!("Tidak dapat membaca folder {}", input.display()))?
    {
        let item = item.context("Tidak dapat membaca daftar isi folder arsip")?;
        if item
            .file_type()
            .context("Tidak dapat memeriksa file arsip")?
            .is_file()
            && ArchiveFormat::from_path(&item.path()).is_some()
        {
            files.push(item.path());
        }
    }
    files.sort_unstable();
    if files.is_empty() {
        bail!("Folder arsip kosong atau tidak berisi Parquet, CSV, atau JSONL");
    }
    Ok(files)
}

pub struct ArchiveBatch {
    pub records: Vec<Candidate>,
    pub raw_count: usize,
}

pub struct ArchiveReader {
    reader: ArchiveInput,
    filter: ArchiveFilter,
    source: String,
    batch_size: usize,
}

enum ArchiveInput {
    Parquet(ParquetRecordBatchReader),
    Csv {
        reader: Box<csv::Reader<File>>,
        columns: Columns,
        row: csv::ByteRecord,
    },
    Jsonl {
        reader: BufReader<File>,
        line: Vec<u8>,
    },
}

#[derive(Clone, Copy)]
struct Columns {
    url: usize,
    title: Option<usize>,
    text: Option<usize>,
    languages: Option<usize>,
    time: Option<usize>,
    evidence: Option<usize>,
}

impl Columns {
    fn find(names: &[&str]) -> Result<Self> {
        let index = |aliases: &[&str]| {
            aliases.iter().find_map(|alias| {
                names
                    .iter()
                    .position(|name| name.trim().eq_ignore_ascii_case(alias))
            })
        };
        Ok(Self {
            url: index(URL_NAMES).context("Arsip perlu kolom URL, misalnya url atau link")?,
            title: index(TITLE_NAMES),
            text: index(TEXT_NAMES),
            languages: index(LANGUAGE_NAMES),
            time: index(TIME_NAMES),
            evidence: index(EVIDENCE_NAMES),
        })
    }

    fn projection(self) -> Vec<usize> {
        let mut indices = vec![self.url];
        indices.extend(
            [
                self.title,
                self.text,
                self.languages,
                self.time,
                self.evidence,
            ]
            .into_iter()
            .flatten(),
        );
        indices.sort_unstable();
        indices.dedup();
        indices
    }
}

struct ArchiveFilter {
    languages: Vec<String>,
    terms: Vec<String>,
}

#[derive(Default)]
struct ArchiveFields<'a> {
    url: &'a str,
    title: &'a str,
    text: &'a str,
    languages: &'a str,
    evidence: Option<&'a str>,
}

impl ArchiveFilter {
    fn new(languages: &str, terms: &str) -> Self {
        Self {
            languages: languages
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| language_key(&value.to_ascii_lowercase()).to_owned())
                .collect(),
            terms: terms
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_lowercase)
                .collect(),
        }
    }

    fn candidate(
        &self,
        source: &str,
        fields: ArchiveFields<'_>,
        observed_at: impl FnOnce() -> Option<String>,
    ) -> Option<Candidate> {
        let url = fields.url.trim();
        if url.is_empty() {
            return None;
        }
        if !self.languages.is_empty()
            && !fields
                .languages
                .split(|character: char| !character.is_ascii_alphanumeric())
                .filter(|language| !language.is_empty())
                .any(|language| {
                    let normalized = language.to_ascii_lowercase();
                    self.languages
                        .iter()
                        .any(|allowed| allowed == language_key(&normalized))
                })
        {
            return None;
        }
        let matched_by = if self.terms.is_empty() {
            if self.languages.is_empty() {
                "arsip publik".into()
            } else {
                "bahasa arsip".into()
            }
        } else {
            let url_text = url.to_lowercase();
            let title = fields.title.to_lowercase();
            let text = fields.text.to_lowercase();
            let matched = self.terms.iter().find(|term| {
                url_text.contains(term.as_str())
                    || title.contains(term.as_str())
                    || text.contains(term.as_str())
            })?;
            format!("arsip: {matched}")
        };

        Some(Candidate {
            url: url.to_owned(),
            source: source.to_owned(),
            matched_by,
            observed_at: observed_at(),
            evidence_url: public_evidence_url(fields.evidence),
        })
    }
}

fn language_key(language: &str) -> &str {
    match language {
        "id" | "ind" => "ind",
        "en" | "eng" => "eng",
        _ => language,
    }
}

fn public_evidence_url(evidence: Option<&str>) -> Option<String> {
    let url = Url::parse(evidence?.trim()).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then(|| url.into())
}

#[derive(Deserialize)]
struct JsonlRow {
    #[serde(
        default,
        alias = "url_original",
        alias = "original_url",
        alias = "candidate_url",
        alias = "page_url",
        alias = "link",
        alias = "uri"
    )]
    url: Option<String>,
    #[serde(default, alias = "page_title", alias = "judul")]
    title: Option<String>,
    #[serde(default, alias = "description", alias = "cuplikan")]
    snippet: Option<String>,
    #[serde(
        default,
        rename = "content_languages",
        alias = "languages",
        alias = "language",
        alias = "lang"
    )]
    languages: Option<LanguageValue>,
    #[serde(
        default,
        alias = "waktu_pindai_utc",
        alias = "fetch_time",
        alias = "scan_time",
        alias = "submission_time",
        alias = "timestamp",
        alias = "date"
    )]
    observed_at: Option<Value>,
    #[serde(
        default,
        alias = "archive_url",
        alias = "url_arsip",
        alias = "phish_detail_url"
    )]
    evidence_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LanguageValue {
    Text(String),
    List(Vec<String>),
}

impl LanguageValue {
    fn into_text(self) -> String {
        match self {
            Self::Text(value) => value,
            Self::List(values) => values.join(","),
        }
    }
}

fn json_date(value: Value) -> Option<String> {
    match value {
        Value::String(text) => non_empty(&text).map(str::to_owned),
        Value::Number(number) => {
            let value = number.as_i64()?;
            let date = if value.unsigned_abs() >= 100_000_000_000 {
                DateTime::from_timestamp_millis(value)
            } else {
                DateTime::from_timestamp(value, 0)
            };
            date.map(format_timestamp)
        }
        _ => None,
    }
}

fn non_empty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

impl ArchiveReader {
    pub fn open(
        path: &Path,
        offset: usize,
        batch_size: usize,
        languages: &str,
        terms: &str,
    ) -> Result<Self> {
        if batch_size == 0 {
            bail!("Ukuran batch arsip harus lebih besar dari nol");
        }
        let format = ArchiveFormat::from_path(path).context("Format arsip tidak didukung")?;
        let file =
            File::open(path).with_context(|| format!("Gagal membuka arsip {}", path.display()))?;
        let reader = match format {
            ArchiveFormat::Parquet => {
                let builder = ParquetRecordBatchReaderBuilder::try_new(file)
                    .context("Tidak dapat membaca metadata Parquet")?;
                let names: Vec<_> = builder
                    .schema()
                    .fields()
                    .iter()
                    .map(|field| field.name().as_str())
                    .collect();
                let columns = Columns::find(&names)?;
                let url_type = builder.schema().field(columns.url).data_type();
                if !matches!(
                    url_type,
                    arrow_schema::DataType::Utf8
                        | arrow_schema::DataType::LargeUtf8
                        | arrow_schema::DataType::Utf8View
                ) {
                    bail!("Kolom URL Parquet harus berupa teks");
                }
                let projection =
                    ProjectionMask::roots(builder.parquet_schema(), columns.projection());
                ArchiveInput::Parquet(
                    builder
                        .with_projection(projection)
                        .with_batch_size(batch_size)
                        .with_offset(offset)
                        .build()
                        .context("Gagal menyiapkan pembaca Parquet")?,
                )
            }
            ArchiveFormat::Csv => {
                let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(file);
                let names: Vec<_> = reader
                    .byte_headers()
                    .context("Gagal membaca judul kolom CSV")?
                    .iter()
                    .map(|field| std::str::from_utf8(field).unwrap_or_default())
                    .collect();
                let columns = Columns::find(&names)?;
                let mut row = csv::ByteRecord::new();
                for _ in 0..offset {
                    if !reader
                        .read_byte_record(&mut row)
                        .context("Gagal melanjutkan posisi CSV")?
                    {
                        break;
                    }
                }
                ArchiveInput::Csv {
                    reader: Box::new(reader),
                    columns,
                    row,
                }
            }
            ArchiveFormat::Jsonl => {
                let mut reader = BufReader::new(file);
                for _ in 0..offset {
                    if reader
                        .skip_until(b'\n')
                        .context("Gagal melanjutkan posisi JSONL")?
                        == 0
                    {
                        break;
                    }
                }
                ArchiveInput::Jsonl {
                    reader,
                    line: Vec::new(),
                }
            }
        };
        let filename = path
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_else(|| path.as_os_str().to_string_lossy());
        Ok(Self {
            reader,
            filter: ArchiveFilter::new(languages, terms),
            source: format!("arsip: {filename}"),
            batch_size,
        })
    }

    pub fn next_batch(&mut self) -> Result<Option<ArchiveBatch>> {
        let source = &self.source;
        let filter = &self.filter;
        let mut records = Vec::new();
        let raw_count = match &mut self.reader {
            ArchiveInput::Parquet(reader) => {
                let Some(batch) = reader
                    .next()
                    .transpose()
                    .context("Gagal membaca batch Parquet")?
                else {
                    return Ok(None);
                };
                let schema = batch.schema();
                let names: Vec<_> = schema
                    .fields()
                    .iter()
                    .map(|field| field.name().as_str())
                    .collect();
                let columns = Columns::find(&names)?;
                for index in 0..batch.num_rows() {
                    let text = |column| arrow_text(&batch, column, index).unwrap_or_default();
                    if let Some(candidate) = filter.candidate(
                        source,
                        ArchiveFields {
                            url: text(Some(columns.url)),
                            title: text(columns.title),
                            text: text(columns.text),
                            languages: text(columns.languages),
                            evidence: arrow_text(&batch, columns.evidence, index),
                        },
                        || arrow_timestamp(&batch, columns.time, index),
                    ) {
                        records.push(candidate);
                    }
                }
                batch.num_rows()
            }
            ArchiveInput::Csv {
                reader,
                columns,
                row,
            } => {
                let mut count = 0;
                while count < self.batch_size
                    && reader
                        .read_byte_record(row)
                        .context("Gagal membaca baris CSV")?
                {
                    count += 1;
                    let field = |column: Option<usize>| -> Option<&str> {
                        std::str::from_utf8(row.get(column?)?).ok()
                    };
                    if let Some(candidate) = filter.candidate(
                        source,
                        ArchiveFields {
                            url: field(Some(columns.url)).unwrap_or_default(),
                            title: field(columns.title).unwrap_or_default(),
                            text: field(columns.text).unwrap_or_default(),
                            languages: field(columns.languages).unwrap_or_default(),
                            evidence: field(columns.evidence),
                        },
                        || field(columns.time).and_then(non_empty).map(str::to_owned),
                    ) {
                        records.push(candidate);
                    }
                }
                count
            }
            ArchiveInput::Jsonl { reader, line } => {
                let mut count = 0;
                while count < self.batch_size {
                    let Some(readable) = read_bounded_line(reader, line)? else {
                        break;
                    };
                    count += 1;
                    if !readable {
                        continue;
                    }
                    let input = line.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(line);
                    let Ok(row) = serde_json::from_slice::<JsonlRow>(input) else {
                        continue;
                    };
                    let languages = row
                        .languages
                        .map(LanguageValue::into_text)
                        .unwrap_or_default();
                    if let Some(candidate) = filter.candidate(
                        source,
                        ArchiveFields {
                            url: row.url.as_deref().unwrap_or_default(),
                            title: row.title.as_deref().unwrap_or_default(),
                            text: row.snippet.as_deref().unwrap_or_default(),
                            languages: &languages,
                            evidence: row.evidence_url.as_deref(),
                        },
                        || row.observed_at.and_then(json_date),
                    ) {
                        records.push(candidate);
                    }
                }
                count
            }
        };
        Ok((raw_count > 0).then_some(ArchiveBatch { records, raw_count }))
    }
}

fn read_bounded_line(reader: &mut BufReader<File>, line: &mut Vec<u8>) -> Result<Option<bool>> {
    line.clear();
    let count = (&mut *reader)
        .take(MAX_JSONL_LINE_BYTES + 1)
        .read_until(b'\n', line)
        .context("Gagal membaca baris JSONL")?;
    if count == 0 {
        return Ok(None);
    }
    if count as u64 <= MAX_JSONL_LINE_BYTES {
        return Ok(Some(true));
    }
    if line.last() != Some(&b'\n') {
        reader
            .skip_until(b'\n')
            .context("Gagal melewati baris JSONL yang terlalu besar")?;
    }
    Ok(Some(false))
}

fn arrow_text(batch: &RecordBatch, column: Option<usize>, index: usize) -> Option<&str> {
    let array = batch.column(column?);
    if array.is_null(index) {
        return None;
    }
    if let Some(value) = array.as_any().downcast_ref::<StringArray>() {
        return Some(value.value(index));
    }
    if let Some(value) = array.as_any().downcast_ref::<LargeStringArray>() {
        return Some(value.value(index));
    }
    Some(
        array
            .as_any()
            .downcast_ref::<StringViewArray>()?
            .value(index),
    )
}

fn arrow_timestamp(batch: &RecordBatch, column: Option<usize>, index: usize) -> Option<String> {
    if let Some(text) = arrow_text(batch, column, index) {
        return non_empty(text).map(str::to_owned);
    }
    let array = batch.column(column?);
    if array.is_null(index) {
        return None;
    }
    let date = if let Some(value) = array.as_any().downcast_ref::<TimestampSecondArray>() {
        DateTime::from_timestamp(value.value(index), 0)
    } else if let Some(value) = array.as_any().downcast_ref::<TimestampMillisecondArray>() {
        DateTime::from_timestamp_millis(value.value(index))
    } else if let Some(value) = array.as_any().downcast_ref::<TimestampMicrosecondArray>() {
        DateTime::from_timestamp_micros(value.value(index))
    } else {
        Some(DateTime::from_timestamp_nanos(
            array
                .as_any()
                .downcast_ref::<TimestampNanosecondArray>()?
                .value(index),
        ))
    };
    date.map(format_timestamp)
}

fn format_timestamp(date: DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_reset_respects_the_later_header() {
        let now = DateTime::parse_from_rfc3339("2026-12-04T08:30:00.100Z")
            .unwrap()
            .to_utc();
        let mut headers = HeaderMap::new();
        assert_eq!(quota_retry_after(&headers, now), None);

        headers.insert("x-rate-limit-reset-after", HeaderValue::from_static("7"));
        assert_eq!(quota_retry_after(&headers, now), Some(7));

        headers.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(quota_retry_after(&headers, now), Some(120));

        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Fri, 04 Dec 2026 08:30:10 GMT"),
        );
        assert_eq!(quota_retry_after(&headers, now), Some(10));
    }

    #[test]
    fn urlscan_cursor_advances_using_last_row_even_when_private_row_is_skipped() {
        let response: SearchResponse = serde_json::from_str(r#"{
            "results": [
                {"_id":"515288ed-9604-41b7-a2a3-cff6cc7913e2","page":{"url":"https://public.example/"},
                 "task":{"time":"2026-12-04T08:30:00Z","visibility":"public"},"sort":[150,"first"]},
                {"task":{"url":"https://private.example/","visibility":"private"},"sort":[100,"last"]}
            ]
        }"#).unwrap();
        let page = response.into_page("date:2026-12-04", 2).unwrap();
        assert_eq!(page.raw_count, 2);
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].url, "https://public.example/");
        assert!(page.records[0].evidence_url.is_some());
        assert_eq!(page.next_cursor.as_deref(), Some("100,last"));
    }

    #[test]
    fn filter_matches_language_alias_and_title_without_opening_candidate_url() {
        let filter = ArchiveFilter::new("id", "iklan");
        let result = filter.candidate(
            "arsip",
            ArchiveFields {
                url: "https://contoh.example/",
                title: "IKLAN",
                languages: "eng,ind",
                evidence: Some("file:///secret"),
                ..Default::default()
            },
            || Some("2026-12-04T08:30:00Z".into()),
        );
        let candidate = result.unwrap();
        assert_eq!(candidate.matched_by, "arsip: iklan");
        assert!(candidate.evidence_url.is_none());
        assert!(
            filter
                .candidate(
                    "arsip",
                    ArchiveFields {
                        url: "https://contoh.example/",
                        title: "IKLAN",
                        languages: "en",
                        ..Default::default()
                    },
                    || None,
                )
                .is_none()
        );
    }

    #[test]
    fn parquet_offsets_count_raw_rows_even_when_language_filters_them() {
        use arrow_array::ArrayRef;
        use parquet::arrow::ArrowWriter;
        use std::sync::Arc;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("index.parquet");
        let batch = RecordBatch::try_from_iter([
            (
                "url",
                Arc::new(StringArray::from(vec![
                    "https://first.example/",
                    "https://ignored.example/",
                    "https://last.example/",
                ])) as ArrayRef,
            ),
            (
                "content_languages",
                Arc::new(StringArray::from(vec!["id", "eng", "eng,ind"])),
            ),
            (
                "fetch_time",
                Arc::new(TimestampMicrosecondArray::from(vec![0, 1, 2])),
            ),
        ])
        .unwrap();
        let mut writer =
            ArrowWriter::try_new(File::create(&path).unwrap(), batch.schema(), None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();

        let mut reader = ArchiveReader::open(&path, 1, 1, "id", "").unwrap();
        let skipped = reader.next_batch().unwrap().unwrap();
        assert_eq!(skipped.raw_count, 1);
        assert!(skipped.records.is_empty());
        let matched = reader.next_batch().unwrap().unwrap();
        assert_eq!(matched.raw_count, 1);
        assert_eq!(matched.records[0].url, "https://last.example/");
        assert_eq!(
            matched.records[0].observed_at.as_deref(),
            Some("1970-01-01T00:00:00.000002Z")
        );
        assert!(reader.next_batch().unwrap().is_none());
    }

    #[test]
    fn jsonl_keeps_the_next_record_after_an_oversized_line() {
        use std::io::Write;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("index.jsonl");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"{\"url\":\"https://first.example/\"}\n")
            .unwrap();
        file.write_all(&vec![b'x'; MAX_JSONL_LINE_BYTES as usize + 3])
            .unwrap();
        file.write_all(b"\n{\"url\":\"https://last.example/\"}\n")
            .unwrap();
        drop(file);

        let mut reader = ArchiveReader::open(&path, 1, 2, "", "").unwrap();
        let batch = reader.next_batch().unwrap().unwrap();
        assert_eq!(batch.raw_count, 2);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].url, "https://last.example/");
        assert!(reader.next_batch().unwrap().is_none());
    }
}
