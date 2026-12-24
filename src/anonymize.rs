// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Replaces the personal data (PII) of a request by placeholders such as
//! `[EMAIL_1]`, and restores the real values in the response.
//!
//! The detection is done by piiserver, and is statistical: some data will be
//! missed. The values are only kept in memory, by the [`Outcome`] of a request.
//! They must not be logged: nothing holding them implements `Debug`.

use crate::config::split_list;
use crate::pii::{self, DetectionConf, Detector};
use crate::streaming::{Channel, Provider, TextFilter, TextKind};
use anyhow::{Context, Result, anyhow, bail};
use log::{error, warn};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Texts sent in one call to the service, which refuses the bodies of more than
/// 10 MB. Leaves room for the JSON escaping.
const BATCH_BYTES: usize = 5_000_000;
/// Same limit as the service, for a text analysed by the gateway.
const MAX_TEXT_BYTES: usize = 10_000_000;
/// The only type also searched by the gateway.
const EMAIL: &str = "EMAIL";
/// Shorter numbers are neither analysed when they are not in a string, nor
/// searched in the rest of the request: `12` may be a building or anything else.
const MIN_NUMBER_DIGITS: usize = 7;
const MIN_REPEATED_DIGITS: usize = 5;
/// Base64 characters above which a text is a file, and not an example of data URL
/// or an identifier.
const MIN_FILE_CHARS: usize = 256;

const INSTRUCTION: &str = "Personal data in this conversation has been replaced by placeholders \
    of the form [TYPE_1]. Treat them as the actual values. Whenever you refer to one, copy it \
    exactly, including the brackets and the number, and never make up new ones.";

// ---------------------------------------------------------------------------
// Configuration

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Refuse the request.
    Block,
    /// Replace by a placeholder.
    #[default]
    Anonymize,
    /// Send to the provider.
    Allow,
}

/// What to do with the contents that can't be analysed: images, audio, PDF and
/// other files, remote files, prompts given as token ids.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Attachments {
    #[default]
    Block,
    Allow,
}

/// `anonymization` of a model.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AnonymizationConf {
    /// Base URL of piiserver (0.3 or later), without the name of an endpoint. The gateway does the
    /// detection itself if it is not set.
    pub url: Option<String>,
    /// Applied to the types missing from `types`.
    #[serde(default)]
    pub default: Action,
    /// By type of PII.
    #[serde(default)]
    pub types: BTreeMap<String, Action>,
    #[serde(default)]
    pub attachments: Attachments,
    /// Tells the model to keep the placeholders unchanged.
    #[serde(default = "default_instruction")]
    pub instruction: bool,
    /// For the whole analysis of a request.
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
}

fn default_instruction() -> bool {
    true
}

fn default_timeout_seconds() -> u64 {
    120
}

/// Why a request can't be sent. The message can be shown to the user: it never
/// contains the personal data.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Types found, among those to block.
    Blocked(Vec<String>),
    /// Content that can't be analysed.
    Attachment(&'static str),
    TooLarge,
    /// No answer from the service, or a wrong one. The cause is logged.
    Unavailable,
}

impl Refusal {
    pub fn status(&self) -> u16 {
        match self {
            Self::Blocked(_) | Self::Attachment(_) => 403,
            Self::TooLarge => 413,
            Self::Unavailable => 503,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Blocked(types) => {
                write!(f, "Personal data found in the request: {}", types.join(", "))
            }
            Self::Attachment(kind) => {
                write!(f, "The request contains {kind}, which can't be checked for personal data")
            }
            Self::TooLarge => f.write_str("Text too long to be checked for personal data"),
            Self::Unavailable => f.write_str("The detection of personal data is unavailable"),
        }
    }
}

// ---------------------------------------------------------------------------
// Policy

/// Anonymizes the requests of a model.
pub struct Policy {
    conf: AnonymizationConf,
    detection: Detection,
}

enum Detection {
    Local {
        conf: DetectionConf,
        /// Types to search
        labels: Arc<Vec<String>>,
    },
    Service(Service),
}

/// piiserver, or another service with the same API
struct Service {
    url: String,
    client: reqwest::Client,
    /// Types to search, once the service has given those it knows.
    labels: Mutex<Option<Arc<Vec<String>>>>,
}

/// Types found in a text, with their positions in bytes
type Found = Vec<(Range<usize>, String)>;

#[derive(Deserialize)]
struct Labels {
    labels: Vec<String>,
}

#[derive(Deserialize)]
struct Analysis {
    results: Vec<TextAnalysis>,
}

#[derive(Deserialize)]
struct TextAnalysis {
    spans: Vec<Span>,
}

/// Positions in Unicode code points.
#[derive(Deserialize)]
struct Span {
    start: usize,
    end: usize,
    label: String,
}

enum LabelsError {
    Service(String),
    Configuration(String),
}

fn build_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        // The texts must not go anywhere else.
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

impl Policy {
    /// Loads the detector if the configuration has no service. A service is checked by
    /// [`Policy::check_service`].
    pub fn new(conf: AnonymizationConf, detection: &DetectionConf) -> Result<Self> {
        if conf.timeout_seconds == 0 {
            bail!("anonymization: timeout_seconds can't be 0");
        }
        if conf.default == Action::Allow && conf.types.values().all(|a| *a == Action::Allow) {
            bail!("anonymization: all the types are allowed, nothing would be protected");
        }
        let detection = match &conf.url {
            Some(url) => Detection::Service(Service::new(url)?),
            None => {
                let detector = pii::detector(detection)?;
                let labels = conf
                    .searched(detector.types(), Detector::is_optional)
                    .map_err(|e| anyhow!("anonymization: {e}"))?;
                Detection::Local { conf: detection.clone(), labels: Arc::new(labels) }
            }
        };
        Ok(Self { conf, detection })
    }

    /// Checks the types of the configuration, at startup. Fails if one of them is
    /// unknown. A service that doesn't answer yet is only a warning: the types
    /// are then checked by the first request, refused if they are wrong.
    pub fn check_service(&self) -> Result<()> {
        let Detection::Service(service) = &self.detection else { return Ok(()) };
        // The connections of a client can't outlive the runtime that opened them.
        let client = build_client()?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        match runtime.block_on(service.labels(&self.conf, &client, Duration::from_secs(10))) {
            Ok(_) => Ok(()),
            Err(LabelsError::Configuration(e)) => bail!("anonymization: {e}"),
            Err(LabelsError::Service(e)) => {
                let url = &service.url;
                warn!("Requests will be refused until the PII service {url} answers: {e}");
                Ok(())
            }
        }
    }

    /// Replaces the personal data of a request. `provider` is the format of the
    /// request, not its destination.
    ///
    /// The provider must receive `request` serialized again, even if nothing was
    /// found: the original may contain repeated fields, which are not analysed.
    pub async fn analyze(
        &self,
        provider: Provider,
        request: &mut Value,
    ) -> Result<Outcome, Refusal> {
        let json_answer = expects_json(request);
        let values = self.replace(request, walk_request, HashSet::new()).await?;
        if !values.is_empty() && self.conf.instruction {
            add_instruction(provider, request);
        }
        Ok(Outcome { values: Arc::new(values), json_answer })
    }

    /// Replaces the personal data of the parameters or of the result of an MCP
    /// request. The placeholders of `known` are not given to other values.
    pub async fn analyze_message(
        &self,
        message: &mut Value,
        known: Option<&Outcome>,
    ) -> Result<Outcome, Refusal> {
        let reserved = known.iter().flat_map(|known| known.values.keys().cloned()).collect();
        let values = self.replace(message, walk_message, reserved).await?;
        Ok(Outcome { values: Arc::new(values), json_answer: false })
    }

    /// Returns the values replaced, by placeholder. `walk` visits the texts.
    async fn replace(
        &self,
        request: &mut Value,
        walk: fn(&mut Value, &mut dyn Visitor),
        mut reserved: HashSet<String>,
    ) -> Result<BTreeMap<String, String>, Refusal> {
        let deadline = Instant::now() + Duration::from_secs(self.conf.timeout_seconds);
        let mut collector = Collector::default();
        walk(request, &mut collector);
        if let Some(kind) = collector.attachment
            && self.conf.attachments == Attachments::Block
        {
            return Err(Refusal::Attachment(kind));
        }
        let texts: Vec<_> = collector.texts.into_iter().collect();
        if texts.is_empty() {
            return Ok(BTreeMap::new());
        }

        let (labels, detected) = match &self.detection {
            Detection::Local { conf, labels } => {
                (labels.clone(), detect(conf.clone(), labels.clone(), texts, deadline).await?)
            }
            Detection::Service(service) => {
                let labels = service.labels(&self.conf, &service.client, remaining(deadline));
                let labels = labels.await.map_err(|e| match e {
                    LabelsError::Service(e) => unavailable(&e),
                    LabelsError::Configuration(e) => {
                        unavailable(&format!("wrong configuration: {e}"))
                    }
                })?;
                let detected = service.detect(&labels, texts, deadline).await?;
                (labels, detected)
            }
        };
        let types: HashSet<_> = labels.iter().map(|label| type_name(label)).collect();
        let mut found = HashMap::new();
        let mut blocked = BTreeSet::new();
        let mut known = KnownValues::default();
        for (input, spans) in detected {
            let text = input.text();
            let mut spans = without_name(&input, spans);
            if labels.iter().any(|label| label == EMAIL) {
                complete_emails(text, &mut spans);
            }
            let (written, keys): (Vec<_>, Vec<_>) =
                written_placeholders(text, &types).into_iter().unzip();
            reserved.extend(keys);
            let mut pieces = Vec::new();
            for (range, label) in spans {
                match self.conf.action(&label) {
                    Action::Allow => continue,
                    Action::Block if !clean(text, range.clone(), &label, &written).is_empty() => {
                        blocked.insert(label);
                    }
                    Action::Block => {}
                    Action::Anonymize => {
                        for range in clean(text, range, &label, &written) {
                            known.insert(&text[range.clone()], &label);
                            pieces.push((range, label.clone()));
                        }
                    }
                }
            }
            found.insert(input, pieces);
        }
        if !blocked.is_empty() {
            return Err(Refusal::Blocked(blocked.into_iter().collect()));
        }

        let mut replacer = Replacer {
            types,
            found,
            known,
            table: Table { reserved, ..Table::default() },
            missed: false,
        };
        walk(request, &mut replacer);
        if replacer.missed {
            return Err(unavailable("a text was not analysed"));
        }
        Ok(replacer.table.values)
    }
}

impl AnonymizationConf {
    fn action(&self, label: &str) -> Action {
        self.types.get(label).copied().unwrap_or(self.default)
    }

    /// Types to search, among the known ones. The allowed ones are left out, so that they can't
    /// hide another type found at the same place.
    fn searched(
        &self,
        known: &[String],
        is_optional: impl Fn(&str) -> bool,
    ) -> Result<Vec<String>, String> {
        let unknown: Vec<_> =
            self.types.keys().filter(|label| !known.contains(label)).cloned().collect();
        if !unknown.is_empty() {
            return Err(format!(
                "unknown types {}, the detection knows {}",
                unknown.join(", "),
                known.join(", ")
            ));
        }
        let searched: Vec<_> = known
            .iter()
            .filter(|label| self.action(label) != Action::Allow)
            .filter(|label| !is_optional(label) || self.types.contains_key(*label))
            .cloned()
            .collect();
        if searched.is_empty() {
            return Err("all the types are allowed".to_owned());
        }
        Ok(searched)
    }
}

/// Detection by the gateway itself.
async fn detect(
    conf: DetectionConf,
    labels: Arc<Vec<String>>,
    texts: Vec<Input>,
    deadline: Instant,
) -> Result<Vec<(Input, Found)>, Refusal> {
    if texts.iter().any(|input| input.0.len() > MAX_TEXT_BYTES) {
        return Err(Refusal::TooLarge);
    }
    // Dropped with the request, if the client doesn't wait any more.
    let request = Arc::new(());
    let waiting = Arc::downgrade(&request);
    let analysis = tokio::task::spawn_blocking(move || {
        let detector = pii::detector(&conf)?;
        let labels = labels.iter().filter_map(|label| detector.label(label)).collect();
        let is_cancelled = || waiting.strong_count() == 0 || Instant::now() >= deadline;
        let spans = {
            let texts: Vec<_> = texts.iter().map(|input| input.0.as_str()).collect();
            detector.find(&texts, &labels, &is_cancelled)?
        };
        let found = spans.into_iter().map(|spans| {
            let name =
                |span: pii::Span| (span.start..span.end, detector.name(span.label).to_owned());
            spans.into_iter().map(name).collect()
        });
        anyhow::Ok(texts.into_iter().zip(found.collect::<Vec<Found>>()).collect())
    });
    let result = tokio::time::timeout(remaining(deadline), analysis).await;
    drop(request);
    match result {
        Ok(Ok(Ok(found))) => Ok(found),
        // They don't contain the texts.
        Ok(Ok(Err(e))) => Err(unavailable(&format!("{e:#}"))),
        Ok(Err(e)) => Err(unavailable(if e.is_panic() { "panic" } else { "stopped" })),
        Err(_) => Err(unavailable("too slow, see timeout_seconds")),
    }
}

impl Service {
    fn new(url: &str) -> Result<Self> {
        let url = url.trim_end_matches('/').to_owned();
        let parsed = url::Url::parse(&url).context("anonymization: invalid url")?;
        if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
            bail!("anonymization: url must start with http:// or https://");
        }
        let endpoint = parsed.path().rsplit('/').next().unwrap_or_default();
        if parsed.query().is_some()
            || matches!(endpoint, "analyze" | "labels" | "mask-pii" | "health")
            || endpoint.starts_with("check-pii")
        {
            bail!("anonymization: url must be the base URL of the service, without {endpoint:?}");
        }
        let client = build_client().context("anonymization: no HTTP client")?;
        Ok(Self { url, client, labels: Mutex::new(None) })
    }

    /// Types to search
    async fn labels(
        &self,
        conf: &AnonymizationConf,
        client: &reqwest::Client,
        timeout: Duration,
    ) -> Result<Arc<Vec<String>>, LabelsError> {
        if let Some(labels) = &*self.labels.lock().unwrap_or_else(PoisonError::into_inner) {
            return Ok(labels.clone());
        }
        let service = |e: reqwest::Error| LabelsError::Service(e.without_url().to_string());
        let url = format!("{}/labels", self.url);
        let response = client.get(url).timeout(timeout).send().await.map_err(service)?;
        if response.status() != 200 {
            let status = response.status();
            return Err(LabelsError::Service(format!("status {status} for /labels")));
        }
        let Labels { labels: known } = response.json().await.map_err(service)?;
        // The service only gives the optional types that it has to search.
        let searched = conf.searched(&known, |_| false).map_err(LabelsError::Configuration)?;
        let searched = Arc::new(searched);
        *self.labels.lock().unwrap_or_else(PoisonError::into_inner) = Some(searched.clone());
        Ok(searched)
    }

    async fn detect(
        &self,
        labels: &[String],
        texts: Vec<Input>,
        deadline: Instant,
    ) -> Result<Vec<(Input, Found)>, Refusal> {
        let mut found = Vec::with_capacity(texts.len());
        let mut texts = texts.into_iter().peekable();
        while texts.peek().is_some() {
            let mut batch = Vec::new();
            let mut size = 0;
            while let Some(input) =
                texts.next_if(|input| batch.is_empty() || size + input.0.len() <= BATCH_BYTES)
            {
                size += input.0.len() + 3;
                batch.push(input);
            }
            let spans = self.call_service(labels, &batch, remaining(deadline)).await?;
            for (input, spans) in batch.into_iter().zip(spans) {
                let spans = to_bytes(&input, spans)?;
                found.push((input, spans));
            }
        }
        Ok(found)
    }

    async fn call_service(
        &self,
        labels: &[String],
        batch: &[Input],
        timeout: Duration,
    ) -> Result<Vec<Vec<Span>>, Refusal> {
        let texts: Vec<_> = batch.iter().map(|input| &input.0).collect();
        let failed = |e: reqwest::Error| unavailable(&e.without_url().to_string());
        let response = self
            .client
            .post(format!("{}/analyze", self.url))
            .timeout(timeout)
            .json(&json!({"texts": texts, "labels": labels}))
            .send()
            .await
            .map_err(failed)?;
        match response.status().as_u16() {
            200 => {}
            413 => return Err(Refusal::TooLarge),
            status => {
                // The service may have restarted with a model that has other types.
                *self.labels.lock().unwrap_or_else(PoisonError::into_inner) = None;
                // Its body may quote the texts: not logged.
                return Err(unavailable(&format!("status {status}")));
            }
        }
        let Analysis { results } = response.json().await.map_err(failed)?;
        if results.len() != batch.len() {
            return Err(unavailable("wrong number of results"));
        }
        Ok(results.into_iter().map(|result| result.spans).collect())
    }
}

fn unavailable(cause: &str) -> Refusal {
    error!("PII service: {cause}");
    Refusal::Unavailable
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Converts the positions of the service.
fn to_bytes(input: &Input, spans: Vec<Span>) -> Result<Found, Refusal> {
    let mut offsets = input.0.char_indices().map(|(offset, _)| offset).chain([input.0.len()]);
    // Characters consumed from `offsets`.
    let mut consumed = 0;
    let mut offset_of = |position: usize| {
        let offset = offsets.nth(position.checked_sub(consumed)?)?;
        consumed = position + 1;
        Some(offset)
    };
    let mut ranges: Found = Vec::with_capacity(spans.len());
    let mut last = (0, 0);
    for Span { start, end, label } in spans {
        // The end of a span may be the start of the next one.
        let from =
            if start == last.0 && !ranges.is_empty() { Some(last.1) } else { offset_of(start) };
        let to = if start < end { offset_of(end) } else { None };
        let (Some(from), Some(to)) = (from, to) else {
            return Err(unavailable("wrong positions"));
        };
        last = (end, to);
        ranges.push((from..to, label));
    }
    Ok(ranges)
}

/// Converts the positions to those of the text without its key.
fn without_name(input: &Input, mut ranges: Found) -> Found {
    let skipped = input.0.len() - input.text().len();
    ranges.retain_mut(|(range, _)| {
        *range = range.start.saturating_sub(skipped)..range.end.saturating_sub(skipped);
        range.start < range.end
    });
    ranges
}

/// Finds the email addresses of a text.
fn emails(text: &str) -> impl Iterator<Item = Range<usize>> {
    text.match_indices('@').filter_map(|(at, _)| {
        let is_local = |c: char| c.is_alphanumeric() || "._%+-".contains(c);
        let start = text[..at].trim_end_matches(is_local).len();
        let after = &text[at + 1..];
        let is_domain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-');
        let domain = &after[..after.find(|c| !is_domain(c)).unwrap_or(after.len())];
        let domain = domain.trim_end_matches(['.', '-']);
        let (_, last) = domain.rsplit_once('.')?;
        let is_valid = last.chars().count() >= 2 && last.chars().all(char::is_alphabetic);
        (start < at && is_valid).then(|| start..at + 1 + domain.len())
    })
}

/// The service often finds only pieces of an email address, such as its first
/// name, or misses it next to other data. They are easy to recognise.
fn complete_emails(text: &str, spans: &mut Vec<(Range<usize>, String)>) {
    for email in emails(text) {
        spans.retain(|(range, _)| range.start < email.start || range.end > email.end);
        spans.push((email, EMAIL.to_owned()));
    }
    spans.sort_by_key(|(range, _)| (range.start, range.end));
}

/// Removes from a span the punctuation around it, and the text that already
/// looks like a placeholder.
fn clean(
    text: &str,
    range: Range<usize>,
    label: &str,
    written: &[Range<usize>],
) -> Vec<Range<usize>> {
    let mut pieces = Vec::new();
    let mut start = range.start;
    for written in written.iter().filter(|w| w.start < range.end && w.end > range.start) {
        pieces.push(start..written.start);
        start = written.end;
    }
    pieces.push(start..range.end);

    let is_around = |c: char| {
        c.is_whitespace() || (label != "PASSWORD" && r#""'`“”‘’«».,;:!?()[]{}<>"#.contains(c))
    };
    pieces.retain_mut(|piece| {
        if piece.start >= piece.end {
            return false;
        }
        let content = &text[piece.clone()];
        let start = piece.start + content.len() - content.trim_start_matches(is_around).len();
        *piece = start..start + text[start..piece.end].trim_end_matches(is_around).len();
        piece.start < piece.end
    });
    pieces
}

// ---------------------------------------------------------------------------
// Placeholders

/// Name of a type in the placeholders.
fn type_name(label: &str) -> String {
    let name: String = label.chars().filter(char::is_ascii_alphanumeric).collect();
    if name.is_empty() { "PII".to_owned() } else { name.to_ascii_uppercase() }
}

enum Parsed {
    /// `key` is what the brackets contain, normalized: `EMAIL_1`. `escapes` is
    /// the number of backslashes before the closing one.
    Placeholder {
        len: usize,
        key: String,
        escapes: usize,
    },
    /// The text ends before the placeholder. Normalized as well.
    Start(String),
    Other,
}

/// Reads the placeholder at the start of a text, whatever its case and even if
/// its punctuation is escaped for Markdown (`\[EMAIL\_1\]`), itself possibly in
/// JSON (`\\[EMAIL\\_1\\]`).
fn parse_placeholder(text: &str) -> Parsed {
    let bytes = text.as_bytes();
    let count = |from: usize, matches: fn(&u8) -> bool| {
        bytes[from..].iter().take_while(|byte| matches(byte)).count()
    };
    if bytes.first() != Some(&b'[') {
        return Parsed::Other;
    }
    let label = count(1, u8::is_ascii_alphanumeric);
    let mut key = text[1..1 + label].to_ascii_uppercase();
    let mut at = 1 + label;
    for closing in *b"_]" {
        let escapes = count(at, |byte| *byte == b'\\');
        at += escapes;
        match bytes.get(at) {
            _ if escapes > 2 => return Parsed::Other,
            None => return Parsed::Start(key),
            Some(byte) if *byte != closing || at == 1 => return Parsed::Other,
            Some(b']') => return Parsed::Placeholder { len: at + 1, key, escapes },
            Some(_) => {}
        }
        at += 1;
        key.push('_');
        let digits = count(at, u8::is_ascii_digit);
        // Enough for any request, but not for an account number.
        if digits > 6 || (digits == 0 && at < bytes.len()) {
            return Parsed::Other;
        }
        key.push_str(&text[at..at + digits]);
        at += digits;
    }
    Parsed::Other
}

/// Number of backslashes at the end of a text, among those that may belong to a
/// placeholder.
fn trailing_escapes(text: &str) -> usize {
    text.bytes().rev().take(2).take_while(|byte| *byte == b'\\').count()
}

/// Finds what already looks like a placeholder in the text of the user.
fn written_placeholders(text: &str, types: &HashSet<String>) -> Vec<(Range<usize>, String)> {
    text.match_indices('[')
        .filter_map(|(start, _)| match parse_placeholder(&text[start..]) {
            Parsed::Placeholder { len, key, .. } if types.contains(key.split_once('_')?.0) => {
                Some((start..start + len, key))
            }
            _ => None,
        })
        .collect()
}

/// Placeholders of a request.
#[derive(Default)]
struct Table {
    /// Written by the user: they can't be given to a value.
    reserved: HashSet<String>,
    /// Last number given to each type.
    numbers: HashMap<String, usize>,
    keys: HashMap<String, String>,
    values: BTreeMap<String, String>,
}

impl Table {
    fn placeholder(&mut self, value: &str, label: &str) -> String {
        if let Some(key) = self.keys.get(value) {
            return format!("[{key}]");
        }
        let name = type_name(label);
        let number = self.numbers.entry(name.clone()).or_default();
        let key = loop {
            *number += 1;
            let key = format!("{name}_{number}");
            if !self.reserved.contains(&key) {
                break key;
            }
        };
        self.keys.insert(value.to_owned(), key.clone());
        self.values.insert(key.clone(), value.to_owned());
        format!("[{key}]")
    }
}

/// Searches the values detected somewhere in the rest of the request, as a
/// prefix tree.
///
/// The case is ignored, except that a word is not found in lowercase if it was
/// not detected so: `Petit` or `Rose` are names, `petit` and `rose` are not.
#[derive(Default)]
struct KnownValues {
    nodes: Vec<Node>,
    exact: HashSet<String>,
}

#[derive(Default)]
struct Node {
    children: HashMap<char, usize>,
    label: Option<String>,
}

fn fold(c: char) -> char {
    match c {
        '’' => '\'',
        c if c.is_whitespace() => ' ',
        c => {
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(lower), None) => lower,
                _ => c,
            }
        }
    }
}

/// Tells if a character belongs to a word delimited by something else than
/// letters, unlike Chinese, Japanese, Thai, Lao, Khmer or Burmese.
fn is_word(c: char) -> bool {
    c.is_alphanumeric()
        && !matches!(c, '\u{e00}'..='\u{fff}' | '\u{1000}'..='\u{109f}' | '\u{1780}'..='\u{17ff}'
            | '\u{2e80}'..='\u{a4cf}' | '\u{f900}'..='\u{faff}' | '\u{ff66}'..='\u{ff9f}'
            | '\u{20000}'..='\u{3ffff}')
}

/// Tells if a position is not inside a word.
fn is_boundary(text: &str, position: usize) -> bool {
    let before = text[..position].chars().next_back();
    let after = text[position..].chars().next();
    !(before.is_some_and(is_word) && after.is_some_and(is_word))
}

impl KnownValues {
    fn insert(&mut self, value: &str, label: &str) {
        let letters = value.chars().filter(|c| c.is_alphabetic()).count();
        let digits = value.chars().filter(|c| c.is_numeric()).count();
        let distinctive =
            if letters > 0 { letters + digits >= 2 } else { digits >= MIN_REPEATED_DIGITS };
        if !distinctive || !self.exact.insert(value.to_owned()) {
            return;
        }
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }
        let mut node = 0;
        for c in value.chars().map(fold) {
            let next = self.nodes.len();
            node = *self.nodes[node].children.entry(c).or_insert(next);
            if node == next {
                self.nodes.push(Node::default());
            }
        }
        self.nodes[node].label.get_or_insert_with(|| label.to_owned());
    }

    /// Returns the end of the longest value at a position, and its type.
    fn find(&self, text: &str, start: usize) -> Option<(usize, &str)> {
        let mut node = self.nodes.first()?;
        let mut found = None;
        for (offset, c) in text[start..].char_indices() {
            let Some(next) = node.children.get(&fold(c)) else { break };
            node = &self.nodes[*next];
            let end = start + offset + c.len_utf8();
            if let Some(label) = &node.label
                && is_boundary(text, end)
                && self.accepts(&text[start..end])
            {
                found = Some((end, label.as_str()));
            }
        }
        found.filter(|_| is_boundary(text, start))
    }

    fn accepts(&self, candidate: &str) -> bool {
        let common_word = candidate.chars().all(char::is_alphabetic)
            && !candidate.chars().any(char::is_uppercase);
        !common_word || self.exact.contains(candidate)
    }
}

// ---------------------------------------------------------------------------
// Texts of a request

/// Text to analyse, after the name of its field if there is one: `Marie Martin`
/// alone is not detected, `name: Marie Martin` is more likely to be.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Input(String, usize);

impl Input {
    fn new(name: Option<&str>, text: &str) -> Self {
        match name {
            Some(name) => Self(format!("{name}: {text}"), name.len() + 2),
            None => Self(text.to_owned(), 0),
        }
    }

    fn text(&self) -> &str {
        &self.0[self.1..]
    }
}

/// Reads the texts of a request, and may replace them.
trait Visitor {
    fn text(&mut self, name: Option<&str>, text: &str) -> Option<String>;

    /// Name of a field in the data of a tool.
    fn field_name(&mut self, name: &str) -> Option<String>;

    /// Content that can't be analysed.
    fn attachment(&mut self, kind: &'static str);
}

fn is_analysed(text: &str) -> bool {
    text.chars().any(char::is_alphanumeric)
}

/// Tells the names chosen by a developer, which would only cause errors, from
/// the values used as names: an email, a phone number, a full name.
fn is_identifier(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_numeric())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '$' | ':' | '/'))
}

#[derive(Default)]
struct Collector {
    texts: BTreeSet<Input>,
    attachment: Option<&'static str>,
}

impl Visitor for Collector {
    fn text(&mut self, name: Option<&str>, text: &str) -> Option<String> {
        if is_analysed(text) {
            self.texts.insert(Input::new(name, text));
        }
        None
    }

    fn field_name(&mut self, name: &str) -> Option<String> {
        if is_identifier(name) { None } else { self.text(None, name) }
    }

    fn attachment(&mut self, kind: &'static str) {
        self.attachment.get_or_insert(kind);
    }
}

struct Replacer {
    types: HashSet<String>,
    found: HashMap<Input, Vec<(Range<usize>, String)>>,
    known: KnownValues,
    table: Table,
    /// A text was not analysed. Can't happen as long as the walk is the same.
    missed: bool,
}

impl Visitor for Replacer {
    fn text(&mut self, name: Option<&str>, text: &str) -> Option<String> {
        if !is_analysed(text) {
            return None;
        }
        let Some(spans) = self.found.get(&Input::new(name, text)) else {
            self.missed = true;
            return None;
        };
        replace(text, spans, &self.known, &self.types, &mut self.table)
    }

    fn field_name(&mut self, name: &str) -> Option<String> {
        if is_identifier(name) {
            replace(name, &[], &self.known, &self.types, &mut self.table)
        } else {
            self.text(None, name)
        }
    }

    fn attachment(&mut self, _: &'static str) {}
}

/// Replaces the spans of a text and the values known from elsewhere, or returns
/// `None` if there are none. The leftmost value wins, then the longest: what
/// remains of an overlapping one is replaced too.
fn replace(
    text: &str,
    spans: &[(Range<usize>, String)],
    known: &KnownValues,
    types: &HashSet<String>,
    table: &mut Table,
) -> Option<String> {
    let mut ranges: Vec<_> =
        spans.iter().map(|(range, label)| (range.start, range.end, label.as_str())).collect();
    let mut written = written_placeholders(text, types).into_iter().peekable();
    for (start, _) in text.char_indices() {
        let Some((end, label)) = known.find(text, start) else { continue };
        while written.next_if(|(range, _)| range.end <= start).is_some() {}
        if written.peek().is_none_or(|(range, _)| end <= range.start) {
            ranges.push((start, end, label));
        }
    }
    ranges.sort_by_key(|(start, end, _)| (*start, Reverse(*end)));

    let mut out = String::new();
    let mut copied = 0;
    for (mut start, end, label) in ranges {
        if start < copied {
            let Some(rest) = text.get(copied..end) else { continue };
            let Some(word) = rest.find(char::is_alphanumeric) else { continue };
            start = copied + word;
        }
        out.push_str(&text[copied..start]);
        out.push_str(&table.placeholder(&text[start..end], label));
        copied = end;
    }
    (copied > 0).then(|| out + &text[copied..])
}

/// Fields of the protocols holding a value defined by the API or an opaque one,
/// never a text. They are only skipped where the API defines them.
const PART_SKIPPED: &str = "type, id, tool_use_id, media_type, signature, thoughtSignature, \
    thought_signature, encrypted_content, encrypted_index, encrypted_stdout";
const FILE_SKIPPED: &str = "type, detail, format, media_type, mimeType, mime_type, data, \
    file_data, file_id, fileUri, file_uri";

/// Whether a prompt, or a text to embed, is given as numbers.
pub fn has_token_ids(request: &Value) -> bool {
    fn has_numbers(value: &Value) -> bool {
        match value {
            Value::Number(_) => true,
            Value::Array(items) => items.iter().any(has_numbers),
            _ => false,
        }
    }
    let Some(fields) = request.as_object() else { return false };
    // Ollama ignores the case of the names.
    fields.iter().any(|(name, value)| {
        ["input", "prompt"].iter().any(|text| name.eq_ignore_ascii_case(text)) && has_numbers(value)
    })
}

/// Visits all the texts of a request, in an order that doesn't depend on the one
/// of its fields. The messages come last: the placeholders already given don't
/// change when the conversation goes on, neither does the cached prompt.
///
/// Any string of an unknown field is a text. What is deliberately not analysed:
/// - values defined by the API: model, role, type, ids, formats...
/// - names of the tools and of their parameters, which the client must recognise
/// - reasoning signed by the provider, refused if it is modified. It has only
///   seen placeholders.
/// - encrypted contents and signatures
/// - numbers, except the long integers of the data of the tools
/// - attachments, if the policy allows them
fn walk_request(request: &mut Value, visitor: &mut dyn Visitor) {
    let Value::Object(fields) = request else {
        return prompt(request, visitor);
    };
    let mut fields: Vec<_> = fields.iter_mut().collect();
    fields.sort_by_key(|(name, _)| {
        (matches!(name.as_str(), "messages" | "contents" | "prompt" | "input"), *name)
    });
    for (name, value) in fields {
        match name.as_str() {
            "model"
            | "reasoning_effort"
            | "service_tier"
            | "keep_alive"
            | "verbosity"
            | "anthropic_version"
            | "cachedContent"
            | "cached_content"
            | "previous_response_id"
            | "container"
                if !is_container(value) => {}
            "messages" | "contents" => each(value, |item| message(item, visitor)),
            "systemInstruction" | "system_instruction" => message(value, visitor),
            "system" => content(value, visitor),
            "prompt" | "input" | "context" => prompt(value, visitor),
            "tools" | "functions" => each(value, |item| tool(item, visitor)),
            "tool_choice" | "function_call" | "toolConfig" | "tool_config" => {
                let skipped = "type, name, mode, allowedFunctionNames, allowed_function_names";
                other(value, Some(name), skipped, visitor);
            }
            "safetySettings" | "safety_settings" => {
                other(value, Some(name), "category, threshold, method", visitor);
            }
            "mcp_servers" => other(value, Some(name), "type, name, authorization_token", visitor),
            "models" | "fallbacks" => other(value, Some(name), "model", visitor),
            "thinking" | "reasoning" | "cache_control" => {
                other(value, Some(name), "type, display, effort, summary, ttl", visitor);
            }
            "format" => output_format(value, visitor),
            "response_format" | "output_config" | "output_format" | "generationConfig"
            | "generation_config" => output_settings(value, visitor),
            "json_schema" => schema(value, visitor),
            "images" | "image_data" => files(value, visitor),
            _ => other(value, Some(name), "", visitor),
        }
    }
}

/// Fields of the Model Context Protocol whose value is defined by it, or opaque.
const MESSAGE_SKIPPED: &str = "name, cursor, nextCursor, requestState, resultType, cacheScope, \
    ttlMs, protocolVersion, level, mode, action, method, code, requestId, progressToken, \
    elicitationId";

/// Visits the parameters of an MCP request, its result, or its error. Everything
/// is analysed but the fields of the protocol, where it defines them.
fn walk_message(value: &mut Value, visitor: &mut dyn Visitor) {
    each_field(value, visitor, |name, value, visitor| match name {
        _ if split_list(MESSAGE_SKIPPED).any(|skipped| skipped == name) && !is_container(value) => {
        }
        "capabilities" | "clientInfo" | "notifications" => {}
        "_meta" => each_field(value, visitor, |name, value, visitor| match name {
            "progressToken" | "traceparent" | "tracestate" => {}
            name if name.starts_with("io.modelcontextprotocol/") => {}
            _ => data(value, Some(name), visitor),
        }),
        "content" | "contents" | "messages" | "resources" => {
            each(value, |item| block(item, visitor));
        }
        "requestedSchema" => schema(value, visitor),
        // By name: requests of the server, and answers of the client
        "inputRequests" | "inputResponses" => each_field(value, visitor, |_, value, visitor| {
            walk_message(value, visitor);
        }),
        "params" => walk_message(value, visitor),
        // Definitions of the protocol
        "ref" => other(value, None, "type, name", visitor),
        "arguments" | "structuredContent" => data(value, None, visitor),
        _ => data(value, Some(name), visitor),
    });
}

/// Content of a result or of a message, or resource.
fn block(value: &mut Value, visitor: &mut dyn Visitor) {
    let is_known = match value["type"].as_str() {
        Some(kind) => matches!(
            kind,
            "text" | "image" | "audio" | "resource" | "resource_link" | "tool_use" | "tool_result"
        ),
        None => value["role"].is_string() || value["uri"].is_string(),
    };
    if !is_known {
        // The answers of a form have the same name as the blocks.
        return data(value, None, visitor);
    }
    let file = match value["type"].as_str() {
        Some("image") => Some("an image"),
        Some("audio") => Some("audio"),
        _ if value["blob"].is_string() => Some("a file"),
        _ => None,
    };
    if let Some(file) = file {
        visitor.attachment(file);
    }
    each_field(value, visitor, |name, value, visitor| match name {
        "type" | "role" | "mimeType" | "toolUseId" if !is_container(value) => {}
        "data" | "blob" if file.is_some() && !is_container(value) => {}
        "content" => each(value, |item| block(item, visitor)),
        "resource" => block(value, visitor),
        "text" => text(value, None, visitor),
        _ => data(value, Some(name), visitor),
    });
}

fn is_container(value: &Value) -> bool {
    value.is_array() || value.is_object()
}

/// Visits a list, or a single item.
fn each(value: &mut Value, mut visit: impl FnMut(&mut Value)) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(visit),
        value => visit(value),
    }
}

/// Calls `visit` for the fields of an object, in alphabetical order. Anything
/// else is analysed as unknown data.
fn each_field(
    value: &mut Value,
    visitor: &mut dyn Visitor,
    mut visit: impl FnMut(&str, &mut Value, &mut dyn Visitor),
) {
    match value {
        Value::Object(fields) => {
            let mut fields: Vec<_> = fields.iter_mut().collect();
            fields.sort_by_key(|(name, _)| *name);
            fields.into_iter().for_each(|(name, value)| visit(name, value, visitor));
        }
        value => other(value, None, "", visitor),
    }
}

/// Prompt of llama.cpp and of the legacy completions.
fn prompt(value: &mut Value, visitor: &mut dyn Visitor) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|item| prompt(item, visitor)),
        Value::Number(_) => visitor.attachment("token ids"),
        Value::Object(_) => each_field(value, visitor, |name, value, visitor| match name {
            "prompt_string" => text(value, None, visitor),
            "multimodal_data" => files(value, visitor),
            _ => other(value, Some(name), "", visitor),
        }),
        value => text(value, None, visitor),
    }
}

/// Files outside of the messages. Their data is not analysed.
fn files(value: &Value, visitor: &mut dyn Visitor) {
    if !matches!(value, Value::Null) && value.as_array().is_none_or(|files| !files.is_empty()) {
        visitor.attachment("an image");
    }
}

fn message(value: &mut Value, visitor: &mut dyn Visitor) {
    let role = value["role"].as_str().unwrap_or_default();
    // The name of the author otherwise.
    let is_result = matches!(role, "tool" | "function");
    each_field(value, visitor, |name, value, visitor| match name {
        "role" | "type" | "id" | "tool_call_id" | "tool_name" if !is_container(value) => {}
        "name" if is_result && !is_container(value) => {}
        "content" | "parts" => content(value, visitor),
        "tool_calls" => each(value, |call| tool_call(call, visitor)),
        "function_call" => function(value, visitor),
        "images" => files(value, visitor),
        "reasoning_content" | "reasoning" | "thinking" | "refusal" => {
            other(value, None, "", visitor)
        }
        "reasoning_details" => other(value, None, "type, id, format, data, signature", visitor),
        _ => other(value, Some(name), "", visitor),
    });
}

fn content(value: &mut Value, visitor: &mut dyn Visitor) {
    each(value, |item| match item {
        Value::Object(_) => part(item, visitor),
        item => text(item, None, visitor),
    });
}

/// Part of a message of OpenAI and Gemini, or content block of Anthropic.
fn part(value: &mut Value, visitor: &mut dyn Visitor) {
    let kind = value["type"].as_str().unwrap_or_default().to_owned();
    let is_signed = value["signature"].as_str().is_some_and(|signature| !signature.is_empty());
    let file = match kind.as_str() {
        "image" | "image_url" => Some("an image"),
        "input_audio" | "audio" => Some("audio"),
        "video_url" | "video" => Some("a video"),
        "file" | "container_upload" => Some("a file"),
        "document" => match value.pointer("/source/type").and_then(Value::as_str) {
            Some("text" | "content") => None,
            _ => Some("a file"),
        },
        _ => None,
    };
    if let Some(file) = file {
        visitor.attachment(file);
        return other(value, None, FILE_SKIPPED, visitor);
    }
    each_field(value, visitor, |name, value, visitor| match name {
        "thinking" if kind == "thinking" && is_signed => {}
        "data" if kind == "redacted_thinking" => {}
        "name" | "server_name" if kind.ends_with("tool_use") && !is_container(value) => {}
        "text" => text(value, None, visitor),
        "content" => content(value, visitor),
        "source" if kind == "document" => {
            each_field(value, visitor, |name, value, visitor| match name {
                "type" | "media_type" if !is_container(value) => {}
                "content" => content(value, visitor),
                _ => text(value, None, visitor),
            });
        }
        // Arguments of a tool
        "input" => data(value, None, visitor),
        "functionCall" | "function_call" | "functionResponse" | "function_response" => {
            function(value, visitor);
        }
        "inlineData" | "inline_data" | "fileData" | "file_data" => {
            visitor.attachment("a file");
            other(value, None, FILE_SKIPPED, visitor);
        }
        "cache_control" => other(value, None, "type, ttl", visitor),
        _ if split_list(PART_SKIPPED).any(|skipped| skipped == name) && !is_container(value) => {}
        _ => other(value, Some(name), PART_SKIPPED, visitor),
    });
}

fn tool_call(value: &mut Value, visitor: &mut dyn Visitor) {
    each_field(value, visitor, |name, value, visitor| match name {
        "id" | "type" if !is_container(value) => {}
        "function" | "custom" => function(value, visitor),
        "extra_content" => other(value, Some(name), "thought_signature", visitor),
        _ => other(value, Some(name), "", visitor),
    });
}

/// Call of a function, or its result.
fn function(value: &mut Value, visitor: &mut dyn Visitor) {
    each_field(value, visitor, |name, value, visitor| match name {
        "name" | "id" | "scheduling" if !is_container(value) => {}
        // Gemini: files returned by the function.
        "parts" => content(value, visitor),
        _ => data(value, None, visitor),
    });
}

/// Definition of a tool.
fn tool(value: &mut Value, visitor: &mut dyn Visitor) {
    each_field(value, visitor, |name, value, visitor| match name {
        "name" | "type" | "model" | "behavior" if !is_container(value) => {}
        "function" | "custom" => tool(value, visitor),
        "functionDeclarations" | "function_declarations" => each(value, |item| tool(item, visitor)),
        "parameters"
        | "input_schema"
        | "parametersJsonSchema"
        | "parameters_json_schema"
        | "response"
        | "responseJsonSchema"
        | "response_json_schema" => schema(value, visitor),
        "description" => text(value, None, visitor),
        "cache_control" => other(value, None, "type, ttl", visitor),
        _ => other(value, Some(name), "type", visitor),
    });
}

/// Schema of the answer for Ollama, which may be with other settings elsewhere.
fn output_format(value: &mut Value, visitor: &mut dyn Visitor) {
    if value.get("schema").is_some() {
        output_settings(value, visitor);
    } else if is_container(value) {
        schema(value, visitor);
    }
}

/// Format of the answer.
fn output_settings(value: &mut Value, visitor: &mut dyn Visitor) {
    each_field(value, visitor, |name, value, visitor| match name {
        "type" | "name" | "effort" | "responseMimeType" | "response_mime_type"
            if !is_container(value) => {}
        "json_schema" | "format" => output_format(value, visitor),
        "responseModalities" | "response_modalities" | "mediaResolution" => {}
        "thinkingConfig" | "thinking_config" => {
            other(value, None, "thinkingLevel, thinking_level", visitor);
        }
        "schema"
        | "responseSchema"
        | "response_schema"
        | "responseJsonSchema"
        | "response_json_schema" => schema(value, visitor),
        _ => other(value, Some(name), "type", visitor),
    });
}

/// JSON schema. The names of the properties are kept.
fn schema(value: &mut Value, visitor: &mut dyn Visitor) {
    if let Value::Array(items) = value {
        return items.iter_mut().for_each(|item| schema(item, visitor));
    }
    each_field(value, visitor, |name, value, visitor| match (name, &mut *value) {
        (
            "type" | "format" | "required" | "propertyOrdering" | "property_ordering" | "$ref"
            | "$schema" | "$id" | "$anchor",
            value,
        ) if !value.is_object() => {}
        (
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas",
            Value::Object(_),
        ) => each_field(value, visitor, |_, value, visitor| schema(value, visitor)),
        ("enum" | "const" | "default" | "example" | "examples", value) => {
            other(value, None, "", visitor);
        }
        (_, value) if is_container(value) => schema(value, visitor),
        (_, value) => text(value, None, visitor),
    });
}

/// Unknown field: all its strings are analysed, except those of the fields
/// listed in `skipped`, at any depth. Numbers are kept, they may be settings.
fn other(value: &mut Value, name: Option<&str>, skipped: &str, visitor: &mut dyn Visitor) {
    walk_data(value, name, &Data { skipped, numbers: false }, visitor);
}

/// Arguments or result of a tool, all analysed.
fn data(value: &mut Value, name: Option<&str>, visitor: &mut dyn Visitor) {
    walk_data(value, name, &Data { skipped: "", numbers: true }, visitor);
}

struct Data<'a> {
    skipped: &'a str,
    numbers: bool,
}

fn walk_data(value: &mut Value, name: Option<&str>, kind: &Data, visitor: &mut dyn Visitor) {
    match value {
        Value::String(_) => text(value, name, visitor),
        Value::Array(items) => {
            items.iter_mut().for_each(|item| walk_data(item, name, kind, visitor));
        }
        Value::Object(fields) => {
            let mut renamed = HashMap::new();
            let mut sorted: Vec<_> = fields.iter_mut().collect();
            sorted.sort_by_key(|(name, _)| *name);
            for (name, value) in sorted {
                if split_list(kind.skipped).any(|skipped| skipped == name) && !value.is_object() {
                    continue;
                }
                // `logit_bias` has token ids as names.
                if (kind.numbers || name.chars().any(char::is_alphabetic))
                    && let Some(new) = visitor.field_name(name)
                {
                    renamed.insert(name.clone(), new);
                }
                walk_data(value, Some(name), kind, visitor);
            }
            if !renamed.is_empty() {
                *fields = std::mem::take(fields)
                    .into_iter()
                    .map(|(name, value)| (renamed.remove(&name).unwrap_or(name), value))
                    .collect();
            }
        }
        Value::Number(number) if kind.numbers => {
            let number = number.to_string();
            if is_long_integer(&number)
                && let Some(new) = visitor.text(name, &number)
            {
                *value = Value::String(new);
            }
        }
        _ => {}
    }
}

/// May be a phone, card or account number.
fn is_long_integer(number: &str) -> bool {
    number.len() >= MIN_NUMBER_DIGITS && number.bytes().all(|byte| byte.is_ascii_digit())
}

/// Visits a string, which may itself be JSON or contain a file.
fn text(value: &mut Value, name: Option<&str>, visitor: &mut dyn Visitor) {
    let Value::String(text) = value else {
        return if is_container(value) {
            other(value, name, "", visitor)
        };
    };
    let is_json = text.trim_start().starts_with(['{', '['])
        && serde_json::from_str::<IgnoredAny>(text).is_ok();
    let replaced = match is_json.then(|| json_literals(text)).flatten() {
        Some(literals) => replace_literals(text, literals, name, visitor),
        None => plain_text(text, name, visitor),
    };
    if let Some(replaced) = replaced {
        *text = replaced;
    }
}

fn plain_text(text: &str, name: Option<&str>, visitor: &mut dyn Visitor) -> Option<String> {
    let file = find_file(text);
    if file.is_some() {
        visitor.attachment("a file");
    }
    if matches!(file, Some(FileText::Whole)) { None } else { visitor.text(name, text) }
}

/// File encoded in base64 in a text.
enum FileText {
    Whole,
    Embedded,
}

fn find_file(text: &str) -> Option<FileText> {
    let base64_len = |text: &str| {
        text.bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
            })
            .count()
    };
    let trimmed = text.trim();
    if trimmed.len() >= MIN_FILE_CHARS && base64_len(trimmed) == trimmed.len() {
        return Some(FileText::Whole);
    }
    text.match_indices(";base64,").find_map(|(at, separator)| {
        let content = &text[at + separator.len()..];
        let len = base64_len(content);
        if trimmed.starts_with("data:")
            && !text[..at].contains(char::is_whitespace)
            && len == content.trim_end().len()
        {
            Some(FileText::Whole)
        } else {
            (len >= MIN_FILE_CHARS).then_some(FileText::Embedded)
        }
    })
}

/// String or long integer of a JSON document.
struct Literal {
    range: Range<usize>,
    text: String,
    is_name: bool,
}

/// Finds the literals of a valid JSON document. It is not parsed as a `Value`,
/// which would alter the numbers and drop the repeated fields.
fn json_literals(json: &str) -> Option<Vec<Literal>> {
    let bytes = json.as_bytes();
    let mut literals = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        match bytes[at] {
            b'"' => {
                at += 1;
                while *bytes.get(at)? != b'"' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
                let text = serde_json::from_str(json.get(start..at)?).ok()?;
                let is_name = json[at..].trim_start().starts_with(':');
                literals.push(Literal { range: start..at, text, is_name });
            }
            b'-' | b'0'..=b'9' => {
                while bytes.get(at).is_some_and(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
                {
                    at += 1;
                }
                let text = &json[start..at];
                if is_long_integer(text) {
                    let text = text.to_owned();
                    literals.push(Literal { range: start..at, text, is_name: false });
                }
            }
            _ => at += 1,
        }
    }
    Some(literals)
}

fn replace_literals(
    json: &str,
    literals: Vec<Literal>,
    name: Option<&str>,
    visitor: &mut dyn Visitor,
) -> Option<String> {
    let mut name = name.map(str::to_owned);
    let mut out = String::new();
    let mut copied = 0;
    for Literal { range, text, is_name } in literals {
        let new = if is_name {
            visitor.field_name(&text)
        } else {
            plain_text(&text, name.as_deref(), visitor)
        };
        if let Some(new) = new {
            out.push_str(&json[copied..range.start]);
            out.push_str(&json!(new).to_string());
            copied = range.end;
        }
        if is_name {
            name = Some(text);
        }
    }
    (copied > 0).then(|| out + &json[copied..])
}

// ---------------------------------------------------------------------------
// Instruction

/// Adds the instruction to the system prompt, in the format of the request:
/// - OpenAI: at the end of the first message if it is a system one, or else in a
///   new system message
/// - Anthropic: at the end of `system`
/// - Gemini: at the end of `systemInstruction`
/// - Ollama: at the end of the system prompt of the request. Without one, nothing
///   is added: it would replace the one of the model.
/// - llama.cpp and legacy completions: nothing, the prompt is raw.
fn add_instruction(provider: Provider, request: &mut Value) {
    let Some(fields) = request.as_object_mut() else { return };
    let block = json!({"type": "text", "text": INSTRUCTION});
    match provider {
        Provider::OpenAi | Provider::DeepSeek | Provider::Ollama => {
            let Some(Value::Array(messages)) = fields.get_mut("messages") else {
                if provider == Provider::Ollama
                    && let Some(system @ Value::String(_)) = fields.get_mut("system")
                {
                    append_text(system, block);
                }
                return;
            };
            match messages.first_mut() {
                Some(first) if first["role"] == "system" || first["role"] == "developer" => {
                    append_text(&mut first["content"], block);
                }
                _ if provider == Provider::Ollama => {}
                _ => messages.insert(0, json!({"role": "system", "content": INSTRUCTION})),
            }
        }
        Provider::Anthropic => {
            append_text(fields.entry("system").or_insert(Value::Null), block);
        }
        Provider::Gemini => {
            let name = if fields.contains_key("system_instruction") {
                "system_instruction"
            } else {
                "systemInstruction"
            };
            let instruction = fields.entry(name).or_insert(Value::Null);
            if instruction.is_null() {
                *instruction = json!({"parts": []});
            }
            let part = json!({"text": INSTRUCTION});
            match instruction.get_mut("parts") {
                Some(Value::Array(parts)) => parts.push(part),
                Some(parts @ Value::Object(_)) => *parts = json!([parts.take(), part]),
                _ => {}
            }
        }
        Provider::LlamaCpp => {}
    }
}

fn append_text(content: &mut Value, block: Value) {
    match content {
        Value::String(text) if !text.is_empty() => {
            text.push_str("\n\n");
            text.push_str(INSTRUCTION);
        }
        Value::Array(blocks) => blocks.push(block),
        content => *content = json!(INSTRUCTION),
    }
}

// ---------------------------------------------------------------------------
// Restoration

/// Values replaced in a request, to restore in its response.
#[derive(Default)]
pub struct Outcome {
    values: Arc<BTreeMap<String, String>>,
    json_answer: bool,
}

/// Tells if the answer will be a JSON document, in which values must be escaped.
fn expects_json(request: &Value) -> bool {
    let is = |pointer: &str, expected: &[&str]| {
        request.pointer(pointer).and_then(Value::as_str).is_some_and(|v| expected.contains(&v))
    };
    let is_object = |pointer: &str| request.pointer(pointer).is_some_and(Value::is_object);
    is("/response_format/type", &["json_object", "json_schema"])
        || is("/generationConfig/responseMimeType", &["application/json"])
        || is("/generationConfig/response_mime_type", &["application/json"])
        || is("/generation_config/response_mime_type", &["application/json"])
        || is("/format", &["json"])
        || ["/format", "/output_config/format", "/output_format", "/json_schema"]
            .into_iter()
            .any(is_object)
}

impl Outcome {
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Number of values replaced by type, which can be logged.
    pub fn summary(&self) -> String {
        let mut counts = BTreeMap::<_, usize>::new();
        for key in self.values.keys() {
            *counts.entry(key.split('_').next().unwrap_or_default()).or_default() += 1;
        }
        let counts: Vec<_> = counts.iter().map(|(name, count)| format!("{count} {name}")).collect();
        counts.join(", ")
    }

    /// Filter of a streamed response, `None` if there is nothing to restore.
    pub fn filter(&self) -> Option<Box<dyn TextFilter>> {
        (!self.is_empty()).then(|| {
            let restorer = Restorer {
                values: self.values.clone(),
                json_answer: self.json_answer,
                held: HashMap::new(),
            };
            Box::new(restorer) as Box<dyn TextFilter>
        })
    }

    /// Restores the values of a complete response, in the format of any provider.
    /// The same texts are left as they are as in a stream: signed reasoning.
    pub fn restore(&self, response: &mut Value) {
        if !self.is_empty() {
            self.restore_value(response, "", false);
        }
    }

    /// Restores the values in the result of a tool, which may contain JSON.
    pub fn restore_message(&self, message: &mut Value) {
        match message {
            _ if self.is_empty() => {}
            Value::String(text) => {
                let is_json = text.trim_start().starts_with(['{', '['])
                    && serde_json::from_str::<IgnoredAny>(text).is_ok();
                *text = restore(&self.values, text, is_json, true).0;
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.restore_message(item)),
            Value::Object(fields) => {
                fields.values_mut().for_each(|value| self.restore_message(value));
                self.restore_names(fields);
            }
            _ => {}
        }
    }

    fn restore_value(&self, value: &mut Value, name: &str, in_tool: bool) {
        match value {
            Value::String(text) => {
                let is_json = !in_tool
                    && (name == "arguments"
                        || self.json_answer && matches!(name, "content" | "text" | "response"));
                *text = restore(&self.values, text, is_json, true).0;
            }
            Value::Array(items) => {
                items.iter_mut().for_each(|item| self.restore_value(item, name, in_tool));
            }
            Value::Object(fields) => {
                let is_signed = fields.get("type").is_some_and(|kind| kind == "thinking")
                    && fields.get("signature").is_some_and(|signature| signature != "");
                let is_thought = fields.get("thought").is_some_and(|thought| thought == true);
                for (name, value) in fields.iter_mut() {
                    if !in_tool && is_signed && name == "thinking" {
                        continue;
                    }
                    let is_tool = matches!(name.as_str(), "input" | "args" | "arguments");
                    let name = if is_thought { "" } else { name };
                    self.restore_value(value, name, in_tool || (is_tool && is_container(value)));
                }
                if in_tool {
                    self.restore_names(fields);
                }
            }
            _ => {}
        }
    }

    fn restore_names(&self, fields: &mut Map<String, Value>) {
        if fields.keys().any(|name| name.contains('[')) {
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(name, value)| (restore(&self.values, &name, false, true).0, value))
                .collect();
        }
    }
}

struct Restorer {
    values: Arc<BTreeMap<String, String>>,
    json_answer: bool,
    held: HashMap<Channel, String>,
}

impl Restorer {
    fn is_json(&self, channel: Channel) -> bool {
        match channel.kind {
            TextKind::ToolArguments => true,
            TextKind::Answer => self.json_answer,
            TextKind::Refusal | TextKind::Reasoning | TextKind::ToolValue => false,
        }
    }
}

impl TextFilter for Restorer {
    fn text(&mut self, channel: Channel, delta: &str) -> String {
        let is_json = self.is_json(channel);
        if channel.kind == TextKind::ToolValue {
            return restore(&self.values, delta, is_json, true).0;
        }
        let mut text = self.held.remove(&channel).unwrap_or_default();
        text.push_str(delta);
        let (restored, held) = restore(&self.values, &text, is_json, false);
        if !held.is_empty() {
            self.held.insert(channel, held.to_owned());
        }
        restored
    }

    fn end(&mut self, channel: Channel) -> String {
        // Not a placeholder, since it was not complete.
        self.held.remove(&channel).unwrap_or_default()
    }
}

/// Replaces the placeholders of the request by their values. Unless the text is
/// `complete`, also returns its end if it may be the start of a placeholder.
fn restore<'t>(
    values: &BTreeMap<String, String>,
    text: &'t str,
    is_json: bool,
    complete: bool,
) -> (String, &'t str) {
    let is_start = |start: &str| {
        values.range(start.to_owned()..).next().is_some_and(|(key, _)| key.starts_with(start))
    };
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut position = 0;
    while let Some(offset) = text[position..].find('[') {
        let start = position + offset;
        position = start + 1;
        match parse_placeholder(&text[start..]) {
            Parsed::Placeholder { len, key, escapes } => {
                let Some(value) = values.get(&key) else { continue };
                // `\[EMAIL_1\]` is escaped, but `C:\[USERNAME_1]` is a path.
                let escapes = escapes.min(trailing_escapes(&text[copied..start]));
                out.push_str(&text[copied..start - escapes]);
                if is_json {
                    let quoted = json!(value).to_string();
                    out.push_str(&quoted[1..quoted.len() - 1]);
                } else {
                    out.push_str(value);
                }
                position = start + len;
                copied = position;
            }
            Parsed::Start(key) if !complete && is_start(&key) => {
                let held = start - trailing_escapes(&text[copied..start]);
                out.push_str(&text[copied..held]);
                return (out, &text[held..]);
            }
            _ => {}
        }
    }
    let held = if complete { 0 } else { trailing_escapes(&text[copied..]) };
    let end = text.len() - held;
    out.push_str(&text[copied..end]);
    (out, &text[end..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::ResponseStream;
    use crate::streaming::Framing;
    use bytes::Bytes;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    const LABELS: [&str; 7] =
        ["CITY", "CREDITCARDNUMBER", "EMAIL", "GIVENNAME", "PASSWORD", "SURNAME", "TELEPHONENUM"];
    const DATA: [(&str, &str); 10] = [
        ("marie.martin@acme.be", "EMAIL"),
        ("a@b.eu", "EMAIL"),
        ("Zoé", "GIVENNAME"),
        ("Marie", "GIVENNAME"),
        ("Martin", "SURNAME"),
        ("4111 1111 1111 1111.", "CREDITCARDNUMBER"),
        ("Paris", "CITY"),
        ("32475123456", "TELEPHONENUM"),
        ("EMAIL_1", "PASSWORD"),
        (r#"x"\y"#, "PASSWORD"),
    ];

    /// Mock of piiserver, answering `/analyze` with the function.
    fn serve(
        analyze: impl Fn(&Value) -> (u16, Value) + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<Value>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let received = calls.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut path = String::new();
                reader.read_line(&mut path).unwrap();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let line = line.trim().to_ascii_lowercase();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let (status, answer) = if path.starts_with("GET /labels ") {
                    (200, json!({"labels": LABELS}))
                } else {
                    assert!(path.starts_with("POST /analyze "), "{path}");
                    let request = serde_json::from_slice(&body).unwrap();
                    let answer = analyze(&request);
                    received.lock().unwrap().push(request);
                    answer
                };
                let answer = answer.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            }
        });
        (url, calls)
    }

    /// Finds [`DATA`], and what is between `<<` and `>>` as a given name.
    fn detect(request: &Value) -> (u16, Value) {
        let labels = request["labels"].as_array().unwrap();
        let results = request["texts"].as_array().unwrap().iter().map(|text| {
            let text = text.as_str().unwrap();
            let mut spans = Vec::new();
            for (value, label) in DATA {
                if labels.contains(&json!(label)) {
                    spans.extend(
                        text.match_indices(value).map(|(at, _)| (at, at + value.len(), label)),
                    );
                }
            }
            for (at, _) in text.match_indices("<<") {
                spans.push((at + 2, at + text[at..].find(">>").unwrap(), "GIVENNAME"));
            }
            spans.sort_by_key(|(start, end, _)| (*start, Reverse(*end)));
            let mut last = 0;
            spans.retain(|(start, end, _)| {
                *start >= last && {
                    last = *end;
                    true
                }
            });
            let position = |offset: usize| text[..offset].chars().count();
            let spans: Vec<_> = spans
                .iter()
                .map(|(start, end, label)| {
                    json!({"start": position(*start), "end": position(*end), "label": label})
                })
                .collect();
            json!({"spans": spans})
        });
        (200, json!({"results": results.collect::<Vec<_>>()}))
    }

    fn conf(url: &str, yaml: &str) -> AnonymizationConf {
        serde_yaml::from_str(&format!("{{url: '{url}', {yaml}}}")).unwrap()
    }

    fn missing() -> DetectionConf {
        DetectionConf { directory: "/nonexistent".into(), ..Default::default() }
    }

    fn new(conf: AnonymizationConf) -> Result<Policy> {
        Policy::new(conf, &missing())
    }

    fn service(policy: &Policy) -> &Service {
        match &policy.detection {
            Detection::Service(service) => service,
            Detection::Local { .. } => panic!("no service"),
        }
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    fn analyze_with(
        yaml: &str,
        provider: Provider,
        request: &mut Value,
    ) -> Result<Outcome, Refusal> {
        let (url, _) = serve(detect);
        block_on(new(conf(&url, yaml)).unwrap().analyze(provider, request))
    }

    fn analyze(request: &mut Value) -> Outcome {
        analyze_with("instruction: false", Provider::OpenAi, request).unwrap()
    }

    /// Anonymized version of a user message.
    fn anonymize(text: &str) -> (String, Outcome) {
        let mut request = json!({"messages": [{"role": "user", "content": text}]});
        let outcome = analyze(&mut request);
        (request["messages"][0]["content"].as_str().unwrap().to_owned(), outcome)
    }

    fn outcome(values: &[(&str, &str)]) -> Outcome {
        let values = values.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Outcome { values: Arc::new(values), json_answer: false }
    }

    const ANSWER: Channel = Channel { kind: TextKind::Answer, choice: 0, index: 0 };

    fn stream(outcome: &Outcome, channel: Channel, deltas: &[&str]) -> String {
        let mut filter = outcome.filter().unwrap();
        let mut out: String = deltas.iter().map(|delta| filter.text(channel, delta)).collect();
        out.push_str(&filter.end(channel));
        out
    }

    #[test]
    fn configuration_is_checked() {
        let parse = |yaml: &str| {
            serde_yaml::from_str::<AnonymizationConf>(yaml)
                .map_err(anyhow::Error::from)
                .and_then(|conf| Policy::new(conf, &missing()))
        };
        let policy = parse("{url: 'http://pii:8001/base/', types: {CITY: allow}}").unwrap();
        assert_eq!(service(&policy).url, "http://pii:8001/base");
        assert_eq!(policy.conf.attachments, Attachments::Block);
        assert!(policy.conf.instruction);
        assert_eq!(policy.conf.action("CITY"), Action::Allow);
        assert_eq!(policy.conf.action("EMAIL"), Action::Anonymize);
        for wrong in [
            "{}",
            "{url: ''}",
            "{url: 'pii:8001'}",
            "{url: 'http://pii:8001/check-pii-base64'}",
            "{url: 'http://pii:8001/analyze'}",
            "{url: 'http://pii', timeout_seconds: 0}",
            "{url: 'http://pii', default: allow}",
            "{url: 'http://pii', default: allow, types: {CITY: allow}}",
            "{url: 'http://pii', types: {CITY: mask}}",
            "{url: 'http://pii', type: {CITY: allow}}",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn unknown_types_are_refused() {
        let (url, calls) = serve(detect);
        let policy = |yaml: &str| new(conf(&url, yaml)).unwrap();
        policy("types: {CITY: allow}").check_service().unwrap();
        let wrong = policy("types: {CREDITCARD: block}");
        let error = wrong.check_service().unwrap_err().to_string();
        assert!(error.contains("CREDITCARD,") && error.contains("CREDITCARDNUMBER"), "{error}");
        // Also when the service was down at startup.
        let mut request = json!({"prompt": "Hi"});
        let refusal = block_on(wrong.analyze(Provider::LlamaCpp, &mut request));
        assert_eq!(refusal.err(), Some(Refusal::Unavailable));
        assert!(calls.lock().unwrap().is_empty());
        let all = policy("default: allow, types: {CITY: allow, EMAIL: anonymize}");
        all.check_service().unwrap();
        assert_eq!(*service(&all).labels.lock().unwrap().clone().unwrap(), ["EMAIL"]);
    }

    #[test]
    fn policy_is_applied() {
        let text = "Marie lives in Paris, card 4111 1111 1111 1111.";
        let request = json!({"messages": [{"role": "user", "content": text}]});
        let yaml = "types: {CREDITCARDNUMBER: block, CITY: allow}, instruction: false";

        let mut blocked = request.clone();
        let refusal = analyze_with(yaml, Provider::OpenAi, &mut blocked).err().unwrap();
        assert_eq!(refusal, Refusal::Blocked(vec!["CREDITCARDNUMBER".to_owned()]));
        assert_eq!(refusal.status(), 403);
        assert!(!refusal.to_string().contains("4111"));

        let mut allowed =
            json!({"messages": [{"role": "user", "content": "Marie lives in Paris"}]});
        let outcome = analyze_with(yaml, Provider::OpenAi, &mut allowed).unwrap();
        assert_eq!(allowed["messages"][0]["content"], "[GIVENNAME_1] lives in Paris");
        assert_eq!(outcome.summary(), "1 GIVENNAME");

        // The punctuation is not part of the number.
        let (text, _) = anonymize(text);
        assert_eq!(text, "[GIVENNAME_1] lives in [CITY_1], card [CREDITCARDNUMBER_1].");
    }

    #[test]
    fn fails_closed() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let down = new(conf(&format!("http://{closed}"), "")).unwrap();
        down.check_service().unwrap();
        let request = json!({"messages": [{"role": "user", "content": "Marie"}]});
        let run = |policy: &Policy| {
            block_on(policy.analyze(Provider::OpenAi, &mut request.clone())).err().unwrap()
        };
        assert_eq!(run(&down), Refusal::Unavailable);
        assert_eq!(Refusal::Unavailable.status(), 503);

        let span = |start: i32, end: i32| json!({"results": [{"spans": [{"start": start, "end": end, "label": "EMAIL"}]}]});
        for (status, answer, expected) in [
            (500, json!({}), Refusal::Unavailable),
            (302, json!({}), Refusal::Unavailable),
            (422, json!({"detail": "Marie"}), Refusal::Unavailable),
            (413, json!({}), Refusal::TooLarge),
            (200, json!({}), Refusal::Unavailable),
            (200, json!({"results": []}), Refusal::Unavailable),
            (200, span(0, 6), Refusal::Unavailable),
            (200, span(-1, 2), Refusal::Unavailable),
            (200, span(2, 2), Refusal::Unavailable),
        ] {
            let (url, _) = serve(move |_| (status, answer.clone()));
            assert_eq!(run(&new(conf(&url, "")).unwrap()), expected, "{status}");
        }

        let (url, _) = serve(|request| {
            std::thread::sleep(Duration::from_secs(5));
            detect(request)
        });
        let start = Instant::now();
        let slow = new(conf(&url, "timeout_seconds: 1")).unwrap();
        assert_eq!(run(&slow), Refusal::Unavailable);
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn large_requests_are_split() {
        let (url, calls) = serve(detect);
        let policy = new(conf(&url, "instruction: false")).unwrap();
        let long = "é ".repeat(BATCH_BYTES / 5);
        let messages: Vec<_> = (0..3)
            .map(|i| json!({"role": "user", "content": format!("{i} {long} Marie")}))
            .collect();
        let mut request = json!({"messages": messages});
        block_on(policy.analyze(Provider::OpenAi, &mut request)).unwrap();
        assert_eq!(calls.lock().unwrap().len(), 3);
        for i in 0..3 {
            let text = request["messages"][i]["content"].as_str().unwrap();
            assert!(text.ends_with(" [GIVENNAME_1]"));
        }
    }

    #[test]
    fn positions_are_code_points() {
        let text = "👩‍👩‍👧 Été à Paris, Zoé 👋 <<Ελένη>>, <<李小龙>> a@b.eu👍🏽";
        let (anonymized, outcome) = anonymize(text);
        assert_eq!(
            anonymized,
            "👩‍👩‍👧 Été à [CITY_1], [GIVENNAME_1] 👋 <<[GIVENNAME_2]>>, <<[GIVENNAME_3]>> [EMAIL_1]👍🏽"
        );
        assert_eq!(stream(&outcome, ANSWER, &[&anonymized]), text);
    }

    #[test]
    fn values_are_replaced_everywhere() {
        // Detected once each, by their mark.
        let cases = [
            (
                "<<Dupont>> dupont DUPONT Dupont's Dupontel l’Dupont",
                "[1] dupont [2] [1]'s Dupontel l’[1]",
            ),
            // Overlaps, longest first.
            ("<<Ana>> <<Ana Lima>> Ana Lima Ana Banana Lima", "[1] [2] [2] [1] Banana Lima"),
            ("<<12 Main Road>> <<Road 7 B>> 12 Main Road 7 B", "[1] [2] [1] [3]"),
            ("<<bo#x>> BO#X bo#xa <<bo>>", "[1] [2] [3]#xa [3]"),
            // Not distinctive enough.
            ("<<12>> 12 <<1000>> 1000 <<J>> J", "[1] 12 [2] 1000 [3] J"),
            ("<<10001>> 10001 110001", "[1] [1] 110001"),
            // No spaces between words.
            ("<<田中>> 田中さん", "[1] [1]さん"),
            ("<<Noé>> NOÉ Noe\u{301} Noée", "[1] [2] Noe\u{301} Noée"),
            ("<<Ana Lima>> Ana\u{a0}Lima", "[1] [2]"),
        ];
        for (text, expected) in cases {
            let (anonymized, outcome) = anonymize(text);
            let short = anonymized.replace("GIVENNAME_", "").replace("<<", "").replace(">>", "");
            assert_eq!(short, expected);
            assert_eq!(stream(&outcome, ANSWER, &[&anonymized]), text);
        }
        // Including where the service found nothing.
        let mut request = json!({
            "messages": [
                {"role": "system", "content": "You assist Mr Lima"},
                {"role": "user", "content": "I am <<Lima>>"},
            ],
            "tools": [{"function": {"name": "f", "description": "Mail of Lima"}}],
        });
        analyze(&mut request);
        assert_eq!(request["messages"][0]["content"], "You assist Mr [GIVENNAME_1]");
        assert_eq!(request["tools"][0]["function"]["description"], "Mail of [GIVENNAME_1]");
    }

    #[test]
    fn emails_are_always_found() {
        for (text, expected) in [
            // The service finds nothing, or a piece.
            ("Mail j.doe+x@sub.example.org.", "Mail [EMAIL_1]."),
            ("<Zoé.l@example.org>, Zoé", "<[EMAIL_1]>, [GIVENNAME_1]"),
            ("a@b, pkg@1.2.3, @x.org, x@.org.1 @", "a@b, pkg@1.2.3, @x.org, x@.org.1 @"),
        ] {
            assert_eq!(anonymize(text).0, expected);
        }
        let mut request = json!({"prompt": "x@example.org"});
        analyze_with("types: {EMAIL: allow}", Provider::LlamaCpp, &mut request).unwrap();
        assert_eq!(request["prompt"], "x@example.org");
        let refusal = analyze_with("types: {EMAIL: block}", Provider::LlamaCpp, &mut request);
        assert_eq!(refusal.err(), Some(Refusal::Blocked(vec!["EMAIL".to_owned()])));
    }

    #[test]
    fn placeholders_of_the_user_are_kept() {
        let text = r"[EMAIL_1] \[email\_2\] a@b.eu [EMAIL_9] [Marie_1] [EMAIL_1234567]";
        let (anonymized, outcome) = anonymize(text);
        assert_eq!(
            anonymized,
            r"[EMAIL_1] \[email\_2\] [EMAIL_3] [EMAIL_9] [[GIVENNAME_1]_1] [[PASSWORD_1]234567]"
        );
        // Only the third one is ours.
        assert_eq!(stream(&outcome, ANSWER, &[&anonymized]), text);
    }

    #[test]
    fn placeholders_are_stable_in_a_conversation() {
        let mut messages = vec![
            json!({"role": "user", "content": "Marie, a@b.eu"}),
            json!({"role": "assistant", "content": "Hello Marie"}),
        ];
        let run = |messages: &[Value]| {
            let mut request = json!({"messages": messages, "zone": "Zoé", "a": "Paris"});
            analyze(&mut request);
            request
        };
        let first = run(&messages);
        messages.push(json!({"role": "user", "content": "Martin, marie.martin@acme.be, Marie"}));
        let second = run(&messages);
        assert_eq!(first["messages"][1]["content"], "Hello [GIVENNAME_2]");
        assert_eq!(second["zone"], "[GIVENNAME_1]");
        assert_eq!(second["messages"][0], first["messages"][0]);
        assert_eq!(second["messages"][2]["content"], "[SURNAME_1], [EMAIL_2], [GIVENNAME_2]");
    }

    #[test]
    fn openai_request() {
        let mut request = json!({
            "model": "Marie", "stream": true, "seed": 32475123456_u64, "user": "a@b.eu",
            "metadata": {"a@b.eu": "Marie"}, "stop": ["Marie"],
            "messages": [
                {"role": "system", "content": "Marie"},
                {"role": "user", "name": "Marie", "content": [{"type": "text", "text": "Marie"}]},
                {"role": "assistant", "content": null, "tool_calls": [{
                    "id": "Marie", "type": "function",
                    "function": {
                        "name": "Marie",
                        // Escaped, repeated, and with a number that `Value` would alter.
                        "arguments": "{\"to\": [\"Zo\\u00e9\"], \"to\":\"a@b.eu\", \"id\" : 12345678901234567890123, \"n\":32475123456, \"a@b.eu\": 1.50}",
                    },
                }]},
                {"role": "tool", "tool_call_id": "Marie", "name": "Marie", "content": "{\"x\": \"Marie\"}"},
            ],
            "tools": [{"type": "function", "function": {
                "name": "Marie", "description": "Marie",
                "parameters": {"type": "object", "required": ["Marie"], "properties": {
                    "Marie": {"type": "string", "enum": ["a@b.eu"], "description": "Marie"},
                    "type": {"type": "string", "default": "Marie"},
                }},
            }}],
            "tool_choice": {"type": "function", "function": {"name": "Marie"}},
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "Marie", "schema": {"properties": {"Marie": {"const": "Marie"}}}}},
            "new_field": [{"id": "Marie"}],
        });
        let outcome = analyze(&mut request);
        assert!(outcome.json_answer);
        let name = "[GIVENNAME_1]";
        assert_eq!(
            request,
            json!({
                "model": "Marie", "stream": true, "seed": 32475123456_u64, "user": "[EMAIL_1]",
                "metadata": {"[EMAIL_1]": name}, "stop": [name],
                "messages": [
                    {"role": "system", "content": name},
                    {"role": "user", "name": name, "content": [{"type": "text", "text": name}]},
                    {"role": "assistant", "content": null, "tool_calls": [{
                        "id": "Marie", "type": "function",
                        "function": {
                            "name": "Marie",
                            "arguments": "{\"to\": [\"[GIVENNAME_2]\"], \"to\":\"[EMAIL_1]\", \"id\" : 12345678901234567890123, \"n\":\"[TELEPHONENUM_1]\", \"[EMAIL_1]\": 1.50}",
                        },
                    }]},
                    {"role": "tool", "tool_call_id": "Marie", "name": "Marie",
                     "content": "{\"x\": \"[GIVENNAME_1]\"}"},
                ],
                "tools": [{"type": "function", "function": {
                    "name": "Marie", "description": name,
                    "parameters": {"type": "object", "required": ["Marie"], "properties": {
                        "Marie": {"type": "string", "enum": ["[EMAIL_1]"], "description": name},
                        "type": {"type": "string", "default": name},
                    }},
                }}],
                "tool_choice": {"type": "function", "function": {"name": "Marie"}},
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "Marie", "schema": {"properties": {"Marie": {"const": name}}}}},
                "new_field": [{"id": name}],
            })
        );
    }

    #[test]
    fn anthropic_request() {
        let mut request = json!({
            "model": "Marie", "metadata": {"user_id": "a@b.eu"},
            "system": [{"type": "text", "text": "Marie", "cache_control": {"type": "ephemeral"}}],
            "messages": [
                {"role": "user", "content": "Marie"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "[GIVENNAME_1], Marie", "signature": "Marie"},
                    {"type": "thinking", "thinking": "Marie", "signature": ""},
                    {"type": "redacted_thinking", "data": "Marie"},
                    {"type": "tool_use", "id": "Marie", "name": "Marie",
                     "input": {"id": "Marie", "type": {"Marie": 32475123456_u64}}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "Marie", "content": "Marie"},
                    {"type": "tool_result", "tool_use_id": "Marie",
                     "content": [{"type": "text", "text": "Marie"}]},
                    {"type": "document", "title": "Marie",
                     "source": {"type": "text", "media_type": "text/plain", "data": "Marie"}},
                    {"type": "document",
                     "source": {"type": "content", "content": [{"type": "text", "text": "Marie"}]}},
                    {"type": "search_result", "source": "Marie", "title": "Marie", "content": [
                        {"type": "text", "text": "Marie"}]},
                    {"type": "new", "id": "Marie", "value": {"text": "Marie"}},
                ]},
            ],
            "tools": [{"name": "Marie", "description": "Marie", "input_schema": {
                "type": "object", "properties": {"Marie": {"type": "string", "title": "Marie"}}}}],
        });
        let provider = Provider::Anthropic;
        let outcome = analyze_with("instruction: false", provider, &mut request).unwrap();
        assert!(!outcome.json_answer);
        let name = "[GIVENNAME_1]";
        assert_eq!(
            request,
            json!({
                "model": "Marie", "metadata": {"user_id": "[EMAIL_1]"},
                "system": [{"type": "text", "text": name, "cache_control": {"type": "ephemeral"}}],
                "messages": [
                    {"role": "user", "content": name},
                    {"role": "assistant", "content": [
                        {"type": "thinking", "thinking": "[GIVENNAME_1], Marie", "signature": "Marie"},
                        {"type": "thinking", "thinking": name, "signature": ""},
                        {"type": "redacted_thinking", "data": "Marie"},
                        {"type": "tool_use", "id": "Marie", "name": "Marie",
                         "input": {"id": name, "type": {name: "[TELEPHONENUM_1]"}}},
                    ]},
                    {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "Marie", "content": name},
                        {"type": "tool_result", "tool_use_id": "Marie",
                         "content": [{"type": "text", "text": name}]},
                        {"type": "document", "title": name,
                         "source": {"type": "text", "media_type": "text/plain", "data": name}},
                        {"type": "document",
                         "source": {"type": "content", "content": [{"type": "text", "text": name}]}},
                        {"type": "search_result", "source": name, "title": name, "content": [
                            {"type": "text", "text": name}]},
                        {"type": "new", "id": "Marie", "value": {"text": name}},
                    ]},
                ],
                "tools": [{"name": "Marie", "description": name, "input_schema": {
                    "type": "object", "properties": {"Marie": {"type": "string", "title": name}}}}],
            })
        );
    }

    #[test]
    fn gemini_request() {
        let mut request = json!({
            "systemInstruction": {"parts": [{"text": "Marie"}]},
            "contents": [
                {"role": "user", "parts": [{"text": "Marie"}]},
                {"role": "model", "parts": [
                    {"text": "Marie", "thought": true},
                    {"functionCall": {"id": "Marie", "name": "Marie", "args": {"name": "Marie"}},
                     "thoughtSignature": "Marie"}]},
                {"role": "user", "parts": [
                    {"functionResponse": {"name": "Marie", "response": {"output": ["Marie"]}}}]},
            ],
            "tools": [{"functionDeclarations": [{"name": "Marie", "description": "Marie",
                "parameters": {"type": "OBJECT", "properties": {"Marie": {"enum": ["Marie"]}}}}]}],
            "toolConfig": {"functionCallingConfig": {
                "mode": "ANY", "allowedFunctionNames": ["Marie"]}},
            "generationConfig": {"seed": 32475123456_u64, "stopSequences": ["Marie"],
                "responseMimeType": "application/json",
                "responseSchema": {"type": "STRING", "description": "Marie"}},
        });
        let outcome = analyze_with("instruction: false", Provider::Gemini, &mut request).unwrap();
        assert!(outcome.json_answer);
        let name = "[GIVENNAME_1]";
        assert_eq!(
            request,
            json!({
                "systemInstruction": {"parts": [{"text": name}]},
                "contents": [
                    {"role": "user", "parts": [{"text": name}]},
                    {"role": "model", "parts": [
                        {"text": name, "thought": true},
                        {"functionCall": {"id": "Marie", "name": "Marie", "args": {"name": name}},
                         "thoughtSignature": "Marie"}]},
                    {"role": "user", "parts": [
                        {"functionResponse": {"name": "Marie", "response": {"output": [name]}}}]},
                ],
                "tools": [{"functionDeclarations": [{"name": "Marie", "description": name,
                    "parameters": {"type": "OBJECT", "properties": {"Marie": {"enum": [name]}}}}]}],
                "toolConfig": {"functionCallingConfig": {
                    "mode": "ANY", "allowedFunctionNames": ["Marie"]}},
                "generationConfig": {"seed": 32475123456_u64, "stopSequences": [name],
                    "responseMimeType": "application/json",
                    "responseSchema": {"type": "STRING", "description": name}},
            })
        );
    }

    #[test]
    fn ollama_and_llamacpp_requests() {
        let mut request = json!({
            "model": "Marie", "keep_alive": "5m", "system": "Marie", "prompt": "Marie",
            "format": {"type": "object", "properties": {"Marie": {"description": "Marie"}}},
            "options": {"seed": 32475123456_u64, "stop": ["Marie"]},
            // Ollama ignores the case of the names.
            "Messages": [{"Role": "user", "Content": "Marie"}],
            "messages": [
                {"role": "assistant", "content": "", "tool_calls": [
                    {"function": {"name": "Marie", "arguments": {"n": 32475123456_u64, "a": "Marie"}}}]},
                {"role": "tool", "tool_name": "Marie", "content": "Marie", "images": []},
            ],
        });
        let outcome = analyze_with("instruction: false", Provider::Ollama, &mut request).unwrap();
        assert!(outcome.json_answer);
        let name = "[GIVENNAME_1]";
        assert_eq!(
            request,
            json!({
                "model": "Marie", "keep_alive": "5m", "system": name, "prompt": name,
                "format": {"type": "object", "properties": {"Marie": {"description": name}}},
                "options": {"seed": 32475123456_u64, "stop": [name]},
                "Messages": [{"Role": "user", "Content": name}],
                "messages": [
                    {"role": "assistant", "content": "", "tool_calls": [
                        {"function": {"name": "Marie", "arguments": {"n": "[TELEPHONENUM_1]", "a": name}}}]},
                    {"role": "tool", "tool_name": "Marie", "content": name, "images": []},
                ],
            })
        );

        let mut request = json!({"prompt": ["Marie", {"prompt_string": "Marie"}],
            "input_prefix": "Marie", "logit_bias": {"32475123456": 1}});
        analyze(&mut request);
        assert_eq!(
            request,
            json!({"prompt": [name, {"prompt_string": name}],
            "input_prefix": name, "logit_bias": {"32475123456": 1}})
        );
    }

    #[test]
    fn attachments_need_a_permission() {
        let image = "iVBORw0KGgo".repeat(40);
        let url = format!("data:image/png;base64,{image}");
        let part = |part: Value| json!({"messages": [{"role": "user", "content": [part]}]});
        let requests = [
            part(json!({"type": "image_url", "image_url": {"url": url}})),
            part(json!({"type": "image_url", "image_url": {"url": "https://x.eu/a.png"}})),
            part(json!({"type": "input_audio", "input_audio": {"data": "AAAA", "format": "mp3"}})),
            part(json!({"type": "file", "file": {"file_id": "file-1"}})),
            part(json!({"type": "image", "source": {"type": "base64", "data": "AAAA"}})),
            part(json!({"type": "document", "source": {"type": "url", "url": "https://x.eu"}})),
            part(json!({"type": "tool_result", "content": [{"type": "image", "source": {}}]})),
            part(json!({"type": "text", "text": format!("Look: ![]({url})")})),
            json!({"contents": [{"parts": [{"inlineData": {"mimeType": "x", "data": "AAAA"}}]}]}),
            json!({"contents": {"parts": {"fileData": {"fileUri": "https://x.eu"}}}}),
            json!({"contents": [{"parts": [{"functionResponse": {"name": "f", "response": {},
                "parts": [{"inlineData": {"data": "AAAA"}}]}}]}]}),
            json!({"messages": [{"role": "user", "content": "Hi", "images": ["AAAA"]}]}),
            json!({"Messages": [{"Role": "user", "Images": [image]}]}),
            json!({"messages": [{"role": "tool", "content": json!({"data": url}).to_string()}]}),
            json!({"prompt": [1, 2, 3]}),
            json!({"prompt": {"prompt_string": "Hi", "multimodal_data": ["AAAA"]}}),
        ];
        for request in requests {
            // Refused without asking the service.
            let policy = new(conf("http://127.0.0.1:1", "")).unwrap();
            let refusal = block_on(policy.analyze(Provider::OpenAi, &mut request.clone()));
            assert!(matches!(refusal, Err(Refusal::Attachment(_))), "{request}");

            let mut sent = request.clone();
            analyze_with("attachments: allow", Provider::OpenAi, &mut sent).unwrap();
            assert_eq!(sent, request);
        }
        // What comes with the file is analysed.
        let mut request = part(json!({"type": "file", "file": {"filename": "CV Marie.pdf",
            "file_data": "Marie"}}));
        let yaml = "attachments: allow, instruction: false";
        analyze_with(yaml, Provider::OpenAi, &mut request).unwrap();
        assert_eq!(
            request["messages"][0]["content"][0]["file"],
            json!({"filename": "CV [GIVENNAME_1].pdf", "file_data": "Marie"})
        );
        // An example is not a file.
        anonymize("Use data:image/png;base64,iVBORw0KGgo= in the page");
    }

    #[test]
    fn instruction_is_added_to_the_system_prompt() {
        let run = |provider, mut request: Value| {
            analyze_with("", provider, &mut request).unwrap();
            request
        };
        let appended = format!("Hi\n\n{INSTRUCTION}");
        let user = json!({"role": "user", "content": "Marie"});
        for role in ["system", "developer"] {
            let request = json!({"messages": [{"role": role, "content": "Hi"}, user]});
            for provider in [Provider::OpenAi, Provider::Ollama] {
                let sent = run(provider, request.clone());
                assert_eq!(sent["messages"][0]["content"], appended);
            }
        }
        let block = json!({"type": "text", "text": INSTRUCTION});
        let request = json!({"messages": [{"role": "system", "content": []}, user]});
        assert_eq!(run(Provider::OpenAi, request)["messages"][0]["content"], json!([block]));
        let request = json!({"messages": [user]});
        let sent = run(Provider::DeepSeek, request.clone());
        assert_eq!(sent["messages"][0], json!({"role": "system", "content": INSTRUCTION}));
        assert_eq!(sent["messages"].as_array().unwrap().len(), 2);
        let sent = run(Provider::Ollama, request.clone());
        assert_eq!(sent["messages"].as_array().unwrap().len(), 1);

        assert_eq!(run(Provider::Anthropic, request.clone())["system"], INSTRUCTION);
        let request = json!({"system": "Hi", "messages": [user]});
        assert_eq!(run(Provider::Anthropic, request)["system"], appended);
        let request = json!({"system": [{"type": "text", "text": "Hi"}], "messages": [user]});
        assert_eq!(run(Provider::Anthropic, request)["system"][1], block);

        let part = json!({"text": INSTRUCTION});
        let contents = json!([{"parts": [{"text": "Marie"}]}]);
        let request = json!({"contents": contents});
        assert_eq!(run(Provider::Gemini, request)["systemInstruction"]["parts"], json!([part]));
        let request =
            json!({"contents": contents, "system_instruction": {"parts": [{"text": "Hi"}]}});
        assert_eq!(run(Provider::Gemini, request)["system_instruction"]["parts"][1], part);

        let request = json!({"prompt": "Marie"});
        assert_eq!(run(Provider::LlamaCpp, request), json!({"prompt": "[GIVENNAME_1]"}));
        // Nothing to explain.
        let request = json!({"messages": [{"role": "user", "content": "Hi"}]});
        assert_eq!(run(Provider::OpenAi, request.clone()), request);
    }

    #[test]
    fn placeholders_are_restored_at_any_cut() {
        let outcome = outcome(&[("EMAIL_1", "é@x"), ("EMAIL_12", "b"), ("SURNAME_1", "[EMAIL_1]")]);
        let cases = [
            ("a [EMAIL_1] b", "a é@x b"),
            ("[EMAIL_12][EMAIL_1]", "bé@x"),
            // Not restored twice.
            ("[SURNAME_1]", "[EMAIL_1]"),
            (r"👋\[EMAIL\_1\]👋", "👋é@x👋"),
            ("**[email_1]** `[Email_1]`", "**é@x** `é@x`"),
            (r"C:\[EMAIL_1]\[EMAIL_1]", r"C:\é@x\é@x"),
            (r"\\[EMAIL\_1]", r"\\é@x"),
            // Not placeholders of the request.
            (
                "[EMAIL_2] [EMAIL_123] [EMAIL_01] [EMAIL_]",
                "[EMAIL_2] [EMAIL_123] [EMAIL_01] [EMAIL_]",
            ),
            ("[EMAIL 1] EMAIL_1 [EMAIL_1 [EMAIL_1)", "[EMAIL 1] EMAIL_1 [EMAIL_1 [EMAIL_1)"),
            (r"[[EMAIL_1]] \[x\] \\ [é] [", r"[é@x] \[x\] \\ [é] ["),
            (r"[EMAIL_1\", r"[EMAIL_1\"),
        ];
        for (text, expected) in cases {
            for first in 0..=text.len() {
                for second in first..=text.len() {
                    if text.is_char_boundary(first) && text.is_char_boundary(second) {
                        let deltas = [&text[..first], &text[first..second], &text[second..]];
                        assert_eq!(stream(&outcome, ANSWER, &deltas), expected, "{deltas:?}");
                    }
                }
            }
            let chars: Vec<_> = text.chars().map(String::from).collect();
            let chars: Vec<_> = chars.iter().map(String::as_str).collect();
            assert_eq!(stream(&outcome, ANSWER, &chars), expected);
            let mut complete = json!({"text": text});
            outcome.restore(&mut complete);
            assert_eq!(complete["text"], expected);
        }
    }

    #[test]
    fn text_is_not_held_longer_than_necessary() {
        let outcome = outcome(&[("EMAIL_1", "x")]);
        let mut filter = outcome.filter().unwrap();
        for (delta, expected) in [
            ("Hello", "Hello"),
            (" [", " "),
            ("E", ""),
            ("X", "[EX"),
            ("[EMAIL_2", "[EMAIL_2"),
            ("[S", "[S"),
            (" array[", " array"),
            ("0]", "[0]"),
            ("\\", ""),
            ("n[EMAIL_1", "\\n"),
            ("]", "x"),
        ] {
            assert_eq!(filter.text(ANSWER, delta), expected, "{delta}");
        }
        // Channels are independent.
        let other = Channel { index: 1, ..ANSWER };
        assert_eq!(filter.text(ANSWER, "[EMAIL"), "");
        assert_eq!(filter.text(other, "_1]"), "_1]");
        assert_eq!(filter.end(ANSWER), "[EMAIL");
        assert_eq!(filter.end(ANSWER), "");
    }

    #[test]
    fn values_are_escaped_in_json() {
        let value = "a\"b\\c\nd";
        let mut outcome = outcome(&[("PASSWORD_1", value)]);
        let arguments = Channel { kind: TextKind::ToolArguments, ..ANSWER };
        for text in [r#"{"p":"[PASSWORD_1]"}"#, r#"{"p":"\\[PASSWORD\\_1\\]"}"#] {
            for cut in 0..=text.len() {
                let restored = stream(&outcome, arguments, &[&text[..cut], &text[cut..]]);
                assert_eq!(serde_json::from_str::<Value>(&restored).unwrap(), json!({"p": value}));
            }
        }
        // The backslash of a path is kept.
        let restored = stream(&outcome, arguments, &[r#""C:\\[PASSWORD_1]""#]);
        assert_eq!(serde_json::from_str::<String>(&restored).unwrap(), format!("C:\\{value}"));

        let tool_value = Channel { kind: TextKind::ToolValue, ..ANSWER };
        let mut filter = outcome.filter().unwrap();
        assert_eq!(filter.text(tool_value, "[PASSWORD_1] ["), format!("{value} ["));

        let text = r#"{"p":"[PASSWORD_1]"}"#;
        assert_eq!(stream(&outcome, ANSWER, &[text]), text.replace("[PASSWORD_1]", value));
        outcome.json_answer = true;
        let restored = stream(&outcome, ANSWER, &[text]);
        assert_eq!(serde_json::from_str::<Value>(&restored).unwrap(), json!({"p": value}));
    }

    #[test]
    fn complete_responses_are_restored() {
        let mut outcome = outcome(&[("PASSWORD_1", "\"é")]);
        let p = "[PASSWORD_1]";
        let openai = json!({"choices": [{"message": {"content": p, "reasoning_content": p,
            "tool_calls": [{"function": {"name": "f", "arguments": "{\"a\":\"[PASSWORD_1]\"}"}}]}}]});
        let mut response = openai.clone();
        outcome.restore(&mut response);
        let message = &response["choices"][0]["message"];
        assert_eq!(message["content"], "\"é");
        assert_eq!(message["reasoning_content"], "\"é");
        assert_eq!(message["tool_calls"][0]["function"]["arguments"], r#"{"a":"\"é"}"#);

        let mut response = json!({"content": [
            {"type": "thinking", "thinking": p, "signature": "x"},
            {"type": "text", "text": p},
            {"type": "tool_use", "input": {"content": p, p: [p]}},
        ]});
        outcome.json_answer = true;
        outcome.restore(&mut response);
        assert_eq!(
            response,
            json!({"content": [
                {"type": "thinking", "thinking": p, "signature": "x"},
                {"type": "text", "text": "\\\"é"},
                {"type": "tool_use", "input": {"content": "\"é", "\"é": ["\"é"]}},
            ]})
        );

        let mut response = json!({
            "candidates": [{"content": {"parts": [{"text": p, "thought": true}, {"text": p},
                {"functionCall": {"name": "f", "args": {"a": p}}}]}}],
            "message": {"content": p, "tool_calls": [{"function": {"arguments": {"a": p}}}]},
        });
        outcome.restore(&mut response);
        assert_eq!(
            response,
            json!({
                "candidates": [{"content": {"parts": [{"text": "\"é", "thought": true},
                    {"text": "\\\"é"}, {"functionCall": {"name": "f", "args": {"a": "\"é"}}}]}}],
                "message": {"content": "\\\"é", "tool_calls": [{"function": {"arguments": {"a": "\"é"}}}]},
            })
        );
        assert!(Outcome::default().filter().is_none());
    }

    /// The pipeline of the gateway, for a stream cut at every byte.
    #[test]
    fn streams_are_restored() {
        let outcome = outcome(&[("EMAIL_1", "\"é\"@x"), ("GIVENNAME_1", "Zoé")]);
        let sse = |events: &[Value]| -> String {
            events.iter().map(|event| format!("data: {event}\n\n")).collect()
        };
        let openai = sse(&[
            json!({"choices": [{"index": 0, "delta": {"content": "Hi [GIVEN"}}]}),
            json!({"choices": [{"index": 0, "delta": {"content": "NAME_1] ["}}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "{\"a\":\"[EMA"}}]}}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "IL_1]\"}"}}]}}]}),
            json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
        ]);
        let anthropic = sse(&[
            json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "Hi [GIVENNAME_"}}),
            json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "1] ["}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "content_block_delta", "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "{\"a\":\"[EMAIL"}}),
            json!({"type": "content_block_delta", "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "_1]\"}"}}),
            json!({"type": "content_block_stop", "index": 1}),
        ]);
        let gemini = sse(&[
            json!({"candidates": [{"content": {"parts": [{"text": "Hi [GIVENNAME_1"}]}}]}),
            json!({"candidates": [{"content": {"parts": [{"text": "] ["},
                {"functionCall": {"name": "f", "args": {"a": "[EMAIL_1]"}}}]},
                "finishReason": "STOP"}]}),
        ]);
        let ollama = [
            json!({"message": {"content": "Hi [GIVENNAME"}, "done": false}),
            json!({"message": {"content": "_1] [", "tool_calls": [
                {"function": {"name": "f", "arguments": {"a": "[EMAIL_1]"}}}]}, "done": false}),
            json!({"message": {"content": ""}, "done": true}),
        ]
        .map(|event| format!("{event}\n"))
        .concat();

        for (provider, framing, stream) in [
            (Provider::OpenAi, Framing::Sse, &openai),
            (Provider::Anthropic, Framing::Sse, &anthropic),
            (Provider::Gemini, Framing::Sse, &gemini),
            (Provider::Ollama, Framing::NdJson, &ollama),
        ] {
            for cut in 0..=stream.len() {
                let mut pipeline = ResponseStream::native(provider, framing, 0, false)
                    .with_filter(outcome.filter().unwrap());
                let (start, end) = stream.as_bytes().split_at(cut);
                let mut out = Vec::new();
                for chunk in [start, end] {
                    let chunk = Bytes::copy_from_slice(chunk);
                    out.extend(pipeline.push(Some(chunk), false).unwrap().unwrap_or_default());
                }
                out.extend(pipeline.push(None, true).unwrap().unwrap_or_default());

                let (mut text, mut arguments) = (String::new(), String::new());
                for line in String::from_utf8(out).unwrap().lines() {
                    let line = line.strip_prefix("data: ").unwrap_or(line);
                    if !line.is_empty() {
                        let event: Value = serde_json::from_str(line).unwrap();
                        gather(&event, "", &mut text, &mut arguments);
                    }
                }
                assert_eq!(text, "Hi Zoé [", "{provider:?} {cut}");
                let arguments: Value = serde_json::from_str(&arguments).unwrap();
                assert_eq!(arguments, json!({"a": "\"é\"@x"}), "{provider:?} {cut}");
            }
        }
    }

    fn gather(value: &Value, name: &str, text: &mut String, arguments: &mut String) {
        match (name, value) {
            ("args" | "arguments", Value::Object(_)) => arguments.push_str(&value.to_string()),
            ("text" | "content", Value::String(value)) => text.push_str(value),
            ("arguments" | "partial_json", Value::String(value)) => arguments.push_str(value),
            (_, Value::Object(fields)) => {
                fields.iter().for_each(|(name, value)| gather(value, name, text, arguments));
            }
            (_, Value::Array(items)) => {
                items.iter().for_each(|item| gather(item, "", text, arguments));
            }
            _ => {}
        }
    }

    #[test]
    #[ignore = "needs the model"]
    fn real_detector() {
        check_real("");
        // Some types must be asked for.
        let finds_addresses = |yaml: &str| {
            let policy = real(yaml).unwrap();
            let mut request = json!({"prompt": "The address of the server is 192.168.12.34."});
            block_on(policy.analyze(Provider::LlamaCpp, &mut request)).unwrap();
            request.to_string().contains("[IPADDRESS_1]")
        };
        assert!(!finds_addresses(""));
        assert!(finds_addresses("types: {IPADDRESS: anonymize}"));

        let policy = real("timeout_seconds: 1").unwrap();
        let long = "Le comité se réunit chaque semaine pour suivre le projet. ".repeat(20_000);
        let start = Instant::now();
        let mut request = json!({"prompt": long});
        let refusal = block_on(policy.analyze(Provider::LlamaCpp, &mut request)).err();
        assert_eq!(refusal, Some(Refusal::Unavailable));
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
        let mut request = json!({"prompt": "é ".repeat(MAX_TEXT_BYTES / 3 + 1)});
        let refusal = block_on(policy.analyze(Provider::LlamaCpp, &mut request)).err();
        assert_eq!(refusal, Some(Refusal::TooLarge));
    }

    /// `PIISERVER_URL=... cargo test real_service -- --ignored`
    #[test]
    #[ignore = "needs piiserver"]
    fn real_service() {
        check_real(&format!("url: '{}'", std::env::var("PIISERVER_URL").unwrap()));
    }

    /// The detector is in the directory of the variable `BURGONET_PII_DIRECTORY`.
    fn real(yaml: &str) -> Result<Policy> {
        let directory = std::env::var_os("BURGONET_PII_DIRECTORY").unwrap_or_default().into();
        let conf = DetectionConf { directory, ..Default::default() };
        let policy = Policy::new(serde_yaml::from_str(&format!("{{{yaml}}}"))?, &conf)?;
        policy.check_service().map(|()| policy)
    }

    fn check_real(url: &str) {
        let real = |types: &str| real(&format!("types: {types}, {url}"));
        let policy = real("{CREDITCARDNUMBER: block, CITY: allow}").unwrap();
        let error = real("{CARD: block}").err().unwrap().to_string();
        assert!(error.contains("CARD,") && error.contains("CREDITCARDNUMBER"), "{error}");

        let email = "jean-rené.dupré@example.org";
        let original = json!({"messages": [
            {"role": "user", "content": format!("👋 Écris à {email}, qui habite à Bruxelles.")},
            {"role": "assistant", "content": null, "tool_calls": [{"id": "1", "type": "function",
                "function": {"name": "send", "arguments": json!({"email": email}).to_string()}}]},
            {"role": "tool", "tool_call_id": "1", "content": "Sent"},
        ]});
        let mut request = original.clone();
        let outcome = block_on(policy.analyze(Provider::OpenAi, &mut request)).unwrap();
        println!("{}: {request:#}", outcome.summary());
        assert!(!request.to_string().contains("example.org"));
        assert!(request.to_string().contains("Bruxelles"));
        let mut restored = request.clone();
        outcome.restore(&mut restored);
        assert_eq!(restored["messages"][1], original["messages"][0]);
        assert_eq!(restored["messages"][2], original["messages"][1]);

        let card = "My card is 4111 1111 1111 1111 and my name is Marie Martin";
        let mut request = json!({"messages": [{"role": "user", "content": card}]});
        let refusal = block_on(policy.analyze(Provider::OpenAi, &mut request)).err();
        assert_eq!(refusal, Some(Refusal::Blocked(vec!["CREDITCARDNUMBER".to_owned()])));

        let long = "Le comité se réunit chaque semaine pour suivre le projet. ".repeat(1000);
        let mut request = json!({"prompt": format!("{long} Contact : {email}")});
        let start = Instant::now();
        block_on(policy.analyze(Provider::LlamaCpp, &mut request)).unwrap();
        println!("{} bytes in {:?}", long.len(), start.elapsed());
        assert!(!request.to_string().contains("example.org"));
    }
}
