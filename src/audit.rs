// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Audit of the requests: storage, retention, search and export. See docs/audit.md.
//!
//! Records are kept in one redb file per day (UTC), separate from the main database:
//! - a file whose records have all expired is deleted, which is immediate, gives the space
//!   back and leaves nothing readable in the free pages of a database;
//! - the metadata are searched without reading the bodies;
//! - neither the size nor the locks of the audit affect the authentication.
//!
//! Requests never wait for the disk: [`Audit::record`] puts the record in a bounded queue,
//! read by a thread that groups the commits.
mod export;

pub use export::{ExportConf, Exporter, is_trace_parent};

use crate::config::{AuditConf, ContentMode};
use crate::cost::Amount;
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Days, NaiveDate, NaiveTime, SecondsFormat, Utc};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use log::{error, info, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use prometheus::{IntCounter, register_int_counter};
use redb::backends::FileBackend;
use redb::{
    Builder, Database, DatabaseError, ReadOnlyDatabase, ReadTransaction, ReadableDatabase,
    ReadableTable, TableDefinition,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

type Hash = [u8; 32];

/// Id -> hash of the chain, and the [`Record`] in JSON.
const RECORDS: TableDefinition<u64, (&Hash, &[u8])> = TableDefinition::new("records");
/// Id -> bodies of the request and of the response, compressed.
const BODIES: TableDefinition<u64, (&[u8], &[u8])> = TableDefinition::new("bodies");
/// `previous`: last hash of the previous file.
const META: TableDefinition<&str, &Hash> = TableDefinition::new("meta");

const QUEUE_RECORDS: usize = 20_000;
const QUEUE_BYTES: usize = 64 * 1024 * 1024;
const BATCH_RECORDS: usize = 2_000;
/// Time left to other records to join a commit.
const BATCH_DELAY: Duration = Duration::from_millis(50);
const RETRY_DELAY: Duration = Duration::from_secs(2);
const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
/// Limit of what the shutdown, or somebody reading the audit, waits for.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);
const CACHE_BYTES: usize = 32 * 1024 * 1024;

/// A page of results stops there, even if it is not full.
const PAGE_TIME: Duration = Duration::from_secs(1);
const PAGE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;
const MAX_TEXT: usize = 1_000;

static WRITTEN: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("audit_records_written", "Audit records stored").unwrap()
});
static LOST: LazyLock<IntCounter> =
    LazyLock::new(|| register_int_counter!("audit_records_lost", "Audit records lost").unwrap());
static BODIES_LOST: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("audit_bodies_lost", "Audit records stored without their bodies").unwrap()
});
static WRITE_ERRORS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("audit_write_errors", "Failed writes of the audit, tried again").unwrap()
});

/// What a record is about.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// A request to a model.
    #[default]
    Request,
    /// Somebody read the audit itself.
    AuditSearch,
    AuditExport,
    AuditVerify,
    /// A message to an MCP server.
    McpRequest,
    /// A server offers something new.
    McpDefinition,
    /// An admin approved a definition, or removed one.
    McpApproval,
    McpRemoval,
    /// A user linked an account on a server, or it was removed.
    McpLink,
    McpUnlink,
    /// A server sent something that looks like an attack.
    McpSuspicious,
}

/// Why the gateway refused a request. The failures of the provider or of the gateway are not
/// refusals: they are described by the status and the detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Authentication,
    /// Unknown location.
    Location,
    /// Group in `disabled_groups`.
    Group,
    /// Too many requests.
    RateLimit,
    /// Too many tokens.
    TokenLimit,
    /// Too much cost.
    Quota,
    Model,
    InvalidBody,
    Blacklist,
    Pii,
    /// The service in charge of a check doesn't answer.
    CheckUnavailable,
    /// Web page that is not allowed to use the MCP servers.
    Origin,
    /// Missing, unknown, or of another user.
    Session,
    /// Not relayed.
    Method,
    /// Tool, prompt or resource that is not allowed, or doesn't exist.
    Access,
    /// The definition of the tool is not approved.
    Approval,
    /// The user has no account on the server, or it doesn't work any more.
    Account,
    /// The arguments of the tool break a rule.
    Arguments,
    /// The server sent something that looks like an attack.
    Suspicious,
}

/// Bodies of an exchange, as the provider saw them.
#[derive(Debug, Clone)]
pub enum Content {
    Original {
        request: Bytes,
        response: Bytes,
    },
    /// The request sent to the provider after the anonymization, and the response received
    /// *before* the original values are put back. Never give the original bodies here.
    Anonymized {
        request: Bytes,
        response: Bytes,
    },
}

/// A request, recorded once it is finished.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub event: Event,
    /// Same id as in the logs.
    pub request_id: String,
    /// `None` if the user is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Location of the model, or path of the endpoint, without its parameters.
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_model: Option<String>,
    /// Model used to answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// MCP server, method of the protocol, and name of the tool or prompt, or URI of the resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Status sent to the client, 0 if it left before.
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Refusal>,
    /// Detail of the refusal or failure, or parameters of a search in the audit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// In the currency of the configuration, `None` if the price is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost: Option<Amount>,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<IpAddr>,
    /// Sizes of the bodies, computed from `content` when they are 0.
    pub request_bytes: u64,
    pub response_bytes: u64,
    /// Header of the client, for the traces of OpenTelemetry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    /// Set by the audit from `content`.
    pub anonymized: bool,
    /// Set by the audit if the bodies were dropped because the queue was full.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub bodies_lost: bool,
    /// Only stored if the configuration says so. Always give it when
    /// [`Audit::wants_content`] is true.
    #[serde(skip)]
    pub content: Option<Content>,
}

/// A record read from the audit.
#[derive(Debug, Serialize)]
pub struct Row {
    /// Order of the records, and time of their end in microseconds.
    pub id: u64,
    pub time: String,
    #[serde(flatten)]
    pub record: Record,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Page {
    /// Newest first.
    pub records: Vec<Row>,
    /// Value of `before` that continues the search, `None` at the end. A page can have fewer
    /// records than asked, even none, and still not be the last one.
    pub next: Option<u64>,
}

/// Result of the verification of the hash chain.
#[derive(Debug, Default, Serialize)]
pub struct Verification {
    pub valid: bool,
    pub records: u64,
    pub first_day: Option<NaiveDate>,
    pub last_day: Option<NaiveDate>,
    /// Last hash. Keep it elsewhere to detect that the whole chain has been rewritten.
    pub head: Option<String>,
    pub error: Option<String>,
}

/// Selection of records, all of them by default.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub id: Option<u64>,
    /// Included, in microseconds.
    pub from: Option<u64>,
    /// Excluded, in microseconds.
    pub to: Option<u64>,
    pub event: Option<Event>,
    pub request_id: Option<String>,
    pub user: Option<String>,
    /// Requested or used model.
    pub model: Option<String>,
    pub server: Option<String>,
    pub target: Option<String>,
    /// First and last status.
    pub status: Option<(u16, u16)>,
    pub refusal: Option<RefusalFilter>,
    pub text: Option<TextFilter>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RefusalFilter {
    Any,
    Only(Refusal),
}

/// Text to find in the bodies, in lowercase.
#[derive(Debug, Clone)]
pub struct TextFilter {
    text: String,
    /// The same text inside a JSON string.
    escaped: String,
}

/// Parameters of a search or an export.
#[derive(Debug, Clone)]
pub struct Query {
    pub filter: Filter,
    pub before: Option<u64>,
    /// 100 by default. An export has no limit.
    pub limit: Option<usize>,
    /// Whether the bodies are returned.
    pub bodies: bool,
    pub format: Format,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    JsonLines,
    Csv,
}

struct Entry {
    time: DateTime<Utc>,
    record: Record,
    request: String,
    response: String,
    size: usize,
    /// Tells when the record is on the disk.
    written: Option<SyncSender<()>>,
}

enum Message {
    Entry(Box<Entry>),
    /// Wakes the writer up.
    Stop,
}

/// An open file.
struct Day {
    date: NaiveDate,
    db: Database,
}

/// State shared by the requests, the readers and the writer.
struct Shared {
    directory: PathBuf,
    /// The file being written. `None` while the disk fails.
    current: RwLock<Option<Arc<Day>>>,
    queued_bytes: AtomicUsize,
    stopping: AtomicBool,
}

pub struct Audit {
    shared: Arc<Shared>,
    queue: SyncSender<Message>,
    /// Until the thread is started.
    writer: Mutex<Option<Writer>>,
    /// Disconnected when the writer has finished.
    finished: Mutex<Receiver<()>>,
    content: Option<ContentMode>,
    max_body_size: usize,
    /// Time of the last error message about lost records.
    last_loss: AtomicI64,
}

impl Audit {
    /// Opens the audit, without starting to write: the server may still fork.
    pub fn open(conf: &AuditConf, directory: &Path) -> Result<Self> {
        if conf.retention_days == 0 {
            bail!("audit.retention_days must be positive");
        }
        for counter in [&WRITTEN, &LOST, &BODIES_LOST, &WRITE_ERRORS] {
            LazyLock::force(counter);
        }
        create_directory(directory)
            .with_context(|| format!("Unable to create {}", directory.display()))?;
        let shared = Arc::new(Shared {
            directory: directory.to_owned(),
            current: RwLock::default(),
            queued_bytes: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        });
        let (queue, receiver) = sync_channel(QUEUE_RECORDS);
        let (finish, finished) = sync_channel(0);
        let mut writer = Writer {
            shared: shared.clone(),
            receiver,
            retention: Days::new(conf.retention_days.into()),
            last_id: 0,
            head: Hash::default(),
            _finish: finish,
        };
        writer
            .open_latest()
            .with_context(|| format!("Unable to open the audit in {}", directory.display()))?;
        Ok(Audit {
            shared,
            queue,
            writer: Mutex::new(Some(writer)),
            finished: Mutex::new(finished),
            content: conf.content,
            max_body_size: conf.max_body_size,
            last_loss: AtomicI64::new(0),
        })
    }

    /// Starts the thread that writes the records.
    pub fn start(&self) {
        if let Some(writer) = self.writer.lock().unwrap().take() {
            std::thread::Builder::new()
                .name("audit".to_string())
                .spawn(move || writer.run())
                .expect("thread of the audit");
        }
    }

    /// Whether [`Record::content`] is used. Otherwise, the gateway doesn't have to keep the
    /// bodies in memory for the audit.
    pub fn wants_content(&self) -> bool {
        self.content != Some(ContentMode::None)
    }

    /// Records a finished request, without waiting for the disk.
    ///
    /// When the writer is late, the bodies are dropped first, then the records. Both are
    /// counted and logged.
    pub fn record(&self, record: Record) {
        if self.content.is_none() {
            log_as_text(&record);
        }
        self.enqueue(Utc::now(), record, None);
    }

    /// Records that somebody reads the audit. Fails if it can't be written on the disk: the
    /// audit must then not be shown. Blocks.
    pub fn record_access(&self, record: Record) -> Result<()> {
        self.record_all(vec![record]).context("The access to the audit can't be recorded")
    }

    /// Records what must have a trace before it is done. Blocks, and fails if a record can't be
    /// written on the disk.
    pub fn record_all(&self, records: Vec<Record>) -> Result<()> {
        let written: Vec<_> = records
            .into_iter()
            .map(|record| {
                let (sender, written) = sync_channel(1);
                self.enqueue(Utc::now(), record, Some(sender));
                written
            })
            .collect();
        written.iter().try_for_each(|written| written.recv_timeout(FLUSH_TIMEOUT))?;
        Ok(())
    }

    fn enqueue(&self, time: DateTime<Utc>, mut record: Record, written: Option<SyncSender<()>>) {
        let (request, response) = self.take_content(&mut record);
        // Values sent by the client
        let values = [&mut record.user, &mut record.requested_model, &mut record.detail];
        values.into_iter().flatten().for_each(limit_length);
        limit_length(&mut record.location);

        let bodies = request.len() + response.len();
        let mut entry = Entry { time, record, request, response, size: 0, written };
        let queued = &self.shared.queued_bytes;
        if bodies > 0 && queued.fetch_add(bodies, Ordering::Relaxed) + bodies > QUEUE_BYTES {
            queued.fetch_sub(bodies, Ordering::Relaxed);
            BODIES_LOST.inc();
            self.report_loss();
            entry.record.bodies_lost = true;
            (entry.request, entry.response) = (String::new(), String::new());
        } else {
            entry.size = bodies;
        }

        match self.queue.try_send(Message::Entry(Box::new(entry))) {
            Ok(()) => {}
            Err(TrySendError::Full(message) | TrySendError::Disconnected(message)) => {
                if let Message::Entry(entry) = message {
                    queued.fetch_sub(entry.size, Ordering::Relaxed);
                }
                LOST.inc();
                self.report_loss();
            }
        }
    }

    /// Returns the bodies to store.
    fn take_content(&self, record: &mut Record) -> (String, String) {
        let (request, response) = match record.content.take() {
            Some(Content::Original { request, response }) => (request, response),
            Some(Content::Anonymized { request, response }) => {
                record.anonymized = true;
                (request, response)
            }
            None => return Default::default(),
        };
        if record.request_bytes == 0 {
            record.request_bytes = request.len() as u64;
        }
        if record.response_bytes == 0 {
            record.response_bytes = response.len() as u64;
        }
        // A request refused for its personal data must not end up in the audit.
        let refused_pii = !record.anonymized
            && matches!(record.refusal, Some(Refusal::Pii | Refusal::CheckUnavailable));
        if self.content != Some(ContentMode::Full) || refused_pii {
            return Default::default();
        }
        (shorten(&request, self.max_body_size), shorten(&response, self.max_body_size))
    }

    /// Logs the losses, at most every 10 seconds.
    fn report_loss(&self) {
        let now = Utc::now().timestamp();
        let last = self.last_loss.load(Ordering::Relaxed);
        if now - last >= 10
            && self
                .last_loss
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            error!(
                "The audit can't follow the requests: {} records lost and {} stored without \
                 their bodies since the start",
                LOST.get(),
                BODIES_LOST.get()
            );
        }
    }

    /// Writes the queued records, once the server has stopped.
    pub fn close(&self) {
        self.start();
        self.shared.stopping.store(true, Ordering::Release);
        // If the queue is full, the writer is not waiting for a message.
        let _ = self.queue.try_send(Message::Stop);
        let finished = self.finished.lock().unwrap().recv_timeout(FLUSH_TIMEOUT);
        if finished == Err(RecvTimeoutError::Timeout) {
            error!("The last records of the audit could not be written in {FLUSH_TIMEOUT:?}");
        }
    }
}

#[async_trait]
impl BackgroundService for Audit {
    async fn start(&self, _shutdown: ShutdownWatch) {
        Audit::start(self);
    }
}

/// The lines written before the audit was stored, for the installations that use them.
fn log_as_text(record: &Record) {
    let Record { request_id: id, user, location, .. } = record;
    if let Some(user) = user {
        info!(target: "audit", "{id} User {user:?} accessed location {location}");
    }
    if let Some(
        Content::Original { request, response } | Content::Anonymized { request, response },
    ) = &record.content
    {
        let line = |body: &[u8]| String::from_utf8_lossy(body).replace('\n', "");
        info!(target: "audit", "{id} Request ### {}", line(request));
        if !response.is_empty() {
            info!(target: "audit", "{id} Response ### {} {}", record.status, line(response));
        }
    }
}

fn limit_length(text: &mut String) {
    if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
        text.truncate(end);
        text.push('…');
    }
}

/// Keeps the start and the end of a long body: the last message of a conversation is at the end.
fn shorten(body: &[u8], max: usize) -> String {
    if body.len() <= max {
        return String::from_utf8_lossy(body).into_owned();
    }
    let (start, end) = (&body[..max / 2], &body[body.len() - (max - max / 2)..]);
    format!(
        "{}\n[... {} bytes not stored ...]\n{}",
        String::from_utf8_lossy(start),
        body.len() - max,
        String::from_utf8_lossy(end)
    )
}

fn create_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Hash of a record, which depends on all the previous ones.
fn chain(previous: &Hash, id: u64, record: &[u8], (request, response): (&[u8], &[u8])) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(previous);
    hasher.update(id.to_be_bytes());
    for part in [record, request, response] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn hex(hash: &Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn compress(text: &str) -> Vec<u8> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(text.as_bytes()).and_then(|()| encoder.finish()).expect("write in memory")
}

fn decompress(data: &[u8]) -> Result<String> {
    let mut text = String::new();
    if !data.is_empty() {
        DeflateDecoder::new(data).read_to_string(&mut text)?;
    }
    Ok(text)
}

fn time_of(id: u64) -> DateTime<Utc> {
    let time = i64::try_from(id).ok().and_then(DateTime::from_timestamp_micros);
    time.unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// Day of the file that contains a record.
fn date_of(id: u64) -> NaiveDate {
    time_of(id).date_naive()
}

/// A record ready to be inserted.
struct Prepared {
    id: u64,
    record: Vec<u8>,
    /// Compressed bodies.
    request: Vec<u8>,
    response: Vec<u8>,
    written: Option<SyncSender<()>>,
}

struct Writer {
    shared: Arc<Shared>,
    receiver: Receiver<Message>,
    retention: Days,
    last_id: u64,
    /// Hash of the last record written.
    head: Hash,
    /// Dropped with the writer.
    _finish: SyncSender<()>,
}

impl Writer {
    fn run(mut self) {
        let mut batch = VecDeque::new();
        let mut next_purge = Instant::now();
        loop {
            let stopping = self.shared.stopping.load(Ordering::Acquire);
            if batch.is_empty() {
                if !stopping && Instant::now() >= next_purge {
                    if let Err(e) = self.purge(Utc::now().date_naive()) {
                        error!("Unable to purge the audit: {e:#}");
                    }
                    next_purge = Instant::now() + PURGE_INTERVAL;
                }
                self.fill(&mut batch, stopping, next_purge);
                if batch.is_empty() {
                    if stopping {
                        return;
                    }
                    continue;
                }
            }
            if let Err(e) = self.write(&mut batch) {
                WRITE_ERRORS.inc();
                // A database refuses everything after an error: open it again.
                *self.shared.current.write().unwrap() = None;
                if stopping {
                    let lost = batch.len() + self.receiver.try_iter().count();
                    LOST.inc_by(lost as u64);
                    error!("Unable to write the audit, about {lost} records lost: {e:#}");
                    return;
                }
                error!("Unable to write the audit, {} records waiting: {e:#}", batch.len());
                let retry = Instant::now() + RETRY_DELAY;
                while Instant::now() < retry && !self.shared.stopping.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    /// Waits for a record, then for those that can be written with it.
    fn fill(&mut self, batch: &mut VecDeque<Prepared>, stopping: bool, until: Instant) {
        let mut deadline = if stopping { Instant::now() } else { until };
        while batch.len() < BATCH_RECORDS {
            let timeout = deadline.saturating_duration_since(Instant::now());
            let Ok(Message::Entry(entry)) = self.receiver.recv_timeout(timeout) else {
                return;
            };
            let urgent = entry.written.is_some();
            batch.push_back(self.prepare(*entry));
            if urgent {
                return;
            }
            if batch.len() == 1 && !stopping {
                deadline = Instant::now() + BATCH_DELAY;
            }
        }
    }

    fn prepare(&mut self, entry: Entry) -> Prepared {
        self.shared.queued_bytes.fetch_sub(entry.size, Ordering::Relaxed);
        // Always increasing, even if the clock goes back.
        self.last_id = (entry.time.timestamp_micros().max(0) as u64).max(self.last_id + 1);
        Prepared {
            id: self.last_id,
            record: serde_json::to_vec(&entry.record).expect("serializable record"),
            request: compress(&entry.request),
            response: compress(&entry.response),
            written: entry.written,
        }
    }

    /// Writes the records and removes them from the batch, with one commit per file.
    fn write(&mut self, batch: &mut VecDeque<Prepared>) -> Result<()> {
        while let Some(first) = batch.front() {
            let day = self.open_day(date_of(first.id))?;
            let stored = last_record(&day.db.begin_read()?)?.map_or(0, |(id, _)| id);
            let count = batch.iter().take_while(|entry| date_of(entry.id) <= day.date).count();
            let mut head = self.head;

            let txn = day.db.begin_write()?;
            {
                let mut records = txn.open_table(RECORDS)?;
                let mut bodies = txn.open_table(BODIES)?;
                // The commit of a previous attempt may have succeeded despite its error.
                for entry in batch.iter().take(count).filter(|entry| entry.id > stored) {
                    let content = (&entry.request[..], &entry.response[..]);
                    head = chain(&head, entry.id, &entry.record, content);
                    records.insert(entry.id, (&head, &entry.record[..]))?;
                    if content != (&[], &[]) {
                        bodies.insert(entry.id, content)?;
                    }
                }
            }
            txn.commit()?;
            self.head = head;
            WRITTEN.inc_by(count as u64);
            for entry in batch.drain(..count) {
                if let Some(written) = entry.written {
                    let _ = written.send(());
                }
            }
        }
        Ok(())
    }

    /// Continues the most recent file, or starts the one of today.
    fn open_latest(&mut self) -> Result<()> {
        let today = Utc::now().date_naive();
        if let Some(latest) = self.shared.days()?.pop() {
            if latest > today {
                error!("The audit has records of {latest}, in the future: check the clock");
            }
            let day = self.open_file(latest)?;
            *self.shared.current.write().unwrap() = Some(Arc::new(day));
        }
        self.open_day(today)?;
        Ok(())
    }

    /// Returns the file of a day, or a later one: files are never written after the next one.
    fn open_day(&mut self, date: NaiveDate) -> Result<Arc<Day>> {
        let current = self.shared.current.read().unwrap().clone();
        if let Some(day) = current {
            if day.date >= date {
                return Ok(day);
            }
            info!(target: "audit", "Hash of the audit at the end of {}: {}", day.date, hex(&self.head));
        }
        *self.shared.current.write().unwrap() = None;
        let latest = self.shared.days()?.pop();
        let day = Arc::new(self.open_file(latest.map_or(date, |latest| latest.max(date)))?);
        *self.shared.current.write().unwrap() = Some(day.clone());
        Ok(day)
    }

    /// Opens a file to write in it, and continues its chain.
    fn open_file(&mut self, date: NaiveDate) -> Result<Day> {
        let path = self.shared.path(date);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path).with_context(|| format!("{}", path.display()))?;
        let db = Builder::new()
            .set_cache_size(CACHE_BYTES)
            .create_with_backend(FileBackend::new(file))
            .with_context(|| format!("{}", path.display()))?;

        let txn = db.begin_write()?;
        {
            txn.open_table(RECORDS)?;
            txn.open_table(BODIES)?;
            let mut meta = txn.open_table(META)?;
            if meta.get("previous")?.is_none() {
                meta.insert("previous", &self.head)?;
            }
        }
        txn.commit()?;

        // The ids stay in the day of their file, even if the clock goes back.
        self.last_id = self.last_id.max(start_of(date));
        let txn = db.begin_read()?;
        match last_record(&txn)? {
            Some((id, hash)) => {
                self.last_id = self.last_id.max(id);
                self.head = hash;
            }
            None => self.head = previous_hash(&txn)?,
        }
        Ok(Day { date, db })
    }

    /// Deletes the files whose records have all expired.
    fn purge(&mut self, today: NaiveDate) -> Result<()> {
        // Carries the chain on if there has been no request for a long time.
        let current = self.open_day(today)?.date;
        let Some(limit) = today.checked_sub_days(self.retention) else {
            return Ok(());
        };
        for date in self.shared.days()? {
            if date < limit && date < current {
                fs::remove_file(self.shared.path(date))?;
                info!("Audit of {date} deleted, its retention period is over");
            }
        }
        Ok(())
    }
}

/// Smaller than the ids of a day
fn start_of(date: NaiveDate) -> u64 {
    date.and_time(NaiveTime::MIN).and_utc().timestamp_micros().max(0) as u64
}

fn last_record(txn: &ReadTransaction) -> Result<Option<(u64, Hash)>> {
    let records = txn.open_table(RECORDS)?;
    let last = records.last()?;
    Ok(last.map(|(id, value)| (id.value(), *value.value().0)))
}

fn previous_hash(txn: &ReadTransaction) -> Result<Hash> {
    let meta = txn.open_table(META)?;
    let hash = meta.get("previous")?.ok_or_else(|| anyhow!("no previous hash"))?;
    Ok(*hash.value())
}

/// A file open to be read.
enum Reader {
    Current(Arc<Day>),
    Past(ReadOnlyDatabase),
}

impl Reader {
    fn begin_read(&self) -> Result<ReadTransaction> {
        Ok(match self {
            Reader::Current(day) => day.db.begin_read()?,
            Reader::Past(db) => db.begin_read()?,
        })
    }
}

impl Shared {
    fn path(&self, date: NaiveDate) -> PathBuf {
        self.directory.join(format!("{date}.redb"))
    }

    /// Days that have a file, in order.
    fn days(&self) -> Result<Vec<NaiveDate>> {
        let mut days = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            days.extend(
                name.to_str()
                    .and_then(|name| name.strip_suffix(".redb"))
                    .and_then(|date| date.parse::<NaiveDate>().ok()),
            );
        }
        days.sort();
        Ok(days)
    }

    /// Returns `None` if the file has been purged.
    fn reader(&self, date: NaiveDate) -> Result<Option<Reader>> {
        let path = self.path(date);
        let start = Instant::now();
        loop {
            if let Some(day) = self.current.read().unwrap().as_ref()
                && day.date == date
            {
                return Ok(Some(Reader::Current(day.clone())));
            }
            match Builder::new().set_cache_size(CACHE_BYTES).open_read_only(&path) {
                Ok(db) => return Ok(Some(Reader::Past(db))),
                Err(_) if !path.exists() => return Ok(None),
                // The writer is opening or closing it.
                Err(DatabaseError::DatabaseAlreadyOpen) if start.elapsed() < FLUSH_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                // The disk failed on that day: opening it for writing repairs it.
                Err(DatabaseError::RepairAborted) if start.elapsed() < FLUSH_TIMEOUT => {
                    drop(Database::open(&path)?);
                }
                Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
            }
        }
    }
}

impl Audit {
    /// Returns the records of a selection, newest first. Blocks, for about a second at most.
    ///
    /// The cursor is the id of a record: neither the new records nor the purge move the pages.
    pub fn search(&self, query: &Query) -> Result<Page> {
        let filter = &query.filter;
        let first = filter.id.max(filter.from).unwrap_or(0);
        let end = [filter.id.map(|id| id.saturating_add(1)), filter.to, query.before];
        let end = end.into_iter().flatten().min().unwrap_or(u64::MAX);
        let mut page = Page::default();
        if first >= end {
            return Ok(page);
        }

        let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
        let start = Instant::now();
        let mut bytes = 0;
        // The last record seen, or the start of the last file: never without progress.
        let mut last_seen = None;
        let is_full = |page: &Page, bytes: usize| {
            page.records.len() >= limit || bytes > PAGE_BYTES || start.elapsed() > PAGE_TIME
        };
        let (first_day, last_day) = (date_of(first), date_of(end - 1));
        for date in self.shared.days()?.into_iter().rev() {
            if date < first_day || date > last_day {
                continue;
            }
            let Some(reader) = self.shared.reader(date)? else { continue };
            let txn = reader.begin_read()?;
            let records = txn.open_table(RECORDS)?;
            let bodies = txn.open_table(BODIES)?;
            for entry in records.range(first..end)?.rev() {
                if last_seen.is_some() && is_full(&page, bytes) {
                    page.next = last_seen;
                    return Ok(page);
                }
                let (id, value) = entry?;
                let id = id.value();
                last_seen = Some(id);
                let Ok(record) = serde_json::from_slice::<Record>(value.value().1) else {
                    warn!("Record {id} of the audit can't be read");
                    continue;
                };
                if !filter.matches(&record) {
                    continue;
                }
                let mut row = Row {
                    id,
                    time: time_of(id).to_rfc3339_opts(SecondsFormat::Millis, true),
                    record,
                    request: None,
                    response: None,
                };
                if (query.bodies || filter.text.is_some())
                    && let Some(content) = bodies.get(id)?
                {
                    let (request, response) = content.value();
                    row.request = Some(decompress(request)?);
                    row.response = Some(decompress(response)?);
                }
                if let Some(text) = &filter.text {
                    let bodies = [&row.request, &row.response];
                    if !bodies.into_iter().flatten().any(|body| text.is_in(body)) {
                        continue;
                    }
                }
                if !query.bodies {
                    (row.request, row.response) = (None, None);
                }
                bytes += value.value().1.len();
                bytes += [&row.request, &row.response]
                    .into_iter()
                    .flatten()
                    .map(String::len)
                    .sum::<usize>();
                page.records.push(row);
            }
        }
        Ok(page)
    }

    /// Id of the last record, or the start of the current file if it is empty.
    fn last_id(&self) -> Result<u64> {
        let Some(date) = self.shared.days()?.pop() else { return Ok(0) };
        let Some(reader) = self.shared.reader(date)? else { return Ok(0) };
        let last = last_record(&reader.begin_read()?)?;
        Ok(last.map_or(start_of(date), |(id, _)| id))
    }

    /// Returns the records that follow another one, oldest first, and the id after which to
    /// continue. Blocks.
    fn after(
        &self,
        id: u64,
        max_records: usize,
        max_bytes: usize,
        bodies: bool,
    ) -> Result<(Vec<export::Exported>, u64)> {
        let mut found = Vec::new();
        let (mut last, mut bytes) = (id, 0);
        for date in self.shared.days()? {
            if date < date_of(id) {
                continue;
            }
            // The files before this one are over: they will not be opened again.
            last = last.max(start_of(date));
            let Some(reader) = self.shared.reader(date)? else { continue };
            let txn = reader.begin_read()?;
            let contents = txn.open_table(BODIES)?;
            for entry in txn.open_table(RECORDS)?.range(id.saturating_add(1)..)? {
                let (id, value) = entry?;
                let (id, (hash, record)) = (id.value(), value.value());
                let content = if bodies { contents.get(id)? } else { None };
                let (request, response) = match &content {
                    Some(content) => {
                        let (request, response) = content.value();
                        (Some(decompress(request)?), Some(decompress(response)?))
                    }
                    None => (None, None),
                };
                let texts = [&request, &response].into_iter().flatten();
                let size = record.len() + texts.map(String::len).sum::<usize>();
                if found.len() >= max_records || (!found.is_empty() && bytes + size > max_bytes) {
                    return Ok((found, last));
                }
                (last, bytes) = (id, bytes + size);
                let Ok(record) = serde_json::from_slice::<Record>(record) else {
                    warn!("Record {id} of the audit can't be read");
                    continue;
                };
                let time = time_of(id).to_rfc3339_opts(SecondsFormat::Millis, true);
                let row = Row { id, time, record, request, response };
                found.push(export::Exported { row, hash: hex(hash) });
            }
        }
        Ok((found, last))
    }

    /// Checks the hash chain of the stored days. Blocks, and reads everything.
    pub fn verify(&self) -> Result<Verification> {
        let mut result = Verification::default();
        let mut head: Option<Hash> = None;
        for date in self.shared.days()? {
            let Some(reader) = self.shared.reader(date)? else {
                if head.is_none() {
                    continue; // Purged in the meantime
                }
                result.error = Some(format!("{date}: the file has disappeared"));
                return Ok(result);
            };
            result.first_day.get_or_insert(date);
            result.last_day = Some(date);
            let txn = reader.begin_read()?;
            let previous = previous_hash(&txn)?;
            // The start of the oldest file can't be checked: the days before it are purged.
            if head.is_some_and(|head| head != previous) {
                result.error = Some(format!("{date}: doesn't follow the previous file"));
                return Ok(result);
            }
            let mut hash = previous;
            let records = txn.open_table(RECORDS)?;
            let bodies = txn.open_table(BODIES)?;
            for entry in records.iter()? {
                let (id, value) = entry?;
                let (id, (stored, record)) = (id.value(), value.value());
                let content = bodies.get(id)?;
                let content = content.as_ref().map_or((&[][..], &[][..]), |c| c.value());
                hash = chain(&hash, id, record, content);
                if hash != *stored {
                    result.error = Some(format!("{date}: record {id} or its predecessor changed"));
                    return Ok(result);
                }
                result.records += 1;
            }
            head = Some(hash);
        }
        result.valid = true;
        result.head = head.as_ref().map(hex);
        Ok(result)
    }
}

impl Filter {
    /// Checks everything except the period and the text.
    fn matches(&self, record: &Record) -> bool {
        let is = |expected: &Option<String>, values: &[Option<&str>]| {
            expected.as_deref().is_none_or(|expected| values.contains(&Some(expected)))
        };
        self.event.is_none_or(|event| record.event == event)
            && is(&self.request_id, &[Some(&record.request_id)])
            && is(&self.user, &[record.user.as_deref()])
            && is(&self.model, &[record.model.as_deref(), record.requested_model.as_deref()])
            && is(&self.server, &[record.server.as_deref()])
            && is(&self.target, &[record.target.as_deref()])
            && self.status.is_none_or(|(min, max)| (min..=max).contains(&record.status))
            && self.refusal.is_none_or(|refusal| match refusal {
                RefusalFilter::Any => record.refusal.is_some(),
                RefusalFilter::Only(refusal) => record.refusal == Some(refusal),
            })
    }
}

impl TextFilter {
    fn new(text: &str) -> Self {
        let text = text.to_lowercase();
        let escaped = serde_json::to_string(&text).expect("serializable text");
        TextFilter { escaped: escaped[1..escaped.len() - 1].to_owned(), text }
    }

    fn is_in(&self, body: &str) -> bool {
        let body = decode_unicode(body).to_lowercase();
        body.contains(&self.text) || body.contains(&self.escaped)
    }
}

/// Decodes `\u00e9`: many clients escape the accents.
fn decode_unicode(json: &str) -> Cow<'_, str> {
    if !json.contains("\\u") {
        return Cow::Borrowed(json);
    }
    let mut decoded = String::with_capacity(json.len());
    let mut rest = json;
    while let Some(start) = rest.find("\\u") {
        decoded.push_str(&rest[..start]);
        rest = &rest[start..];
        let mut units = Vec::new();
        while let Some(unit) = rest
            .strip_prefix("\\u")
            .and_then(|digits| digits.get(..4))
            .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_hexdigit()))
            .and_then(|digits| u16::from_str_radix(digits, 16).ok())
        {
            units.push(unit);
            rest = &rest[6..];
        }
        if units.is_empty() {
            decoded.push_str("\\u");
            rest = &rest[2..];
        }
        decoded.push_str(&String::from_utf16_lossy(&units));
    }
    decoded.push_str(rest);
    Cow::Owned(decoded)
}

/// Reads a value as in the JSON of a [`Record`].
fn parse_name<T: serde::de::DeserializeOwned>(value: &str) -> Option<T> {
    serde_json::from_value(value.into()).ok()
}

/// Reads an RFC 3339 time, or a day, which is included in the period.
fn parse_time(value: &str, is_end: bool) -> Option<u64> {
    let time = match value.parse::<NaiveDate>() {
        Ok(date) => {
            let date = if is_end { date.succ_opt()? } else { date };
            date.and_time(NaiveTime::MIN).and_utc()
        }
        Err(_) => DateTime::parse_from_rfc3339(value).ok()?.to_utc(),
    };
    u64::try_from(time.timestamp_micros()).ok()
}

/// Reads a status such as `403`, or a class such as `4xx`.
fn parse_status(value: &str) -> Option<(u16, u16)> {
    if let Some(class) = value.strip_suffix("xx") {
        let class = class.parse::<u16>().ok().filter(|class| (1..=5).contains(class))?;
        return Some((class * 100, class * 100 + 99));
    }
    value.parse().ok().map(|status| (status, status))
}

impl Query {
    /// Reads the parameters of the URL. A mistake must not widen the selection: unknown
    /// parameters are refused.
    pub fn parse(query: &str) -> Result<Self, String> {
        let mut result = Query {
            filter: Filter::default(),
            before: None,
            limit: None,
            bodies: false,
            format: Format::JsonLines,
        };
        let filter = &mut result.filter;
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if value.is_empty() {
                continue;
            }
            let text = || Some(value.clone().into_owned());
            let valid = match &*name {
                "id" => set(&mut filter.id, value.parse().ok()),
                "from" => set(&mut filter.from, parse_time(&value, false)),
                "to" => set(&mut filter.to, parse_time(&value, true)),
                "event" => set(&mut filter.event, parse_name(&value)),
                "request_id" => set(&mut filter.request_id, text()),
                "user" => set(&mut filter.user, text()),
                "model" => set(&mut filter.model, text()),
                "server" => set(&mut filter.server, text()),
                "target" => set(&mut filter.target, text()),
                "status" => set(&mut filter.status, parse_status(&value)),
                "refusal" if value == "any" => set(&mut filter.refusal, Some(RefusalFilter::Any)),
                "refusal" => set(&mut filter.refusal, parse_name(&value).map(RefusalFilter::Only)),
                "text" => set(&mut filter.text, Some(TextFilter::new(&value))),
                "before" => set(&mut result.before, value.parse().ok()),
                "limit" => match value.parse() {
                    Ok(limit @ 1..=MAX_LIMIT) => {
                        result.limit = Some(limit);
                        true
                    }
                    _ => false,
                },
                "bodies" => match value.parse() {
                    Ok(bodies) => {
                        result.bodies = bodies;
                        true
                    }
                    Err(_) => false,
                },
                "format" => match &*value {
                    "jsonl" => true,
                    "csv" => {
                        result.format = Format::Csv;
                        true
                    }
                    _ => false,
                },
                _ => return Err(format!("Unknown parameter {name}")),
            };
            if !valid {
                return Err(format!("Invalid {name}"));
            }
        }
        Ok(result)
    }
}

/// Sets a parameter, and tells whether it is valid.
fn set<T>(target: &mut Option<T>, value: Option<T>) -> bool {
    *target = value;
    target.is_some()
}

impl Format {
    pub fn content_type(self) -> &'static str {
        match self {
            Format::JsonLines => "application/x-ndjson",
            Format::Csv => "text/csv; charset=utf-8",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::JsonLines => "jsonl",
            Format::Csv => "csv",
        }
    }

    pub fn header(self) -> String {
        const COLUMNS: &str = "id,time,event,request_id,user,groups,location,requested_model,\
            model,status,refusal,detail,input_tokens,output_tokens,cost,duration_ms,client,\
            request_bytes,response_bytes,anonymized,bodies_lost,request,response,\
            server,method,target\r\n";
        if self == Format::Csv { COLUMNS.to_string() } else { String::new() }
    }

    pub fn write(self, rows: &[Row]) -> String {
        let mut output = String::new();
        for row in rows {
            match self {
                Format::JsonLines => {
                    output.push_str(&serde_json::to_string(row).expect("serializable record"));
                    output.push('\n');
                }
                Format::Csv => write_csv(&mut output, row),
            }
        }
        output
    }
}

/// Quotes a text for CSV. Spreadsheets would run a text such as `=HYPERLINK(...)`: a quote is
/// added before it, as recommended by OWASP.
fn csv_text(text: &str) -> String {
    let is_formula = text
        .trim_start_matches([' ', '\u{a0}', '\u{feff}'])
        .starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '|', '%', '＝', '＋', '－', '＠']);
    let prefix = if is_formula { "'" } else { "" };
    format!("\"{prefix}{}\"", text.replace('"', "\"\""))
}

fn write_csv(output: &mut String, row: &Row) {
    let name = |value: serde_json::Result<serde_json::Value>| {
        value.ok().and_then(|value| value.as_str().map(str::to_owned)).unwrap_or_default()
    };
    let record = &row.record;
    let text = |value: &Option<String>| csv_text(value.as_deref().unwrap_or_default());
    let cells = [
        row.id.to_string(),
        row.time.clone(),
        name(serde_json::to_value(record.event)),
        csv_text(&record.request_id),
        text(&record.user),
        csv_text(&record.groups.join(", ")),
        csv_text(&record.location),
        text(&record.requested_model),
        text(&record.model),
        record.status.to_string(),
        record.refusal.map(|r| name(serde_json::to_value(r))).unwrap_or_default(),
        text(&record.detail),
        record.input_tokens.to_string(),
        record.output_tokens.to_string(),
        record.cost.map(|cost| cost.to_string()).unwrap_or_default(),
        record.duration_ms.to_string(),
        record.client.map(|client| client.to_string()).unwrap_or_default(),
        record.request_bytes.to_string(),
        record.response_bytes.to_string(),
        record.anonymized.to_string(),
        record.bodies_lost.to_string(),
        text(&row.request),
        text(&row.response),
        text(&record.server),
        text(&record.method),
        text(&record.target),
    ];
    output.push_str(&cells.join(","));
    output.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(directory: &Path, yaml: &str) -> Audit {
        Audit::open(&serde_yaml::from_str(yaml).unwrap(), directory).unwrap()
    }

    fn record(user: &str) -> Record {
        Record {
            user: Some(user.to_string()),
            location: "/chat".to_string(),
            model: Some("m".to_string()),
            status: 200,
            ..Default::default()
        }
    }

    fn with_content(user: &str, request: &str, response: &str) -> Record {
        let (request, response) = (request.to_owned().into(), response.to_owned().into());
        Record { content: Some(Content::Original { request, response }), ..record(user) }
    }

    fn search(audit: &Audit, query: &str) -> Page {
        audit.search(&Query::parse(query).unwrap()).unwrap()
    }

    fn users(page: &Page) -> Vec<&str> {
        page.records.iter().map(|row| row.record.user.as_deref().unwrap()).collect()
    }

    fn time(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    /// Changes a file behind the back of the audit, which must be closed.
    fn tamper(directory: &Path, date: &str, change: impl FnOnce(&redb::WriteTransaction)) {
        let db = Database::open(directory.join(format!("{date}.redb"))).unwrap();
        let txn = db.begin_write().unwrap();
        change(&txn);
        txn.commit().unwrap();
    }

    #[test]
    fn records_are_kept_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "content: full");
        audit.start();
        for user in ["alice", "bob"] {
            audit.record(with_content(user, "Déjà vu?", "Yes"));
        }
        audit.record_access(record("eve")).unwrap();
        assert_eq!(users(&search(&audit, "")), ["eve", "bob", "alice"]);
        for _ in 0..500 {
            audit.record(record("last"));
        }
        audit.close();
        drop(audit);

        let audit = open(dir.path(), "content: full");
        assert_eq!(search(&audit, "user=last&limit=1000").records.len(), 500);
        let page = search(&audit, "user=bob&bodies=true");
        let row = &page.records[0];
        assert_eq!(row.request.as_deref(), Some("Déjà vu?"));
        assert_eq!(row.response.as_deref(), Some("Yes"));
        assert_eq!((row.record.request_bytes, row.record.response_bytes), (10, 3));
        assert!(search(&audit, "user=bob").records[0].request.is_none());
        let result = audit.verify().unwrap();
        assert!(result.valid && result.records == 503, "{result:?}");
    }

    #[test]
    fn export_continues_where_it_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "content: full");
        let start = audit.last_id().unwrap();
        for user in ["a", "b", "c"] {
            audit.record(with_content(user, "question", "answer"));
        }
        audit.close();
        let after = |id, records, bytes, bodies| {
            let (found, next) = audit.after(id, records, bytes, bodies).unwrap();
            let users: Vec<_> = found.iter().map(|e| e.row.record.user.clone().unwrap()).collect();
            (users.concat(), next, found)
        };
        let (users, next, found) = after(start, 2, 1_000_000, true);
        assert_eq!((&*users, next), ("ab", found[1].row.id));
        assert_eq!(found[0].row.request.as_deref(), Some("question"));
        let (users, next, found) = after(next, 2, 1_000_000, false);
        assert_eq!(users, "c");
        assert!(found[0].row.request.is_none());
        assert_eq!(Some(&found[0].hash), audit.verify().unwrap().head.as_ref());
        assert_eq!(after(next, 2, 1_000_000, false).0, "");
        // One at least, whatever its size
        assert_eq!(after(start, 9, 1, false).0, "a");
        // Files that are over are not read again.
        assert_eq!(after(0, 0, 0, false).1, start_of(date_of(start)));
        assert_eq!(audit.last_id().unwrap(), next);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join("a/audit");
        let audit = open(&directory, "{}");
        let file = audit.shared.path(audit.shared.days().unwrap()[0]);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&directory), mode(&file)), (0o700, 0o600));
    }

    #[test]
    fn only_allowed_content_is_stored() {
        let stored = |yaml: &str, record: Record| {
            let dir = tempfile::tempdir().unwrap();
            let audit = open(dir.path(), yaml);
            audit.record(record);
            audit.close();
            let row = search(&audit, "bodies=true").records.pop().unwrap();
            assert_eq!(row.record.request_bytes, 7);
            (row.request, row.response, row.record.anonymized)
        };
        let secret = || with_content("alice", "s\u{e9}cret", "answer");
        let request = Some("sécret".to_string());
        assert_eq!(stored("{}", secret()), (None, None, false));
        assert_eq!(stored("content: none", secret()), (None, None, false));
        let answer = Some("answer".to_string());
        assert_eq!(stored("content: full", secret()), (request.clone(), answer, false));

        // The personal data that made the gateway refuse the request
        let refused = |content| Record { refusal: Some(Refusal::Pii), content, ..record("a") };
        assert_eq!(stored("content: full", refused(secret().content)), (None, None, false));
        let anonymized = Content::Anonymized { request: "[NAME]!".into(), response: Bytes::new() };
        let expected = (Some("[NAME]!".to_string()), Some(String::new()), true);
        assert_eq!(stored("content: full", refused(Some(anonymized))), expected);
    }

    #[test]
    fn long_values_are_shortened() {
        assert_eq!(shorten(b"0123456789", 10), "0123456789");
        assert_eq!(shorten(b"0123456789", 4), "01\n[... 6 bytes not stored ...]\n89");
        assert!(shorten("é".repeat(9).as_bytes(), 5).contains("13 bytes not stored"));
        let mut text = "é".repeat(MAX_TEXT);
        limit_length(&mut text);
        assert_eq!(text.chars().count(), MAX_TEXT);
        text.push_str("abc");
        limit_length(&mut text);
        assert_eq!(text.chars().count(), MAX_TEXT + 1);
    }

    #[test]
    fn filters() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "content: full");
        let day =
            |day, record| audit.enqueue(time(&format!("2030-01-{day}T12:00:00Z")), record, None);
        day("01", with_content("alice", r#"{"text": "Un caf\u00e9 \"noir\""}"#, "\\u12 ok"));
        let requested_model = Some("other".to_string());
        day(
            "02",
            Record { requested_model, status: 403, refusal: Some(Refusal::Model), ..record("bob") },
        );
        let request_id = "42".to_string();
        day(
            "03",
            Record { request_id, status: 429, refusal: Some(Refusal::Quota), ..record("carol") },
        );
        day("04", Record { event: Event::AuditSearch, model: None, ..record("eve") });
        audit.close();

        for (query, expected) in [
            ("", &["eve", "carol", "bob", "alice"][..]),
            ("event=request&limit=2", &["carol", "bob"]),
            ("user=alice", &["alice"]),
            ("user=ali", &[]),
            ("model=other", &["bob"]),
            ("model=m", &["carol", "bob", "alice"]),
            ("status=403", &["bob"]),
            ("status=4xx", &["carol", "bob"]),
            ("refusal=any", &["carol", "bob"]),
            ("refusal=quota", &["carol"]),
            ("request_id=42", &["carol"]),
            ("from=2030-01-02&to=2030-01-03", &["carol", "bob"]),
            ("from=2030-01-02T12:00:00Z&to=2030-01-03T12:00:00Z", &["bob"]),
            ("from=2030-01-02T13:00:00%2B01:00&to=2030-01-02", &["bob"]),
            ("from=2030-01-03&to=2030-01-02", &[]),
            ("text=CAF%C3%89+%22noir", &["alice"]),
            ("text=%5Cu12", &["alice"]),
            ("text=caf%C3%A9&user=bob", &[]),
        ] {
            assert_eq!(users(&search(&audit, query)), expected, "{query}");
        }
        let id = search(&audit, "user=bob").records[0].id;
        assert_eq!(users(&search(&audit, &format!("id={id}"))), ["bob"]);
        assert_eq!(search(&audit, "user=bob").records[0].time, "2030-01-02T12:00:00.000Z");

        for query in [
            "usr=bob",
            "id=x",
            "from=yesterday",
            "status=6xx",
            "refusal=other",
            "event=login",
            "limit=0",
            "limit=1001",
            "bodies=1",
            "format=xml",
            "before=-1",
        ] {
            assert!(Query::parse(query).is_err(), "{query}");
        }
        assert_eq!(users(&search(&audit, "before=18446744073709551615&limit=1")), ["eve"]);
    }

    #[test]
    fn pages_are_stable() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "{}");
        audit.start();
        let start = time("2030-01-01T23:59:59.990Z");
        for i in 0..50 {
            let time = start + Duration::from_millis(i / 3);
            audit.enqueue(time, record(&format!("user{i}")), None);
        }
        audit.record_access(record("sync")).unwrap();
        let expected: Vec<_> = (0..50).rev().map(|i| format!("user{i}")).collect();
        let (mut found, mut query) = (Vec::new(), "to=2030-01-02&limit=7".to_string());
        loop {
            let page = search(&audit, &query);
            found.extend(users(&page).into_iter().filter(|u| *u != "sync").map(str::to_owned));
            // New records don't move the pages.
            audit.record_access(record("sync")).unwrap();
            match page.next {
                Some(next) => query = format!("limit=7&before={next}"),
                None => break,
            }
        }
        assert_eq!(found, expected);
        audit.close();
        assert!(audit.verify().unwrap().valid);
    }

    #[test]
    fn expired_days_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "retention_days: 2");
        let mut writer = audit.writer.lock().unwrap().take().unwrap();
        let mut batch = VecDeque::new();
        let mut add = |writer: &mut Writer, day: &str| {
            let (time, record) = (time(&format!("2030-01-{day}T12:00:00Z")), record(day));
            let [request, response] = [String::new(), String::new()];
            let entry = Entry { time, record, request, response, size: 0, written: None };
            batch.push_back(writer.prepare(entry));
            writer.write(&mut batch).unwrap();
        };
        for day in ["01", "02", "03"] {
            add(&mut writer, day);
        }
        let purge = |writer: &mut Writer, date: &str| {
            writer.purge(date.parse().unwrap()).unwrap();
            let result = audit.verify().unwrap();
            assert!(result.valid, "{result:?}");
            users(&search(&audit, "")).join(" ")
        };
        // Records are kept for at least two days.
        assert_eq!(purge(&mut writer, "2030-01-03"), "03 02 01");
        assert_eq!(purge(&mut writer, "2030-01-04"), "03 02");
        let head = audit.verify().unwrap().head;
        // Without any request in the meantime, the chain goes on.
        assert_eq!(purge(&mut writer, "2030-02-01"), "");
        assert_eq!(audit.shared.days().unwrap(), ["2030-02-01".parse().unwrap()]);
        assert_eq!(audit.verify().unwrap().head, head);

        // The clock goes back: the order is kept.
        add(&mut writer, "05");
        assert_eq!(audit.shared.days().unwrap().len(), 1);
        assert_eq!(users(&search(&audit, "from=2030-02-01")), ["05"]);
        assert!(audit.verify().unwrap().valid);
    }

    #[test]
    fn changes_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "content: full");
        for day in 1..=3 {
            for user in ["alice", "bob"] {
                let time = time(&format!("2030-01-0{day}T12:00:00Z"));
                audit.enqueue(time, with_content(user, "question", "answer"), None);
            }
        }
        audit.close();
        assert!(audit.verify().unwrap().valid);
        let ids: Vec<_> = search(&audit, "").records.iter().map(|row| row.id).collect();
        drop(audit);

        let backup = fs::read(dir.path().join("2030-01-02.redb")).unwrap();
        let check = |expected: &str| {
            let result = open(dir.path(), "{}").verify().unwrap();
            assert!(!result.valid && result.error.unwrap().contains(expected), "{expected}");
            fs::write(dir.path().join("2030-01-02.redb"), &backup).unwrap();
        };
        let id = ids[2];
        tamper(dir.path(), "2030-01-02", |txn| {
            let mut records = txn.open_table(RECORDS).unwrap();
            let (hash, json) = {
                let value = records.get(id).unwrap().unwrap();
                let (hash, json) = value.value();
                (*hash, String::from_utf8(json.to_vec()).unwrap().replace("bob", "eve"))
            };
            records.insert(id, (&hash, json.as_bytes())).unwrap();
        });
        check(&id.to_string());
        tamper(dir.path(), "2030-01-02", |txn| {
            txn.open_table(BODIES).unwrap().remove(id).unwrap();
        });
        check(&id.to_string());
        // The last record of a day
        tamper(dir.path(), "2030-01-02", |txn| {
            txn.open_table(RECORDS).unwrap().remove(id).unwrap();
        });
        check("2030-01-03: doesn't follow");
        fs::remove_file(dir.path().join("2030-01-02.redb")).unwrap();
        check("2030-01-03: doesn't follow");
        assert!(open(dir.path(), "{}").verify().unwrap().valid);
    }

    #[test]
    fn disk_errors_are_retried() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "{}");
        audit.start();
        // The file of the next day can't be created.
        let blocker = dir.path().join("2100-01-01.redb");
        let errors = WRITE_ERRORS.get();
        audit.enqueue(time("2099-12-31T12:00:00Z"), record("before"), None);
        let is_open = |date: &str| {
            let current = audit.shared.current.read().unwrap();
            current.as_ref().is_some_and(|day| day.date.to_string() == date)
        };
        while !is_open("2099-12-31") {
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::create_dir(&blocker).unwrap();
        audit.enqueue(time("2100-01-01T12:00:00Z"), record("after"), None);
        while WRITE_ERRORS.get() == errors {
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir(&blocker).unwrap();
        audit.record_access(record("access")).unwrap();
        assert_eq!(users(&search(&audit, "")), ["access", "after", "before"]);
        audit.close();
        assert!(audit.verify().unwrap().valid);
    }

    #[test]
    fn full_queue() {
        let dir = tempfile::tempdir().unwrap();
        let audit = open(dir.path(), "{content: full, max_body_size: 10000000}");
        let (lost, bodies_lost) = (LOST.get(), BODIES_LOST.get());
        let body = "x".repeat(10_000_000);
        // The thread is not started: nothing is read from the queue.
        for _ in 0..QUEUE_RECORDS + 5 {
            let small =
                audit.shared.queued_bytes.load(Ordering::Relaxed) + 10_000_000 > QUEUE_BYTES;
            let sent_body = if small && BODIES_LOST.get() > bodies_lost { "" } else { &body };
            audit.record(with_content("alice", sent_body, ""));
        }
        // Counters are shared with the other tests, which lose nothing.
        assert_eq!((LOST.get() - lost, BODIES_LOST.get() - bodies_lost), (5, 1));
        audit.close();
        assert_eq!(audit.shared.queued_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(audit.verify().unwrap().records, QUEUE_RECORDS as u64);
        assert_eq!(search(&audit, "text=xx&limit=1000").records.len(), 6);
        // After the end
        audit.record(record("late"));
        assert_eq!(LOST.get() - lost, 6);
    }

    #[test]
    fn exports() {
        let row = Row {
            id: 1,
            time: "2030-01-01T00:00:00.000Z".to_string(),
            record: Record {
                detail: Some("a \"b\",\r\nc".to_string()),
                refusal: Some(Refusal::RateLimit),
                client: Some("::1".parse().unwrap()),
                ..record("=HYPERLINK(\"http://evil\")")
            },
            request: Some(" @SUM(A1)".to_string()),
            response: None,
        };
        let line = Format::Csv.write(std::slice::from_ref(&row));
        assert_eq!(
            line,
            "1,2030-01-01T00:00:00.000Z,request,\"\",\"'=HYPERLINK(\"\"http://evil\"\")\",\"\",\
             \"/chat\",\"\",\"m\",200,rate_limit,\"a \"\"b\"\",\r\nc\",0,0,,0,::1,0,0,false,false,\
             \"' @SUM(A1)\",\"\",\"\",\"\",\"\"\r\n"
        );
        let cells = |line: &str| line.matches(',').count();
        // One comma is in the detail.
        assert_eq!(cells(&Format::Csv.header()), cells(&line) - 1);
        for formula in ["+1", "-1", "@a", "\t=1", "\r=1", "\n=1", "＝1"] {
            assert!(csv_text(formula).starts_with("\"'"), "{formula:?}");
        }
        assert_eq!(csv_text("a=1"), "\"a=1\"");

        let json = Format::JsonLines.write(&[row]);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["refusal"], "rate_limit");
        assert_eq!(value["user"], "=HYPERLINK(\"http://evil\")");
        assert_eq!(value["request"], " @SUM(A1)");
        assert!(json.ends_with("}\n") && value.get("response").is_none());
    }

    #[test]
    fn escaped_unicode() {
        for (json, text) in [
            (r"caf\u00e9", "café"),
            (r"\ud83d\ude00!", "😀!"),
            (r"\ud83d", "\u{fffd}"),
            (r"a\u12", r"a\u12"),
            (r"\u00é9", r"\u00é9"),
            (r"\u+123", r"\u+123"),
            ("é", "é"),
        ] {
            assert_eq!(decode_unicode(json), text, "{json}");
        }
    }

    /// Checks that the time of a page doesn't depend on the volume. For a real measure:
    /// `AUDIT_RECORDS=1000000 cargo test --release audit::tests::volume -- --nocapture`
    #[test]
    fn volume() {
        let count = std::env::var("AUDIT_RECORDS").map_or(50_000, |n| n.parse().unwrap());
        const DAYS: usize = 10;
        let dir = tempfile::tempdir().unwrap();
        let mut audit = open(dir.path(), "content: full");
        let step = |name: &str, start: Instant| eprintln!("{name}: {:?}", start.elapsed());

        let start = Instant::now();
        let mut writer = audit.writer.lock().unwrap().take().unwrap();
        let mut batch = VecDeque::new();
        let day = Duration::from_secs(86_400);
        for i in 0..count {
            let question = format!("Question {i} about the invoice {}. ", i * 7919 % 100_003);
            let content = [r#"{"model": "m", "messages": [{"role": "user", "content": ""#, "\"}]}"];
            let entry = Entry {
                time: time("2030-01-01T00:00:00Z") + day * DAYS as u32 / count as u32 * i as u32,
                record: Record {
                    request_id: format!("{i:036}"),
                    groups: vec!["it".to_string(), "hr".to_string()],
                    requested_model: Some("m".to_string()),
                    client: Some("192.0.2.1".parse().unwrap()),
                    ..record(&format!("user{}", i % 1000))
                },
                request: format!("{}{}{}", content[0], question.repeat(30), content[1]),
                response: question.repeat(15),
                size: 0,
                written: None,
            };
            batch.push_back(writer.prepare(entry));
            if batch.len() == BATCH_RECORDS || i == count - 1 {
                writer.write(&mut batch).unwrap();
            }
        }
        step(&format!("{count} records written"), start);
        let size: u64 =
            fs::read_dir(dir.path()).unwrap().map(|f| f.unwrap().metadata().unwrap().len()).sum();
        eprintln!("{} bytes per record", size / count as u64);

        // Every request goes through this.
        audit = open_again(audit, writer, dir.path());
        audit.start();
        let bodies = "x".repeat(4000);
        let start = Instant::now();
        for _ in 0..1000 {
            audit.record(with_content("new", &bodies, &bodies));
        }
        eprintln!("record(): {:?} per call", start.elapsed() / 1000);

        let mut slowest = Duration::ZERO;
        let mut run = |query: &str| {
            let (start, mut pages, mut found) = (Instant::now(), 0, 0);
            let mut query = Query::parse(query).unwrap();
            loop {
                let page_start = Instant::now();
                let page = audit.search(&query).unwrap();
                slowest = slowest.max(page_start.elapsed());
                (pages, found) = (pages + 1, found + page.records.len());
                query.before = page.next;
                if page.next.is_none() || found == 100 {
                    return (found, pages, start.elapsed());
                }
            }
        };
        for (query, expected) in [
            ("to=2030-01-31", 100),
            ("user=user7&to=2030-01-31&limit=50", 100.min(count / 1000)),
            ("user=nobody", 0),
            ("from=2030-01-05&to=2030-01-05&user=nobody", 0),
            ("text=invoice+4242.&to=2030-01-05&limit=1000", 0),
        ] {
            let (found, pages, elapsed) = run(query);
            eprintln!("{query}: {found} found, {pages} pages, {elapsed:?}");
            assert!(found == expected || query.starts_with("text"), "{query}: {found}");
        }
        eprintln!("slowest page: {slowest:?}");
        assert!(slowest < PAGE_TIME * 5, "{slowest:?}");

        let start = Instant::now();
        assert!(audit.verify().unwrap().valid);
        step("verification", start);
        audit.close();
        if let Ok(target) = std::env::var("AUDIT_KEEP") {
            fs::rename(dir.keep(), target).unwrap();
        }
    }

    /// Restarts with the clock of the last records.
    fn open_again(audit: Audit, writer: Writer, directory: &Path) -> Audit {
        drop((audit, writer));
        let start = Instant::now();
        let audit = open(directory, "content: full");
        eprintln!("start: {:?}", start.elapsed());
        audit
    }
}
