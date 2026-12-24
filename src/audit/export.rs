// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sends the records of the audit to other systems, as they are written.
//!
//! They are read from the storage, that also keeps the last one received by each system:
//! nothing is missing after an outage or a restart, but some can be sent twice.
use super::{Audit, Event, Row, time_of};
use crate::credentials::{self, Authorization, ExtensionConf, Extensions};
use crate::storage::Position;
use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue, header};
use log::{error, info, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use prometheus::{GaugeVec, IntCounterVec, register_gauge_vec, register_int_counter_vec};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use url::Url;
use uuid::Uuid;

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(60);
/// The storage has to know that the export goes on.
const HOLD_INTERVAL: Duration = Duration::from_secs(10);
const TIMEOUT: Duration = Duration::from_secs(30);
/// Of the records in the audit: they are longer once written for the other system.
const BATCH_BYTES: usize = 512 * 1024;
/// Many systems refuse more than 1 MB at once.
const BODY_BYTES: usize = 950_000;
const BATCH_RECORDS: usize = 500;

static SENT: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let help = "Audit records received by another system";
    register_int_counter_vec!("audit_export_records", help, &["export"]).unwrap()
});
static ERRORS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let help = "Failed exports of the audit, tried again";
    register_int_counter_vec!("audit_export_errors", help, &["export"]).unwrap()
});
static DELAY: LazyLock<GaugeVec> = LazyLock::new(|| {
    let help = "Age of the oldest audit record that has not been exported";
    register_gauge_vec!("audit_export_delay_seconds", help, &["export"]).unwrap()
});

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// An array of records, as in the API.
    Json,
    /// OpenTelemetry, as JSON over HTTP
    OtlpLogs,
    /// The requests only
    OtlpTraces,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ExportConf {
    /// Changing it starts a new export.
    pub name: String,
    pub url: String,
    pub format: ExportFormat,
    /// Their value can be a `$VARIABLE`.
    #[serde(default, skip_serializing)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing)]
    pub credentials: Option<ExtensionConf>,
    /// Whether the stored bodies are sent too.
    #[serde(default)]
    pub bodies: bool,
}

impl ExportConf {
    pub fn check(&self) -> Result<()> {
        let is_simple = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        ensure!(
            !self.name.is_empty() && self.name.bytes().all(is_simple),
            "the name {:?} must only have letters, digits, - and _",
            self.name
        );
        let url = Url::parse(&self.url).context("invalid url")?;
        ensure!(matches!(url.scheme(), "http" | "https"), "url must start with http(s)://");
        ensure!(!(self.bodies && self.format == ExportFormat::OtlpTraces), "traces have no bodies");
        Ok(())
    }
}

/// A record, and what proves its place in the audit
#[derive(Debug, Serialize)]
pub struct Exported {
    #[serde(flatten)]
    pub row: Row,
    pub hash: String,
    /// Records of the same chain follow each other.
    #[serde(skip_serializing_if = "is_first_chain")]
    pub chain: u32,
}

fn is_first_chain(chain: &u32) -> bool {
    *chain == 0
}

pub struct Exporter {
    conf: ExportConf,
    url: Url,
    headers: HeaderMap,
    authorization: Option<Authorization>,
    audit: Arc<Audit>,
}

impl Exporter {
    pub fn new(conf: &ExportConf, audit: Arc<Audit>, extensions: &Extensions) -> Result<Self> {
        let mut headers = HeaderMap::new();
        for (name, value) in &conf.headers {
            let value = match value.strip_prefix('$') {
                Some(variable) => std::env::var(variable)
                    .with_context(|| format!("environment variable {variable} not found"))?,
                None => value.clone(),
            };
            let mut value = HeaderValue::from_str(&value)
                .map_err(|_| anyhow!("header {name}: invalid characters"))?;
            value.set_sensitive(true);
            headers.insert(HeaderName::try_from(name).context("headers")?, value);
        }
        let json = HeaderValue::from_static("application/json");
        headers.entry(header::CONTENT_TYPE).or_insert(json);
        let authorization = match &conf.credentials {
            Some(conf) => Some(extensions.authorization(conf).context("credentials")?),
            None => None,
        };
        let url = Url::parse(&conf.url).context("invalid url")?;
        // Now: the records of the first outage must be sent too.
        audit.store.hold_export(&conf.name)?;
        let exporter = Self { conf: conf.clone(), url, headers, authorization, audit };
        SENT.with_label_values(&[&conf.name]);
        ERRORS.with_label_values(&[&conf.name]);
        DELAY.with_label_values(&[&conf.name]);
        Ok(exporter)
    }

    /// Runs something that waits for the storage.
    async fn with_audit<T: Send + 'static>(
        &self,
        task: impl FnOnce(&Audit, &str) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (audit, name) = (self.audit.clone(), self.conf.name.clone());
        tokio::task::spawn_blocking(move || task(&audit, &name)).await?
    }

    /// Sends the next records, if there are some and if no other instance does it.
    async fn send_next(&self, http: &reqwest::Client, oldest: &mut Option<u64>) -> Result<bool> {
        let bodies = self.conf.bodies;
        let next = self.with_audit(move |audit, name| {
            let Some(position) = audit.store.hold_export(name)? else { return Ok(None) };
            let (records, next) = audit.after(&position, BATCH_RECORDS, BATCH_BYTES, bodies)?;
            Ok(Some((position, records, next)))
        });
        let Some((position, mut records, mut next)) = next.await? else {
            *oldest = None;
            return Ok(false);
        };
        *oldest = records.iter().map(|record| record.row.id).min();
        if !records.is_empty() {
            let body = fitting_body(self.conf.format, &mut records, &position, &mut next)?;
            if let Some(body) = body {
                self.post(http, body).await?;
            }
        }
        if next != position {
            self.with_audit(move |audit, name| audit.store.save_export(name, &next)).await?;
        }
        *oldest = None;
        SENT.with_label_values(&[&self.conf.name]).inc_by(records.len() as u64);
        Ok(!records.is_empty())
    }

    async fn post(&self, http: &reqwest::Client, body: Vec<u8>) -> Result<()> {
        let mut request = http.post(self.url.clone()).headers(self.headers.clone());
        match &self.authorization {
            Some(Authorization::Token(credentials)) => {
                let token = credentials::token(&**credentials).await.context("credentials")?;
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            Some(Authorization::Signature(signer)) => {
                let headers = self.headers.iter();
                let headers = headers.map(|(name, value)| Ok((name.as_str(), value.to_str()?)));
                let headers = headers.collect::<Result<Vec<_>>>().context("headers")?;
                let signature = credentials::sign(&**signer, &self.url, &headers, &body);
                for (name, value) in signature.await.context("credentials")? {
                    request = request.header(name, value);
                }
            }
            None => {}
        }
        let request = request.body(body);
        // The address may contain a secret.
        let response = request.send().await.map_err(|e| anyhow::Error::from(e.without_url()))?;
        let status = response.status();
        let answer = response.text().await.unwrap_or_default();
        if !status.is_success() {
            let shown: String = answer.chars().take(300).collect();
            bail!("status {status}: {shown:?}");
        }
        // It must not be sent again, according to the protocol.
        let answer: Value = serde_json::from_str(&answer).unwrap_or_default();
        let partial = &answer["partialSuccess"];
        let count = |name: &str| match &partial[name] {
            Value::String(count) => count.parse().unwrap_or(0),
            count => count.as_u64().unwrap_or(0),
        };
        let rejected = count("rejectedLogRecords") + count("rejectedSpans");
        if self.conf.format != ExportFormat::Json && rejected > 0 {
            let reason = partial["errorMessage"].as_str().unwrap_or_default();
            warn!("Export {}: {rejected} records rejected: {reason:?}", self.conf.name);
        }
        Ok(())
    }

    async fn run(&self) -> Result<()> {
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            // The records must not go anywhere else.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("burgonet-gw/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let name = &self.conf.name;
        let mut retry = POLL_INTERVAL;
        let mut oldest = None;
        loop {
            let (mut pause, mut has_failed) = (POLL_INTERVAL, false);
            match self.send_next(&http, &mut oldest).await {
                Ok(has_sent) => {
                    if retry > POLL_INTERVAL {
                        info!("Export {name} of the audit: working again");
                    }
                    retry = POLL_INTERVAL;
                    if has_sent {
                        pause = Duration::ZERO;
                    }
                }
                Err(e) => {
                    has_failed = true;
                    retry = (retry * 2).min(MAX_DELAY);
                    pause = retry;
                    error!("Export {name} of the audit, tried again in {retry:?}: {e:#}");
                }
            }
            let age = oldest
                .map_or(0.0, |id| (chrono::Utc::now() - time_of(id)).as_seconds_f64().max(0.0));
            DELAY.with_label_values(&[name]).set(age);
            if has_failed {
                ERRORS.with_label_values(&[name]).inc();
            }
            while pause > HOLD_INTERVAL {
                tokio::time::sleep(HOLD_INTERVAL).await;
                pause -= HOLD_INTERVAL;
                // If it fails, so will the next export.
                let _ = self.with_audit(|audit, name| audit.store.hold_export(name)).await;
            }
            tokio::time::sleep(pause).await;
        }
    }
}

#[async_trait]
impl BackgroundService for Exporter {
    /// What is being sent at the end is sent again at the next start.
    async fn start(&self, mut shutdown: ShutdownWatch) {
        tokio::select! {
            result = self.run() => {
                if let Err(e) = result {
                    error!("Export {} of the audit stopped: {e:#}", self.conf.name);
                }
            }
            _ = shutdown.changed() => {}
        }
        let released = self.with_audit(|audit, name| {
            audit.store.release_export(name);
            Ok(())
        });
        let _ = released.await;
    }
}

/// Field of the records, and its name in the conventions of OpenTelemetry if there is one
const ATTRIBUTES: &[(&str, &str)] = &[
    ("event", "burgonet.event"),
    ("request_id", "burgonet.request_id"),
    ("user", "user.name"),
    ("groups", "user.roles"),
    ("client", "client.address"),
    ("location", "url.path"),
    ("requested_model", "gen_ai.request.model"),
    ("model", "gen_ai.response.model"),
    ("input_tokens", "gen_ai.usage.input_tokens"),
    ("output_tokens", "gen_ai.usage.output_tokens"),
    ("cost", "burgonet.cost"),
    ("status", "http.response.status_code"),
    ("refusal", "burgonet.refusal"),
    ("detail", "burgonet.detail"),
    ("server", "burgonet.mcp.server"),
    ("method", "mcp.method.name"),
    ("target", "burgonet.mcp.target"),
];

fn otlp_value(value: &Value) -> Value {
    match value {
        Value::Bool(value) => json!({"boolValue": value}),
        Value::Number(value) if value.is_f64() => json!({"doubleValue": value}),
        Value::Number(value) => json!({"intValue": value.to_string()}),
        Value::Array(values) => {
            json!({"arrayValue": {"values": values.iter().map(otlp_value).collect::<Vec<_>>()}})
        }
        Value::String(value) => json!({"stringValue": value}),
        other => json!({"stringValue": other.to_string()}),
    }
}

fn otlp_attributes(record: &Map<String, Value>) -> Vec<Value> {
    let known = ATTRIBUTES.iter().filter_map(|(field, name)| Some((*name, record.get(*field)?)));
    known.map(|(key, value)| json!({"key": key, "value": otlp_value(value)})).collect()
}

/// Parts of a `traceparent` header: trace, parent, and whether it is recorded.
fn parse_parent(value: &str) -> Option<(&str, &str, bool)> {
    let is_id = |id: &str, length: usize| {
        id.len() == length
            && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && id.bytes().any(|b| b != b'0')
    };
    let mut parts = value.split('-');
    let (version, trace, parent, flags) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if version != "00" || parts.next().is_some() || !is_id(trace, 32) || !is_id(parent, 16) {
        return None;
    }
    let flags = u8::from_str_radix(flags, 16).ok().filter(|_| flags.len() == 2)?;
    Some((trace, parent, flags & 1 == 1))
}

/// Whether a `traceparent` header of a client can be stored.
pub fn is_trace_parent(value: &str) -> bool {
    parse_parent(value).is_some()
}

/// The ids of a request that has no trace come from its own id, to find it easily.
struct Trace {
    trace: String,
    span: String,
    parent: Option<String>,
    is_sampled: bool,
}

impl Trace {
    fn of(row: &Row) -> Option<Self> {
        let id = Uuid::parse_str(&row.record.request_id).ok().filter(|id| !id.is_nil())?;
        let id = id.simple().to_string();
        let span = id[16..].to_owned();
        Some(match row.record.traceparent.as_deref().and_then(parse_parent) {
            Some((trace, parent, is_sampled)) => {
                Self { trace: trace.to_owned(), span, parent: Some(parent.to_owned()), is_sampled }
            }
            None => Self { trace: id, span, parent: None, is_sampled: true },
        })
    }
}

fn otlp_log(exported: &Exported) -> Result<Value> {
    let row = &exported.row;
    let record = serde_json::to_value(exported)?;
    let is_warning = row.record.refusal.is_some()
        || row.record.status >= 500
        || row.record.event == Event::McpSuspicious;
    let (number, text) = if is_warning { (13, "WARN") } else { (9, "INFO") };
    let time = (row.id * 1000).to_string();
    let mut log = json!({
        "timeUnixNano": time,
        "observedTimeUnixNano": time,
        "severityNumber": number,
        "severityText": text,
        "body": {"stringValue": record.to_string()},
        "attributes": otlp_attributes(record.as_object().context("not an object")?),
    });
    if let Some(trace) = Trace::of(row) {
        log["traceId"] = trace.trace.into();
        log["spanId"] = trace.span.into();
    }
    Ok(log)
}

fn otlp_span(exported: &Exported) -> Result<Option<Value>> {
    let row = &exported.row;
    let record = &row.record;
    if !matches!(record.event, Event::Request | Event::McpRequest) {
        return Ok(None);
    }
    let Some(trace) = Trace::of(row).filter(|trace| trace.is_sampled) else { return Ok(None) };
    let end = row.id * 1000;
    let start = end.saturating_sub(record.duration_ms * 1_000_000);
    let attributes = serde_json::to_value(record)?;
    let mut span = json!({
        "traceId": trace.trace,
        "spanId": trace.span,
        "name": record.location,
        // Server
        "kind": 2,
        "startTimeUnixNano": start.to_string(),
        "endTimeUnixNano": end.to_string(),
        "attributes": otlp_attributes(attributes.as_object().context("not an object")?),
        // The mistakes of the clients are not errors of the server.
        "status": if record.status >= 500 { json!({"code": 2}) } else { json!({}) },
    });
    if let Some(parent) = trace.parent {
        span["parentSpanId"] = parent.into();
    }
    Ok(Some(span))
}

/// Leaves out the last records, for the next request, until the body is small enough.
/// `next` is then the position after those that it contains.
fn fitting_body(
    format: ExportFormat,
    records: &mut Vec<Exported>,
    position: &Position,
    next: &mut Position,
) -> Result<Option<Vec<u8>>> {
    loop {
        let body = body(format, records)?.map(|body| serde_json::to_vec(&body)).transpose()?;
        let is_small = body.as_ref().is_none_or(|body| body.len() <= BODY_BYTES);
        if is_small || records.len() <= 1 {
            return Ok(body);
        }
        records.truncate(records.len() / 2);
        *next = position.clone();
        next.extend(records.iter().map(|record| (record.chain, record.row.id)));
    }
}

/// Body of the request, `None` if there is nothing to send.
fn body(format: ExportFormat, records: &[Exported]) -> Result<Option<Value>> {
    let version = env!("CARGO_PKG_VERSION");
    let resource = json!({"attributes": [
        {"key": "service.name", "value": {"stringValue": "burgonet-gateway"}},
        {"key": "service.version", "value": {"stringValue": version}},
    ]});
    let scope = json!({"name": "burgonet.audit", "version": version});
    Ok(match format {
        ExportFormat::Json => Some(serde_json::to_value(records)?),
        ExportFormat::OtlpLogs => {
            let logs = records.iter().map(otlp_log).collect::<Result<Vec<_>>>()?;
            Some(json!({"resourceLogs": [
                {"resource": resource, "scopeLogs": [{"scope": scope, "logRecords": logs}]}
            ]}))
        }
        ExportFormat::OtlpTraces => {
            let spans = records.iter().filter_map(|record| otlp_span(record).transpose());
            let spans = spans.collect::<Result<Vec<_>>>()?;
            (!spans.is_empty()).then(|| {
                json!({"resourceSpans": [
                    {"resource": resource, "scopeSpans": [{"scope": scope, "spans": spans}]}
                ]})
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Record, Refusal};
    use super::*;

    const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn exported(record: Record) -> Exported {
        let row = Row {
            id: 1_800_000_000_000_000,
            time: String::new(),
            record,
            request: None,
            response: None,
        };
        Exported { chain: 0, row, hash: "abc".to_owned() }
    }

    #[test]
    fn trace_parents() {
        assert_eq!(
            parse_parent(PARENT),
            Some(("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", true))
        );
        for wrong in [
            "",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
        ] {
            assert!(!is_trace_parent(wrong), "{wrong}");
        }
    }

    #[test]
    fn large_batches_are_divided() {
        let records = |count: u64, size: usize| {
            let record = |id| {
                let mut exported = exported(Record::default());
                exported.row.id = id;
                exported.row.request = Some("\"".repeat(size));
                exported
            };
            (1..=count).map(record).collect::<Vec<_>>()
        };
        let fit = |format, count, size| {
            let mut records = records(count, size);
            let position = [(0, 0), (1, 7)].into();
            let mut next = [(0, 1000), (1, 7)].into();
            let body = fitting_body(format, &mut records, &position, &mut next).unwrap().unwrap();
            assert_eq!(next[&1], 7);
            (records.len(), next[&0], body.len() <= BODY_BYTES)
        };
        assert_eq!(fit(ExportFormat::Json, 8, 1000), (8, 1000, true));
        assert_eq!(fit(ExportFormat::Json, 8, 100_000), (4, 4, true));
        // Quotes are written twice in a text: they take 4 bytes.
        assert_eq!(fit(ExportFormat::OtlpLogs, 8, 100_000), (2, 2, true));
        // Never blocked: the other system decides.
        assert_eq!(fit(ExportFormat::Json, 2, 600_000), (1, 1, false));
    }

    #[test]
    fn spans() {
        let request = Record {
            request_id: "11111111-2222-4333-8444-555555555555".to_owned(),
            location: "/openai/chat".to_owned(),
            model: Some("gpt".to_owned()),
            groups: vec!["it".to_owned()],
            input_tokens: 7,
            status: 200,
            duration_ms: 1500,
            ..Default::default()
        };
        let span = |record: Record| {
            let body = body(ExportFormat::OtlpTraces, &[exported(record)]).unwrap()?;
            Some(body["resourceSpans"][0]["scopeSpans"][0]["spans"][0].clone())
        };
        let alone = span(request.clone()).unwrap();
        assert_eq!(alone["traceId"], "11111111222243338444555555555555");
        assert_eq!(alone["spanId"], "8444555555555555");
        assert_eq!(alone["parentSpanId"], Value::Null);
        assert_eq!(alone["startTimeUnixNano"], "1799999998500000000");
        assert_eq!(alone["endTimeUnixNano"], "1800000000000000000");
        let attributes = alone["attributes"].as_array().unwrap();
        for expected in [
            json!({"key": "gen_ai.usage.input_tokens", "value": {"intValue": "7"}}),
            json!({"key": "gen_ai.response.model", "value": {"stringValue": "gpt"}}),
            json!({"key": "user.roles",
                "value": {"arrayValue": {"values": [{"stringValue": "it"}]}}}),
        ] {
            assert!(attributes.contains(&expected), "{attributes:?}");
        }

        let traceparent = Some(PARENT.to_owned());
        let child = span(Record { traceparent, status: 502, ..request.clone() }).unwrap();
        assert_eq!(child["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(child["parentSpanId"], "00f067aa0ba902b7");
        assert_eq!(child["spanId"], "8444555555555555");
        assert_eq!(child["status"]["code"], 2);

        let not_sampled = Some(PARENT.replace("-01", "-00"));
        assert!(span(Record { traceparent: not_sampled, ..request.clone() }).is_none());
        assert!(span(Record { event: Event::AuditSearch, ..request }).is_none());
    }

    #[test]
    fn logs() {
        let refused = Record {
            request_id: Uuid::nil().to_string(),
            refusal: Some(Refusal::Pii),
            ..Default::default()
        };
        let body = body(ExportFormat::OtlpLogs, &[exported(refused)]).unwrap().unwrap();
        let log = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(log["severityText"], "WARN");
        assert_eq!(log["traceId"], Value::Null);
        let record: Value =
            serde_json::from_str(log["body"]["stringValue"].as_str().unwrap()).unwrap();
        assert_eq!((&record["refusal"], &record["hash"]), (&json!("pii"), &json!("abc")));
    }

    #[test]
    fn settings() {
        let check = |settings: &str| {
            serde_yaml::from_str::<ExportConf>(&format!("{{{settings}}}")).unwrap().check()
        };
        check("name: siem, url: 'https://siem.eu/x', format: json").unwrap();
        for wrong in [
            "name: ../siem, url: 'https://siem.eu/x', format: json",
            "name: siem, url: 'ftp://siem.eu/x', format: json",
            "name: siem, url: 'https://siem.eu/x', format: otlp_traces, bodies: true",
        ] {
            assert!(check(wrong).is_err(), "{wrong}");
        }
    }
}
