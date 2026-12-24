//! End-to-end tests: run the real binary against a local mock of the provider
//! and of the PII service.
#[path = "gateway/mcp.rs"]
mod mcp;

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use reqwest::blocking::{Client, RequestBuilder, Response};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The gateway, or a program that replaces it: the extensions run the same tests.
fn program() -> String {
    std::env::var("BURGONET_TEST_PROGRAM")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_burgonet-gw").to_owned())
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

const OPENAI: &str = include_str!("fixtures/streams/openai.sse");
const ANTHROPIC: &str = include_str!("fixtures/streams/anthropic.sse");
const GEMINI: &str = include_str!("fixtures/streams/gemini.sse");
const OLLAMA: &str = include_str!("fixtures/streams/ollama.ndjson");

struct Gateway {
    process: Child,
    dir: tempfile::TempDir,
    http: Client,
    port: u16,
    admin_port: u16,
    metrics_port: u16,
    chat_port: u16,
    provider: Arc<Provider>,
}

/// A request received by the mock
#[derive(Clone)]
struct Received {
    path: String,
    headers: String,
    body: Value,
}

/// State of the mock provider
#[derive(Default)]
struct Provider {
    requests: Mutex<Vec<Received>>,
    /// Lets the `/gated` streams go on after their first event.
    released: AtomicBool,
    /// The gateway has closed the connection during a stream.
    abandoned: AtomicBool,
}

impl Provider {
    /// Requests received on a path since the last call
    fn take(&self, path: &str) -> Vec<Received> {
        let mut requests = self.requests.lock().unwrap();
        let (taken, others) =
            std::mem::take(&mut *requests).into_iter().partition(|r| r.path.starts_with(path));
        *requests = others;
        taken
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Below the ephemeral ports: the system could give those to another connection
/// before the gateway listens.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Answers according to the path, and echoes the received headers.
fn mock_response(path: &str, headers: &[String], body: &[u8]) -> (u16, &'static str, Vec<u8>) {
    let usage = json!({
        "choices": [{"index": 0, "finish_reason": "stop",
            "message": {"role": "assistant", "content": "Hello"}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
        "path": path,
        "headers": headers,
    });
    // What the user wrote, as the provider sees it
    let request: Value = serde_json::from_slice(body).unwrap_or_default();
    let messages = request["messages"].as_array().into_iter().flatten();
    let last = messages.last().map(|m| match &m["content"] {
        Value::String(text) => text.clone(),
        blocks => blocks[0]["text"].as_str().unwrap_or_default().to_owned(),
    });
    match path.split('?').next().unwrap() {
        "/service/labels" => {
            (200, "", br#"{"labels": ["SURNAME", "CREDITCARDNUMBER", "EMAIL"]}"#.to_vec())
        }
        "/service/analyze" => {
            let find = |text: &str| -> Vec<Value> {
                let found = [
                    ("Duss\u{e9}", "SURNAME"),
                    ("Peeters", "SURNAME"),
                    ("4111 1111", "CREDITCARDNUMBER"),
                ];
                let spans = found.iter().filter_map(|(value, label)| {
                    let start = text[..text.find(value)?].chars().count();
                    let end = start + value.chars().count();
                    Some(json!({"start": start, "end": end, "label": label}))
                });
                spans.collect()
            };
            let texts = request["texts"].as_array().unwrap().iter();
            let results: Vec<_> =
                texts.map(|text| json!({"spans": find(text.as_str().unwrap())})).collect();
            (200, "", json!({ "results": results }).to_string().into_bytes())
        }
        "/parrot" => {
            let mut response = usage;
            response["choices"][0]["message"]["content"] = json!(format!("Re: {}", last.unwrap()));
            (200, "", response.to_string().into_bytes())
        }
        "/parrot-claude" => {
            let response = json!({
                "usage": {"input_tokens": 3, "output_tokens": 5}, "stop_reason": "end_turn",
                "content": [{"type": "text", "text": format!("Re: {}", last.unwrap())}]});
            (200, "", response.to_string().into_bytes())
        }
        "/parrot-error" => {
            let error = json!({"error": {"message": format!("Bad: {}", last.unwrap())}});
            (400, "", error.to_string().into_bytes())
        }
        "/pii" => {
            let request: Value = serde_json::from_slice(body).unwrap();
            let text = STANDARD.decode(request["text"].as_str().unwrap()).unwrap();
            let found = String::from_utf8(text).unwrap().contains("Dusse");
            (if found { 400 } else { 200 }, "", b"{}".to_vec())
        }
        "/anthropic" => {
            let response = json!({
                "usage": {
                    "input_tokens": 3, "output_tokens": 5,
                    "cache_creation_input_tokens": 10, "cache_read_input_tokens": 100},
                "content": [{"type": "text", "text": "Hello"}],
                "stop_reason": "end_turn",
                "headers": headers,
            });
            (200, "", response.to_string().into_bytes())
        }
        "/gemini:generateContent" => {
            let response = json!({
                "candidates": [{"content": {"parts": [
                    {"text": "Hmm", "thought": true}, {"text": "Hello"}]}, "finishReason": "STOP"}],
                "usageMetadata": {
                    "promptTokenCount": 3, "candidatesTokenCount": 5, "thoughtsTokenCount": 40},
            });
            (200, "", response.to_string().into_bytes())
        }
        "/ollama" => {
            let response = json!({
                "message": {"role": "assistant", "content": "Hello"},
                "done": true, "done_reason": "stop", "prompt_eval_count": 3, "eval_count": 5});
            (200, "", response.to_string().into_bytes())
        }
        "/v1/embeddings" => {
            let data = json!([{"object": "embedding", "index": 0, "embedding": [0.1, -0.25]}]);
            let usage = json!({"prompt_tokens": 4, "total_tokens": 4});
            let response = json!({"object": "list", "data": data, "usage": usage});
            (200, "", response.to_string().into_bytes())
        }
        "/invalid" => {
            (400, "", br#"{"error":{"type":"invalid_request_error","message":"Bad"}}"#.to_vec())
        }
        "/broken" => (503, "Retry-After: 7\r\n", b"<html>Maintenance</html>".to_vec()),
        "/hang" => {
            std::thread::sleep(Duration::from_secs(30));
            (200, "", Vec::new())
        }
        "/error" => (429, "", br#"{"error":"provider overloaded"}"#.to_vec()),
        "/gzip" => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(usage.to_string().as_bytes()).unwrap();
            (200, "Content-Encoding: gzip\r\n", encoder.finish().unwrap())
        }
        "/stream" => (200, "", b"data: {}\n\ndata: [DONE]\n\n".to_vec()),
        "/slow" => {
            std::thread::sleep(Duration::from_secs(1));
            (200, "", usage.to_string().into_bytes())
        }
        _ => (200, "", usage.to_string().into_bytes()),
    }
}

fn mock_connection(mut stream: TcpStream, provider: &Provider) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            break;
        }
        // The names of the headers have no case, the path does.
        let line = line.trim();
        lines.push(if lines.is_empty() { line.to_owned() } else { line.to_lowercase() });
    }
    let mut body = Vec::new();
    if let Some(length) = lines.iter().find_map(|l| l.strip_prefix("content-length: ")) {
        body.resize(length.parse().unwrap(), 0);
        reader.read_exact(&mut body)?;
    } else if lines.iter().any(|l| l == "transfer-encoding: chunked") {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let size = usize::from_str_radix(size.trim(), 16).unwrap();
            let mut chunk = vec![0; size + 2];
            reader.read_exact(&mut chunk)?;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    }
    let path = lines[0].split(' ').nth(1).unwrap().to_string();
    let json: Value = serde_json::from_slice(&body).unwrap_or_default();
    provider.requests.lock().unwrap().push(Received {
        path: path.clone(),
        headers: lines[1..].join("\n"),
        body: json.clone(),
    });
    if mock_stream(&mut stream, &path, &json, provider)? {
        return Ok(());
    }
    if path == "/stale" {
        // Closes the connection when it receives a second request on it.
        let usage = r#"{"usage":{"prompt_tokens":3,"completion_tokens":5}}"#;
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{usage}", usage.len())?;
        reader.read_line(&mut String::new())?;
        return Ok(());
    }
    let (status, headers, body) = mock_response(&path, &lines[1..], &body);
    write!(
        stream,
        "HTTP/1.1 {status} Mock\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)
}

/// Answers with a stream if the path and the request ask for one.
fn mock_stream(
    stream: &mut TcpStream,
    path: &str,
    request: &Value,
    provider: &Provider,
) -> std::io::Result<bool> {
    let events = |text: &str| -> Vec<Vec<u8>> {
        text.split_inclusive("\n\n").map(|event| event.as_bytes().to_vec()).collect()
    };
    let asked = request["stream"] == true;
    let usage_asked = request["stream_options"]["include_usage"] == true;
    let mut openai = events(OPENAI);
    if !usage_asked {
        openai.retain(|event| !String::from_utf8_lossy(event).contains(r#""choices":[]"#));
    }
    let route = path.trim_start_matches('/').split(['?', '-']).next().unwrap();
    let (kind, chunks) = match route {
        "gated" | "cut" | "endless" | "openai" if asked => ("text/event-stream", openai),
        "gzip" if asked => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            let mut chunks = Vec::new();
            for event in &openai {
                encoder.write_all(event)?;
                encoder.flush()?;
                chunks.push(std::mem::take(encoder.get_mut()));
            }
            chunks.push(encoder.finish()?);
            ("text/event-stream\r\nContent-Encoding: gzip", chunks)
        }
        // The placeholder is cut everywhere.
        "parrot" if asked => {
            let messages = request["messages"].as_array().unwrap();
            let text = messages.last().unwrap()["content"].as_str().unwrap().to_owned();
            let event = |event: Value| format!("data: {event}\n\n").into_bytes();
            let mut chunks: Vec<_> = text
                .chars()
                .map(|c| event(json!({"choices": [{"index": 0, "delta": {"content": c}}]})))
                .collect();
            chunks.push(event(json!({
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 5}})));
            chunks.push(b"data: [DONE]\n\n".to_vec());
            ("text/event-stream", chunks)
        }
        "anthropic" if asked => ("text/event-stream", events(ANTHROPIC)),
        "gemini:streamGenerateContent" => ("text/event-stream", events(GEMINI)),
        // Streams by default
        "ollama" if request["stream"] != false => {
            let lines = OLLAMA.split_inclusive('\n').map(|line| line.as_bytes().to_vec());
            ("application/x-ndjson", lines.collect())
        }
        _ => return Ok(false),
    };

    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    let mut send = |chunk: &[u8]| -> std::io::Result<()> {
        write!(stream, "{:x}\r\n", chunk.len())?;
        stream.write_all(chunk)?;
        stream.write_all(b"\r\n")
    };
    for (i, chunk) in chunks.iter().enumerate() {
        // The second event has the first text.
        if i == 2 && (route == "gated" || path.ends_with("gated")) {
            while !provider.released.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if i == 3 && route == "cut" {
            return Ok(true);
        }
        if i == 2 && route == "endless" {
            while send(chunk).is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
            provider.abandoned.store(true, Ordering::SeqCst);
            return Ok(true);
        }
        send(chunk)?;
    }
    stream.write_all(b"0\r\n\r\n")?;
    Ok(true)
}

fn start_mock(provider: Arc<Provider>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let provider = provider.clone();
            std::thread::spawn(move || mock_connection(stream, &provider));
        }
    });
    port
}

impl Gateway {
    fn start() -> Self {
        Self::start_with(|_| {})
    }

    fn start_with(prepare: impl FnOnce(&Path)) -> Self {
        Self::start_conf(json!({}), prepare)
    }

    fn start_conf(settings: Value, prepare: impl FnOnce(&Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path());
        let provider = Arc::<Provider>::default();
        let mock = start_mock(provider.clone());
        let [port, admin_port, metrics_port, chat_port, echo_port] =
            std::array::from_fn(|_| free_port());
        let provider_url = |path: &str| format!("http://127.0.0.1:{mock}/{path}");
        let model = |name: &str, extra: Value| {
            let mut model = json!({
                "location": format!("/{name}"),
                "model_name": name,
                "proxy_pass": format!("http://127.0.0.1:{mock}/{name}"),
                "parser": "openai",
                "api_key": "$PROVIDER_KEY",
            });
            model.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            model
        };
        let anonymization = |url: String| json!({"url": url, "types": {"CREDITCARDNUMBER": "block"}, "instruction": false});
        let anonymous = || anonymization(provider_url("service"));
        // JSON is valid YAML
        let mut conf = json!({
            "version": 1, "threads": 2,
            "host": "127.0.0.1", "port": port, "admin_port": admin_port,
            "prometheus_port": metrics_port, "chat_port": chat_port, "echo_port": echo_port,
            "db_filepath": "data.redb",
            "trust_header_authentication": ["X-Forwarded-Email"],
            "models": [
                model("openai", json!({})),
                model("error", json!({})),
                model("gzip", json!({})),
                model("stream", json!({})),
                model("slow", json!({})),
                model("query", json!({
                    "proxy_pass": format!("http://127.0.0.1:{mock}/query?key=$PROVIDER_KEY")})),
                model("guarded", json!({
                    "blacklist_words": "confidential, mycorp",
                    "pii_protection_url": format!("http://127.0.0.1:{mock}/pii")})),
                model("pii-down", json!({"pii_protection_url": "http://127.0.0.1:1/pii"})),
                model("unresolvable", json!({"proxy_pass": "http://burgonet.invalid/"})),
                model("no-it", json!({"disabled_groups": "finance, it"})),
                model("rate", json!({"quotas": [{"max_requests": {"minute": 2}}]})),
                model("quota", json!({"quotas": [{"max_tokens": {"month": 10}}]})),
                model("quota-same-model", json!({
                    "model_name": "quota", "quotas": [{"max_tokens": {"month": 10}}]})),
                model("group-quota", json!({
                    "quotas": [{"group": "it", "max_tokens": {"month": 10}}]})),
                model("group-rate", json!({
                    "quotas": [{"group": "it", "max_requests": {"minute": 2}}]})),
                model("many-models", json!({"allowed_models": "small, large"})),
                model("any-model", json!({"allowed_models": "*"})),
                model("anthropic", json!({"parser": "anthropic"})),
                model("stale", json!({})),
                model("gated", json!({})),
                model("gated-gzip", json!({"proxy_pass": provider_url("gzip-gated")})),
                model("gated-ollama", json!({
                    "parser": "ollama", "proxy_pass": provider_url("ollama-gated")})),
                model("cut", json!({})),
                model("endless", json!({})),
                model("quota-stream", json!({
                    "proxy_pass": provider_url("endless"),
                    "quotas": [{"max_tokens": {"month": 1}}]})),
                model("ollama", json!({"parser": "ollama"})),
                model("gemini", json!({
                    "parser": "gemini",
                    "proxy_pass": provider_url("gemini:generateContent?key=$PROVIDER_KEY")})),
                model("gemini-native", json!({
                    "parser": "gemini",
                    "proxy_pass": provider_url("gemini:streamGenerateContent?alt=sse")})),
                model("llamacpp", json!({"parser": "llamacpp"})),
                // A second location with the same model, open to other groups
                model("open-location", json!({"model_name": "no-it", "disabled_groups": "sales"})),
                model("invalid", json!({"parser": "anthropic"})),
                model("fallback-status", json!({
                    "proxy_pass": provider_url("broken"),
                    "fallback_models": "error, finance-only, no-pii, anthropic"})),
                model("fallback-down", json!({
                    "proxy_pass": "http://127.0.0.1:1/", "fallback_models": "openai"})),
                model("fallback-timeout", json!({
                    "proxy_pass": provider_url("hang"),
                    "timeout_seconds": 1, "fallback_models": "openai"})),
                model("fallback-refused", json!({
                    "proxy_pass": provider_url("broken"),
                    "fallback_models": "finance-only, no-pii, quota"})),
                model("fallback-invalid", json!({
                    "parser": "anthropic",
                    "proxy_pass": provider_url("invalid"), "fallback_models": "openai"})),
                model("finance-only", json!({"disabled_groups": "it"})),
                model("no-pii", json!({
                    "pii_protection_url": provider_url("pii"), "blacklist_words": "mycorp"})),
                model("priced", json!({
                    "prices": {"input": 2, "output": 8.5},
                    "quotas": [{"max_cost": {"month": 0.00009}}]})),
                model("priced-anthropic", json!({
                    "parser": "anthropic",
                    "proxy_pass": provider_url("anthropic"),
                    "prices": {"input": 3, "output": 15, "cached_input": 0.3},
                    "quotas": [{"group": "it", "max_cost": {"day": 0.00001}}]})),
                model("anonymous", json!({
                    "proxy_pass": provider_url("parrot"), "anonymization": anonymous()})),
                model("anonymous-claude", json!({
                    "parser": "anthropic", "proxy_pass": provider_url("parrot-claude"),
                    "anonymization": anonymous()})),
                model("anonymous-error", json!({
                    "proxy_pass": provider_url("parrot-error"), "anonymization": anonymous()})),
                model("anonymous-fallback", json!({
                    "proxy_pass": provider_url("broken"), "fallback_models": "anonymous-claude"})),
                model("anonymous-down", json!({
                    "anonymization": anonymization("http://127.0.0.1:1".to_owned())})),
                model("embed", json!({"proxy_pass": provider_url("v1/embeddings")})),
                model("embed-guarded", json!({
                    "proxy_pass": provider_url("v1/embeddings"), "blacklist_words": "mycorp"})),
                model("embed-anonymous", json!({
                    "proxy_pass": provider_url("v1/embeddings"), "anonymization": anonymous()})),
                model("chat-to-embed", json!({
                    "proxy_pass": provider_url("broken"), "fallback_models": "embed"})),
                model("echo", json!({
                    "parser": "echo",
                    "proxy_pass": format!("http://127.0.0.1:{echo_port}/echo")})),
            ],
        });
        conf.as_object_mut().unwrap().extend(settings.as_object().unwrap().clone());
        std::fs::write(dir.path().join("conf.yml"), conf.to_string()).unwrap();

        let log = std::fs::File::create(dir.path().join("log")).unwrap();
        let process = Command::new(program())
            .args(["-c", "conf.yml"])
            .current_dir(dir.path())
            .env("BURGONET_MODE", "dev")
            .env("RUST_LOG", "info,burgonet_gw=trace")
            .env("PROVIDER_KEY", "provider-secret")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let http = Client::builder().no_proxy().timeout(Duration::from_secs(10)).build().unwrap();
        let mut gateway =
            Gateway { process, dir, http, port, admin_port, metrics_port, chat_port, provider };
        let start = Instant::now();
        for port in [port, admin_port, metrics_port, chat_port, echo_port] {
            while TcpStream::connect(("127.0.0.1", port)).is_err() {
                let exited = gateway.process.try_wait().unwrap();
                assert!(
                    exited.is_none() && start.elapsed() < Duration::from_secs(20),
                    "gateway not started: {}",
                    gateway.log()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        gateway
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap()
    }

    fn request(&self, path: &str) -> RequestBuilder {
        self.http.post(format!("http://127.0.0.1:{}{path}", self.port))
    }

    /// Sends a chat message as alice, the user of the development mode.
    fn chat(&self, path: &str, message: &str) -> Response {
        let body = json!({"messages": [{"role": "user", "content": message}]});
        self.request(path).bearer_auth("your_token_here").json(&body).send().unwrap()
    }

    /// Sends a request to the unified API as alice.
    fn unified(&self, model: &str, extra: Value) -> Response {
        let mut body = json!({"model": model, "messages": [{"role": "user", "content": "Hi"}]});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let request = self.request("/v1/chat/completions").bearer_auth("your_token_here");
        request.json(&body).send().unwrap()
    }

    fn admin(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.admin_port)
    }

    fn get_admin(&self, path: &str) -> Value {
        self.http.get(self.admin(path)).send().unwrap().json().unwrap()
    }

    fn post_admin(&self, path: &str, body: Value) -> Response {
        self.http.post(self.admin(path)).json(&body).send().unwrap()
    }

    fn delete_admin(&self, path: &str, body: Value) -> Response {
        self.http.delete(self.admin(path)).json(&body).send().unwrap()
    }

    /// Creates a token and returns its public description.
    fn create_token(&self, token: &str, user: &str) -> Value {
        let created = self.post_admin("/tokens", json!({"tokens": {token: user}}));
        assert_eq!(created.status(), 200);
        created.json::<Value>().unwrap()["tokens"][0].take()
    }

    fn status(&self, path: &str, token: &str) -> u16 {
        let request = self.request(path).bearer_auth(token).body("{}");
        request.send().unwrap().status().as_u16()
    }

    /// Usage is recorded after the response has been sent.
    fn wait_for_usage(&self, period: &str, suffix: &str, expected: u64) {
        let start = Instant::now();
        loop {
            let usage = self.get_admin(&format!("/usage/{period}"));
            let entries = usage.as_array().unwrap().iter().flat_map(|e| e.as_object().unwrap());
            let total: u64 = entries
                .filter(|(k, _)| k.ends_with(suffix))
                .map(|(_, v)| v.as_u64().unwrap())
                .sum();
            if total == expected {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{period} {suffix}: {usage}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn authentication() {
    let gateway = Gateway::start();
    assert_eq!(gateway.request("/openai").body("{}").send().unwrap().status(), 401);
    let invalid =
        gateway.request("/openai").bearer_auth("wrong").header("X-Forwarded-Email", "bob");
    assert_eq!(invalid.body("{}").send().unwrap().status(), 401);
    let trusted = gateway.request("/openai").header("X-Forwarded-Email", "bob").body("{}");
    let trusted: Value = trusted.send().unwrap().json().unwrap();
    assert!(!trusted["headers"].to_string().contains("x-forwarded-email"));
    gateway.wait_for_usage("daily", ":bob:in", 3);
    assert_eq!(gateway.chat("/unknown", "Hi").status(), 404);
    assert_eq!(gateway.chat("/no-it", "Hi").status(), 401);
}

#[test]
fn proxies_and_counts_tokens() {
    let gateway = Gateway::start();
    let response = gateway.chat("/openai", "Hi");
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["access-control-allow-origin"], "*");
    let headers = response.json::<Value>().unwrap()["headers"].to_string();
    assert!(headers.contains("authorization: bearer provider-secret"), "{headers}");
    assert!(!headers.contains("your_token_here"), "{headers}");

    let query: Value = gateway.chat("/query", "Hi").json().unwrap();
    assert_eq!(query["path"], "/query?key=provider-secret");
    assert!(!query["headers"].to_string().contains("authorization"));

    let gzip: Value = gateway.chat("/gzip", "Hi").json().unwrap();
    assert_eq!(gzip["usage"]["prompt_tokens"], 3);

    for period in ["minutely", "hourly", "daily", "weekly", "monthly"] {
        gateway.wait_for_usage(period, ":alice:in", 9);
        gateway.wait_for_usage(period, ":alice:out", 15);
    }

    let metrics = gateway.http.get(format!("http://127.0.0.1:{}/metrics", gateway.metrics_port));
    let metrics = metrics.send().unwrap().text().unwrap();
    assert!(metrics.contains("output_tokens 15"), "{metrics}");

    let log = gateway.log();
    // The mock echoes the headers in its responses, which are audited.
    let leaks: Vec<_> = log
        .lines()
        .filter(|line| line.contains("provider-secret") && !line.contains(" audit] "))
        .collect();
    assert!(leaks.is_empty(), "the provider key must not be logged: {leaks:#?}");
}

#[test]
fn echo_accepts_large_bodies() {
    let gateway = Gateway::start();
    let message = "x".repeat(500_000);
    let echo: Value = gateway.chat("/echo", &message).json().unwrap();
    assert_eq!(echo["messages"][0]["content"], message);
}

#[test]
fn upstream_failures() {
    let gateway = Gateway::start();
    let error = gateway.chat("/error", "Hi");
    assert_eq!(error.status(), 429);
    assert_eq!(error.json::<Value>().unwrap()["error"], "provider overloaded");
    assert_eq!(gateway.chat("/unresolvable", "Hi").status(), 502);

    // Uncountable responses are refused, without breaking the gateway.
    // The status may already have been sent when the body is refused.
    let uncountable = gateway.chat("/stream", "Hi");
    assert!(uncountable.status() == 500 || uncountable.text().is_err());
    assert_eq!(gateway.chat("/openai", "Hi").status(), 200);
    assert!(!gateway.log().contains("panicked"));
}

#[test]
fn content_protection() {
    let gateway = Gateway::start();
    assert_eq!(gateway.chat("/guarded", "Hi").status(), 200);
    assert_eq!(gateway.chat("/guarded", "Report Confidential-Finance").status(), 403);
    assert_eq!(gateway.chat("/guarded", "I am Jean-Claude Dusse").status(), 403);
    assert_eq!(gateway.chat("/pii-down", "Hi").status(), 500);

    // Escaped as many clients do for the accents
    for hidden in [r"\u0063onfidential", r"M. \u0044usse"] {
        let request = gateway.request("/guarded").bearer_auth("your_token_here");
        let request = request.body(format!(r#"{{"messages": [{{"content": "{hidden}"}}]}}"#));
        assert_eq!(request.send().unwrap().status(), 403, "{hidden}");
    }
    let log = gateway.log();
    assert!(log.contains("Confidential-Finance") && !log.contains("usse"), "{log}");
}

#[test]
fn quotas() {
    let gateway = Gateway::start();
    assert_eq!(gateway.chat("/rate", "Hi").status(), 200);
    assert_eq!(gateway.chat("/rate", "Hi").status(), 200);
    let limited = gateway.chat("/rate", "Hi");
    assert_eq!(limited.status(), 429);
    assert_eq!(limited.headers()["x-rate-limit-limit"], "2");
    assert_eq!(limited.headers()["x-rate-limit-reset"], "60");

    // The tokens of the other models don't count.
    gateway.wait_for_usage("monthly", ":alice:in", 6);
    assert_eq!(gateway.chat("/quota", "Hi").status(), 200);
    gateway.wait_for_usage("monthly", ":alice:in", 9);
    assert_eq!(gateway.chat("/quota", "Hi").status(), 200);
    gateway.wait_for_usage("monthly", ":alice:in", 12);
    for path in ["/quota", "/quota-same-model"] {
        let limited = gateway.chat(path, "Hi");
        assert_eq!(limited.status(), 429);
        assert_eq!(limited.headers()["x-token-limit-limit"], "10");
    }

    let usage = gateway.get_admin("/usage/monthly/models");
    let usage = usage.as_array().unwrap();
    for (kind, name) in [("user", "alice"), ("group", "it"), ("group", "hr")] {
        let entry = usage
            .iter()
            .find(|e| e["kind"] == kind && e["name"] == name && e["model"] == "quota")
            .unwrap();
        assert_eq!((&entry["input_tokens"], &entry["output_tokens"]), (&json!(6), &json!(10)));
        assert_eq!(entry["period"], "m");
    }
}

#[test]
fn group_quotas_are_shared() {
    let gateway = Gateway::start();
    let bob = "b".repeat(32);
    let carol = "c".repeat(32);
    gateway.create_token(&bob, "bob");
    gateway.create_token(&carol, "carol");
    gateway.post_admin("/groups", json!({"groups": {"bob": ["it"], "carol": ["sales"]}}));

    assert_eq!(gateway.chat("/group-quota", "Hi").status(), 200);
    assert_eq!(gateway.chat("/group-quota", "Hi").status(), 200);
    gateway.wait_for_usage("monthly", ":alice:in", 6);
    assert_eq!(gateway.status("/group-quota", &bob), 429);
    assert_eq!(gateway.status("/group-quota", &carol), 200);

    assert_eq!(gateway.chat("/group-rate", "Hi").status(), 200);
    assert_eq!(gateway.status("/group-rate", &bob), 200);
    assert_eq!(gateway.status("/group-rate", &bob), 429);
    assert_eq!(gateway.status("/group-rate", &carol), 200);
}

#[test]
fn requested_model_is_enforced() {
    let gateway = Gateway::start();
    let status = |path: &str, body: &str| {
        let request = gateway.request(path).bearer_auth("your_token_here");
        request.body(body.to_string()).send().unwrap().status().as_u16()
    };
    assert_eq!(status("/openai", r#"{"model": "openai"}"#), 200);
    assert_eq!(status("/openai", r#"{"messages": []}"#), 200);
    assert_eq!(status("/openai", r#"{"model": "expensive"}"#), 403);
    assert_eq!(status("/openai", r#"{"model": "expensive", "model": "openai"}"#), 400);
    assert_eq!(status("/openai", "not JSON"), 400);
    assert_eq!(status("/many-models", r#"{"model": "large"}"#), 200);
    assert_eq!(status("/many-models", r#"{"model": "many-models"}"#), 403);
    assert_eq!(status("/any-model", r#"{"model": "expensive"}"#), 200);
    let advisor = r#"{"model": "anthropic", "tools": [{"name": "advisor", "model": "expensive"}]}"#;
    assert_eq!(status("/anthropic", advisor), 403);
}

#[test]
fn anthropic() {
    let gateway = Gateway::start();
    let request = |version: Option<&str>| {
        let mut request = gateway
            .request("/anthropic")
            .bearer_auth("your_token_here")
            .header("x-api-key", "key-of-the-user")
            .header("Origin", "http://127.0.0.1:6190")
            .body(r#"{"model": "anthropic"}"#);
        if let Some(version) = version {
            request = request.header("anthropic-version", version);
        }
        request.send().unwrap().json::<Value>().unwrap()["headers"].to_string()
    };
    let headers = request(None);
    assert!(headers.contains("authorization: bearer provider-secret"), "{headers}");
    assert!(headers.contains("anthropic-version: 2023-06-01"), "{headers}");
    for private in ["x-api-key", "key-of-the-user", "your_token_here", "origin"] {
        assert!(!headers.contains(private), "{private}: {headers}");
    }
    let headers = request(Some("2026-10-21"));
    assert!(headers.contains("anthropic-version: 2026-10-21"), "{headers}");
    assert!(!headers.contains("2023-06-01"), "{headers}");

    // Tokens written to and read from the cache are input tokens.
    gateway.wait_for_usage("daily", ":alice:in", 226);
    gateway.wait_for_usage("daily", ":alice:out", 10);

    let openai = gateway.request("/openai").bearer_auth("your_token_here");
    let openai = openai.header("x-api-key", "key-of-the-user").body("{}");
    let openai: Value = openai.send().unwrap().json().unwrap();
    assert!(!openai["headers"].to_string().contains("x-api-key"));
}

#[test]
fn requests_are_concurrent() {
    let gateway = Gateway::start();
    let start = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..5 {
            s.spawn(|| assert_eq!(gateway.chat("/slow", "Hi").status(), 200));
        }
        // The admin API stays available during the requests.
        std::thread::sleep(Duration::from_millis(200));
        let body = json!({"tokens": {TOKEN: "bob"}});
        let created = gateway.http.post(gateway.admin("/tokens")).json(&body).send().unwrap();
        assert_eq!(created.status(), 200);
        assert!(start.elapsed() < Duration::from_millis(900), "{:?}", start.elapsed());
    });
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    gateway.wait_for_usage("daily", ":alice:in", 15);
}

#[test]
fn admin_api() {
    let gateway = Gateway::start();
    let post = |body: String| {
        gateway.http.post(gateway.admin("/tokens")).body(body).send().unwrap().status()
    };
    assert_eq!(post("{invalid".into()), 400);
    assert_eq!(post(json!({"tokens": {"short": "bob"}}).to_string()), 400);

    // Larger than a single read
    let tokens: Value = (0..3000)
        .map(|i| (format!("{i:032}"), json!("bob")))
        .collect::<serde_json::Map<_, _>>()
        .into();
    assert_eq!(post(json!({"tokens": tokens}).to_string()), 200);
    let list = gateway.get_admin("/tokens");
    assert_eq!(list.as_array().unwrap().len(), 3001);
    assert!(!list.to_string().contains(&format!("{:032}", 7)));

    let delete = |body: Value| gateway.delete_admin("/tokens", body).status();
    assert_eq!(delete(json!({})), 400);
    let names: Vec<_> = tokens.as_object().unwrap().keys().collect();
    assert_eq!(delete(json!({"tokens": names})), 200);
    let list = gateway.get_admin("/tokens");
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!((&list[0]["user"], &list[0]["prefix"]), (&json!("alice"), &json!("your_t")));
}

#[test]
fn tokens_are_secret_and_deleted_by_id() {
    let gateway = Gateway::start();
    let created = gateway.create_token(TOKEN, "bob");
    assert_eq!(created["user"], "bob");
    assert_eq!(created["prefix"], "012345");
    assert_eq!(created["expires_at"], Value::Null);
    assert!(created["created_at"].as_str().unwrap().ends_with('Z'));
    assert!(gateway.get_admin("/tokens").as_array().unwrap().contains(&created));
    assert_eq!(gateway.status("/openai", TOKEN), 200);

    // Neither the id nor the prefix are credentials.
    assert_eq!(gateway.status("/openai", created["id"].as_str().unwrap()), 401);
    assert_eq!(gateway.status("/openai", "012345"), 401);

    let deleted = gateway.delete_admin("/tokens", json!({"ids": [created["id"], "unknown"]}));
    assert_eq!(deleted.status(), 200);
    assert_eq!(gateway.status("/openai", TOKEN), 401);
    assert_eq!(gateway.get_admin("/tokens").as_array().unwrap().len(), 1);

    let database = std::fs::read(gateway.dir.path().join("data.redb")).unwrap();
    assert!(!database.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()));
    assert!(!gateway.log().contains(TOKEN));
}

#[test]
fn tokens_expire() {
    let gateway = Gateway::start();
    let create = |expires_at: &str| {
        let body = json!({"tokens": {TOKEN: "bob"}, "expires_at": expires_at});
        gateway.post_admin("/tokens", body).status()
    };
    assert_eq!(create("tomorrow"), 400);
    assert_eq!(create("2020-01-01T00:00:00Z"), 400);

    let expiry = chrono::Utc::now() + chrono::Duration::seconds(3);
    assert_eq!(create(&expiry.to_rfc3339()), 200);
    assert_eq!(gateway.status("/openai", TOKEN), 200);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(gateway.status("/openai", TOKEN), 401);
}

#[test]
fn groups() {
    let gateway = Gateway::start();
    assert_eq!(
        gateway.get_admin("/groups"),
        json!([{"user": "alice", "groups": ["admin", "hr", "it"]}])
    );
    for invalid in [
        json!({}),
        json!({"groups": {"": ["it"]}}),
        json!({"groups": {"bob": []}}),
        json!({"groups": {"bob": [" "]}}),
        json!({"groups": {"bob": ["it, hr"]}}),
        json!({"groups": {"bob": "it"}}),
    ] {
        assert_eq!(gateway.post_admin("/groups", invalid.clone()).status(), 400, "{invalid}");
    }

    gateway.create_token(TOKEN, "bob");
    assert_eq!(gateway.status("/no-it", TOKEN), 200);
    let set = gateway.post_admin("/groups", json!({"groups": {"bob": ["sales", "it"]}}));
    assert_eq!(set.status(), 200);
    assert_eq!(gateway.get_admin("/groups")[1], json!({"user": "bob", "groups": ["it", "sales"]}));
    assert_eq!(gateway.status("/no-it", TOKEN), 401);

    assert_eq!(gateway.delete_admin("/groups", json!({"user": "bob"})).status(), 400);
    let deleted = gateway.delete_admin("/groups", json!({"users": ["bob", "unknown"]}));
    assert_eq!(deleted.status(), 200);
    assert_eq!(gateway.get_admin("/groups").as_array().unwrap().len(), 1);
    assert_eq!(gateway.status("/no-it", TOKEN), 200);
}

#[test]
fn web_pages_and_model_list() {
    let gateway = Gateway::start();
    let get = |port: u16, path: &str| {
        gateway.http.get(format!("http://127.0.0.1:{port}{path}")).send().unwrap()
    };
    for (port, path, content_type) in [
        (gateway.admin_port, "/", "text/html"),
        (gateway.admin_port, "/groups.html", "text/html"),
        (gateway.admin_port, "/logo.png", "image/png"),
        (gateway.admin_port, "/style.css", "text/css"),
        (gateway.chat_port, "/", "text/html"),
        (gateway.admin_port, "/chart.js", "text/javascript"),
    ] {
        let response = get(port, path);
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(response.headers()["content-type"], content_type, "{path}");
    }
    assert_eq!(get(gateway.admin_port, "/unknown").status(), 404);
    assert_eq!(get(gateway.admin_port, "/usage/invalid").status(), 404);

    let models: Value = get(gateway.port, "/").json().unwrap();
    assert_eq!(models["openai"], json!({"location": "/openai", "parser": "openai"}));
}

#[test]
fn migrates_databases_of_version_0_1() {
    let fixture = include_bytes!("fixtures/database-0.1.redb.gz");
    let mut old = Vec::new();
    GzDecoder::new(&fixture[..]).read_to_end(&mut old).unwrap();
    let gateway = Gateway::start_with(|dir| std::fs::write(dir.join("data.redb"), &old).unwrap());

    let token = "a".repeat(36);
    let tokens = gateway.get_admin("/tokens");
    let bob = tokens.as_array().unwrap().iter().find(|t| t["user"] == "bob").unwrap();
    assert_eq!((&bob["prefix"], &bob["created_at"]), (&json!("aaaaaa"), &Value::Null));
    assert_eq!(gateway.status("/openai", &token), 200);
    assert!(!gateway.log().contains(&token));
    let database = std::fs::read(gateway.dir.path().join("data.redb")).unwrap();
    assert!(!database.windows(token.len()).any(|w| w == token.as_bytes()));
    let usage = gateway.get_admin("/usage/weekly");
    assert!(usage.as_array().unwrap().contains(&json!({"W:202651:alice:in": 0})), "{usage}");
    let backup = std::fs::read(gateway.dir.path().join("data.redb.v2.bak")).unwrap();
    assert!(backup == old);
}

/// Payloads of the events of a stream
fn events(stream: &str) -> Vec<Value> {
    let data = stream.lines().filter_map(|line| line.strip_prefix("data: "));
    data.filter(|data| *data != "[DONE]").map(|data| serde_json::from_str(data).unwrap()).collect()
}

/// Generated text of OpenAI chunks
fn text(stream: &str) -> String {
    let events = events(stream);
    let deltas = events.iter().map(|event| &event["choices"][0]["delta"]["content"]);
    deltas.filter_map(Value::as_str).collect()
}

/// Reads until some text has been received.
fn read_until(response: &mut Response, text: &str) -> String {
    let mut received = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let read = response.read(&mut buffer).unwrap();
        received.extend_from_slice(&buffer[..read]);
        let decoded = String::from_utf8_lossy(&received);
        if decoded.contains(text) {
            return decoded.into_owned();
        }
        assert!(read > 0, "{decoded}");
    }
}

#[test]
fn streams_arrive_while_they_are_generated() {
    // The provider only goes on once the client has received the beginning.
    for (path, model, unified) in [
        ("/gated", "gated", false),
        ("/v1/chat/completions", "gated", true),
        ("/v1/chat/completions", "gated-gzip", true),
        ("/v1/chat/completions", "gated-ollama", true),
    ] {
        let gateway = Gateway::start();
        let body = json!({"model": model, "stream": true,
            "messages": [{"role": "user", "content": "Hi"}]});
        let request = gateway.request(path).bearer_auth("your_token_here").json(&body);
        let mut response = request.send().unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        assert_eq!(response.headers()["x-burgonet-model"], model);
        let first = if model == "gated-ollama" { "Need" } else { "Héllo" };
        let mut received = read_until(&mut response, first);
        assert!(!received.contains("[DONE]"));
        gateway.provider.released.store(true, Ordering::SeqCst);
        response.read_to_string(&mut received).unwrap();
        assert!(received.ends_with("data: [DONE]\n\n"), "{unified} {received}");
        let expected = if model == "gated-ollama" { (26, 28) } else { (19, 10) };
        gateway.wait_for_usage("daily", ":alice:in", expected.0);
        gateway.wait_for_usage("daily", ":alice:out", expected.1);
    }
}

#[test]
fn native_streams() {
    let gateway = Gateway::start();
    let stream = |path: &str, body: Value| {
        let request = gateway.request(path).bearer_auth("your_token_here").json(&body);
        request.send().unwrap().text().unwrap()
    };
    // The usage is always asked for, but only given to those who want it.
    let hidden = stream("/openai", json!({"stream": true}));
    assert!(!hidden.contains(r#""choices":[]"#), "{hidden}");
    assert!(hidden.ends_with("data: [DONE]\n\n"));
    let asked = json!({"stream": true, "stream_options": {"include_usage": true}});
    assert_eq!(stream("/openai", asked), OPENAI);
    assert_eq!(gateway.provider.take("/openai")[0].body["stream_options"]["include_usage"], true);
    gateway.wait_for_usage("daily", ":alice:in", 38);
    gateway.wait_for_usage("daily", ":alice:out", 20);

    let body = r#"{ "model": "ollama",  "messages": [] }"#;
    let request = gateway.request("/ollama").bearer_auth("your_token_here").body(body);
    assert_eq!(request.send().unwrap().text().unwrap(), OLLAMA);
    assert_eq!(stream("/anthropic", json!({"stream": true})), ANTHROPIC);
    assert_eq!(stream("/gemini-native", json!({"contents": []})), GEMINI);
    // The thoughts of Gemini are counted.
    gateway.wait_for_usage("daily", ":alice:in", 38 + 26 + 600 + 8);
    gateway.wait_for_usage("daily", ":alice:out", 20 + 28 + 89 + 43);
}

#[test]
fn interrupted_streams_are_counted() {
    let gateway = Gateway::start();
    // By the provider: the client must not take it for a complete response.
    assert!(gateway.unified("cut", json!({"stream": true})).text().is_err());
    let total = |direction: &str| {
        let usage = gateway.get_admin("/usage/daily");
        let entries = usage.as_array().unwrap().iter().flat_map(|e| e.as_object().unwrap());
        let suffix = format!(":alice:{direction}");
        entries.filter(|(key, _)| key.ends_with(&suffix)).map(|(_, v)| v.as_u64().unwrap()).sum()
    };
    let wait_for_more = |direction: &str, than: u64| -> u64 {
        let start = Instant::now();
        while total(direction) <= than {
            assert!(start.elapsed() < Duration::from_secs(5), "{direction} not counted");
            std::thread::sleep(Duration::from_millis(20));
        }
        total(direction)
    };
    let input = wait_for_more("in", 0);
    let output = wait_for_more("out", 0);

    // By the client
    let mut response = gateway.unified("endless", json!({"stream": true}));
    read_until(&mut response, "wörld");
    drop(response);
    wait_for_more("in", input);
    wait_for_more("out", output);
    let start = Instant::now();
    while !gateway.provider.abandoned.load(Ordering::SeqCst) {
        assert!(start.elapsed() < Duration::from_secs(5), "the provider is still generating");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Even before the first byte of the response
    let input = total("in");
    let impatient = Client::builder().timeout(Duration::from_millis(300)).build().unwrap();
    let url = format!("http://127.0.0.1:{}/slow", gateway.port);
    let body = json!({"messages": [{"role": "user", "content": "Hi"}]});
    let request = impatient.post(url).bearer_auth("your_token_here").json(&body);
    assert!(request.send().unwrap_err().is_timeout());
    wait_for_more("in", input);
}

#[test]
fn unified_api_converts_for_each_provider() {
    let gateway = Gateway::start();
    let extra = json!({"temperature": 0.5, "user": "alice@mycorp.eu"});
    let mut expected = (0, 0);
    for (model, path, (input, output)) in [
        ("openai", "/openai", (3, 5)),
        ("anthropic", "/anthropic", (113, 5)),
        ("gemini", "/gemini", (3, 45)),
        ("ollama", "/ollama", (3, 5)),
    ] {
        let response = gateway.unified(model, extra.clone());
        assert_eq!(response.status(), 200, "{model}");
        assert_eq!(response.headers()["x-burgonet-model"], model);
        assert_eq!(response.headers()["content-type"], "application/json");
        let response: Value = response.json().unwrap();
        assert_eq!(response["choices"][0]["message"]["content"], "Hello", "{model}");
        assert_eq!(response["choices"][0]["finish_reason"], "stop", "{model}");
        assert_eq!(response["usage"]["prompt_tokens"], input, "{model}");
        assert_eq!(response["usage"]["completion_tokens"], output, "{model}");
        expected = (expected.0 + input, expected.1 + output);

        let received = &gateway.provider.take(path)[0];
        assert!(!received.headers.contains("your_token_here"), "{}", received.headers);
        match model {
            "anthropic" => {
                assert!(received.headers.contains("authorization: bearer provider-secret"));
                assert!(received.headers.contains("anthropic-version: 2023-06-01"));
                assert_eq!(received.body["temperature"], 0.5);
                assert_eq!(received.body["messages"][0]["content"][0]["text"], "Hi");
            }
            "gemini" => {
                assert_eq!(received.path, "/gemini:generateContent?key=provider-secret");
                assert!(!received.headers.contains("authorization"), "{}", received.headers);
                assert_eq!(received.body["contents"][0]["parts"][0]["text"], "Hi");
                assert!(!received.body.to_string().contains("alice"));
            }
            "ollama" => {
                assert_eq!(received.body["stream"], false);
                assert_eq!(received.body["options"]["temperature"], 0.5);
                assert!(!received.body.to_string().contains("alice"));
            }
            _ => assert_eq!(received.body["user"], "alice@mycorp.eu"),
        }
    }
    gateway.wait_for_usage("daily", ":alice:in", expected.0);
    gateway.wait_for_usage("daily", ":alice:out", expected.1);

    for (model, answer, (input, output)) in [
        ("openai", "Héllo 👋 wörld", (19, 10)),
        ("anthropic", "Okay, let's check ☀️:", (600, 89)),
        ("gemini", "Let me chéck 🌍", (8, 43)),
        ("ollama", "Let me chéck 🌍", (26, 28)),
    ] {
        let response = gateway.unified(model, json!({"stream": true}));
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let stream = response.text().unwrap();
        assert_eq!(text(&stream), answer, "{model}");
        assert!(stream.ends_with("data: [DONE]\n\n"), "{model}: {stream}");
        assert!(events(&stream).iter().all(|e| e["choices"] != json!([])), "{stream}");
        expected = (expected.0 + input, expected.1 + output);
        if model == "gemini" {
            let path = &gateway.provider.take("/gemini")[0].path;
            assert_eq!(path, "/gemini:streamGenerateContent?alt=sse&key=provider-secret");
        }
    }
    let asked = json!({"stream": true, "stream_options": {"include_usage": true}});
    let stream = gateway.unified("ollama", asked).text().unwrap();
    assert_eq!(events(&stream).last().unwrap()["usage"]["total_tokens"], 54);
    gateway.wait_for_usage("daily", ":alice:in", expected.0 + 26);
    gateway.wait_for_usage("daily", ":alice:out", expected.1 + 28);
}

#[test]
fn unified_api_errors() {
    let gateway = Gateway::start();
    let check = |response: Response, status: u16, code: Value| {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        let error = response.json::<Value>().unwrap()["error"].take();
        assert!(error["message"].is_string() && error["type"].is_string(), "{error}");
        assert_eq!(error["code"], code, "{error}");
    };
    let post = |path: &str, body: &str| {
        let request = gateway.request(path).bearer_auth("your_token_here");
        request.body(body.to_string()).send().unwrap()
    };
    let url = "/v1/chat/completions";
    check(gateway.request(url).body("{}").send().unwrap(), 401, json!("invalid_api_key"));
    check(post(url, "not JSON"), 400, json!("invalid_body"));
    check(post(url, "[]"), 400, json!("invalid_body"));
    check(post(url, "{}"), 400, json!("missing_required_parameter"));
    check(post(url, r#"{"model": "no-it", "model": "openai"}"#), 400, json!("invalid_body"));
    check(post("/v1/images/generations", "{}"), 404, json!("unknown_url"));
    // These have no messages.
    for model in ["unknown", "echo", "llamacpp", "/openai"] {
        check(gateway.unified(model, json!({})), 404, json!("model_not_found"));
    }
    check(gateway.unified("anthropic", json!({"n": 2})), 400, Value::Null);
    check(gateway.unified("unresolvable", json!({})), 502, json!("provider_unavailable"));
    // Errors of the providers
    check(gateway.unified("invalid", json!({})), 400, Value::Null);
    check(gateway.unified("error", json!({})), 429, Value::Null);
    check(gateway.unified("stream", json!({})), 500, json!("bad_response"));
}

#[test]
fn unified_api_has_the_same_checks() {
    let gateway = Gateway::start();
    let say = |model: &str, content: &str| {
        let messages = json!([{"role": "user", "content": content}]);
        gateway.unified(model, json!({"messages": messages})).status().as_u16()
    };
    assert_eq!(say("guarded", "Hi"), 200);
    assert_eq!(say("guarded", "Report Confidential-Finance"), 403);
    assert_eq!(say("guarded", "I am Jean-Claude Dusse"), 403);
    assert_eq!(say("pii-down", "Hi"), 500);
    // Alternatives of OpenRouter
    assert_eq!(gateway.unified("openai", json!({"models": ["expensive"]})).status(), 403);

    // The quotas are shared with the locations.
    assert_eq!(say("rate", "Hi"), 200);
    assert_eq!(gateway.chat("/rate", "Hi").status(), 200);
    let limited = gateway.unified("rate", json!({"stream": true}));
    assert_eq!(limited.status(), 429);
    assert_eq!(limited.headers()["x-rate-limit-limit"], "2");
    assert_eq!(limited.json::<Value>().unwrap()["error"]["code"], "rate_limit_exceeded");

    gateway.wait_for_usage("daily", ":alice:in", 9);
    assert_eq!(say("quota", "Hi"), 200);
    gateway.wait_for_usage("daily", ":alice:in", 12);
    assert_eq!(say("quota", "Hi"), 200);
    gateway.wait_for_usage("daily", ":alice:in", 15);
    assert_eq!(gateway.chat("/quota", "Hi").status(), 429);
    let limited = gateway.unified("quota", json!({}));
    assert_eq!(limited.headers()["x-token-limit-limit"], "10");
    assert_eq!(limited.json::<Value>().unwrap()["error"]["code"], "insufficient_quota");

    // Hanging up is not a way to save quota.
    let mut response = gateway.unified("quota-stream", json!({"stream": true}));
    read_until(&mut response, "Héllo");
    drop(response);
    let start = Instant::now();
    while say("quota-stream", "Hi") != 429 {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn unified_api_respects_the_groups() {
    let gateway = Gateway::start();
    gateway.create_token(TOKEN, "bob");
    gateway.post_admin("/groups", json!({"groups": {"bob": ["it", "sales"]}}));
    let models = |token: &str| -> Vec<String> {
        let url = format!("http://127.0.0.1:{}/v1/models", gateway.port);
        let list: Value = gateway.http.get(url).bearer_auth(token).send().unwrap().json().unwrap();
        assert_eq!(list["object"], "list");
        let ids = list["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap());
        ids.map(str::to_owned).collect()
    };
    let (alice, bob) = (models("your_token_here"), models(TOKEN));
    assert!(alice.contains(&"no-it".to_owned()) && !bob.contains(&"no-it".to_owned()));
    for hidden in ["finance-only", "echo", "llamacpp", "many-models"] {
        assert!(!alice.contains(&hidden.to_owned()), "{hidden}");
    }
    assert!(bob.contains(&"any-model".to_owned()) && bob.contains(&"openai".to_owned()));
    let mut unique = alice.clone();
    unique.dedup();
    assert_eq!(unique, alice);

    // Alice is refused on /no-it, but not on the other location of this model.
    gateway.provider.take("/");
    assert_eq!(gateway.unified("no-it", json!({})).status(), 200);
    assert_eq!(gateway.provider.take("/")[0].path, "/open-location");
    let request = gateway.request("/v1/chat/completions").bearer_auth(TOKEN);
    let refused = request.json(&json!({"model": "no-it", "messages": []})).send().unwrap();
    assert_eq!(refused.status(), 404);
    assert_eq!(gateway.unified("finance-only", json!({})).status(), 404);
    assert!(gateway.provider.take("/").is_empty());
}

#[test]
fn fallback() {
    let gateway = Gateway::start();
    let used =
        |response: &Response| response.headers()["x-burgonet-model"].to_str().unwrap().to_owned();

    // Too large for what Pingora keeps of a request
    let content = "x".repeat(300_000);
    let messages = json!([{"role": "user", "content": content}]);
    for model in ["fallback-down", "fallback-timeout"] {
        let response = gateway.unified(model, json!({"messages": messages}));
        assert_eq!(response.status(), 200, "{model}");
        assert_eq!(used(&response), "openai");
        let received = &gateway.provider.take("/openai")[0];
        assert_eq!(received.body["model"], "openai");
        assert_eq!(received.body["messages"], messages);
    }
    assert_eq!(gateway.provider.take("/hang").len(), 1);

    // The first fallback is overloaded, alice can't use the second one.
    let response = gateway.unified("fallback-status", json!({}));
    assert_eq!(used(&response), "no-pii");
    assert_eq!(gateway.provider.take("/no-pii").len(), 1);
    assert_eq!(gateway.provider.take("/broken").len(), 1);
    assert_eq!(gateway.provider.take("/error").len(), 1);
    assert!(gateway.provider.take("/finance-only").is_empty());

    // The third one refuses the content, the last one has another format.
    let messages = json!([{"role": "user", "content": "I am Dusse"}]);
    let response =
        gateway.unified("fallback-status", json!({"messages": messages, "stream": true}));
    assert_eq!(used(&response), "anthropic");
    assert_eq!(text(&response.text().unwrap()), "Okay, let's check ☀️:");
    assert!(gateway.provider.take("/no-pii").is_empty());

    // Usage goes to the model that answered.
    gateway.wait_for_usage("daily", ":alice:in", 3 + 3 + 3 + 600);
    let usage = gateway.get_admin("/usage/daily/models");
    let models: Vec<_> =
        usage.as_array().unwrap().iter().map(|e| e["model"].as_str().unwrap()).collect();
    assert!(models.contains(&"no-pii") && models.contains(&"anthropic"));
    assert!(!models.iter().any(|model| model.starts_with("fallback") || *model == "error"));

    // Errors that another provider would give too
    assert_eq!(gateway.unified("fallback-invalid", json!({})).status(), 400);
    assert!(gateway.provider.take("/openai").is_empty());
}

#[test]
fn fallback_does_not_bypass_the_checks() {
    let gateway = Gateway::start();
    for used in [3, 6] {
        assert_eq!(gateway.chat("/quota", "Hi").status(), 200);
        gateway.wait_for_usage("daily", ":alice:in", used);
    }
    gateway.provider.take("/");
    // Excluded group, then blacklisted word, then exceeded quota: the error of
    // the requested model is returned.
    let messages = json!([{"role": "user", "content": "About MyCorp"}]);
    let response = gateway.unified("fallback-refused", json!({"messages": messages}));
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["retry-after"], "7");
    assert_eq!(response.headers()["x-burgonet-model"], "fallback-refused");
    assert_eq!(response.json::<Value>().unwrap()["error"]["type"], "api_error");
    let paths: Vec<_> = gateway.provider.take("/").into_iter().map(|r| r.path).collect();
    assert_eq!(paths, ["/broken"]);
}

#[test]
fn native_locations_fall_back_to_the_same_format() {
    let gateway = Gateway::start();
    // The parser is openai: the Anthropic model is left out.
    let response = gateway.chat("/fallback-status", "I am Dusse");
    assert_eq!(response.status(), 429);
    assert!(gateway.provider.take("/anthropic").is_empty());

    let request = gateway.request("/fallback-down").bearer_auth("your_token_here");
    let response = request.json(&json!({"model": "fallback-down", "stream": true})).send().unwrap();
    assert_eq!(response.headers()["x-burgonet-model"], "openai");
    assert!(response.text().unwrap().ends_with("data: [DONE]\n\n"));
    assert_eq!(gateway.provider.take("/openai")[0].body["model"], "openai");
}

#[test]
fn connections_closed_by_the_provider_are_replaced() {
    let gateway = Gateway::start();
    for _ in 0..4 {
        assert_eq!(gateway.chat("/stale", "Hi").status(), 200);
    }
    assert_eq!(gateway.provider.take("/stale").len(), 4);
}

#[test]
fn costs() {
    let gateway = Gateway::start();
    let cost = |model: &str| {
        let usage = gateway.get_admin("/usage/monthly/models");
        let mut entries = usage.as_array().unwrap().iter();
        let entry = entries.rfind(|e| e["model"] == model && e["name"] == "alice");
        entry.map(|entry| (entry["cost"].clone(), entry["currency"].clone()))
    };
    // 3 x 2 + 5 x 8.5 = 48.5 millionths
    assert_eq!(gateway.chat("/priced", "Hi").status(), 200);
    gateway.wait_for_usage("daily", ":alice:in", 3);
    assert_eq!(cost("priced"), Some((json!(0.0000485), json!("EUR"))));
    assert_eq!(gateway.unified("priced", json!({})).status(), 200);
    gateway.wait_for_usage("daily", ":alice:in", 6);
    for limited in [gateway.chat("/priced", "Hi"), gateway.unified("priced", json!({}))] {
        assert_eq!(limited.status(), 429);
        assert_eq!(limited.headers()["x-cost-limit-limit"], "0.00009");
        assert_eq!(limited.headers()["x-cost-limit-reset"], "2592000");
    }

    // 13 x 3 + 100 x 0.3 + 5 x 15 = 144 millionths, shared by the group
    assert_eq!(gateway.unified("priced-anthropic", json!({})).status(), 200);
    gateway.wait_for_usage("daily", ":alice:in", 119);
    assert_eq!(cost("priced-anthropic"), Some((json!(0.000144), json!("EUR"))));
    gateway.create_token(TOKEN, "bob");
    assert_eq!(gateway.status("/priced-anthropic", TOKEN), 200);
    gateway.post_admin("/groups", json!({"groups": {"bob": ["it"]}}));
    assert_eq!(gateway.status("/priced-anthropic", TOKEN), 429);

    assert_eq!(gateway.chat("/openai", "Hi").status(), 200);
    gateway.wait_for_usage("daily", ":alice:in", 122);
    assert_eq!(cost("openai"), Some((json!(0.0), json!("EUR"))));
}

#[test]
fn credentials_of_the_users_stay_in_the_gateway() {
    let gateway = Gateway::start();
    let request = gateway.request("/openai").bearer_auth("your_token_here");
    let names = ["x-api-key", "api-key", "x-goog-api-key", "cookie", "proxy-authorization"];
    let request = names.iter().fold(request, |request, name| request.header(*name, "private"));
    assert_eq!(request.header("openai-beta", "kept").body("{}").send().unwrap().status(), 200);
    let headers = &gateway.provider.take("/openai")[0].headers;
    assert!(!headers.contains("private") && !headers.contains("your_token_here"), "{headers}");
    assert!(headers.contains("openai-beta: kept"), "{headers}");
}

const ADMIN_SECRET: &str = "admin-secret-0123456789abcdef0123456789";

fn with_audit(content: &str) -> Gateway {
    let settings = json!({"admin_auth": {"secret": ADMIN_SECRET}, "audit": {"content": content}});
    Gateway::start_conf(settings, |_| {})
}

impl Gateway {
    /// Waits for the records of a search, which are written in the background.
    fn audit(&self, query: &str, count: usize) -> Vec<Value> {
        let start = Instant::now();
        loop {
            let url = self.admin(&format!("/audit?event=request&bodies=true&{query}"));
            let page = self.http.get(url).bearer_auth(ADMIN_SECRET).send().unwrap();
            let mut page: Value = page.json().unwrap();
            let records = page["records"].as_array_mut().unwrap();
            if records.len() >= count {
                records.reverse();
                return std::mem::take(records);
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{query}: {page}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn personal_data_is_anonymized() {
    const MESSAGE: &str = "👋 M. Dussé, dusse@example.eu";
    const SENT: &str = "👋 M. [SURNAME_1], [EMAIL_1]";
    let gateway = with_audit("full");
    let provider = &gateway.provider;
    let said = |extra: Value| {
        let mut body = json!({"messages": [{"role": "user", "content": MESSAGE}]});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        body
    };
    let content = |response: Response| -> Value {
        assert_eq!(response.status(), 200);
        response.json::<Value>().unwrap()["choices"][0]["message"]["content"].take()
    };

    assert_eq!(content(gateway.chat("/anonymous", MESSAGE)), format!("Re: {MESSAGE}"));
    let models = ["anonymous", "anonymous-claude", "anonymous-fallback"];
    for model in models {
        assert_eq!(content(gateway.unified(model, said(json!({})))), format!("Re: {MESSAGE}"));
    }
    let stream = gateway.unified("anonymous", said(json!({"stream": true}))).text().unwrap();
    assert_eq!(text(&stream), MESSAGE);
    let error = gateway.unified("anonymous-error", said(json!({})));
    assert_eq!(error.status(), 400);
    let error: Value = error.json().unwrap();
    assert_eq!(error["error"]["message"], format!("Bad: {MESSAGE}"));

    let received = provider.take("/parrot");
    assert_eq!(received.len(), 6);
    for Received { body, .. } in &received {
        assert!(body.to_string().contains(SENT), "{body}");
        assert!(!body.to_string().contains("uss"), "{body}");
    }
    // The first provider of the fallback has no policy: it gets the original.
    assert!(provider.take("/broken")[0].body.to_string().contains("Dussé"));

    // The first field is not analysed: it must not leave.
    let repeated = r#"{"messages": "Dussé", "messages": [{"role": "user", "content": "Hi"}]}"#;
    let request = gateway.request("/anonymous").bearer_auth("your_token_here");
    assert_eq!(request.body(repeated).send().unwrap().status(), 200);
    assert_eq!(provider.take("/parrot")[0].body["messages"][0]["content"], "Hi");

    // Nothing leaves if a type is blocked or if the service is down.
    let blocked = gateway.chat("/anonymous", "Dussé 4111 1111");
    assert_eq!(blocked.status(), 403);
    assert_eq!(gateway.unified("anonymous-down", said(json!({}))).status(), 503);
    assert!(provider.take("/parrot").is_empty() && provider.take("/anonymous-down").is_empty());

    let records = gateway.audit("", 9);
    assert_eq!(records.len(), 9);
    let found = gateway.audit("text=SURNAME_1", 6);
    assert_eq!(found.len(), 6);
    for record in &records {
        assert!(!record.to_string().to_lowercase().contains("uss"), "{record}");
    }
    assert!(found.iter().all(|record| record["anonymized"] == true));
    assert_eq!(
        gateway.audit("refusal=pii", 1)[0]["detail"].as_str(),
        Some("Personal data found in the request: CREDITCARDNUMBER")
    );
    assert_eq!(gateway.audit("refusal=check_unavailable", 1)[0]["request"], Value::Null);
    let log = gateway.log();
    assert!(!log.contains("Dussé") && log.contains("Anonymized: 1 EMAIL, 1 SURNAME"), "{log}");
}

#[test]
fn requests_are_audited() {
    let gateway = with_audit("full");
    assert_eq!(gateway.unified("priced", json!({})).status(), 200);
    let record = &gateway.audit("model=priced", 1)[0];
    assert_eq!(record["user"], "alice");
    assert_eq!(record["groups"], json!(["admin", "hr", "it"]));
    assert_eq!(record["location"], "/v1/chat/completions");
    assert_eq!((&record["status"], &record["cost"]), (&json!(200), &json!(0.0000485)));
    assert_eq!((&record["input_tokens"], &record["output_tokens"]), (&json!(3), &json!(5)));
    assert_eq!(record["client"], "127.0.0.1");
    assert!(record["request"].as_str().unwrap().contains("Hi"));
    assert!(record["response"].as_str().unwrap().contains("Hello"));

    assert_eq!(gateway.unified("fallback-down", json!({})).status(), 200);
    let record = &gateway.audit("model=fallback-down", 1)[0];
    assert_eq!((&record["model"], &record["cost"]), (&json!("openai"), &Value::Null));

    assert_eq!(gateway.status("/openai", "unknown"), 401);
    assert_eq!(gateway.audit("refusal=authentication", 1)[0].get("user"), None);
    assert_eq!(gateway.unified("no-it", json!({})).status(), 200);
    assert_eq!(gateway.unified("finance-only", json!({})).status(), 404);
    assert_eq!(gateway.audit("refusal=group", 1)[0]["requested_model"], "finance-only");
    assert_eq!(gateway.unified("missing", json!({})).status(), 404);
    assert_eq!(gateway.audit("refusal=model", 1)[0]["requested_model"], "missing");
    assert_eq!(gateway.chat("/guarded", "Confidential").status(), 403);
    assert_eq!(gateway.audit("refusal=blacklist", 1)[0]["status"], 403);
    assert_eq!(gateway.chat("/guarded", "M. Dusse").status(), 403);
    assert_eq!(gateway.audit("refusal=pii", 1)[0].get("request"), None);
    for _ in 0..3 {
        gateway.chat("/rate", "Hi");
    }
    assert_eq!(gateway.audit("refusal=rate_limit", 1)[0]["status"], 429);
    assert_eq!(gateway.chat("/unknown", "Hi").status(), 404);
    assert_eq!(gateway.audit("refusal=location", 1)[0]["location"], "/unknown");
    // Not a refusal of the gateway
    assert_eq!(gateway.chat("/error", "Hi").status(), 429);
    assert_eq!(gateway.audit("model=error", 1)[0].get("refusal"), None);

    let gateway = with_audit("none");
    assert_eq!(gateway.chat("/openai", "Bonjour").status(), 200);
    let record = &gateway.audit("", 1)[0];
    assert_eq!((record.get("request"), record.get("response")), (None, None));
    assert!(record["request_bytes"].as_u64() > Some(0));
    assert!(!gateway.log().contains("Bonjour"));
}

#[test]
fn embeddings() {
    let gateway = with_audit("full");
    let embed = |model: &str, input: Value| {
        let request = gateway.request("/v1/embeddings").bearer_auth("your_token_here");
        request.json(&json!({"model": model, "input": input})).send().unwrap()
    };
    let received = || gateway.provider.take("/v1/embeddings");

    let response = embed("embed", json!(["Bonjour", "Hi"]));
    assert_eq!(response.status(), 200);
    let response: Value = response.json().unwrap();
    assert_eq!(response["data"][0]["embedding"], json!([0.1, -0.25]));
    let request = &received()[0];
    assert_eq!(request.body, json!({"model": "embed", "input": ["Bonjour", "Hi"]}));
    assert!(request.headers.contains("authorization: bearer provider-secret"));
    // Token ids are accepted if there is nothing to check.
    assert_eq!(embed("embed", json!([[1, 2]])).status(), 200);
    let record = &gateway.audit("model=embed", 2)[0];
    assert_eq!((&record["input_tokens"], &record["output_tokens"]), (&json!(4), &json!(0)));
    assert!(record.to_string().contains("Bonjour"), "{record}");
    assert!(!record.to_string().contains("-0.25"), "{record}");

    received();
    for input in [json!("At MyCorp"), json!([1, 2]), json!([[1, 2]])] {
        assert_eq!(embed("embed-guarded", input).status(), 403);
    }
    assert_eq!(embed("embed-anonymous", json!([1, 2])).status(), 403);
    assert_eq!(embed("embed-anonymous", json!("4111 1111")).status(), 403);
    assert!(received().is_empty());
    assert_eq!(embed("embed-anonymous", json!(["M. Peeters"])).status(), 200);
    assert_eq!(received()[0].body["input"], json!(["M. [SURNAME_1]"]));
    // The same checks apply on the location.
    let native = gateway.request("/embed-guarded").bearer_auth("your_token_here");
    assert_eq!(native.json(&json!({"input": [1, 2]})).send().unwrap().status(), 403);

    // Each endpoint only has its own models, which can't replace each other.
    assert_eq!(embed("openai", json!("Hi")).status(), 404);
    assert_eq!(gateway.unified("embed", json!({})).status(), 404);
    assert_eq!(gateway.unified("chat-to-embed", json!({})).status(), 503);
    assert_eq!(gateway.chat("/chat-to-embed", "Hi").status(), 503);
    assert!(received().is_empty());
}

#[test]
fn configuration_is_reloaded() {
    let gateway = Gateway::start();
    let path = gateway.dir.path().join("conf.yml");
    let mut conf: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let reload = |content: &str, expected: &str| {
        let before = gateway.log().len();
        std::fs::write(&path, content).unwrap();
        let pid = gateway.process.id().to_string();
        assert!(Command::new("kill").args(["-HUP", &pid]).status().unwrap().success());
        let start = Instant::now();
        while !gateway.log()[before..].contains(expected) {
            assert!(start.elapsed() < Duration::from_secs(5), "{expected}: {}", gateway.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    std::thread::scope(|scope| {
        // Answered with the previous configuration, in which it has no blacklist.
        let slow = scope.spawn(|| gateway.chat("/slow", "secret").status());
        while gateway.provider.requests.lock().unwrap().iter().all(|r| r.path != "/slow") {
            std::thread::sleep(Duration::from_millis(5));
        }
        let models = conf["models"].as_array_mut().unwrap();
        let mut added = models[0].clone();
        added["location"] = json!("/added");
        added["model_name"] = json!("added");
        models.push(added);
        models.retain(|model| model["location"] != "/gzip");
        for model in models.iter_mut().filter(|model| model["location"] == "/slow") {
            model["blacklist_words"] = json!("secret");
        }
        conf["trust_header_authentication"] = json!(["X-User"]);
        conf["port"] = json!(1);
        assert_eq!(gateway.chat("/added", "Hi").status(), 404);
        reload(&conf.to_string(), "Restart to apply the changes of: port");
        assert_eq!(slow.join().unwrap(), 200);
    });
    assert_eq!(gateway.chat("/added", "Hi").status(), 200);
    assert_eq!(gateway.chat("/gzip", "Hi").status(), 404);
    assert_eq!(gateway.chat("/slow", "secret").status(), 403);
    let by = |header: &str| gateway.request("/openai").header(header, "bob").body("{}").send();
    assert_eq!(by("X-User").unwrap().status(), 200);
    assert_eq!(by("X-Forwarded-Email").unwrap().status(), 401);

    // A wrong configuration changes nothing.
    for wrong in [
        "models: [",
        r#"{"models": [{"location": "/m", "model_name": "m",
        "proxy_pass": "http://a.eu", "fallback_models": "unknown"}]}"#,
    ] {
        reload(wrong, "Configuration not reloaded");
        assert_eq!(gateway.chat("/added", "Hi").status(), 200);
    }
    assert!(!gateway.log().contains("panicked"));
}

#[test]
fn sensitive_requests_stay_in_the_company() {
    let mock = Arc::<Provider>::default();
    let url = format!("http://127.0.0.1:{}", start_mock(mock.clone()));
    let model = |name: &str, extra: Value| {
        let mut model = json!({
            "location": format!("/{name}"), "model_name": name, "parser": "openai",
            "proxy_pass": format!("{url}/{name}")});
        model.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        model
    };
    let block = |service: &str| json!({"url": service, "default": "block"});
    let service = format!("{url}/service");
    let private = "finance-only, broken, local";
    let gateway = Gateway::start_conf(
        json!({"admin_auth": {"secret": ADMIN_SECRET}, "audit": {"content": "full"}, "models": [
            model("cloud", json!({"anonymization": block(&service),
                "blacklist_words": "mycorp", "private_models": private,
                "fallback_models": "other-cloud"})),
            model("cloud-old-check", json!({
                "pii_protection_url": format!("{url}/pii"), "private_models": "local"})),
            model("unchecked", json!({
                "anonymization": block("http://127.0.0.1:1"), "private_models": "local"})),
            model("all-down", json!({"anonymization": block(&service),
                "private_models": "broken", "fallback_models": "other-cloud"})),
            model("claude", json!({
                "parser": "anthropic", "anonymization": block(&service),
                "private_models": "local"})),
            model("only-refused", json!({"anonymization": block(&service),
                "private_models": "finance-only"})),
            model("other-cloud", json!({})),
            model("finance-only", json!({"disabled_groups": "it"})),
            // Its own fallback is not used for the sensitive requests.
            model("broken", json!({"fallback_models": "other-cloud"})),
            model("local", json!({})),
        ]}),
        |_| {},
    );
    let ask = |model: &str, content: &str| {
        let messages = json!([{"role": "user", "content": content}]);
        let response = gateway.unified(model, json!({"messages": messages}));
        let used = response.headers().get("x-burgonet-model");
        (response.status().as_u16(), used.map(|name| name.to_str().unwrap().to_owned()))
    };
    let by = |name: &str| (200, Some(name.to_owned()));

    assert_eq!(ask("cloud", "Hello"), by("cloud"));
    assert_eq!(mock.take("/cloud").len(), 1);
    for (model, content) in [
        ("cloud", "I am Mrs Peeters"),
        ("cloud", "The plans of MyCorp"),
        ("cloud-old-check", "I am Dusse"),
        ("unchecked", "Hello"),
    ] {
        assert_eq!(ask(model, content), by("local"), "{model}: {content}");
        let received = &mock.take("/local")[0].body;
        assert_eq!(
            (&received["model"], &received["messages"][0]["content"]),
            (&json!("local"), &json!(content))
        );
    }
    // Not lost in the fallbacks of a cloud when the private models are down.
    assert_eq!(ask("all-down", "I am Mrs Peeters").0, 503);
    // No private model for this user: refused as before.
    assert_eq!(ask("only-refused", "I am Mrs Peeters").0, 403);

    // On its location, a model only has those with the same format.
    assert_eq!(gateway.chat("/cloud", "I am Mrs Peeters").status(), 200);
    assert_eq!(mock.take("/local").len(), 1);
    assert_eq!(gateway.chat("/claude", "I am Mrs Peeters").status(), 403);

    for path in ["/cloud", "/unchecked", "/all-down", "/claude", "/only-refused", "/other-cloud"] {
        assert!(mock.take(path).is_empty(), "{path}");
    }
    assert!(!mock.take("/broken").is_empty());
    let log = gateway.log();
    assert!(log.contains("Sent to /local instead"), "{log}");
    assert!(!log.contains("Peeters") && !log.contains("MyCorp"), "{log}");
    // The audit says what happened, without the content.
    let records = gateway.audit("model=local", 5);
    assert_eq!(records.len(), 5);
    for record in records {
        assert_eq!(record["status"], 200);
        assert!(record["detail"].as_str().unwrap().starts_with("Sent to a private model: "));
        assert!(record.get("request").is_none() && record.get("response").is_none(), "{record}");
    }
    assert!(gateway.audit("text=Peeters", 0).is_empty());
}

#[test]
fn credentials_are_renewed() {
    let mock = Arc::<Provider>::default();
    let url = format!("http://127.0.0.1:{}", start_mock(mock.clone()));
    let model = |name: &str, extra: Value| {
        let mut model = json!({
            "location": format!("/{name}"), "model_name": name, "parser": "openai",
            "proxy_pass": format!("{url}/{name}")});
        model.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        model
    };
    let credentials = json!({"type": "file", "path": "key"});
    let models = json!([
        model("renewed", json!({"credentials": credentials})),
        model("with-fallback", json!({"credentials": credentials, "fallback_models": "static"})),
        model("static", json!({"api_key": "$PROVIDER_KEY"})),
    ]);
    // The mock repeats the headers in its answers, which must not hide a leak in the log.
    let settings = json!({"models": models, "audit": {"content": "none"}});
    let gateway = Gateway::start_conf(settings, |dir| {
        std::fs::write(dir.join("key"), "first-key\n").unwrap();
    });
    let key = gateway.dir.path().join("key");
    let sent = |path: &str| {
        let requests = mock.take(path);
        assert_eq!(requests.len(), 1, "{path}");
        let headers = requests[0].headers.lines();
        headers.filter(|h| h.starts_with("authorization:")).map(str::to_owned).collect::<Vec<_>>()
    };

    for value in ["first-key", "second-key"] {
        std::fs::write(&key, value).unwrap();
        assert_eq!(gateway.chat("/renewed", "Hi").status(), 200);
        assert_eq!(sent("/renewed"), [format!("authorization: bearer {value}")]);
    }

    // Nothing is sent without credentials, and the client doesn't know why.
    std::fs::write(&key, "").unwrap();
    let response = gateway.chat("/renewed", "Hi");
    assert_eq!(response.status(), 502);
    assert!(!response.text().unwrap().contains("key"));
    assert!(mock.take("/renewed").is_empty());
    assert_eq!(gateway.unified("with-fallback", json!({})).status(), 200);
    assert_eq!(sent("/static"), ["authorization: bearer provider-secret"]);
    assert!(mock.take("/with-fallback").is_empty());

    let log = gateway.log();
    assert!(log.contains("no credentials: Unable to read a token in key"), "{log}");
    let leaks: Vec<_> = log.lines().filter(|line| line.contains("-key")).collect();
    assert!(leaks.is_empty(), "{leaks:#?}");
}

/// Payloads of the events of the Responses API, whose names are checked.
fn response_events(stream: &str) -> Vec<Value> {
    let events = stream.split_terminator("\n\n").filter(|event| !event.starts_with(':'));
    let events = events.map(|event| {
        let (name, data) = event.split_once('\n').unwrap();
        let data: Value = serde_json::from_str(data.strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(name.strip_prefix("event: ").unwrap(), data["type"]);
        data
    });
    events.collect()
}

#[test]
fn responses_api() {
    let gateway = with_audit("full");
    let respond = |body: Value| {
        let request = gateway.request("/v1/responses").bearer_auth("your_token_here");
        request.json(&body).send().unwrap()
    };
    for (model, answer, (input, output)) in [
        ("openai", "Héllo 👋 wörld", (19, 10)),
        ("anthropic", "Okay, let's check ☀️:", (600, 89)),
        ("gemini", "Let me chéck 🌍", (8, 43)),
        ("ollama", "Let me chéck 🌍", (26, 28)),
    ] {
        let response = respond(json!({"model": model, "input": "Hi", "instructions": "Brief"}));
        assert_eq!(response.status(), 200, "{model}");
        let response: Value = response.json().unwrap();
        let message =
            response["output"].as_array().unwrap().iter().find(|i| i["type"] == "message");
        assert_eq!(message.unwrap()["content"][0]["text"], "Hello", "{model}");
        assert_eq!(
            (&response["object"], &response["status"]),
            (&json!("response"), &json!("completed"))
        );

        let stream = respond(json!({"model": model, "input": "Hi", "stream": true}));
        assert_eq!(stream.headers()["content-type"], "text/event-stream");
        let events = response_events(&stream.text().unwrap());
        assert_eq!(events[0]["type"], "response.created", "{model}");
        let deltas = events.iter().filter(|e| e["type"] == "response.output_text.delta");
        let text: String = deltas.map(|event| event["delta"].as_str().unwrap()).collect();
        assert_eq!(text, answer, "{model}");
        let last = events.last().unwrap();
        assert_eq!(last["type"], "response.completed", "{model}");
        assert_eq!(last["response"]["usage"]["input_tokens"], input, "{model}");
        assert_eq!(last["response"]["usage"]["output_tokens"], output, "{model}");
    }

    // Same checks, and the values are restored.
    let ask = |model: &str, text: &str, stream: bool| {
        respond(json!({"model": model, "input": text, "stream": stream}))
    };
    gateway.provider.take("/");
    let response: Value = ask("anonymous", "M. Peeters", false).json().unwrap();
    assert_eq!(response["output"][0]["content"][0]["text"], "Re: M. Peeters");
    let events = response_events(&ask("anonymous", "M. Peeters", true).text().unwrap());
    let last = &events.last().unwrap()["response"];
    assert_eq!(last["output"][0]["content"][0]["text"], "M. Peeters");
    for received in gateway.provider.take("/parrot") {
        assert_eq!(received.body["messages"][0]["content"], "M. [SURNAME_1]");
    }
    assert_eq!(ask("anonymous", "4111 1111", false).status(), 403);
    assert_eq!(ask("no-pii", "At MyCorp", false).status(), 403);
    assert_eq!(ask("no-pii", "I am Dusse", false).status(), 403);
    assert_eq!(ask("finance-only", "Hi", false).status(), 404);
    assert!(gateway.provider.take("/parrot").is_empty());

    // Refused before the checks: not kept.
    let refused = respond(json!({"model": "anonymous", "input": "M. Peeters", "store": true}));
    assert_eq!(refused.status(), 400);
    let error = refused.json::<Value>().unwrap()["error"].take();
    assert_eq!(error["param"], "store");
    let records = gateway.audit("model=anonymous", 4);
    assert!(!json!(records).to_string().contains("Peeters"), "{records:?}");

    let failed = ask("error", "Hi", false);
    assert_eq!(failed.status(), 429);
    assert_eq!(failed.json::<Value>().unwrap()["error"]["message"], "provider overloaded");
    let fallback = ask("fallback-status", "Hi", false);
    assert_eq!(fallback.headers()["x-burgonet-model"], "no-pii");
}
