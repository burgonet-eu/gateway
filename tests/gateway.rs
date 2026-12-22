//! End-to-end tests: run the real binary against a local mock of the provider
//! and of the PII service.
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use reqwest::blocking::{Client, RequestBuilder, Response};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct Gateway {
    process: Child,
    dir: tempfile::TempDir,
    http: Client,
    port: u16,
    admin_port: u16,
    metrics_port: u16,
    chat_port: u16,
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

/// Answers according to the path, and echoes the received headers in `/openai`.
fn mock_response(path: &str, headers: &[String], body: &[u8]) -> (u16, &'static str, Vec<u8>) {
    let usage = json!({
        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
        "path": path,
        "headers": headers,
    });
    match path {
        "/pii" => {
            let request: Value = serde_json::from_slice(body).unwrap();
            let text = STANDARD.decode(request["text"].as_str().unwrap()).unwrap();
            let found = String::from_utf8(text).unwrap().contains("Dusse");
            (if found { 400 } else { 200 }, "", b"{}".to_vec())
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

fn mock_connection(mut stream: TcpStream) -> std::io::Result<()> {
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
        lines.push(line.trim().to_lowercase());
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
    let (status, headers, body) = mock_response(&path, &lines[1..], &body);
    write!(
        stream,
        "HTTP/1.1 {status} Mock\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)
}

fn start_mock() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || mock_connection(stream));
        }
    });
    port
}

impl Gateway {
    fn start() -> Self {
        Self::start_with(|_| {})
    }

    fn start_with(prepare: impl FnOnce(&Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path());
        let mock = start_mock();
        let [port, admin_port, metrics_port, chat_port, echo_port] =
            std::array::from_fn(|_| free_port());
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
        // JSON is valid YAML
        let conf = json!({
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
                model("echo", json!({
                    "parser": "echo",
                    "proxy_pass": format!("http://127.0.0.1:{echo_port}/echo")})),
            ],
        });
        std::fs::write(dir.path().join("conf.yml"), conf.to_string()).unwrap();

        let log = std::fs::File::create(dir.path().join("log")).unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_burgonet-gw"))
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
        let mut gateway = Gateway { process, dir, http, port, admin_port, metrics_port, chat_port };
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

    fn admin(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.admin_port)
    }

    fn get_admin(&self, path: &str) -> Value {
        self.http.get(self.admin(path)).send().unwrap().json().unwrap()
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

    gateway.wait_for_usage("monthly", ":alice:in", 6);
    let limited = gateway.chat("/quota", "Hi");
    assert_eq!(limited.status(), 429);
    assert_eq!(limited.headers()["x-token-limit-limit"], "10");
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
    assert_eq!(gateway.get_admin("/tokens").as_array().unwrap().len(), 3001);

    let delete = |body: Value| {
        gateway.http.delete(gateway.admin("/tokens")).json(&body).send().unwrap().status()
    };
    assert_eq!(delete(json!({})), 400);
    let names: Vec<_> = tokens.as_object().unwrap().keys().collect();
    assert_eq!(delete(json!({"tokens": names})), 200);
    assert_eq!(gateway.get_admin("/tokens"), json!([{"your_token_here": "alice"}]));
}

#[test]
fn web_pages_and_model_list() {
    let gateway = Gateway::start();
    let get = |port: u16, path: &str| {
        gateway.http.get(format!("http://127.0.0.1:{port}{path}")).send().unwrap()
    };
    for (port, path, content_type) in [
        (gateway.admin_port, "/", "text/html"),
        (gateway.admin_port, "/logo.png", "image/png"),
        (gateway.admin_port, "/style.css", "text/css"),
        (gateway.chat_port, "/", "text/html"),
        (gateway.chat_port, "/parsers.js", "text/javascript"),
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

    let tokens = gateway.get_admin("/tokens");
    assert!(tokens.as_array().unwrap().contains(&json!({"a".repeat(36): "bob"})), "{tokens}");
    let usage = gateway.get_admin("/usage/weekly");
    assert!(usage.as_array().unwrap().contains(&json!({"W:202651:alice:in": 0})), "{usage}");
    let backup = std::fs::read(gateway.dir.path().join("data.redb.v2.bak")).unwrap();
    assert!(backup == old);
}
