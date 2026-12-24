//! End-to-end tests of what the gateway does with the network of a company: its proxy,
//! and the systems that receive the audit.
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Requests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Below the ephemeral ports, and not those of the other tests
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(26_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < Duration::from_secs(20), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Header in lowercase, and body of the next request of a connection
fn read_request(stream: &mut BufReader<impl Read>) -> Option<(String, Vec<u8>)> {
    let mut header = String::new();
    while !header.ends_with("\r\n\r\n") {
        if stream.read_line(&mut header).ok()? == 0 {
            return None;
        }
    }
    let header = header.to_lowercase();
    let length = header.lines().find_map(|line| line.strip_prefix("content-length: "));
    let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut body).ok()?;
    Some((header, body))
}

/// The gateway, or a program that replaces it: the extensions run the same tests.
fn program() -> String {
    std::env::var("BURGONET_TEST_PROGRAM")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_burgonet-gw").to_owned())
}

struct Gateway {
    process: Child,
    port: u16,
    metrics_port: u16,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Gateway {
    fn start(dir: &Path, settings: Value, env: &[(&str, String)]) -> Self {
        let [port, admin, metrics_port, chat, echo] = std::array::from_fn(|_| free_port());
        let mut conf = json!({
            "version": 1, "threads": 2, "host": "127.0.0.1", "port": port, "admin_port": admin,
            "prometheus_port": metrics_port, "chat_port": chat, "echo_port": echo,
            "db_filepath": "data.redb", "audit": {"content": "none"},
            "trust_header_authentication": ["X-User"], "models": [],
        });
        conf.as_object_mut().unwrap().extend(settings.as_object().unwrap().clone());
        std::fs::write(dir.join("conf.yml"), conf.to_string()).unwrap();
        let log = std::fs::File::options().create(true).append(true).open(dir.join("log"));
        let mut command = Command::new(program());
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
            command.env_remove(name).env_remove(name.to_lowercase());
        }
        // Set by Cargo for the unit tests
        command.env_remove("ORT_DISABLE_TELEMETRY");
        let process = command
            .args(["-c", "conf.yml"])
            .current_dir(dir)
            .env("RUST_LOG", "info,burgonet_gw=trace")
            .envs(env.iter().cloned())
            .stdout(Stdio::null())
            .stderr(log.unwrap())
            .spawn()
            .unwrap();
        let gateway = Self { process, port, metrics_port };
        for port in [port, metrics_port] {
            wait_for("gateway not started", || TcpStream::connect(("127.0.0.1", port)).is_ok());
        }
        gateway
    }

    fn ask(&self, path: &str, headers: &[(&str, &str)]) -> (u16, String) {
        let http = reqwest::blocking::Client::builder().no_proxy().build().unwrap();
        let mut request = http.post(format!("http://127.0.0.1:{}{path}", self.port));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.header("X-User", "alice").body("{}").send().unwrap();
        (response.status().as_u16(), response.text().unwrap())
    }

    fn metric(&self, name: &str) -> f64 {
        let http = reqwest::blocking::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{}/metrics", self.metrics_port);
        let metrics = http.get(url).send().unwrap().text().unwrap();
        let value = metrics.lines().find_map(|line| line.strip_prefix(name));
        value.unwrap_or_else(|| panic!("no {name}: {metrics}")).trim().parse().unwrap()
    }
}

/// Certificate of the providers, that signs itself
fn certificate(names: &[&str]) -> (X509, PKey<openssl::pkey::Private>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", names[0]).unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    builder.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
    let mut alternatives = SubjectAlternativeName::new();
    for name in names {
        alternatives.dns(name);
    }
    let alternatives = alternatives.build(&builder.x509v3_context(None, None)).unwrap();
    builder.append_extension(alternatives).unwrap();
    builder.append_extension(BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build(), key)
}

/// A proxy that is also all the servers behind it. Returns what it was asked to open.
fn start_proxy(acceptor: SslAcceptor) -> (u16, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let opened = Requests::default();
    let requests = opened.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (acceptor, requests) = (acceptor.clone(), requests.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let Some(request) = read_request(&mut reader) else { return };
                requests.lock().unwrap().push(request.clone());
                let target = request.0.split(' ').nth(1).unwrap().to_owned();
                // user:p@ss
                if !request.0.contains("\r\nproxy-authorization: basic dxnlcjpwqhnz\r\n") {
                    let refusal = "HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n";
                    return stream.write_all(refusal.as_bytes()).unwrap();
                }
                stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
                let Ok(tls) = acceptor.accept(stream) else { return };
                let mut tls = BufReader::new(tls);
                while let Some((header, _)) = read_request(&mut tls) {
                    assert!(!header.contains("proxy-authorization"));
                    let usage = json!({"prompt_tokens": 1, "completion_tokens": 1});
                    let body = json!({"target": target, "usage": usage}).to_string();
                    let length = body.len();
                    write!(tls.get_mut(), "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n")
                        .unwrap();
                    tls.get_mut().write_all(body.as_bytes()).unwrap();
                }
            });
        }
    });
    (port, opened)
}

#[test]
fn providers_are_reached_through_the_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let (certificate, key) = certificate(&["a.test", "b.test"]);
    std::fs::write(dir.path().join("ca.pem"), certificate.to_pem().unwrap()).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&certificate).unwrap();
    let (proxy, opened) = start_proxy(acceptor.build());

    let model = |name: &str, url: &str| json!({"location": format!("/{name}"), "model_name": name, "proxy_pass": url, "parser": "openai"});
    let settings = json!({"models": [
        model("a", "https://a.test/v1"), model("b", "https://b.test:8443/v1"),
        // Not in the certificate
        model("c", "https://c.test/v1"),
        model("direct", "https://direct.test/v1"),
    ]});
    let env = |password: &str| {
        let certificates = dir.path().join("ca.pem").to_str().unwrap().to_owned();
        [
            ("HTTPS_PROXY", format!("http://user:{password}@127.0.0.1:{proxy}")),
            ("NO_PROXY", "direct.test".to_owned()),
            ("SSL_CERT_FILE", certificates),
        ]
    };
    let gateway = Gateway::start(dir.path(), settings.clone(), &env("p%40ss"));
    let log = || std::fs::read_to_string(dir.path().join("log")).unwrap();
    for _ in 0..2 {
        // The connections are kept, and not mixed.
        for (path, target) in [("/a", "a.test:443"), ("/b", "b.test:8443")] {
            let (status, answer) = gateway.ask(path, &[]);
            assert_eq!(status, 200, "{answer} {}", log());
            assert_eq!(serde_json::from_str::<Value>(&answer).unwrap()["target"], target);
        }
    }
    let targets = || {
        let opened = std::mem::take(&mut *opened.lock().unwrap());
        opened.iter().map(|r| r.0.split(' ').nth(1).unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(targets(), ["a.test:443", "b.test:8443"]);
    // The identity of the server is still checked.
    assert_eq!(gateway.ask("/c", &[]).0, 502);
    assert_eq!(targets(), ["c.test:443"]);
    assert_eq!(gateway.ask("/direct", &[]).0, 502);
    assert!(targets().is_empty());
    drop(gateway);

    let gateway = Gateway::start(dir.path(), settings, &env("wrong"));
    assert_eq!(gateway.ask("/a", &[]).0, 502);
    let log = log();
    assert!(log.contains("a.test:443 through 127.0.0.1"), "{log}");
    assert!(log.contains("asks for a valid user and password"), "{log}");
    assert!(!log.contains("p%40ss") && !log.contains("p@ss") && !log.contains("wrong"), "{log}");
}

/// Refuses its first request.
fn start_collector(port: u16) -> Requests {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let requests = Requests::default();
    let received = requests.clone();
    std::thread::spawn(move || {
        let mut is_ready = false;
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let Some(request) = read_request(&mut reader) else { continue };
            let status = if is_ready { "200 OK" } else { "503 Busy" };
            if is_ready {
                received.lock().unwrap().push(request);
            }
            is_ready = true;
            let end = "Content-Length: 0\r\nConnection: close\r\n\r\n";
            write!(stream, "HTTP/1.1 {status}\r\n{end}").unwrap();
        }
    });
    requests
}

#[test]
fn audit_is_exported_after_an_outage() {
    let dir = tempfile::tempdir().unwrap();
    let collector = free_port();
    let export = |name: &str, format: &str| {
        json!({"name": name, "format": format, "url": format!("http://127.0.0.1:{collector}/{name}"),
            "headers": {"Authorization": "$COLLECTOR_KEY"}})
    };
    let settings = json!({"audit": {"content": "none", "exports": [
        export("siem", "json"), export("traces", "otlp_traces"),
    ]}});
    let env = [("COLLECTOR_KEY", "Splunk collector-secret".to_owned())];
    let gateway = Gateway::start(dir.path(), settings.clone(), &env);
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert_eq!(gateway.ask("/first", &[("traceparent", parent)]).0, 404);
    assert_eq!(gateway.ask("/second", &[("traceparent", "invalid")]).0, 404);
    wait_for("no error", || gateway.metric("audit_export_errors{export=\"siem\"}") > 0.0);
    assert!(gateway.metric("audit_export_delay_seconds{export=\"siem\"}") > 0.0);
    assert_eq!(gateway.metric("audit_export_records{export=\"siem\"}"), 0.0);
    drop(gateway);

    let requests = start_collector(collector);
    let received = |path: &str| -> Vec<Value> {
        let requests = requests.lock().unwrap();
        let requests = requests.iter().filter(|r| r.0.starts_with(&format!("post /{path} ")));
        requests
            .flat_map(|(header, body)| {
                assert!(header.contains("authorization: splunk collector-secret"));
                let body: Value = serde_json::from_slice(body).unwrap();
                let spans = &body["resourceSpans"][0]["scopeSpans"][0]["spans"];
                body.as_array().or(spans.as_array()).unwrap().clone()
            })
            .collect()
    };
    let gateway = Gateway::start(dir.path(), settings, &env);
    wait_for("not exported", || received("siem").len() >= 2 && received("traces").len() >= 2);
    assert_eq!(gateway.ask("/third", &[]).0, 404);
    wait_for("not exported", || received("siem").len() >= 3 && received("traces").len() >= 3);
    let records = received("siem");
    let locations: Vec<_> = records.iter().map(|r| r["location"].as_str().unwrap()).collect();
    assert_eq!(locations, ["/first", "/second", "/third"]);
    assert!(records.iter().all(|r| r["hash"].as_str().unwrap().len() == 64));
    assert_eq!(
        (&records[0]["user"], &records[0]["traceparent"]),
        (&json!("alice"), &json!(parent))
    );
    assert_eq!(records[1]["traceparent"], Value::Null);
    let spans = received("traces");
    assert_eq!(spans[0]["parentSpanId"], "00f067aa0ba902b7");
    assert_eq!(spans[1]["parentSpanId"], Value::Null);
    wait_for("delay", || gateway.metric("audit_export_delay_seconds{export=\"siem\"}") == 0.0);
    let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert!(log.contains("working again") && !log.contains("collector-secret"), "{log}");
}

fn has_file(directory: &Path, name: &str) -> bool {
    std::fs::read_dir(directory).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        path.ends_with(name) || path.is_dir() && has_file(&path, name)
    })
}

/// ONNX Runtime sends usage statistics to Microsoft by default. They only go through this proxy on
/// Linux, but the identifier that it gives to the machine is written on all the systems.
#[test]
#[ignore = "needs the model"]
fn detection_of_personal_data_calls_nobody() {
    let directory = std::env::var("BURGONET_PII_DIRECTORY").expect("BURGONET_PII_DIRECTORY");
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let received = calls.clone();
    std::thread::spawn(move || {
        for stream in proxy.incoming() {
            let mut line = String::new();
            let _ = BufReader::new(stream.unwrap()).read_line(&mut line);
            received.lock().unwrap().push(line);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let settings = json!({
        "pii_detection": {"directory": directory},
        "models": [{"location": "/m", "model_name": "m", "parser": "openai",
            "proxy_pass": "http://127.0.0.1:1/", "anonymization": {}}],
    });
    let home = dir.path().display().to_string();
    let env = [("HTTPS_PROXY", address), ("HOME", home.clone()), ("XDG_CACHE_HOME", home)];
    let gateway = Gateway::start(dir.path(), settings, &env);
    assert_eq!(gateway.ask("/m", &[]).0, 502);
    // They leave after a few seconds.
    std::thread::sleep(Duration::from_secs(20));
    assert_eq!(*calls.lock().unwrap(), [""; 0]);
    assert!(!has_file(dir.path(), "deviceid"));
}
