//! End-to-end tests of the authentication: run the real binary against a mock
//! identity provider, whose tokens are really signed.
#[path = "auth/accounts.rs"]
mod accounts;
#[path = "auth/clients.rs"]
mod clients;
#[path = "auth/models.rs"]
mod models;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL};
use openssl::{
    hash::MessageDigest, pkey::PKey, pkey::Private, rsa::Rsa, sha::sha256, sign::Signer,
};
use reqwest::blocking::{Client, RequestBuilder, Response};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

/// The gateway, or a program that replaces it: the extensions run the same tests.
fn program() -> String {
    std::env::var("BURGONET_TEST_PROGRAM")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_burgonet-gw").to_owned())
}

const SECRET: &str = "admin-secret-0123456789-0123456789";
const CLIENT_SECRET: &str = "oidc-client-secret";
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

type Key = PKey<Private>;

/// Shared by the tests, because keys are slow to generate.
static KEYS: LazyLock<[Key; 2]> = LazyLock::new(|| {
    std::array::from_fn(|_| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
});

/// Below the ephemeral ports: the system could give those to another connection
/// before the gateway listens. Not those of the other tests.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(23_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// What the mock answers, changed by the tests to play an attacker.
struct Behaviour {
    /// Key id and key published in the JWKS.
    published: (&'static str, Key),
    /// Key id and key used to sign.
    signing: (&'static str, Key),
    /// `alg` of the header. RS256 signs with the key, HS256 with the client secret.
    alg: &'static str,
    /// Claims added to, or replacing, the valid ones. `null` removes a claim.
    claims: Value,
    issuer: Option<String>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            published: ("one", KEYS[0].clone()),
            signing: ("one", KEYS[0].clone()),
            alg: "RS256",
            claims: json!({}),
            issuer: None,
        }
    }
}

struct Provider {
    url: String,
    behaviour: Mutex<Behaviour>,
    /// Authorization code -> (nonce, PKCE challenge)
    codes: Mutex<HashMap<String, (String, String)>>,
    requests: Mutex<Vec<String>>,
}

impl Provider {
    fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let provider = Arc::new(Provider {
            url: format!("http://{}", listener.local_addr().unwrap()),
            behaviour: Mutex::default(),
            codes: Mutex::default(),
            requests: Mutex::default(),
        });
        let server = provider.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let server = server.clone();
                std::thread::spawn(move || server.serve(stream));
            }
        });
        provider
    }

    fn set(&self, change: impl FnOnce(&mut Behaviour)) {
        let mut behaviour = self.behaviour.lock().unwrap();
        *behaviour = Behaviour::default();
        change(&mut behaviour);
    }

    fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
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
            lines.push(line.trim().to_string());
        }
        let length = lines.iter().find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("content-length").then(|| value.parse().unwrap())
        });
        let mut body = vec![0; length.unwrap_or(0)];
        reader.read_exact(&mut body)?;

        let path = lines[0].split(' ').nth(1).unwrap();
        self.requests.lock().unwrap().push(path.to_string());
        let (status, body) = match path {
            "/.well-known/openid-configuration" => (200, self.discovery()),
            "/jwks" => (200, self.jwks()),
            "/token" => self.token(&lines, &body),
            "/chat" => (200, json!({"usage": {"prompt_tokens": 3, "completion_tokens": 5}})),
            _ => (404, json!({})),
        };
        let body = body.to_string();
        write!(
            stream,
            "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn discovery(&self) -> Value {
        json!({
            "issuer": self.behaviour.lock().unwrap().issuer.as_ref().unwrap_or(&self.url),
            "authorization_endpoint": format!("{}/authorize", self.url),
            "token_endpoint": format!("{}/token", self.url),
            "jwks_uri": format!("{}/jwks", self.url),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            // The gateway must refuse the last two even if they are announced.
            "id_token_signing_alg_values_supported": ["RS256", "HS256", "none"],
        })
    }

    fn jwks(&self) -> Value {
        let behaviour = self.behaviour.lock().unwrap();
        let (kid, key) = &behaviour.published;
        let rsa = key.rsa().unwrap();
        json!({"keys": [
            {"kty": "unknown", "kid": "ignored"},
            {"kty": "RSA", "use": "sig", "kid": kid,
             "n": BASE64URL.encode(rsa.n().to_vec()), "e": BASE64URL.encode(rsa.e().to_vec())},
        ]})
    }

    fn token(&self, headers: &[String], body: &[u8]) -> (u16, Value) {
        let form: HashMap<_, _> = url::form_urlencoded::parse(body).into_owned().collect();
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("gw:{CLIENT_SECRET}"));
        let basic = format!("authorization: basic {basic}").to_lowercase();
        assert!(headers.iter().any(|h| h.to_lowercase() == basic), "client authentication");
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["redirect_uri"], "http://127.0.0.1/auth/callback");

        // A code can be used only once, with the right PKCE verifier.
        let Some((nonce, challenge)) = self.codes.lock().unwrap().remove(&form["code"]) else {
            return (400, json!({"error": "invalid_grant"}));
        };
        if BASE64URL.encode(sha256(form["code_verifier"].as_bytes())) != challenge {
            return (400, json!({"error": "invalid_grant"}));
        }
        let id_token = self.id_token(&nonce);
        (200, json!({"access_token": "access", "token_type": "Bearer", "id_token": id_token}))
    }

    fn id_token(&self, nonce: &str) -> String {
        self.sign("JWT", json!({"aud": "gw", "nonce": nonce}))
    }

    /// Token of `bob`, unless other claims are given.
    fn sign(&self, kind: &str, others: Value) -> String {
        let behaviour = self.behaviour.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let mut claims = json!({
            "iss": self.url, "sub": "123", "iat": now, "exp": now + 300,
            "preferred_username": "bob", "groups": ["staff"],
        });
        claims.as_object_mut().unwrap().extend(others.as_object().unwrap().clone());
        for (name, value) in behaviour.claims.as_object().unwrap() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        let (kid, key) = &behaviour.signing;
        let header = json!({"alg": behaviour.alg, "typ": kind, "kid": kid});
        let [header, claims] = [header, claims].map(|part| BASE64URL.encode(part.to_string()));
        let content = format!("{header}.{claims}");
        let sign = |key: &Key| {
            let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
            BASE64URL.encode(signer.sign_oneshot_to_vec(content.as_bytes()).unwrap())
        };
        let signature = match behaviour.alg {
            "none" => String::new(),
            "HS256" => sign(&PKey::hmac(CLIENT_SECRET.as_bytes()).unwrap()),
            _ => sign(key),
        };
        format!("{content}.{signature}")
    }

    /// What the user does on the pages of the provider. Returns the code and the state.
    fn authorize(&self, url: &str) -> (String, String) {
        assert!(url.starts_with(&format!("{}/authorize?", self.url)), "{url}");
        let query: HashMap<_, _> = Url::parse(url).unwrap().query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], "gw");
        assert_eq!(query["code_challenge_method"], "S256");
        assert!(query["scope"].split(' ').any(|scope| scope == "openid"));
        let code = format!("code-{}", &query["state"][..12]);
        let login = (query["nonce"].clone(), query["code_challenge"].clone());
        self.codes.lock().unwrap().insert(code.clone(), login);
        (code, query["state"].clone())
    }
}

struct Gateway {
    process: Child,
    dir: tempfile::TempDir,
    http: Client,
    port: u16,
    admin_port: u16,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn spawn(dir: &Path, conf: &Value) -> Child {
    std::fs::write(dir.join("conf.yml"), conf.to_string()).unwrap();
    let log = std::fs::File::create(dir.join("log")).unwrap();
    Command::new(program())
        .args(["-c", "conf.yml"])
        .current_dir(dir)
        .env("BURGONET_MODE", "dev")
        .env("RUST_LOG", "info,burgonet_gw=trace")
        .env("ADMIN_SECRET", SECRET)
        .env("CLIENT_SECRET", CLIENT_SECRET)
        .env("ACCOUNTS_KEY", accounts::KEY)
        .env("NO_PROXY", "127.0.0.1")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap()
}

/// Minimal configuration, completed by the values of `extra`. JSON is valid YAML.
fn configuration(extra: Value) -> Value {
    let [port, admin_port, prometheus_port, chat_port, echo_port] =
        std::array::from_fn(|_| free_port());
    let mut conf = json!({
        "version": 1, "threads": 2, "host": "127.0.0.1",
        "port": port, "admin_port": admin_port, "prometheus_port": prometheus_port,
        "chat_port": chat_port, "echo_port": echo_port, "db_filepath": "data.redb",
        "trust_header_authentication": ["X-Forwarded-Email"],
        "models": [{
            "location": "/echo", "model_name": "echo", "parser": "echo",
            "proxy_pass": format!("http://127.0.0.1:{echo_port}/echo"),
        }],
    });
    conf.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    conf
}

fn with_secret() -> Value {
    json!({"admin_auth": {"secret": "$ADMIN_SECRET"}})
}

fn with_oidc(provider: &Provider) -> Value {
    json!({"admin_auth": {
        "secret": "$ADMIN_SECRET",
        "public_url": "http://127.0.0.1",
        "oidc": {
            "issuer": provider.url,
            "client_id": "gw",
            "client_secret": "$CLIENT_SECRET",
            "roles": {"admin": ["ops"], "auditor": ["audit"], "user": ["staff"]},
        },
    }})
}

/// Cookie set by a response, none if it is deleted.
fn cookie(response: &Response, name: &str) -> Option<String> {
    let cookies = response.headers().get_all("set-cookie").iter();
    cookies
        .filter_map(|cookie| cookie.to_str().unwrap().split(';').next()?.split_once('='))
        .find(|(key, value)| *key == name && !value.is_empty())
        .map(|(key, value)| format!("{key}={value}"))
}

fn location(response: &Response) -> &str {
    assert_eq!(response.status(), 302);
    response.headers()["location"].to_str().unwrap()
}

fn assert_refused(response: &Response, error: &str, context: &str) {
    assert_eq!(location(response), format!("/login.html?error={error}"), "{context}");
    assert_eq!(cookie(response, "burgonet_session"), None, "{context}");
}

/// Session cookie and CSRF token.
struct Browser {
    cookie: String,
    csrf: String,
}

impl Gateway {
    fn start(extra: Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let conf = configuration(extra);
        let process = spawn(dir.path(), &conf);
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let port = |name: &str| conf[name].as_u64().unwrap() as u16;
        let mut gateway =
            Gateway { process, dir, http, port: port("port"), admin_port: port("admin_port") };
        gateway.wait();
        gateway
    }

    fn wait(&mut self) {
        let start = Instant::now();
        for port in [self.port, self.admin_port] {
            while TcpStream::connect(("127.0.0.1", port)).is_err() {
                let exited = self.process.try_wait().unwrap();
                assert!(
                    exited.is_none() && start.elapsed() < Duration::from_secs(20),
                    "gateway not started: {}",
                    self.log()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap()
    }

    fn admin(&self, method: &str, path: &str) -> RequestBuilder {
        let url = format!("http://127.0.0.1:{}{path}", self.admin_port);
        self.http.request(method.parse().unwrap(), url)
    }

    /// Status of a request made by a page of the admin service.
    fn browse(&self, browser: &Browser, method: &str, path: &str) -> u16 {
        let request = self.admin(method, path).header("Cookie", &browser.cookie);
        let request = request.header("X-CSRF-Token", &browser.csrf);
        let tokens = if method == "POST" { json!({TOKEN: "bob"}) } else { json!([]) };
        request.json(&json!({"tokens": tokens})).send().unwrap().status().as_u16()
    }

    fn me(&self, cookie: &str) -> Value {
        self.admin("GET", "/auth/me").header("Cookie", cookie).send().unwrap().json().unwrap()
    }

    fn browser(&self, response: &Response) -> Browser {
        let cookie = cookie(response, "burgonet_session").expect("session cookie");
        let csrf = self.me(&cookie)["csrf_token"].as_str().unwrap().to_string();
        Browser { cookie, csrf }
    }

    fn login_with_secret(&self, body: Value) -> Response {
        self.admin("POST", "/auth/login").json(&body).send().unwrap()
    }

    /// Returns the login cookie, the code and the state.
    fn start_oidc(&self, provider: &Provider, return_to: &str) -> (String, String, String) {
        let request = self.admin("GET", "/auth/login").query(&[("return_to", return_to)]);
        let response = request.send().unwrap();
        let login = cookie(&response, "burgonet_login").expect("login cookie");
        let (code, state) = provider.authorize(location(&response));
        (login, code, state)
    }

    fn callback(&self, cookie: &str, parameters: &[(&str, &str)]) -> Response {
        let request = self.admin("GET", "/auth/callback").query(parameters);
        request.header("Cookie", cookie).send().unwrap()
    }

    fn login_with_oidc(&self, provider: &Provider) -> Response {
        let (login, code, state) = self.start_oidc(provider, "/usage.html");
        self.callback(&login, &[("code", &code), ("state", &state)])
    }

    fn login_as(&self, provider: &Provider, claims: Value) -> Browser {
        provider.set(|b| b.claims = claims);
        self.browser(&self.login_with_oidc(provider))
    }
}

#[test]
fn anonymous_requests_are_refused() {
    let gateway = Gateway::start(with_secret());
    for (method, path) in [
        ("GET", "/tokens"),
        ("POST", "/tokens"),
        ("DELETE", "/tokens"),
        ("GET", "/usage"),
        ("GET", "/usage/daily"),
        ("GET", "/audit"),
        ("GET", "/audit/export"),
        ("GET", "/audit/verify"),
        ("GET", "/unknown"),
        ("PUT", "/unknown"),
        ("GET", "//tokens"),
    ] {
        let response = gateway.admin(method, path).send().unwrap();
        assert_eq!(response.status(), 401, "{method} {path}");
    }
    let page = gateway.admin("GET", "/tokens.html").send().unwrap();
    assert_eq!(location(&page), "/login.html?return_to=%2Ftokens.html");
    for path in ["/login.html", "/auth.js", "/style.css", "/logo.png"] {
        let response = gateway.admin("GET", path).send().unwrap();
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(response.headers()["x-frame-options"], "DENY");
    }
    let me = gateway.me("");
    assert_eq!(me, json!({"open": false, "methods": {"secret": true, "oidc": false}}));
    assert_eq!(gateway.admin("GET", "/auth/login").send().unwrap().status(), 404);
}

#[test]
fn secret_as_bearer_token() {
    let gateway = Gateway::start(with_secret());
    let get = |token: &str| {
        gateway.admin("GET", "/tokens").bearer_auth(token).send().unwrap().status().as_u16()
    };
    assert_eq!(get(SECRET), 200);
    for wrong in ["", "wrong", &SECRET[1..], &format!("{SECRET}x"), "$ADMIN_SECRET"] {
        assert_eq!(get(wrong), 401, "{wrong}");
    }
    let body = json!({"tokens": {TOKEN: "bob"}});
    let created = gateway.admin("POST", "/tokens").bearer_auth(SECRET).json(&body).send().unwrap();
    assert_eq!(created.status(), 200);
    assert!(!gateway.log().contains(SECRET));
}

#[test]
fn sessions_and_csrf() {
    let gateway = Gateway::start(with_secret());
    let wrong = gateway.login_with_secret(json!({"secret": "wrong"}));
    assert_eq!(wrong.status(), 401);
    assert_eq!(cookie(&wrong, "burgonet_session"), None);

    let response = gateway.login_with_secret(json!({"secret": SECRET, "return_to": "/usage.html"}));
    let header = response.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(header.contains("; HttpOnly; SameSite=Lax; Max-Age=28800"), "{header}");
    assert!(!header.contains("Secure"), "{header}");
    let admin = gateway.browser(&response);
    assert_eq!(response.json::<Value>().unwrap()["redirect"], "/usage.html");
    assert_eq!(gateway.me(&admin.cookie)["role"], "admin");

    assert_eq!(gateway.browse(&admin, "GET", "/tokens"), 200);
    assert_eq!(gateway.browse(&admin, "POST", "/tokens"), 200);
    let without_token = gateway.admin("POST", "/tokens").header("Cookie", &admin.cookie);
    assert_eq!(without_token.json(&json!({"tokens": {}})).send().unwrap().status(), 403);
    let forged = Browser { cookie: admin.cookie.clone(), csrf: "wrong".into() };
    assert_eq!(gateway.browse(&forged, "DELETE", "/tokens"), 403);
    assert_eq!(gateway.browse(&forged, "POST", "/auth/logout"), 403);

    // The CSRF token of a session is not valid in another one.
    let other = gateway.browser(&gateway.login_with_secret(json!({"secret": SECRET})));
    let mixed = Browser { cookie: admin.cookie.clone(), csrf: other.csrf.clone() };
    assert_eq!(gateway.browse(&mixed, "POST", "/tokens"), 403);

    assert_eq!(gateway.browse(&admin, "POST", "/auth/logout"), 200);
    assert_eq!(gateway.browse(&admin, "GET", "/tokens"), 401);
    assert_eq!(gateway.browse(&other, "GET", "/tokens"), 200);
    assert!(!gateway.log().contains(&admin.cookie["burgonet_session=".len()..]));

    // A form of another site can't send JSON.
    let form = gateway.admin("POST", "/auth/login").header("Content-Type", "text/plain");
    let form = form.body(json!({"secret": SECRET}).to_string()).send().unwrap();
    assert_eq!(form.status(), 415);
}

#[test]
fn cookies_are_secure_over_https() {
    let gateway = Gateway::start(with_secret());
    let login = gateway.admin("POST", "/auth/login").header("X-Forwarded-Proto", "https");
    let response = login.json(&json!({"secret": SECRET})).send().unwrap();
    let header = response.headers()["set-cookie"].to_str().unwrap();
    assert!(header.starts_with("__Host-burgonet_session="), "{header}");
    assert!(header.ends_with("; Secure"), "{header}");
}

#[test]
fn oidc_login() {
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));
    let (login, code, state) = gateway.start_oidc(&provider, "/usage.html?a=b");
    let response = gateway.callback(&login, &[("code", &code), ("state", &state)]);
    assert_eq!(location(&response), "/usage.html?a=b");
    let me = gateway.me(&gateway.browser(&response).cookie);
    assert_eq!((&me["user"], &me["role"]), (&json!("bob"), &json!("user")));

    // Neither the callback nor the code can be replayed.
    let replay = gateway.callback(&login, &[("code", &code), ("state", &state)]);
    assert_refused(&replay, "expired", "replay");
    let (login, _, new_state) = gateway.start_oidc(&provider, "/");
    let replay = gateway.callback(&login, &[("code", &code), ("state", &new_state)]);
    assert_refused(&replay, "failed", "used code");

    let log = gateway.log();
    for secret in [CLIENT_SECRET, SECRET, &code, &state, "eyJ"] {
        assert!(!log.contains(secret), "{secret} in the log");
    }
}

#[test]
fn login_belongs_to_the_browser_that_started_it() {
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));

    // The attacker makes the victim open their own callback URL.
    let (_, code, state) = gateway.start_oidc(&provider, "/");
    let response = gateway.callback("", &[("code", &code), ("state", &state)]);
    assert_refused(&response, "expired", "no login cookie");
    let (victim, _, _) = gateway.start_oidc(&provider, "/");
    let response = gateway.callback(&victim, &[("code", &code), ("state", &state)]);
    assert_refused(&response, "failed", "state of another login");

    let (login, code, _) = gateway.start_oidc(&provider, "/");
    assert_refused(&gateway.callback(&login, &[("code", &code)]), "failed", "no state");
    let (login, code, state) = gateway.start_oidc(&provider, "/");
    let parameters = [("code", &*code), ("state", &*state), ("iss", "https://evil.example")];
    assert_refused(&gateway.callback(&login, &parameters), "failed", "issuer mix-up");
    let (login, _, state) = gateway.start_oidc(&provider, "/");
    let parameters = [("error", "access_denied"), ("state", &*state)];
    assert_refused(&gateway.callback(&login, &parameters), "denied", "refused by the user");
}

#[test]
fn forged_tokens_are_refused() {
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));
    let admin = json!({"groups": ["ops"]});
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    provider.set(|b| b.claims = admin.clone());
    assert_eq!(location(&gateway.login_with_oidc(&provider)), "/usage.html", "valid token");

    provider.set(|b| (b.claims, b.signing) = (admin.clone(), ("one", KEYS[1].clone())));
    assert_refused(&gateway.login_with_oidc(&provider), "failed", "wrong signature");
    provider.set(|b| (b.claims, b.signing) = (admin.clone(), ("two", KEYS[1].clone())));
    assert_refused(&gateway.login_with_oidc(&provider), "failed", "unknown key");
    for alg in ["none", "HS256"] {
        provider.set(|b| (b.claims, b.alg) = (admin.clone(), alg));
        assert_refused(&gateway.login_with_oidc(&provider), "failed", alg);
    }
    for claims in [
        json!({"aud": "other"}),
        json!({"aud": ["gw", "other"]}),
        json!({"aud": null}),
        json!({"iss": "https://evil.example"}),
        json!({"iss": null}),
        json!({"nonce": "other"}),
        json!({"nonce": null}),
        json!({"exp": now - 10}),
        json!({"exp": null}),
    ] {
        provider.set(|b| b.claims = claims.clone());
        assert_refused(&gateway.login_with_oidc(&provider), "failed", &claims.to_string());
    }
    provider.set(|_| {});
    assert_eq!(location(&gateway.login_with_oidc(&provider)), "/usage.html", "valid token");
}

#[test]
fn keys_are_rotated() {
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));
    let fetched = || provider.requests.lock().unwrap().iter().filter(|p| *p == "/jwks").count();
    gateway.login_as(&provider, json!({}));
    gateway.login_as(&provider, json!({}));
    assert_eq!(fetched(), 1);

    let new = ("two", KEYS[1].clone());
    provider.set(|b| (b.published, b.signing) = (new.clone(), new));
    assert_eq!(location(&gateway.login_with_oidc(&provider)), "/usage.html");
    assert_eq!(fetched(), 2);
    // The old key is no longer accepted.
    provider.set(|b| b.published = ("two", KEYS[1].clone()));
    assert_refused(&gateway.login_with_oidc(&provider), "failed", "withdrawn key");
}

#[test]
fn wrong_issuer_in_the_discovery() {
    let provider = Provider::start();
    provider.set(|b| b.issuer = Some("https://evil.example".into()));
    let gateway = Gateway::start(with_oidc(&provider));
    let response = gateway.admin("GET", "/auth/login").send().unwrap();
    assert_refused(&response, "failed", "discovery");
    assert_eq!(cookie(&response, "burgonet_login"), None);
}

#[test]
fn roles_are_enforced() {
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));
    let admin = gateway.login_as(&provider, json!({"groups": ["staff", "ops"]}));
    let auditor = gateway.login_as(&provider, json!({"groups": ["audit"]}));
    let user = gateway.login_as(&provider, json!({}));
    for (method, path, expected) in [
        ("GET", "/usage.html", [200, 200, 200]),
        ("GET", "/usage/daily", [200, 200, 200]),
        ("GET", "/usage/daily/models", [200, 200, 200]),
        ("GET", "/tokens", [200, 200, 200]),
        ("POST", "/tokens", [200, 403, 200]),
        ("DELETE", "/tokens", [200, 403, 200]),
        ("GET", "/groups", [200, 200, 403]),
        ("POST", "/groups", [400, 403, 403]),
        ("DELETE", "/groups", [400, 403, 403]),
        ("GET", "/audit", [200, 200, 403]),
        ("GET", "/audit/export", [200, 200, 403]),
        ("GET", "/audit/verify", [200, 200, 403]),
        ("DELETE", "/audit", [404, 403, 403]),
        ("GET", "/unknown", [404, 403, 403]),
        ("PUT", "/tokens", [404, 403, 403]),
    ] {
        let status = [&admin, &auditor, &user].map(|b| gateway.browse(b, method, path));
        assert_eq!(status, expected, "{method} {path}");
    }

    // Escalation: other claims, or a role sent by the client, change nothing.
    let mallory = gateway.login_as(&provider, json!({"role": "admin", "roles": ["ops"]}));
    assert_eq!(gateway.me(&mallory.cookie)["role"], "user");
    let request = gateway.admin("GET", "/groups").header("Cookie", &mallory.cookie);
    let request = request.header("X-Role", "admin").header("X-Forwarded-Email", "admin");
    assert_eq!(request.query(&[("role", "admin")]).send().unwrap().status(), 403);
    provider.set(|b| b.claims = json!({"groups": ["other"]}));
    assert_refused(&gateway.login_with_oidc(&provider), "denied", "no role");
}

#[test]
fn users_manage_their_own_tokens() {
    const ALICE: &str = "token-of-alice-0123456789abcdef0123456789";
    const BOB: &str = "token-of-bob-0123456789abcdef0123456789";
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));
    let admin = gateway.login_as(&provider, json!({"groups": ["ops"]}));
    let bob = gateway.login_as(&provider, json!({}));
    assert_eq!(gateway.me(&bob.cookie)["user"], "bob");
    let send = |browser: &Browser, method: &str, body: Value| {
        let request = gateway.admin(method, "/tokens").header("Cookie", &browser.cookie);
        let request = request.header("X-CSRF-Token", &browser.csrf).json(&body);
        request.send().unwrap().status().as_u16()
    };
    let list = |browser: &Browser| {
        let request = gateway.admin("GET", "/tokens").header("Cookie", &browser.cookie);
        request.send().unwrap().json::<Vec<Value>>().unwrap()
    };
    let users = |tokens: Vec<Value>| -> Vec<String> {
        tokens.iter().map(|token| token["user"].as_str().unwrap().to_owned()).collect()
    };
    let dev_token = list(&admin)[0]["id"].clone();
    assert_eq!(send(&admin, "DELETE", json!({"ids": [dev_token]})), 200);

    assert_eq!(send(&admin, "POST", json!({"tokens": {ALICE: "alice"}})), 200);
    let id = list(&admin)[0]["id"].clone();
    assert!(list(&bob).is_empty());

    // For someone else, mixed with an own token, or by taking an existing token
    assert_eq!(send(&bob, "POST", json!({"tokens": {BOB: "alice"}})), 403);
    assert_eq!(send(&bob, "POST", json!({"tokens": {BOB: "bob", ALICE: "bob"}})), 403);
    assert_eq!(users(list(&admin)), ["alice"]);
    assert_eq!(send(&bob, "POST", json!({"tokens": {BOB: "bob"}})), 200);
    assert_eq!(users(list(&bob)), ["bob"]);

    // The tokens of the others are left as they are, without telling that they exist.
    assert_eq!(send(&bob, "DELETE", json!({"ids": [id]})), 200);
    assert_eq!(send(&bob, "DELETE", json!({"tokens": [ALICE]})), 200);
    assert_eq!(users(list(&admin)), ["alice", "bob"]);
    assert_eq!(send(&bob, "DELETE", json!({"tokens": [BOB]})), 200);
    assert_eq!(users(list(&admin)), ["alice"]);
}

#[test]
fn users_see_their_own_usage() {
    let provider = Provider::start();
    let mut conf = with_oidc(&provider);
    conf["models"] = json!([{
        "location": "/chat", "model_name": "chat", "parser": "openai",
        "proxy_pass": format!("{}/chat", provider.url),
    }]);
    let gateway = Gateway::start(conf);
    for user in ["alice", "bob"] {
        let url = format!("http://127.0.0.1:{}/chat", gateway.port);
        let request = gateway.http.post(url).header("X-Forwarded-Email", user);
        assert_eq!(request.send().unwrap().status(), 200);
    }
    let usage = |browser: &Browser| {
        let request = gateway.admin("GET", "/usage/daily").header("Cookie", &browser.cookie);
        request.send().unwrap().text().unwrap()
    };
    let auditor = gateway.login_as(&provider, json!({"groups": ["audit"]}));
    let start = Instant::now();
    while !(usage(&auditor).contains(":alice:") && usage(&auditor).contains(":bob:")) {
        assert!(start.elapsed() < Duration::from_secs(5), "{}", usage(&auditor));
        std::thread::sleep(Duration::from_millis(20));
    }
    let bob = usage(&gateway.login_as(&provider, json!({})));
    assert!(bob.contains(":bob:") && !bob.contains(":alice:"), "{bob}");

    let browser = gateway.login_as(&provider, json!({}));
    let request = gateway.admin("GET", "/usage/daily/models").header("Cookie", &browser.cookie);
    let models: Vec<Value> = request.send().unwrap().json().unwrap();
    assert_eq!(models.len(), 1, "{models:?}");
    assert_eq!(models[0]["name"], "bob");
}

#[test]
fn readers_of_the_audit_are_recorded() {
    let provider = Provider::start();
    let mut gateway = Gateway::start(with_oidc(&provider));
    let claims = json!({"groups": ["audit"], "preferred_username": "=eve"});
    let auditor = gateway.login_as(&provider, claims);
    let get = |gateway: &Gateway, path: &str| {
        gateway.admin("GET", path).header("Cookie", &auditor.cookie).send().unwrap()
    };
    for path in ["/audit?usr=bob", "/audit?limit=0", "/audit/export?limit=5"] {
        assert_eq!(get(&gateway, path).status(), 400, "{path}");
    }

    assert_eq!(get(&gateway, "/audit?user=bob&text=secret").status(), 200);
    let export = get(&gateway, "/audit/export?format=csv");
    assert_eq!(export.headers()["content-type"], "text/csv; charset=utf-8");
    assert!(export.headers()["content-disposition"].to_str().unwrap().contains("audit.csv"));
    let csv = export.text().unwrap();
    assert_eq!(csv.lines().count(), 3, "{csv}");
    assert!(csv.contains(",audit_search,") && csv.contains("\"'=eve\""), "{csv}");

    let page: Value = get(&gateway, "/audit").json().unwrap();
    let records = page["records"].as_array().unwrap();
    let events: Vec<_> = records.iter().map(|r| (&r["event"], &r["detail"])).collect();
    assert_eq!(
        events,
        [
            (&json!("audit_search"), &json!("")),
            (&json!("audit_export"), &json!("format=csv")),
            (&json!("audit_search"), &json!("user=bob&text=secret")),
        ]
    );
    assert_eq!((&records[0]["user"], &records[0]["client"]), (&json!("=eve"), &json!("127.0.0.1")));

    // Everything is on the disk after a restart.
    gateway.process.kill().unwrap();
    gateway.process.wait().unwrap();
    let conf = std::fs::read_to_string(gateway.dir.path().join("conf.yml")).unwrap();
    gateway.process = spawn(gateway.dir.path(), &serde_json::from_str(&conf).unwrap());
    let start = Instant::now();
    while TcpStream::connect(("127.0.0.1", gateway.admin_port)).is_err() {
        assert!(start.elapsed() < Duration::from_secs(20), "{}", gateway.log());
        std::thread::sleep(Duration::from_millis(20));
    }
    let export = gateway.admin("GET", "/audit/export").bearer_auth(SECRET).send().unwrap();
    let lines = export.text().unwrap();
    assert_eq!(lines.lines().count(), 4, "{lines}");
    let newest: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
    assert_eq!((&newest["user"], &newest["event"]), (&json!("admin"), &json!("audit_export")));
    let request = gateway.admin("GET", "/audit/verify").bearer_auth(SECRET);
    let result: Value = request.send().unwrap().json().unwrap();
    assert_eq!((&result["valid"], &result["records"]), (&json!(true), &json!(5)), "{result}");
}

#[test]
fn no_open_redirect() {
    let provider = Provider::start();
    let gateway = Gateway::start(with_oidc(&provider));
    for target in ["https://evil.example/", "//evil.example", "/\\evil.example", "/.//evil.example"]
    {
        let (login, code, state) = gateway.start_oidc(&provider, target);
        let response = gateway.callback(&login, &[("code", &code), ("state", &state)]);
        assert_eq!(location(&response), "/", "{target}");
        let response = gateway.login_with_secret(json!({"secret": SECRET, "return_to": target}));
        assert_eq!(response.json::<Value>().unwrap()["redirect"], "/", "{target}");
    }
}

#[test]
fn trusted_headers_come_from_the_proxies() {
    let status = |extra: Value| {
        let gateway = Gateway::start(extra);
        let request = gateway.http.post(format!("http://127.0.0.1:{}/echo", gateway.port));
        let request = request.header("X-Forwarded-Email", "alice").header("X-Real-IP", "10.0.0.1");
        let request = request.header("X-Forwarded-For", "10.0.0.1");
        request.json(&json!({"messages": []})).send().unwrap().status().as_u16()
    };
    assert_eq!(status(json!({"trusted_proxies": ["10.0.0.0/8"]})), 401);
    assert_eq!(status(json!({"trusted_proxies": []})), 401);
    assert_eq!(status(json!({"trusted_proxies": ["127.0.0.0/8"]})), 200);
    assert_eq!(status(json!({})), 200);
}

#[test]
fn without_authentication() {
    let gateway = Gateway::start(json!({}));
    assert!(gateway.log().contains("NO AUTHENTICATION"));
    assert_eq!(gateway.me(""), json!({"open": true, "role": "admin"}));
    assert_eq!(gateway.admin("GET", "/tokens").send().unwrap().status(), 200);
    // Nobody can be named as the reader.
    for path in ["/audit", "/audit/export", "/audit/verify"] {
        assert_eq!(gateway.admin("GET", path).send().unwrap().status(), 403, "{path}");
    }
    // Another web site opened in the browser of the admin.
    let attack = gateway.admin("POST", "/tokens").header("Sec-Fetch-Site", "cross-site");
    let attack = attack.body(json!({"tokens": {TOKEN: "bob"}}).to_string()).send().unwrap();
    assert_eq!(attack.status(), 403);
}

#[test]
fn unsafe_configurations_do_not_start() {
    for (extra, message) in [
        (json!({"admin_host": "0.0.0.0"}), "admin_auth is not configured"),
        (json!({"admin_auth": {"secret": "$MISSING_VARIABLE"}}), "MISSING_VARIABLE not found"),
        (json!({"admin_auth": {}}), "must contain a secret or an oidc section"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut process = spawn(dir.path(), &configuration(extra));
        let start = Instant::now();
        let status = loop {
            if let Some(status) = process.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(10) {
                process.kill().unwrap();
                panic!("started without {message}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
        assert!(!status.success() && log.contains(message), "{log}");
    }
}
