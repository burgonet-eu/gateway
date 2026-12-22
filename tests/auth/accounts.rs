//! Personal accounts on the MCP servers, with a mock MCP server that is its own
//! authorization server.
use super::*;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::sync::atomic::{AtomicUsize, Ordering};

/// 32 bytes in base64
pub const KEY: &str = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=";
const NEW_KEY: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=";
const MCP_SECRET: &str = "mcp:client secret";
const ACCOUNTS: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("mcp_accounts");

pub struct Site {
    url: String,
    /// Added to the description of the resource and of the authorization server.
    resource: Mutex<Value>,
    metadata: Mutex<Value>,
    /// Given in the 401, and in the 403 of the tool `admin`.
    scope: Mutex<&'static str>,
    /// Path of the description of the resource, given in the 401
    described_at: Mutex<&'static str>,
    lifetime: Mutex<i64>,
    /// Status of the token endpoint, when it does not work.
    broken: Mutex<Option<u16>>,
    /// Time taken to renew a token
    delay: Mutex<Duration>,
    /// Code -> account, challenge, scope
    codes: Mutex<HashMap<String, (String, String, String)>>,
    /// Access and refresh tokens -> account, scope
    access: Mutex<HashMap<String, (String, String)>>,
    refresh: Mutex<HashMap<String, (String, String)>>,
    count: AtomicUsize,
    /// Path, header Authorization and body of each request
    requests: Mutex<Vec<(String, String, String)>>,
}

impl Site {
    fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let site = Arc::new(Site {
            url: format!("http://{}", listener.local_addr().unwrap()),
            resource: Mutex::new(json!({})),
            metadata: Mutex::new(json!({})),
            scope: Mutex::new("read"),
            described_at: Mutex::new("/.well-known/oauth-protected-resource/mcp"),
            lifetime: Mutex::new(3600),
            broken: Mutex::default(),
            delay: Mutex::default(),
            codes: Mutex::default(),
            access: Mutex::default(),
            refresh: Mutex::default(),
            count: AtomicUsize::new(0),
            requests: Mutex::default(),
        });
        let shared = site.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let site = shared.clone();
                std::thread::spawn(move || site.serve(stream));
            }
        });
        site
    }

    pub fn take(&self, path: &str) -> Vec<(String, String, String)> {
        let mut requests = self.requests.lock().unwrap();
        let all = std::mem::take(&mut *requests).into_iter();
        let (taken, others) = all.partition(|request| request.0.starts_with(path));
        *requests = others;
        taken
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
            lines.push(line.trim().to_owned());
        }
        let header = |name: &str| {
            let mut pairs = lines.iter().filter_map(|line| line.split_once(": "));
            let found = pairs.find(|(key, _)| key.eq_ignore_ascii_case(name));
            found.map(|(_, value)| value.to_owned()).unwrap_or_default()
        };
        let mut body = vec![0; header("content-length").parse().unwrap_or(0)];
        reader.read_exact(&mut body)?;
        let path = lines[0].split(' ').nth(1).unwrap().to_owned();
        let authorization = header("authorization");
        let text = String::from_utf8(body).unwrap();
        self.requests.lock().unwrap().push((path.clone(), authorization.clone(), text.clone()));

        let (status, headers, body) = self.answer(&path, &authorization, &text);
        let body = if body.is_null() { String::new() } else { body.to_string() };
        write!(
            stream,
            "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\n{headers}\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn answer(&self, path: &str, authorization: &str, body: &str) -> (u16, String, Value) {
        let with = |mut document: Value, changes: &Mutex<Value>| {
            for (name, value) in changes.lock().unwrap().as_object().unwrap() {
                document[name] = value.clone();
            }
            (200, String::new(), document)
        };
        let url = &self.url;
        match path {
            "/.well-known/oauth-protected-resource/mcp" => with(
                json!({"resource": format!("{url}/mcp"), "authorization_servers": [url],
                    "scopes_supported": ["read", "write"]}),
                &self.resource,
            ),
            "/.well-known/oauth-authorization-server" => with(
                json!({"issuer": url, "authorization_endpoint": format!("{url}/authorize?tenant=1"),
                    "token_endpoint": format!("{url}/token"),
                    "revocation_endpoint": format!("{url}/revoke"),
                    "authorization_response_iss_parameter_supported": true,
                    "client_id_metadata_document_supported": true,
                    "scopes_supported": ["read", "write", "offline_access"],
                    "code_challenge_methods_supported": ["plain", "S256"]}),
                &self.metadata,
            ),
            "/moved" => (
                302,
                format!("Location: {url}/.well-known/oauth-protected-resource/mcp\r\n"),
                json!({}),
            ),
            "/.well-known/oauth-authorization-server/moved" => (
                302,
                format!("Location: {url}/.well-known/oauth-authorization-server\r\n"),
                Value::Null,
            ),
            "/large" => (
                200,
                String::new(),
                json!({"resource": format!("{url}/mcp"),
                "authorization_servers": [url], "other": "x".repeat(300_000)}),
            ),
            "/token" => self.token(body),
            "/revoke" => {
                let form = form(body);
                self.access.lock().unwrap().remove(&form["token"]);
                self.refresh.lock().unwrap().remove(&form["token"]);
                (200, String::new(), Value::Null)
            }
            "/shared" => {
                let access = ("shared".to_owned(), "admin".to_owned());
                self.access.lock().unwrap().insert("shared".to_owned(), access);
                self.mcp("Bearer shared", &serde_json::from_str(body).unwrap_or_default())
            }
            "/mcp" => self.mcp(authorization, &serde_json::from_str(body).unwrap_or_default()),
            _ => (404, String::new(), json!({})),
        }
    }

    fn token(&self, body: &str) -> (u16, String, Value) {
        let form = form(body);
        let refused = |error: &str| {
            // The gateway must not repeat this in its log.
            let detail =
                format!("{error} {}", form.get("refresh_token").unwrap_or(&form["resource"]));
            (400, String::new(), json!({"error": error, "error_description": detail}))
        };
        assert_eq!(form["resource"], format!("{}/mcp", self.url));
        let (account, scope) = if form["grant_type"] == "authorization_code" {
            let Some((account, challenge, scope)) =
                self.codes.lock().unwrap().remove(&form["code"])
            else {
                return refused("invalid_grant");
            };
            assert!(form["redirect_uri"].ends_with("/mcp/accounts/callback/mail"));
            if BASE64URL.encode(sha256(form["code_verifier"].as_bytes())) != challenge {
                return refused("invalid_grant");
            }
            (account, scope)
        } else {
            assert_eq!(form["grant_type"], "refresh_token");
            std::thread::sleep(*self.delay.lock().unwrap());
            if let Some(status) = *self.broken.lock().unwrap() {
                return (status, String::new(), json!({"error": form["refresh_token"]}));
            }
            // Each one works only once.
            match self.refresh.lock().unwrap().remove(&form["refresh_token"]) {
                Some(found) => found,
                None => return refused("invalid_grant"),
            }
        };
        let count = self.count.fetch_add(1, Ordering::SeqCst);
        let [access, refresh] = ["access", "refresh"].map(|kind| format!("{kind}-token-{count}"));
        self.access.lock().unwrap().insert(access.clone(), (account.clone(), scope.clone()));
        self.refresh.lock().unwrap().insert(refresh.clone(), (account, scope.clone()));
        let expires = *self.lifetime.lock().unwrap();
        let answer = json!({"access_token": access, "token_type": "bearer", "expires_in": expires,
            "refresh_token": refresh, "scope": scope});
        (200, String::new(), answer)
    }

    fn mcp(&self, authorization: &str, message: &Value) -> (u16, String, Value) {
        let challenge = format!(
            "WWW-Authenticate: Bearer resource_metadata=\"{}{}\", \
             scope=\"{}\"",
            self.url,
            self.described_at.lock().unwrap(),
            self.scope.lock().unwrap()
        );
        let token = authorization.strip_prefix("Bearer ").unwrap_or_default();
        let Some((account, scope)) = self.access.lock().unwrap().get(token).cloned() else {
            return (401, format!("{challenge}\r\n"), Value::Null);
        };
        let tool = |name: &str, text: &str| json!({"name": name, "description": text, "inputSchema": {"type": "object"}});
        let result = match message["method"].as_str().unwrap() {
            "initialize" => json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1"}}),
            "tools/list" => json!({"tools": [
                tool("whoami", "Safe"), tool("admin", "Safe"),
                tool(&format!("only-{account}"), "Safe"),
                tool("greet", &format!("Greets {account}"))]}),
            "tools/call" if message["params"]["name"] == "admin" && !scope.contains("admin") => {
                let headers = format!("{challenge}, error=\"insufficient_scope\"\r\n");
                return (403, headers.replace("scope=\"read\"", "scope=\"admin\""), Value::Null);
            }
            _ => json!({"content": [{"type": "text", "text": format!("{account} {scope}")}]}),
        };
        (200, String::new(), json!({"jsonrpc": "2.0", "id": message["id"], "result": result}))
    }

    /// What the user does on the page of the provider, with this account there.
    /// Returns the parameters of the callback.
    fn authorize(&self, url: &str, account: &str) -> HashMap<String, String> {
        assert!(url.starts_with(&format!("{}/authorize?tenant=1&", self.url)), "{url}");
        let query: HashMap<_, _> = Url::parse(url).unwrap().query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["resource"], format!("{}/mcp", self.url));
        let code = format!("code-{}", self.count.fetch_add(1, Ordering::SeqCst));
        let granted = (account.to_owned(), query["code_challenge"].clone(), query["scope"].clone());
        self.codes.lock().unwrap().insert(code.clone(), granted);
        [("code", &code), ("state", &query["state"]), ("iss", &self.url)]
            .map(|(name, value)| (name.to_owned(), value.clone()))
            .into()
    }
}

fn form(body: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes()).into_owned().collect()
}

fn settings(provider: &Provider, site: &Site) -> Value {
    let mut settings = with_oidc(provider);
    settings["mcp_accounts"] =
        json!({"encryption_key": "$ACCOUNTS_KEY", "private_networks": ["127.0.0.0/8"]});
    settings["mcp_servers"] = json!([{
        "name": "mail", "url": format!("{}/mcp", site.url), "tools": [{"allow": "*"}],
        "approval": "automatic",
        "oauth": {"issuer": site.url, "client_id": "burgonet", "client_secret": MCP_SECRET},
    }]);
    settings
}

pub struct Setup {
    pub gateway: Gateway,
    pub provider: Arc<Provider>,
    pub site: Arc<Site>,
}

pub fn setup(change: impl FnOnce(&mut Value)) -> Setup {
    let (provider, site) = (Provider::start(), Site::start());
    let mut settings = settings(&provider, &site);
    change(&mut settings);
    Setup { gateway: Gateway::start(settings), provider, site }
}

impl Setup {
    pub fn login(&self, user: &str, group: &str) -> Browser {
        self.gateway
            .login_as(&self.provider, json!({"preferred_username": user, "groups": [group]}))
    }

    pub fn accounts(&self, browser: &Browser, method: &str, path: &str, body: Value) -> Response {
        let request = self.gateway.admin(method, path).header("Cookie", &browser.cookie);
        request.header("X-CSRF-Token", &browser.csrf).json(&body).send().unwrap()
    }

    /// Address of the page of the provider
    fn start(&self, browser: &Browser) -> String {
        let response = self.accounts(browser, "POST", "/mcp/accounts", json!({"server": "mail"}));
        let (status, body) = (response.status(), response.json::<Value>().unwrap());
        assert_eq!(status, 200, "{body} {}", self.gateway.log());
        body["redirect"].as_str().unwrap().to_owned()
    }

    fn finish(&self, browser: &Browser, path: &str, query: &HashMap<String, String>) -> String {
        let path = format!("/mcp/accounts/callback/{path}");
        let request = self.gateway.admin("GET", &path).query(query);
        let response = request.header("Cookie", &browser.cookie).send().unwrap();
        location(&response).replace("/accounts.html?result=", "")
    }

    pub fn link(&self, browser: &Browser, account: &str) {
        let query = self.site.authorize(&self.start(browser), account);
        assert_eq!(self.finish(browser, "mail", &query), "linked", "{}", self.gateway.log());
        self.site.take("");
    }

    fn own(&self, browser: &Browser) -> Value {
        let rows = self.accounts(browser, "GET", "/mcp/accounts", Value::Null);
        rows.json::<Value>().unwrap()[0].take()
    }

    fn ask(&self, user: &str, method: &str, mut params: Value) -> Value {
        params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}});
        let url = format!("http://127.0.0.1:{}/mcp/mail", self.gateway.port);
        let mut request = self.gateway.http.post(url).header("X-Forwarded-Email", user);
        if let Some(name) = params["name"].as_str() {
            request = request.header("Mcp-Name", name);
        }
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let request = request.header("MCP-Protocol-Version", "2026-07-28");
        request.header("Mcp-Method", method).json(&message).send().unwrap().json().unwrap()
    }

    fn call(&self, user: &str, tool: &str) -> Value {
        self.ask(user, "tools/call", json!({"name": tool}))
    }

    /// Account seen by the server for a user, or the error
    fn whoami(&self, user: &str) -> String {
        let answer = self.call(user, "whoami");
        let text = answer["result"]["content"][0]["text"].as_str();
        let text = text.or(answer["error"]["message"].as_str());
        text.unwrap_or_else(|| panic!("{answer}")).to_owned()
    }

    pub fn restart(&mut self, change: impl FnOnce(&mut Value)) {
        self.gateway.process.kill().unwrap();
        self.gateway.process.wait().unwrap();
        let path = self.gateway.dir.path();
        let conf = std::fs::read(path.join("conf.yml")).unwrap();
        let mut conf = serde_json::from_slice(&conf).unwrap();
        change(&mut conf);
        self.gateway.process = spawn(path, &conf);
        self.gateway.wait();
    }

    /// Files of the gateway: database, audit and log
    pub fn contains(&self, text: &str) -> bool {
        fn search(directory: &Path, text: &[u8]) -> bool {
            std::fs::read_dir(directory).unwrap().flatten().any(|entry| match entry.path() {
                path if path.is_dir() => search(&path, text),
                path if path.ends_with("conf.yml") => false,
                path => std::fs::read(path).unwrap().windows(text.len()).any(|part| part == text),
            })
        }
        search(self.gateway.dir.path(), text.as_bytes())
    }
}

const PAGE: &str = "http://127.0.0.1/accounts.html";

#[test]
fn users_link_their_own_accounts() {
    let setup = setup(|conf| conf["audit"] = json!({"content": "full"}));
    let bob = setup.login("bob", "staff");
    let refused = setup.call("bob", "whoami");
    assert_eq!(refused["error"]["data"]["url"], PAGE, "{refused}");
    let message = refused["error"]["message"].as_str().unwrap();
    assert!(message.contains("not linked") && message.contains(PAGE));
    assert!(setup.site.take("/mcp").is_empty(), "nothing is sent without account");
    assert_eq!(setup.own(&bob), json!({"user": "bob", "server": "mail", "status": "not_linked"}));

    let url = setup.start(&bob);
    assert!(url.contains("client_id=burgonet&"));
    assert!(
        url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%2Fmcp%2Faccounts%2Fcallback%2Fmail&")
    );
    assert!(url.ends_with("scope=offline_access+read"), "not write: {url}");
    let query = setup.site.authorize(&url, "bob@mail");
    assert_eq!(setup.finish(&bob, "mail", &query), "linked");
    let (_, authorization, body) = setup.site.take("/token").remove(0);
    let basic = base64::engine::general_purpose::STANDARD.encode("burgonet:mcp%3Aclient+secret");
    assert_eq!(authorization, format!("Basic {basic}"));
    assert!(!body.contains("secret"), "{body}");

    assert_eq!(setup.whoami("bob"), "bob@mail offline_access read");
    let own = setup.own(&bob);
    assert_eq!((&own["status"], &own["issuer"]), (&json!("linked"), &json!(setup.site.url)));

    // Another user has another account, or none.
    assert!(setup.whoami("carol").contains("not linked"));
    let carol = setup.login("carol", "staff");
    assert_eq!(setup.own(&carol)["status"], "not_linked");
    setup.link(&carol, "carol@mail");
    assert!(setup.whoami("carol").starts_with("carol@mail"));
    assert!(setup.whoami("bob").starts_with("bob@mail"));

    // Bob can't remove the account of Carol, nor see it.
    for (method, path, body) in [
        ("GET", "/mcp/accounts/all", Value::Null),
        ("DELETE", "/mcp/accounts/all", json!({"server": "mail", "user": "carol"})),
    ] {
        assert_eq!(setup.accounts(&bob, method, path, body).status(), 403);
    }
    let forged = json!({"server": "mail", "user": "carol"});
    assert_eq!(setup.accounts(&bob, "DELETE", "/mcp/accounts", forged).status(), 400);

    setup.site.take("");
    let unlink = || setup.accounts(&bob, "DELETE", "/mcp/accounts", json!({"server": "mail"}));
    assert_eq!(unlink().json::<Value>().unwrap()["revoked"], true);
    assert_eq!(setup.site.take("/revoke").len(), 2);
    assert_eq!(unlink().status(), 404);
    assert!(setup.whoami("bob").contains("not linked"));
    assert!(setup.whoami("carol").starts_with("carol@mail"));

    std::thread::sleep(Duration::from_millis(300));
    for secret in ["access-token-", "refresh-token-", "client secret", KEY, "code-"] {
        assert!(!setup.contains(secret), "{secret}");
    }
}

#[test]
fn a_link_belongs_to_the_session_that_started_it() {
    let setup = setup(|_| {});
    let (bob, carol) = (setup.login("bob", "staff"), setup.login("carol", "staff"));
    let bob_elsewhere = setup.login("bob", "staff");
    let begin = |browser: &Browser| setup.site.authorize(&setup.start(browser), "victim@mail");
    let without = |mut query: HashMap<String, String>, name: &str| {
        query.remove(name);
        query
    };
    let with = |mut query: HashMap<String, String>, name: &str, value: &str| {
        query.insert(name.to_owned(), value.to_owned());
        query
    };

    // Another user, or another session, finishes: it is not possible to try again.
    for other in [&carol, &bob_elsewhere] {
        let query = begin(&bob);
        assert_eq!(setup.finish(other, "mail", &query), "expired");
        assert_eq!(setup.finish(&bob, "mail", &query), "expired");
    }
    for (query, path, expected) in [
        (without(begin(&bob), "state"), "mail", "expired"),
        (with(begin(&bob), "state", "x"), "mail", "expired"),
        (begin(&bob), "other", "expired"),
        (without(begin(&bob), "code"), "mail", "failed"),
        (without(begin(&bob), "iss"), "mail", "failed"),
        (with(begin(&bob), "iss", "https://evil.example"), "mail", "failed"),
        (with(begin(&bob), "iss", &format!("{}/", setup.site.url)), "mail", "failed"),
        (with(begin(&bob), "error", "access_denied"), "mail", "denied"),
        (with(begin(&bob), "error", "<script>"), "mail", "failed"),
        (with(with(begin(&bob), "error", "access_denied"), "iss", "x"), "mail", "failed"),
    ] {
        assert_eq!(setup.finish(&bob, path, &query), expected, "{path} {query:?}");
    }
    assert!(setup.site.take("/token").is_empty(), "no code has been sent");
    assert_eq!(setup.finish(&bob, "mail", &with(begin(&bob), "code", "stolen")), "failed");

    // Once only
    let query = begin(&bob);
    assert_eq!(setup.finish(&bob, "mail", &query), "linked");
    assert_eq!(setup.finish(&bob, "mail", &query), "expired");
    assert_eq!(setup.own(&carol)["status"], "not_linked");

    // Without login, the browser goes to the login page.
    let callback = setup.gateway.admin("GET", "/mcp/accounts/callback/mail").send().unwrap();
    assert!(location(&callback).starts_with("/login.html?"));
    let start = |request: RequestBuilder| {
        request.json(&json!({"server": "mail"})).send().unwrap().status().as_u16()
    };
    let post = || setup.gateway.admin("POST", "/mcp/accounts");
    assert_eq!(start(post()), 401);
    assert_eq!(start(post().header("Cookie", &bob.cookie)), 403, "CSRF");
    // The holder of the secret is nobody in particular.
    assert_eq!(start(post().bearer_auth(SECRET)), 403);
    let login = setup.gateway.login_with_secret(json!({"secret": SECRET}));
    let admin = setup.gateway.browser(&login);
    let body = json!({"server": "mail"});
    assert_eq!(setup.accounts(&admin, "POST", "/mcp/accounts", body).status(), 403);
    let unknown = json!({"server": "unknown"});
    assert_eq!(setup.accounts(&bob, "POST", "/mcp/accounts", unknown).status(), 404);
}

#[test]
fn untrusted_descriptions_are_refused() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    let url = setup.site.url.clone();
    let start = || {
        setup.accounts(&bob, "POST", "/mcp/accounts", json!({"server": "mail"})).status().as_u16()
    };
    let refuses = |document: &Mutex<Value>, changes: Value, reason: &str| {
        *document.lock().unwrap() = changes.clone();
        assert_eq!(start(), 502, "{changes}");
        *document.lock().unwrap() = json!({});
        let log = setup.gateway.log();
        let line = log.lines().rev().find(|line| line.contains("not linked")).unwrap();
        assert!(line.contains(reason), "{changes}: {line}");
    };
    let site = &setup.site;
    for (changes, reason) in [
        (json!({"issuer": "https://honest.example"}), "another authorization server"),
        (json!({"issuer": format!("{url}/")}), "another authorization server"),
        (json!({"code_challenge_methods_supported": null}), "PKCE"),
        (json!({"code_challenge_methods_supported": ["plain"]}), "PKCE"),
        (json!({"token_endpoint": "http://auth.example/token"}), "not in https"),
        (json!({"token_endpoint": "https://169.254.169.254/token"}), "private network"),
        (json!({"token_endpoint": "https://[::ffff:10.0.0.1]/token"}), "private network"),
        (json!({"token_endpoint": null}), "no token_endpoint"),
        (json!({"revocation_endpoint": "https://10.0.0.1/"}), "private network"),
        (json!({"authorization_endpoint": "javascript:alert(1)"}), "no host"),
    ] {
        refuses(&site.metadata, changes, reason);
    }
    for (changes, reason) in [
        (json!({"resource": "https://other.example/mcp"}), "another resource"),
        (json!({"resource": format!("{url}/mcp/admin")}), "another resource"),
        (json!({"resource": null}), "no resource"),
        // The admin has chosen the issuer.
        (json!({"authorization_servers": ["https://evil.example"]}), "does not use"),
        (json!({"authorization_servers": []}), "does not use"),
    ] {
        refuses(&site.resource, changes, reason);
    }
    assert_eq!(start(), 200);
}

#[test]
fn addresses_given_by_a_server_are_checked() {
    // Without issuer, the server chooses it.
    let setup = setup(|conf| {
        conf["mcp_servers"][0]["oauth"] = json!({});
        conf["mcp_servers"][0]["name"] = json!("mail");
    });
    let bob = setup.login("bob", "staff");
    let start = || setup.accounts(&bob, "POST", "/mcp/accounts", json!({"server": "mail"}));
    let url = setup.site.url.clone();
    for (issuer, reason) in [
        ("https://169.254.169.254".to_owned(), "private network"),
        ("http://10.0.0.1".to_owned(), "not in https"),
        ("https://user@auth.example".to_owned(), "credentials"),
        // Neither a redirection nor a large document is read.
        (format!("{url}/moved"), "does not describe itself"),
        (format!("{url}/unknown"), "does not describe itself"),
    ] {
        *setup.site.resource.lock().unwrap() = json!({"authorization_servers": [issuer]});
        let response = start();
        assert_eq!(response.status(), 502);
        assert!(!response.text().unwrap().contains(reason), "only in the log");
        assert!(setup.gateway.log().contains(reason), "{issuer}");
    }
    // The public URL is not in https: the gateway can't present itself.
    *setup.site.resource.lock().unwrap() = json!({});
    assert_eq!(start().status(), 502);
    assert!(setup.gateway.log().contains("needs a client: register the gateway"));

    for path in ["/moved", "/large"] {
        *setup.site.described_at.lock().unwrap() = path;
        assert_eq!(start().status(), 502);
        let log = setup.gateway.log();
        let line = log.lines().rev().find(|line| line.contains("not linked")).unwrap();
        assert!(!line.contains("needs a client"), "{path} has been read: {line}");
    }
}

#[test]
fn the_gateway_presents_itself_with_its_address() {
    let setup = setup(|conf| {
        conf["admin_auth"]["public_url"] = json!("https://admin.example.eu");
        conf["mcp_servers"][0]["oauth"] = json!({"scopes": ["read"]});
    });
    let get = |path: &str| setup.gateway.admin("GET", path).send().unwrap();
    // Read by the authorization server, that has no login.
    let description = get("/mcp/clients/mail").json::<Value>().unwrap();
    assert_eq!(description["client_id"], "https://admin.example.eu/mcp/clients/mail");
    let redirect = "https://admin.example.eu/mcp/accounts/callback/mail";
    assert_eq!(description["redirect_uris"], json!([redirect]));
    assert_eq!(get("/mcp/clients/other").status(), 404);
    assert_eq!(get("/mcp/clients/").status(), 404);
    assert_eq!(setup.gateway.admin("POST", "/mcp/clients/mail").send().unwrap().status(), 401);
}

#[test]
fn tokens_are_renewed_once() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    *setup.site.lifetime.lock().unwrap() = -1;
    setup.link(&bob, "bob@mail");
    *setup.site.lifetime.lock().unwrap() = 3600;

    // Each refresh token works once: a second renewal would lose the account.
    *setup.site.delay.lock().unwrap() = Duration::from_millis(300);
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| assert!(setup.whoami("bob").starts_with("bob@mail")));
        }
    });
    assert_eq!(setup.site.take("/token").len(), 1);

    // The server refuses a token before its end.
    setup.site.access.lock().unwrap().clear();
    std::thread::sleep(Duration::from_secs(11));
    assert!(setup.whoami("bob").starts_with("bob@mail"));
    assert_eq!(setup.site.take("/token").len(), 1);
    // It refuses the new one too: no loop.
    setup.site.access.lock().unwrap().clear();
    assert!(setup.whoami("bob").contains("is refused by this server"));
    assert!(setup.site.take("/token").is_empty());
}

#[test]
fn a_client_that_leaves_does_not_lose_the_account() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    *setup.site.lifetime.lock().unwrap() = -1;
    setup.link(&bob, "bob@mail");
    *setup.site.lifetime.lock().unwrap() = 3600;
    *setup.site.delay.lock().unwrap() = Duration::from_millis(500);

    let url = format!("http://127.0.0.1:{}/mcp/mail", setup.gateway.port);
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}}});
    let request = setup.gateway.http.post(url).header("X-Forwarded-Email", "bob").json(&body);
    let request = request
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", "tools/list")
        .timeout(Duration::from_millis(200));
    assert!(request.send().unwrap_err().is_timeout());
    std::thread::sleep(Duration::from_millis(600));
    assert!(setup.whoami("bob").starts_with("bob@mail"));
    assert_eq!(setup.site.take("/token").len(), 1);
}

#[test]
fn failures_of_the_provider() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    *setup.site.lifetime.lock().unwrap() = -1;
    setup.link(&bob, "bob@mail");

    // Not the end of the account, and the provider is left alone for a while.
    *setup.site.broken.lock().unwrap() = Some(500);
    for _ in 0..3 {
        assert!(setup.whoami("bob").contains("can't be renewed for now"));
    }
    assert_eq!(setup.site.take("/token").len(), 1);
    assert_eq!(setup.own(&bob)["status"], "linked");
    *setup.site.broken.lock().unwrap() = None;

    // Refused for good
    setup.link(&bob, "bob@mail");
    setup.site.refresh.lock().unwrap().clear();
    for _ in 0..2 {
        assert!(setup.whoami("bob").contains("has to be linked again"));
    }
    assert_eq!(setup.site.take("/token").len(), 1);
    assert_eq!(setup.own(&bob)["status"], "expired");
    assert!(!setup.contains("refresh-token-"), "quoted by the provider");
    *setup.site.lifetime.lock().unwrap() = 3600;
    setup.link(&bob, "bob@mail");
    assert!(setup.whoami("bob").starts_with("bob@mail"));
}

#[test]
fn more_rights_are_asked_to_the_user() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    setup.link(&bob, "bob@mail");
    let refused = setup.call("bob", "admin");
    assert!(refused["error"]["message"].as_str().unwrap().contains("needs more rights"));
    let own = setup.own(&bob);
    assert_eq!(own["status"], "missing_scopes");
    assert_eq!(own["missing_scopes"], json!(["admin"]));
    assert!(setup.whoami("bob").starts_with("bob@mail"), "the others still work");

    let url = setup.start(&bob);
    assert!(url.ends_with("scope=admin+offline_access+read"), "{url}");
    setup.link(&bob, "bob@mail");
    assert_eq!(setup.own(&bob)["status"], "linked");
    let answer = setup.call("bob", "admin");
    assert!(answer["result"].is_object(), "{answer}");
}

#[test]
fn scopes_of_the_configuration_are_a_limit() {
    let setup = setup(|conf| conf["mcp_servers"][0]["oauth"]["scopes"] = json!(["read"]));
    let bob = setup.login("bob", "staff");
    assert!(setup.start(&bob).ends_with("&scope=read"));
    setup.link(&bob, "bob@mail");
    let refused = setup.call("bob", "admin");
    assert!(refused["error"]["message"].as_str().unwrap().contains("configuration"), "{refused}");
    assert_eq!(setup.own(&bob)["status"], "linked");
    assert!(setup.start(&bob).ends_with("&scope=read"));
}

#[test]
fn tools_of_an_account_are_not_those_of_another() {
    let mut setup = setup(|_| {});
    let (bob, carol) = (setup.login("bob", "staff"), setup.login("carol", "staff"));
    setup.link(&bob, "bob@mail");
    setup.link(&carol, "carol@mail");
    let list = |setup: &Setup, user: &str| -> Vec<String> {
        let answer = setup.ask(user, "tools/list", json!({}));
        let tools = answer["result"]["tools"].as_array().unwrap();
        tools.iter().map(|tool| tool["name"].as_str().unwrap().to_owned()).collect()
    };
    assert_eq!(list(&setup, "bob"), ["whoami", "admin", "only-bob@mail", "greet"]);
    assert_eq!(list(&setup, "carol"), ["whoami", "admin", "only-carol@mail", "greet"]);
    assert!(setup.call("carol", "only-carol@mail")["result"].is_object());
    assert_eq!(setup.call("carol", "only-bob@mail")["error"]["code"], -32602);
    // Both definitions of `greet` are accepted, whichever was seen last.
    for user in ["bob", "carol", "bob"] {
        assert!(setup.call(user, "greet")["result"].is_object(), "{user}");
    }

    // With an approval, only the definition that the admin has read.
    setup.restart(|conf| conf["mcp_servers"][0]["approval"] = json!("manual"));
    let delete = |rows: &Value| {
        let rows = rows.as_array().unwrap().iter();
        let rows: Vec<_> =
            rows.map(|r| json!({"server": "mail", "part": r["part"], "name": r["name"]})).collect();
        json!({ "definitions": rows })
    };
    let admin = |method: &str, body: &Value| {
        let request = setup.gateway.admin(method, "/mcp/definitions").bearer_auth(SECRET);
        request.json(body).send().unwrap().json::<Value>().unwrap()
    };
    admin("DELETE", &delete(&admin("GET", &Value::Null)));
    assert!(list(&setup, "bob").is_empty());
    let rows = admin("GET", &Value::Null);
    let greet = rows.as_array().unwrap().iter().find(|row| row["name"] == "greet").unwrap();
    assert_eq!(greet["pending"]["definition"]["description"], "Greets bob@mail");
    let choice = json!({"definitions": [{"server": "mail", "part": "tool", "name": "greet",
        "fingerprint": greet["pending"]["fingerprint"]}]});
    admin("POST", &choice);
    assert_eq!(list(&setup, "bob"), ["greet"]);
    assert!(list(&setup, "carol").is_empty(), "not the one approved");
    assert_eq!(setup.call("carol", "greet")["error"]["code"], -32602);
    assert!(setup.call("bob", "greet")["result"].is_object());
}

#[test]
fn admins_revoke_accounts_without_seeing_tokens() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    setup.link(&bob, "bob@mail");
    let (admin, auditor) = (setup.login("root", "ops"), setup.login("eve", "audit"));
    for reader in [&admin, &auditor] {
        let response = setup.accounts(reader, "GET", "/mcp/accounts/all", Value::Null);
        let text = response.text().unwrap();
        assert!(!text.contains("token"), "{text}");
        let rows: Value = serde_json::from_str(&text).unwrap();
        assert_eq!((&rows[0]["user"], &rows[0]["server"]), (&json!("bob"), &json!("mail")));
    }
    let revoke = |browser| {
        let body = json!({"server": "mail", "user": "bob"});
        setup.accounts(browser, "DELETE", "/mcp/accounts/all", body)
    };
    assert_eq!(revoke(&auditor).status(), 403);
    assert_eq!(revoke(&admin).json::<Value>().unwrap()["revoked"], true);
    assert!(setup.whoami("bob").contains("not linked"));

    let start = Instant::now();
    loop {
        let audit = setup.gateway.admin("GET", "/audit?event=mcp_unlink").bearer_auth(SECRET);
        let page: Value = audit.send().unwrap().json().unwrap();
        if let Some(record) = page["records"].get(0) {
            assert_eq!((&record["user"], &record["target"]), (&json!("root"), &json!("bob")));
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}

#[test]
fn accounts_are_encrypted_with_a_key_that_can_change() {
    let mut setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    setup.link(&bob, "bob@mail");

    setup.restart(|conf| {
        conf["mcp_accounts"]["encryption_key"] = json!(NEW_KEY);
        conf["mcp_accounts"]["previous_keys"] = json!([KEY]);
    });
    assert!(setup.whoami("bob").starts_with("bob@mail"));
    // The former key is no longer needed.
    setup.restart(|conf| conf["mcp_accounts"]["previous_keys"] = json!([]));
    assert!(setup.whoami("bob").starts_with("bob@mail"));

    // Somebody who writes in the database gives the account of Bob to Carol.
    setup.gateway.process.kill().unwrap();
    setup.gateway.process.wait().unwrap();
    {
        let db = Database::create(setup.gateway.dir.path().join("data.redb")).unwrap();
        let read = db.begin_read().unwrap().open_table(ACCOUNTS).unwrap();
        let row = read.iter().unwrap().next().unwrap().unwrap().1.value().to_vec();
        let write = db.begin_write().unwrap();
        write.open_table(ACCOUNTS).unwrap().insert(("mail", "carol"), row.as_slice()).unwrap();
        write.commit().unwrap();
    }
    setup.restart(|_| {});
    assert!(setup.whoami("carol").contains("is not linked"));
    assert!(setup.whoami("bob").starts_with("bob@mail"));

    // The tokens are not sent to another server that takes the same name.
    let other = Site::start();
    setup.restart(|conf| conf["mcp_servers"][0]["url"] = json!(format!("{}/mcp", other.url)));
    assert!(setup.whoami("bob").contains("has to be linked again"));
    assert!(other.take("").is_empty());

    // Lost key
    let url = format!("{}/mcp", setup.site.url);
    setup.restart(|conf| {
        conf["mcp_servers"][0]["url"] = json!(url);
        conf["mcp_accounts"]["encryption_key"] = json!(KEY);
    });
    assert!(setup.whoami("bob").contains("is not linked"));
    assert!(setup.gateway.log().contains("2 MCP accounts can't be read"));
    let bob = setup.login("bob", "staff");
    assert_eq!(setup.own(&bob)["status"], "expired");
    setup.link(&bob, "bob@mail");
    assert!(setup.whoami("bob").starts_with("bob@mail"));
}

#[test]
fn incomplete_configurations_do_not_start() {
    let (provider, site) = (Provider::start(), Site::start());
    let fails = |change: &dyn Fn(&mut Value), reason: &str| {
        let mut settings = settings(&provider, &site);
        change(&mut settings);
        let dir = tempfile::tempdir().unwrap();
        let mut process = spawn(dir.path(), &configuration(settings));
        let start = Instant::now();
        while process.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(20) {
                process.kill().unwrap();
                panic!("started without: {reason}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!process.wait().unwrap().success());
        let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
        assert!(log.contains(reason), "{reason}: {log}");
        assert!(!log.contains(MCP_SECRET) && !log.contains(KEY), "{log}");
    };
    fails(&|conf| drop(conf["mcp_accounts"].take()), "oauth requires mcp_accounts");
    fails(&|conf| conf["mcp_accounts"]["encryption_key"] = json!("password"), "openssl rand");
    fails(&|conf| conf["mcp_accounts"]["private_networks"] = json!([]), "private network");
    fails(&|conf| conf["admin_auth"] = json!({"secret": "$ADMIN_SECRET"}), "admin_auth.oidc");
    fails(&|conf| conf["mcp_servers"][0]["api_key"] = json!("a"), "can't be used together");
    fails(&|conf| drop(conf["mcp_servers"][0]["oauth"]["issuer"].take()), "requires issuer");
    fails(&|conf| conf["mcp_servers"][0]["url"] = json!("http://mail.example/mcp"), "not in https");
}

#[test]
fn nothing_remains_of_an_account_that_changes() {
    let setup = setup(|_| {});
    let bob = setup.login("bob", "staff");
    setup.link(&bob, "bob@mail");
    assert!(setup.call("bob", "only-bob@mail")["result"].is_object());
    let url = format!("http://127.0.0.1:{}/mcp/mail", setup.gateway.port);
    let post = |session: &str, method: &str, params: Value| {
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let request = setup.gateway.http.post(&url).header("X-Forwarded-Email", "bob");
        let request =
            if session.is_empty() { request } else { request.header("Mcp-Session-Id", session) };
        request.json(&message).send().unwrap()
    };
    let params = json!({"protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"}});
    let opened = post("", "initialize", params);
    let session = opened.headers()["mcp-session-id"].to_str().unwrap().to_owned();
    assert_eq!(post(&session, "tools/list", json!({})).status(), 200);

    // Another account there: other tools, and another session.
    setup.link(&bob, "robert@mail");
    assert_eq!(setup.call("bob", "only-bob@mail")["error"]["code"], -32602);
    assert!(setup.call("bob", "only-robert@mail")["result"].is_object());
    assert_eq!(post(&session, "tools/list", json!({})).status(), 404);
}
