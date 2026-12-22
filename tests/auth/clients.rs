//! Login of the MCP clients with the identity provider, and catalogue.
use super::accounts::{Setup, setup};
use super::*;

const PUBLIC: &str = "https://gw.example.eu";
const API: &str = "0b7e2a7c-api";

fn change(conf: &mut Value) {
    let site = conf["mcp_servers"][0]["oauth"]["issuer"].as_str().unwrap().to_owned();
    conf["mcp_auth"] = json!({"public_url": PUBLIC, "audiences": [API],
        "scopes": ["mcp.access"], "client_id": "desktop"});
    conf["trusted_proxies"] = json!([]);
    conf["mcp_servers"].as_array_mut().unwrap().extend([
        json!({"name": "wiki", "url": format!("{site}/shared"), "approval": "automatic",
            "tools": [{"allow": "whoami, greet"}, {"allow": "admin", "groups": "staff"}]}),
        json!({"name": "hidden", "url": format!("{site}/shared"),
            "tools": [{"allow": "*", "groups": "nobody"}]}),
        json!({"name": "closed", "url": format!("{site}/shared"), "disabled_groups": "interns",
            "tools": [{"allow": "whoami"}]}),
    ]);
}

impl Setup {
    /// Access token for a path of the gateway
    fn access_token(&self, path: &str, claims: Value) -> String {
        let mut all = json!({"aud": format!("{PUBLIC}{path}"), "scope": "openid mcp.access"});
        all.as_object_mut().unwrap().extend(claims.as_object().unwrap().clone());
        self.provider.sign("JWT", all)
    }

    fn send(&self, path: &str, token: &str, method: &str, params: Value) -> Response {
        let url = format!("http://127.0.0.1:{}{path}", self.gateway.port);
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.gateway.http.post(url).bearer_auth(token).json(&body).send().unwrap()
    }

    fn status(&self, path: &str, token: &str) -> u16 {
        self.send(path, token, "ping", json!({})).status().as_u16()
    }

    fn hub(&self, token: &str, tool: &str) -> String {
        let answer: Value =
            self.send("/mcp", token, "tools/call", json!({"name": tool})).json().unwrap();
        let text = answer["result"]["content"][0]["text"].as_str();
        text.or(answer["error"]["message"].as_str()).unwrap().to_owned()
    }

    fn hub_tools(&self, token: &str) -> Vec<String> {
        let answer: Value = self.send("/mcp", token, "tools/list", json!({})).json().unwrap();
        let tools = answer["result"]["tools"].as_array().unwrap().iter();
        tools.map(|tool| tool["name"].as_str().unwrap().to_owned()).collect()
    }

    fn catalogue(&self, browser: &Browser) -> Value {
        let request = self.gateway.admin("GET", "/mcp/catalogue");
        request.header("Cookie", &browser.cookie).send().unwrap().json().unwrap()
    }
}

#[test]
fn clients_find_where_to_log_in() {
    let setup = setup(change);
    let http = &setup.gateway.http;
    let base = format!("http://127.0.0.1:{}", setup.gateway.port);
    // The same whether the server exists or not
    for path in ["/mcp", "/mcp/mail", "/mcp/unknown"] {
        let metadata = format!("/.well-known/oauth-protected-resource{path}");
        let refused = http.post(format!("{base}{path}")).json(&json!({})).send().unwrap();
        assert_eq!(refused.status(), 401);
        let challenge = refused.headers()["www-authenticate"].to_str().unwrap();
        assert_eq!(
            challenge,
            format!("Bearer resource_metadata=\"{PUBLIC}{metadata}\", scope=\"mcp.access\"")
        );
        let refused = setup.send(path, "wrong", "ping", json!({}));
        let challenge = refused.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.ends_with(", error=\"invalid_token\""), "{challenge}");

        let described = http.get(format!("{base}{metadata}")).send().unwrap();
        assert_eq!(described.headers()["access-control-allow-origin"], "*");
        assert_eq!(
            described.json::<Value>().unwrap(),
            json!({"resource": format!("{PUBLIC}{path}"),
                "authorization_servers": [setup.provider.url],
                "bearer_methods_supported": ["header"], "resource_name": "Burgonet",
                "scopes_supported": ["mcp.access"]})
        );
    }
    for path in ["", "/", "/echo", "/mcp/", "/mcp/a%22", "/mcp/a/b"] {
        let url = format!("{base}/.well-known/oauth-protected-resource{path}");
        assert_eq!(http.get(url).send().unwrap().status(), 401, "{path}");
    }

    // Without this setting, nothing changes.
    let setup = super::accounts::setup(|_| {});
    let base = format!("http://127.0.0.1:{}", setup.gateway.port);
    let token = setup.access_token("/mcp", json!({}));
    let refused = setup.send("/mcp", &token, "ping", json!({}));
    assert_eq!(
        (refused.status().as_u16(), &refused.headers()["www-authenticate"]),
        (401, &"Bearer".parse().unwrap())
    );
    let url = format!("{base}/.well-known/oauth-protected-resource/mcp");
    assert_eq!(setup.gateway.http.get(url).send().unwrap().status(), 401);
}

#[test]
fn only_access_tokens_for_this_resource_are_accepted() {
    let setup = setup(change);
    assert_eq!(setup.status("/mcp", &setup.access_token("/mcp", json!({}))), 200);
    let own = setup.access_token("/mcp/wiki", json!({}));
    let other = |answer: Response| answer.json::<Value>().unwrap()["error"]["code"].clone();
    assert_eq!(other(setup.send("/mcp/wiki", &own, "ping", json!({}))), -32600, "a session");
    assert_eq!(setup.status("/mcp", &own), 401, "made for another path");
    assert_eq!(setup.status("/mcp", &setup.access_token("", json!({"aud": API}))), 200);
    assert_eq!(setup.status("/mcp", &setup.access_token("", json!({"aud": ["x", API]}))), 200);
    let standard = setup.provider.sign("at+jwt", json!({"aud": API}));
    assert_eq!(setup.status("/mcp", &standard), 200);

    // The models only accept the tokens of the gateway.
    let model = format!("http://127.0.0.1:{}/echo", setup.gateway.port);
    let request = setup.gateway.http.post(model).bearer_auth(&standard).json(&json!({}));
    assert_eq!(request.send().unwrap().status(), 401);

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    for claims in [
        json!({"aud": "gw"}),
        json!({"aud": PUBLIC}),
        json!({"aud": format!("{PUBLIC}/mcp/")}),
        json!({"aud": null}),
        json!({"iss": "https://other.example.eu"}),
        json!({"iss": format!("{}/", setup.provider.url)}),
        json!({"exp": now - 1}),
        json!({"exp": null}),
        json!({"nbf": now + 200}),
        // An ID token, a refresh token
        json!({"scope": null}),
        json!({"typ": "ID"}),
        json!({"typ": "Refresh"}),
    ] {
        let token = setup.access_token("/mcp", claims.clone());
        assert_eq!(setup.status("/mcp", &token), 401, "{claims}");
    }
    // Known, but without role: another login would not help.
    for claims in [json!({"groups": ["guests"]}), json!({"preferred_username": null})] {
        let token = setup.access_token("/mcp", claims.clone());
        assert_eq!(setup.status("/mcp", &token), 403, "{claims}");
    }

    let valid = setup.access_token("/mcp", json!({}));
    let parts: Vec<_> = valid.split('.').collect();
    let stronger = setup.access_token("/mcp", json!({"preferred_username": "carol"}));
    let stronger = stronger.split('.').nth(1).unwrap().to_owned();
    for forged in [
        format!("{}.{stronger}.{}", parts[0], parts[2]),
        format!("{}.{}.", parts[0], parts[1]),
        format!("{}.{}", parts[0], parts[1]),
        format!("{valid}.{}", parts[2]),
        format!("{valid}="),
    ] {
        assert_eq!(setup.status("/mcp", &forged), 401, "{forged}");
    }
    for alg in ["none", "HS256"] {
        setup.provider.set(|b| b.alg = alg);
        assert_eq!(setup.status("/mcp", &setup.access_token("/mcp", json!({}))), 401, "{alg}");
    }
    assert!(!setup.contains(parts[2]), "tokens are not recorded");
}

#[test]
fn keys_are_renewed_without_flooding_the_provider() {
    let setup = setup(change);
    assert_eq!(setup.status("/mcp", &setup.access_token("/mcp", json!({}))), 200);
    let fetched = || {
        let requests = setup.provider.requests.lock().unwrap();
        requests.iter().filter(|path| *path == "/jwks").count()
    };
    let before = fetched();
    // A key that the provider doesn't publish
    setup.provider.set(|b| b.signing = ("two", KEYS[1].clone()));
    for _ in 0..20 {
        assert_eq!(setup.status("/mcp", &setup.access_token("/mcp", json!({}))), 401);
    }
    assert!(fetched() <= before + 1);
    setup.provider.set(|b| {
        b.published = ("two", KEYS[1].clone());
        b.signing = ("two", KEYS[1].clone());
    });
    let start = Instant::now();
    while setup.status("/mcp", &setup.access_token("/mcp", json!({}))) != 200 {
        assert!(start.elapsed() < Duration::from_secs(22), "{}", setup.gateway.log());
        std::thread::sleep(Duration::from_millis(200));
    }
    // The previous one is no longer accepted.
    setup.provider.set(|b| b.published = ("two", KEYS[1].clone()));
    assert_eq!(setup.status("/mcp", &setup.access_token("/mcp", json!({}))), 401);
}

#[test]
fn a_provider_that_is_down_is_not_flooded() {
    let setup = setup(change);
    setup.provider.set(|b| b.issuer = Some("https://other.example.eu".to_owned()));
    for _ in 0..20 {
        assert_eq!(setup.status("/mcp", &setup.access_token("/mcp", json!({}))), 503);
    }
    let requests = setup.provider.requests.lock().unwrap().len();
    assert!(requests <= 2, "{requests}");
    // The tokens of the gateway don't need it.
    let request = setup.gateway.admin("POST", "/tokens").bearer_auth(SECRET);
    let created = request.json(&json!({"tokens": {TOKEN: "bob"}})).send().unwrap();
    assert_eq!(created.status(), 200);
    assert_eq!(setup.status("/mcp", TOKEN), 200);
}

#[test]
fn the_same_person_has_the_same_rights_whatever_the_token() {
    let setup = setup(|conf| {
        change(conf);
        conf["audit"] = json!({"content": "full"});
    });
    let bob = setup.login("bob", "staff");
    assert_eq!(setup.gateway.browse(&bob, "POST", "/tokens"), 200);
    // The claims of this login would replace those of the next tokens.
    setup.provider.set(|_| {});
    let sso = setup.access_token("/mcp", json!({}));
    let carol = setup.access_token("/mcp", json!({"preferred_username": "carol"}));

    for token in [&sso, TOKEN] {
        let status = setup.hub(token, "burgonet_servers");
        assert!(status.contains("mail: Your account on mail is not linked"), "{status}");
        assert!(status.contains("http://127.0.0.1/accounts.html"), "{status}");
        assert!(status.contains("wiki: 2 tools"), "{status}");
        assert!(!status.contains("hidden"));
        assert_eq!(setup.hub_tools(token), ["burgonet_servers", "wiki__whoami", "wiki__greet"]);
    }
    setup.link(&bob, "bob@mail");
    for token in [&sso, TOKEN] {
        let tools = setup.hub_tools(token);
        assert!(tools.contains(&"mail__whoami".to_owned()), "{tools:?}");
        assert_eq!(setup.hub(token, "mail__whoami"), "bob@mail offline_access read");
    }
    assert!(setup.hub(&carol, "mail__whoami").contains("not linked"));
    assert!(!setup.hub_tools(&carol).iter().any(|name| name.starts_with("mail__")));

    // The groups are those of the gateway: a claim gives nothing.
    let forged = setup.access_token("/mcp", json!({"groups": ["staff", "nobody"]}));
    assert_eq!(setup.hub_tools(&forged), setup.hub_tools(&sso));
    assert!(setup.hub(&forged, "wiki__admin").contains("not allowed"));

    // Another account, then none: what was kept is forgotten.
    let body = json!({"server": "mail"});
    let unlink = || setup.accounts(&bob, "DELETE", "/mcp/accounts", body.clone()).status();
    assert_eq!(unlink(), 200);
    assert!(!setup.hub_tools(&sso).iter().any(|name| name.starts_with("mail__")));
    setup.link(&bob, "other@mail");
    assert_eq!(setup.hub(&sso, "mail__whoami"), "other@mail offline_access read");

    // The servers never see the tokens of the users.
    for (path, authorization, body) in setup.site.take("") {
        for token in [&sso, &carol, TOKEN] {
            assert!(!authorization.contains(token) && !body.contains(token), "{path}");
        }
    }
    assert!(!setup.contains(&sso) && !setup.contains(TOKEN));

    // A token that is refused is not replaced by a trusted header.
    let url = format!("http://127.0.0.1:{}/mcp", setup.gateway.port);
    let request = setup.gateway.http.post(url).header("X-Forwarded-Email", "bob");
    let request = request.bearer_auth("wrong").json(&json!({}));
    assert_eq!(request.send().unwrap().status(), 401);
}

#[test]
fn the_catalogue_shows_what_a_user_can_use() {
    let mut setup = setup(change);
    let groups = json!({"groups": {"carol": ["interns", "staff"]}});
    let request = setup.gateway.admin("POST", "/groups").bearer_auth(SECRET).json(&groups);
    assert_eq!(request.send().unwrap().status(), 200);
    // Somebody lists the tools: the definitions are known.
    setup.hub_tools(&setup.access_token("/mcp", json!({})));

    let bob = setup.login("bob", "staff");
    let catalogue = setup.catalogue(&bob);
    assert_eq!(catalogue["url"], PUBLIC);
    assert_eq!(catalogue["login"]["client_id"], "desktop");
    let servers = |catalogue: &Value| {
        let servers = catalogue["servers"].as_array().unwrap().clone();
        let names: Vec<_> =
            servers.iter().map(|s| s["name"].as_str().unwrap().to_owned()).collect();
        (servers, names)
    };
    let (rows, names) = servers(&catalogue);
    assert_eq!(names, ["mail", "wiki", "closed"]);
    assert_eq!((&rows[0]["account"], &rows[0]["tools"]), (&json!("not_linked"), &Value::Null));
    let tools = |row: &Value| {
        let tools = row["tools"].as_array().unwrap().iter();
        tools.map(|tool| tool["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(tools(&rows[1]), ["greet", "whoami"]);
    assert_eq!(rows[1]["account"], Value::Null);
    assert!(tools(&rows[2]).is_empty(), "not approved");
    let text = catalogue.to_string();
    assert!(!text.contains("hidden") && !text.contains("admin"), "{text}");

    let carol = setup.login("carol", "staff");
    let (rows, names) = servers(&setup.catalogue(&carol));
    assert_eq!(names, ["mail", "wiki"]);
    assert_eq!(tools(&rows[1]), ["admin", "greet", "whoami"]);
    assert_eq!(setup.gateway.admin("GET", "/mcp/catalogue").send().unwrap().status(), 401);

    // The definitions of a personal account are not shown to the others.
    setup.link(&bob, "bob@mail");
    setup.hub_tools(&setup.access_token("/mcp", json!({})));
    assert!(!setup.catalogue(&carol).to_string().contains("bob@mail"));
    setup.restart(|conf| {
        conf.as_object_mut().unwrap().remove("mcp_auth");
    });
    let bob = setup.login("bob", "staff");
    let catalogue = setup.catalogue(&bob);
    assert!(catalogue.get("url").is_none() && catalogue.get("login").is_none());
}
