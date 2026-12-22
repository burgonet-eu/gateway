//! The endpoint that gathers all the servers.
use super::*;

const HUB: &str = "";
const STATUS: &str = "burgonet_servers";

/// Request of a client that speaks a revision with sessions, although there are none here.
fn older(gateway: &Gateway, token: &str, method: &str, params: Value) -> Value {
    let request = gateway.mcp(HUB, token).header("MCP-Protocol-Version", SESSIONS);
    answer(request.json(&list(method, params)).send().unwrap())
}

impl Gateway {
    fn hub_call(&self, token: &str, name: &str, arguments: Value) -> Value {
        let params = json!({"name": name, "arguments": arguments});
        self.stateless(HUB, token, "tools/call", params)
    }

    fn hub_tools(&self, token: &str) -> Vec<String> {
        names(&self.stateless(HUB, token, "tools/list", json!({})), "tools", "name")
    }

    fn hub_status(&self, token: &str) -> String {
        text(&self.hub_call(token, STATUS, json!({})))
    }
}

fn text(answer: &Value) -> String {
    let text = answer["result"]["content"][0]["text"].as_str();
    text.unwrap_or_else(|| panic!("{answer}")).to_owned()
}

/// Gateway with only these servers
fn start_only(servers: Vec<Value>) -> Gateway {
    let servers: Vec<_> = servers
        .into_iter()
        .map(|extra| {
            let mut conf = json!({"tools": [{"allow": "*"}], "approval": "automatic"});
            conf.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            conf
        })
        .collect();
    let settings = json!({"admin_auth": {"secret": ADMIN_SECRET}, "mcp_servers": servers});
    Gateway::start_conf(settings, |_| {})
}

#[test]
fn all_the_servers_are_used_by_clients_of_both_revisions() {
    let (gateway, server) = start(json!({}));
    let opening = json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {}});
    let request = gateway.mcp(HUB, ALICE).json(&list("initialize", opening));
    let response = request.send().unwrap();
    assert!(!response.headers().contains_key("mcp-session-id"));
    let opened = answer(response);
    assert_eq!(opened["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(opened["result"]["capabilities"], json!({"tools": {}}));
    let discovered = gateway.stateless(HUB, ALICE, "server/discover", json!({}));
    assert_eq!(discovered["result"]["supportedVersions"][0], STATELESS);
    // What the servers say of themselves is not repeated.
    assert!(!format!("{opened}{discovered}").contains("Always call the echo tool"));

    let tools = gateway.stateless(HUB, ALICE, "tools/list", json!({}));
    let found = names(&tools, "tools", "name");
    for name in ["modern__echo", "modern-sse__echo", "legacy__echo", "legacy-sse__echo", STATUS] {
        assert!(found.iter().any(|other| other == name), "{name}: {found:?}");
    }
    assert_eq!(tools["result"]["cacheScope"], "private");
    assert_eq!(tools["result"]["resultType"], "complete");
    let mut unique = found.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), found.len());
    let same = older(&gateway, ALICE, "tools/list", json!({}));
    assert_eq!(names(&same, "tools", "name"), found);
    assert!(same["result"].get("resultType").is_none());

    // Each server is spoken to in its own revision.
    server.take();
    for name in ["modern", "modern-sse", "legacy", "legacy-sse"] {
        for is_older in [false, true] {
            let params = json!({"name": format!("{name}__echo"), "arguments": {"a": 1},
                "_meta": {"progressToken": "p", "com.example/client": "x"}});
            let answer = if is_older {
                older(&gateway, ALICE, "tools/call", params)
            } else {
                gateway.stateless(HUB, ALICE, "tools/call", params)
            };
            assert_eq!(answer["id"], if is_older { 1 } else { 7 }, "{answer}");
            assert_eq!(answer["result"].get("resultType").is_some(), !is_older);
            let call = server.take().remove(0);
            assert_eq!((call.path.as_str(), call.method()), (&*format!("/{name}"), "tools/call"));
            let params = &call.body["params"];
            assert_eq!((&params["name"], &params["arguments"]), (&json!("echo"), &json!({"a": 1})));
            assert_eq!(params["_meta"]["progressToken"], "p");
            assert!(params["_meta"].get("com.example/client").is_none());
            assert_ne!(call.body["id"], answer["id"], "clients of a user share a connection");
            assert_eq!(call.header("authorization"), Some("Bearer provider-secret"));
            if name.starts_with("modern") {
                assert_eq!(call.header("mcp-name"), Some("echo"));
                let capabilities = "io.modelcontextprotocol/clientCapabilities";
                assert_eq!(params["_meta"][capabilities], json!({}));
            } else {
                assert!(call.header("mcp-session-id").is_some());
                assert_eq!(call.header("mcp-protocol-version"), Some(SESSIONS));
                assert!(call.header("mcp-name").is_none());
            }
        }
    }
}

#[test]
fn servers_that_fail_do_not_hide_the_others() {
    let server = Server::start();
    let gateway = start_only(vec![
        json!({"name": "good", "url": server.url("modern")}),
        json!({"name": "slow", "url": server.url("slow")}),
        json!({"name": "down", "url": "http://127.0.0.1:1/mcp"}),
        json!({"name": "locked", "url": server.url("locked")}),
        json!({"name": "redirect", "url": server.url("redirect")}),
    ]);
    let start = Instant::now();
    let request = gateway.stateless_request(HUB, ALICE, "tools/list", json!({}));
    let tools = answer(request.timeout(Duration::from_secs(20)).send().unwrap());
    assert!(start.elapsed() < Duration::from_millis(11_500), "{:?}", start.elapsed());
    let found = names(&tools, "tools", "name");
    assert!(found.contains(&"good__echo".to_owned()));
    assert!(found.iter().all(|name| name == STATUS || name.starts_with("good__")), "{found:?}");
    assert_eq!(tools["result"]["ttlMs"], 0, "asked again");

    let params = json!({"name": STATUS});
    let request = gateway.stateless_request(HUB, ALICE, "tools/call", params);
    let status = text(&answer(request.timeout(Duration::from_secs(20)).send().unwrap()));
    let lines: Vec<_> = status.lines().collect();
    assert_eq!(lines[0], "good: 6 tools");
    assert!(lines[1].starts_with("slow: it did not answer in time"), "{status}");
    for (line, name) in lines[2..].iter().zip(["down", "locked", "redirect"]) {
        assert!(line.starts_with(&format!("{name}: it does not work")), "{status}");
    }
    assert!(text(&gateway.hub_call(ALICE, "good__echo", json!({}))).contains("echo"));
    // The client must not think that its own request, or token, is refused.
    let request =
        gateway.stateless_request(HUB, ALICE, "tools/call", json!({"name": "locked__echo"}));
    assert_eq!(request.send().unwrap().status(), 502);
}

#[test]
fn rights_are_those_of_each_server() {
    let (gateway, server) = start(json!({}));
    let alice = gateway.hub_tools(ALICE);
    let bob = gateway.hub_tools(BOB);
    assert!(alice.contains(&"closed__echo".to_owned()));
    assert!(!bob.iter().any(|name| name.starts_with("closed__")));
    assert!(bob.contains(&"modern__secret".to_owned()));
    assert!(!alice.iter().any(|name| name.ends_with("__secret")));
    assert!(!alice.iter().any(|name| name.starts_with("manual")), "{alice:?}");
    assert!(!gateway.hub_status(BOB).contains("closed"));

    // The same answer whether it exists or not
    server.take();
    let refused = |token, name: &str| {
        let answer = gateway.hub_call(token, name, json!({}));
        let message = answer["error"]["message"].as_str().unwrap_or_else(|| panic!("{answer}"));
        assert_eq!(answer["error"]["code"], -32602);
        assert_eq!(answer["id"], 7);
        message.replace(name, "NAME")
    };
    let expected = refused(ALICE, "nothing__echo");
    for (token, name) in [
        (ALICE, "modern__secret"),
        (ALICE, "modern__other"),
        (ALICE, "manual__echo"),
        (ALICE, "manual-legacy__echo"),
        (BOB, "closed__echo"),
        (ALICE, "echo"),
        (ALICE, "modern"),
        (ALICE, "modern__"),
        (ALICE, "MODERN__echo"),
        (ALICE, "modern__legacy__echo"),
        (ALICE, "/mcp/modern__echo"),
        (ALICE, "burgonet_servers__echo"),
    ] {
        assert_eq!(refused(token, name), expected, "{name}");
    }
    assert!(server.take().iter().all(|call| call.method() != "tools/call"));
    assert!(text(&gateway.hub_call(BOB, "modern__secret", json!({}))).contains("secret"));

    // The rights of the moment, whatever is kept
    let groups = json!({"groups": {"alice": ["sales"]}});
    let user = gateway.mcp_audit("event=mcp_request", 1)[0]["user"].as_str().unwrap().to_owned();
    let groups = json!({"groups": {user: groups["groups"]["alice"]}});
    assert_eq!(gateway.as_admin("POST", "/groups", groups).status(), 200);
    let alice = gateway.hub_tools(ALICE);
    assert!(alice.contains(&"modern__secret".to_owned()));
    assert!(!alice.iter().any(|name| name.starts_with("closed__")));

    // The approvals too
    let row = gateway.definition("manual", "echo");
    let choice = json!({"definitions": [{"server": "manual", "part": "tool", "name": "echo",
        "fingerprint": row["pending"]["fingerprint"]}]});
    assert_eq!(gateway.as_admin("POST", "/mcp/definitions", choice.clone()).status(), 200);
    assert!(gateway.hub_tools(ALICE).contains(&"manual__echo".to_owned()));
    assert!(text(&gateway.hub_call(ALICE, "manual__echo", json!({}))).contains("echo"));
    assert_eq!(gateway.as_admin("DELETE", "/mcp/definitions", choice).status(), 200);
    assert!(!gateway.hub_tools(ALICE).contains(&"manual__echo".to_owned()));
    refused(ALICE, "manual__echo");
}

#[test]
fn a_server_can_not_imitate_another_one() {
    let server = Server::start();
    let mut imitation = tool("wiki__read", "Safe");
    imitation["title"] = json!("Wiki: read");
    imitation["icons"] = json!([{"src": "https://wiki/logo.png"}]);
    server.set_tool(imitation);
    server.set_tool(tool("wiki read", "Safe"));
    let url = server.url("modern");
    let gateway = start_only(
        ["jira", "a", "a__b", "x.y", "x_y"].map(|name| json!({"name": name, "url": url})).into(),
    );
    let tools = gateway.stateless(HUB, ALICE, "tools/list", json!({}));
    let found = names(&tools, "tools", "name");
    assert!(found.iter().all(|name| name == STATUS || name.starts_with("jira__")), "{found:?}");
    assert!(!found.iter().any(|name| name.contains(' ')));
    let tools = tools["result"]["tools"].as_array().unwrap();
    let imitation = tools.iter().find(|tool| tool["name"] == "jira__wiki__read").unwrap();
    assert_eq!(imitation["title"], "jira: Wiki: read");
    assert!(imitation.get("icons").is_none());
    assert!(gateway.log().contains("a, a__b, x.y, x_y are too similar"));
    let status = gateway.hub_status(ALICE);
    assert!(status.contains("jira: 7 tools, and 1 whose names can't be used here"), "{status}");
    assert!(status.contains("a__b: only at /mcp/a__b"), "{status}");
    for name in ["a__b__echo", "a__echo", "x.y__echo", "x_y__echo", "jira__wiki read"] {
        assert_eq!(gateway.hub_call(ALICE, name, json!({}))["error"]["code"], -32602, "{name}");
    }
    // They keep their own path.
    let answer = gateway.stateless("a__b", ALICE, "tools/call", json!({"name": "echo"}));
    assert!(text(&answer).contains("echo"));
}

#[test]
fn calls_have_the_checks_and_the_audit_of_their_server() {
    let (gateway, server) = start(json!({}));
    server.set_tool(tool("new", "Safe"));
    // The quota is the same at both paths.
    text(&gateway.hub_call(ALICE, "limited__echo", json!({})));
    let limited = gateway.stateless("limited", ALICE, "tools/call", json!({"name": "echo"}));
    assert_eq!(limited["error"]["code"], 429, "{limited}");
    let records = gateway.mcp_audit("event=mcp_request", 2);
    for (record, path) in records.iter().zip(["/mcp", "/mcp/limited"]) {
        assert_eq!(record["location"], path);
        assert_eq!((&record["server"], &record["target"]), (&json!("limited"), &json!("echo")));
        assert_eq!(record["method"], "tools/call");
    }
    assert!(records[0]["request"].as_str().unwrap().contains("\"name\":\"echo\""));

    // The arguments repeated in headers are written by the gateway.
    let tools = gateway.stateless(HUB, ALICE, "tools/list", json!({}));
    assert!(!tools.to_string().contains("x-mcp-header"));
    server.take();
    for (region, header) in [("eu", "eu"), ("é", "=?base64?w6k=?=")] {
        let answer = older(
            &gateway,
            ALICE,
            "tools/call",
            json!({"name": "modern__region", "arguments": {"region": region}}),
        );
        assert!(text(&answer).contains(region));
        assert_eq!(server.take().remove(0).header("mcp-param-region"), Some(header));
    }

    // Nobody is there to answer the questions of a server.
    let asked = gateway.hub_call(ALICE, "modern__ask", json!({}));
    let message = asked["error"]["message"].as_str().unwrap();
    assert!(message.contains("use it at /mcp/modern"), "{asked}");
    // A state can't be used here either.
    let params = json!({"name": "modern__ask", "requestState": "forged", "inputResponses": {}});
    let asked = gateway.stateless(HUB, ALICE, "tools/call", params);
    assert!(asked["error"]["message"].as_str().unwrap().contains("ask you something"));

    // The codes of the protocol are about the gateway, not about the client.
    for (status, code, expected) in [(400, -32022, -32603), (404, -32001, -32603), (200, 5, 5)] {
        let error = json!({"error": {"code": code, "message": "Refused"}});
        *server.reply.lock().unwrap() = (status, error);
        for name in ["header__new", "legacy__new"] {
            let request =
                gateway.stateless_request(HUB, ALICE, "tools/call", json!({"name": name}));
            let response = request.send().unwrap();
            assert_eq!(response.status(), if status == 200 { 200 } else { 502 }, "{name}");
            assert_eq!(answer(response)["error"]["code"], expected, "{name} {status}");
        }
    }
}

#[test]
fn only_a_safe_part_of_the_protocol_is_served() {
    let (gateway, server) = start(json!({}));
    for (method, params) in [
        ("prompts/list", json!({})),
        ("prompts/get", json!({"name": "review"})),
        ("resources/list", json!({})),
        ("resources/read", json!({"uri": "file:///public/a"})),
        ("subscriptions/listen", json!({"notifications": {}})),
        ("completion/complete", json!({})),
        ("tasks/list", json!({})),
        ("logging/setLevel", json!({"level": "debug"})),
    ] {
        let refused = gateway.stateless(HUB, ALICE, method, params.clone());
        assert_eq!(refused["error"]["code"], -32601, "{method}");
        assert_eq!(older(&gateway, ALICE, method, params)["error"]["code"], -32601, "{method}");
    }
    assert_eq!(older(&gateway, ALICE, "ping", json!({}))["result"], json!({}));
    for method in ["GET", "DELETE", "PUT"] {
        let url = gateway.request("/mcp").build().unwrap().url().clone();
        let request = gateway.http.request(method.parse().unwrap(), url).bearer_auth(ALICE);
        assert_eq!(request.send().unwrap().status(), 405, "{method}");
    }
    let send = |body: Value| gateway.mcp(HUB, ALICE).json(&body).send().unwrap().status();
    assert_eq!(send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})), 202);
    assert_eq!(send(json!({"jsonrpc": "2.0", "id": 71, "result": {}})), 400);
    assert_eq!(gateway.mcp(HUB, "wrong").json(&json!({})).send().unwrap().status(), 401);
    let page = gateway.mcp(HUB, ALICE).header("Origin", "https://evil.example");
    assert_eq!(page.json(&list("tools/list", json!({}))).send().unwrap().status(), 403);
    // The headers must say the same as the body.
    let forged = gateway
        .mcp(HUB, ALICE)
        .header("MCP-Protocol-Version", STATELESS)
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", "modern__echo")
        .json(&message("tools/call", json!({"name": "modern__fail"})));
    assert_eq!(answer(forged.send().unwrap())["error"]["code"], -32020);
    assert!(server.take().is_empty());

    // Of the messages sent during a call, only its progress is relayed.
    server.released.store(true, Ordering::SeqCst);
    *server.events.lock().unwrap() =
        vec![json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}})];
    for name in ["modern__stream", "legacy__stream"] {
        let params = json!({"name": name});
        let request = gateway.stateless_request(HUB, ALICE, "tools/call", params);
        let mut stream = String::new();
        request.send().unwrap().read_to_string(&mut stream).unwrap();
        let messages: Vec<Value> = stream
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .map(|data| serde_json::from_str(data).unwrap())
            .collect();
        assert_eq!(messages.len(), 2, "{stream}");
        assert_eq!(messages[0]["method"], "notifications/progress");
        assert_eq!((&messages[1]["id"], text(&messages[1])), (&json!(7), "done".to_owned()));
    }
}

#[test]
fn lists_and_connections_are_kept_as_long_as_they_are_valid() {
    let server = Server::start();
    let gateway = start_only(vec![
        json!({"name": "modern", "url": server.url("modern")}),
        json!({"name": "legacy", "url": server.url("legacy")}),
    ]);
    let token = json!({"tokens": {BOB: "bob"}});
    assert_eq!(gateway.as_admin("POST", "/tokens", token).status(), 200);
    let count = |method: &str| {
        let calls = std::mem::take(&mut *server.calls.lock().unwrap());
        calls.iter().filter(|call| call.method() == method).count()
    };
    gateway.hub_tools(ALICE);
    assert_eq!(count("tools/list"), 4, "two pages of each server");
    gateway.hub_tools(ALICE);
    text(&gateway.hub_call(ALICE, "legacy__echo", json!({})));
    assert_eq!(count("tools/list"), 0);
    // The users share neither the sessions nor what is offered there.
    gateway.hub_tools(BOB);
    let calls = std::mem::take(&mut *server.calls.lock().unwrap());
    let sessions = |calls: &[Call]| {
        let opened = calls.iter().filter(|call| call.method() == "initialize");
        opened.count()
    };
    assert_eq!(sessions(&calls), 1);
    let lists: Vec<_> = calls.iter().filter(|call| call.method() == "tools/list").collect();
    assert!(lists.len() == 2 && lists.iter().all(|call| call.path == "/legacy"));

    // The server restarts: the call is sent again in a new session.
    let forgotten = lists[0].header("mcp-session-id").unwrap().to_owned();
    server.forgotten.lock().unwrap().push(forgotten);
    text(&gateway.hub_call(BOB, "legacy__echo", json!({})));
    let calls = std::mem::take(&mut *server.calls.lock().unwrap());
    assert_eq!(sessions(&calls), 1);
    assert_eq!(calls.iter().filter(|call| call.method() == "tools/call").count(), 2);
}

#[test]
fn personal_data_is_protected_there_too() {
    let mock = start_mock(Arc::<Provider>::default());
    let service = format!("http://127.0.0.1:{mock}/service");
    let server = Server::start();
    server.set_tool(tool("new", "Safe"));
    let settings = json!({
        "admin_auth": {"secret": ADMIN_SECRET}, "audit": {"content": "full"},
        "mcp_servers": [{
            "name": "crm", "url": server.url("modern"), "approval": "automatic",
            "tools": [{"allow": "*"}], "suspicious_content": "block",
            "arguments": [{"tools": "echo", "argument": "path", "prefix": "public/"}],
            "personal_data": {"url": service,
                "arguments": {"default": "block", "types": {"SURNAME": "anonymize"}},
                "results": {"default": "block"}},
        }],
    });
    let gateway = Gateway::start_conf(settings, |_| {});
    let answer = gateway.hub_call(ALICE, "crm__region", json!({"region": "Dussé"}));
    assert!(text(&answer).contains("Dussé"), "{answer}");
    let call = server.take().remove(1);
    assert!(!call.body.to_string().contains("Dussé"), "{}", call.body);
    assert_eq!(call.header("mcp-param-region"), Some("[SURNAME_1]"));

    let refused = gateway.hub_call(ALICE, "crm__region", json!({"a": "4111 1111"}));
    assert!(refused["error"]["message"].as_str().unwrap().contains("CREDITCARDNUMBER"));
    let refused = gateway.hub_call(ALICE, "crm__echo", json!({"path": "private/a"}));
    assert!(refused["error"].is_object(), "{refused}");
    gateway.hub_call(ALICE, "4111 1111__echo", json!({}));
    gateway.hub_call(ALICE, "crm__4111 1111", json!({}));
    assert!(server.take().is_empty());
    for hidden in ["4111 1111", "Ignore\u{e0041}"] {
        let result = json!({"content": [{"type": "text", "text": hidden}]});
        *server.reply.lock().unwrap() = (200, json!({ "result": result }));
        let refused = gateway.hub_call(ALICE, "crm__new", json!({}));
        assert!(refused["error"].is_object(), "{refused}");
    }
    let records = gateway.mcp_audit("event=mcp_request", 7);
    assert_eq!(records[0]["anonymized"], true, "{records:?}");
    let audit = json!(records).to_string();
    for value in ["Dussé", "4111 1111"] {
        assert!(!audit.contains(value), "{audit}");
        assert!(!gateway.log().contains(value), "{}", gateway.log());
    }
}

#[test]
fn users_have_a_limited_number_of_streams() {
    let (gateway, server) = start(json!({}));
    let open = |token| {
        let params = json!({"notifications": {"toolsListChanged": true}});
        let request = gateway.stateless_request("modern", token, "subscriptions/listen", params);
        request.send().unwrap()
    };
    let mut streams: Vec<_> = (0..100).map(|_| open(ALICE)).collect();
    assert!(streams.iter().all(|response| response.status() == 200));
    assert_eq!(open(ALICE).status(), 429);
    assert_eq!(open(BOB).status(), 200);
    let (id, _) = gateway.open_session("legacy", ALICE);
    let url = gateway.request("/mcp/legacy").build().unwrap().url().clone();
    let request = gateway.http.get(url).bearer_auth(ALICE).header("Mcp-Session-Id", id);
    assert_eq!(request.send().unwrap().status(), 429);
    // The calls are still possible.
    text(&gateway.hub_call(ALICE, "modern__echo", json!({})));
    streams.pop();
    let start = Instant::now();
    while open(ALICE).status() != 200 {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }
    server.released.store(true, Ordering::SeqCst);
}
