// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! JSON-RPC messages of the clients, read strictly: the server must understand
//! the same thing as the gateway.
use crate::rate_limit::LimitExceeded;
use crate::{anonymize, audit};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::HeaderMap;
use serde_json::{Map, Value, json};
use std::fmt;

/// Revision without sessions: each request says its version and is on its own.
pub const STATELESS: &str = "2026-07-28";
/// Revisions with `initialize` and sessions, the latest one first.
pub const WITH_SESSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

pub const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
pub const CLIENT_KEY: &str = "io.modelcontextprotocol/clientInfo";
pub const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
pub const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
const PARSE_ERROR: i64 = -32700;
const HEADER_MISMATCH: i64 = -32020;
pub const UNSUPPORTED_VERSION: i64 = -32022;
/// Outside of the codes reserved by JSON-RPC, as the specification asks.
const LIMIT_EXCEEDED: i64 = 429;
const ACCOUNT_REQUIRED: i64 = 401;

/// A message that is not relayed, and what its sender is told.
#[derive(Debug)]
pub struct Rejection {
    pub status: u16,
    pub code: i64,
    pub message: String,
    pub data: Option<Box<Value>>,
    /// `None` if the gateway or the server failed.
    pub reason: Option<audit::Refusal>,
    /// What the audit is told instead of the message.
    pub detail: Option<String>,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status, self.detail())
    }
}

impl Rejection {
    /// The gateway or the server failed.
    pub fn failure(status: u16, message: &str) -> Self {
        let message = message.to_owned();
        Self { status, code: INTERNAL_ERROR, message, data: None, reason: None, detail: None }
    }

    pub fn refusal(status: u16, code: i64, reason: audit::Refusal, message: &str) -> Self {
        Self { code, reason: Some(reason), ..Self::failure(status, message) }
    }

    pub fn invalid(code: i64, message: &str) -> Self {
        Self::refusal(400, code, audit::Refusal::InvalidBody, message)
    }

    /// The same answer whether it doesn't exist, is not allowed or not approved.
    /// The status is the one of the errors of the servers, that the clients show.
    pub fn not_available(name: &str, reason: audit::Refusal, detail: &str) -> Self {
        let message = format!("{name:?} does not exist or is not allowed");
        let detail = Some(format!("{name:?}: {detail}"));
        Self { detail, ..Self::refusal(200, INVALID_PARAMS, reason, &message) }
    }

    /// The user has to do something with their account, in the page `url`.
    /// Not a 401: the client would think that its own token is refused.
    pub fn account(server: &str, what: &str, url: &str) -> Self {
        let message = format!("Your account on {server} {what}. Open {url} to link it");
        let detail = Some(format!("The account of the user {what}"));
        let data = Some(Box::new(json!({"url": url})));
        let refusal = Self::refusal(200, ACCOUNT_REQUIRED, audit::Refusal::Account, &message);
        Self { detail, data, ..refusal }
    }

    pub fn detail(&self) -> &str {
        self.detail.as_deref().unwrap_or(&self.message)
    }

    pub fn body(&self, id: &Value) -> Value {
        let mut error = json!({"code": self.code, "message": self.message});
        if let Some(data) = &self.data {
            error["data"] = Value::clone(data);
        }
        let mut body = json!({"jsonrpc": "2.0"});
        if !id.is_null() {
            body["id"] = id.clone();
        }
        body["error"] = error;
        body
    }
}

impl From<LimitExceeded> for Rejection {
    fn from(LimitExceeded { limit, reset_seconds }: LimitExceeded) -> Self {
        let message = format!("Limit exceeded: {limit} calls in {reset_seconds} seconds");
        Self::refusal(200, LIMIT_EXCEEDED, audit::Refusal::RateLimit, &message)
    }
}

impl From<anonymize::Refusal> for Rejection {
    fn from(refusal: anonymize::Refusal) -> Self {
        let message = refusal.to_string();
        // As a refused tool, so that the client shows it.
        let (status, reason) = match refusal {
            anonymize::Refusal::Unavailable => (503, audit::Refusal::CheckUnavailable),
            _ => (200, audit::Refusal::Pii),
        };
        Self::refusal(status, INVALID_PARAMS, reason, &message)
    }
}

/// The details are only for the log.
impl From<anyhow::Error> for Rejection {
    fn from(e: anyhow::Error) -> Self {
        log::error!("{e:#}");
        Self::failure(500, "Internal server error")
    }
}

#[derive(Debug, PartialEq)]
pub enum Message {
    Request {
        id: Value,
        method: String,
        params: Map<String, Value>,
    },
    Notification {
        method: String,
        params: Map<String, Value>,
    },
    /// Answer to a request of the server: `result` or `error`.
    Response {
        id: Value,
        content: (String, Value),
    },
}

/// Same letters for the most tolerant servers: some JSON parsers ignore the case,
/// and take `ſ` for an `s`.
fn fold(name: &str) -> String {
    name.chars().flat_map(char::to_uppercase).flat_map(char::to_lowercase).collect()
}

/// Refuses the names that some servers would take for one of `known`.
pub fn check_names(object: &Map<String, Value>, known: &[&str]) -> Result<(), Rejection> {
    let lookalike = object.keys().find(|key| {
        !known.contains(&key.as_str()) && known.iter().any(|name| fold(name) == fold(key))
    });
    match lookalike {
        Some(key) => Err(Rejection::invalid(INVALID_REQUEST, &format!("Invalid field {key:?}"))),
        None => Ok(()),
    }
}

pub fn is_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

/// Reads a message. The server never receives these bytes, but the message
/// written again: a repeated field can't have a meaning for the gateway and
/// another one for the server.
pub fn parse(body: &[u8]) -> Result<Message, Rejection> {
    let invalid = |message: &str| Rejection::invalid(INVALID_REQUEST, message);
    let json: Value = serde_json::from_slice(body)
        .map_err(|e| Rejection::invalid(PARSE_ERROR, &format!("Invalid JSON: {e}")))?;
    let mut json = match json {
        Value::Object(json) => json,
        Value::Array(_) => return Err(invalid("Batches are not supported")),
        _ => return Err(invalid("Not a JSON-RPC message")),
    };
    if json.remove("jsonrpc") != Some(json!("2.0")) {
        return Err(invalid("jsonrpc must be \"2.0\""));
    }
    let id = json.remove("id");
    if id.as_ref().is_some_and(|id| !is_id(id)) {
        return Err(invalid("id must be a string or an integer"));
    }
    let method = json.remove("method");
    let params = json.remove("params");
    let message = match (id, method, params) {
        (id, Some(Value::String(method)), params @ (None | Some(Value::Object(_)))) => {
            let params = params.and_then(|mut params| params.as_object_mut().map(std::mem::take));
            let params = params.unwrap_or_default();
            match id {
                Some(id) => Message::Request { id, method, params },
                None => Message::Notification { method, params },
            }
        }
        (Some(id), None, None) => {
            let content = ["result", "error"]
                .into_iter()
                .find_map(|name| Some((name.to_owned(), json.remove(name)?)));
            let content = content.ok_or_else(|| invalid("method is missing"))?;
            Message::Response { id, content }
        }
        _ => return Err(invalid("Not a JSON-RPC message")),
    };
    if let Some(name) = json.keys().next() {
        return Err(invalid(&format!("Invalid field {name:?}")));
    }
    if let Message::Request { params, .. } | Message::Notification { params, .. } = &message {
        check_names(
            params,
            &[
                "_meta",
                "argument",
                "arguments",
                "capabilities",
                "cursor",
                "inputResponses",
                "level",
                "name",
                "notifications",
                "protocolVersion",
                "ref",
                "requestId",
                "requestState",
                "task",
                "uri",
            ],
        )?;
        if let Some(meta) = params.get("_meta") {
            let meta = meta.as_object().ok_or_else(|| invalid("_meta must be an object"))?;
            check_names(meta, &[VERSION_KEY, CLIENT_KEY, CAPABILITIES_KEY])?;
        }
        if let Some(Value::Object(reference)) = params.get("ref") {
            check_names(reference, &["type", "name", "uri"])?;
        }
    }
    Ok(message)
}

/// Message of a server. What is not in its fields is not relayed.
#[derive(Debug, PartialEq)]
pub enum ServerMessage {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
    /// Null id if the server could not read the one of the request.
    Response {
        id: Value,
        content: Result<Value, Value>,
    },
}

/// Reads a message of a server, `None` if it is not valid.
pub fn parse_server(body: &[u8]) -> Option<ServerMessage> {
    let Value::Object(mut json) = serde_json::from_slice(body).ok()? else { return None };
    let id = json.remove("id").unwrap_or_default();
    if !id.is_null() && !is_id(&id) {
        return None;
    }
    let is_set = |value: &Value| !value.is_null();
    if let Some(method) = json.remove("method") {
        let method = method.as_str()?.to_owned();
        let params = json.remove("params").filter(is_set).unwrap_or_else(|| json!({}));
        return params.is_object().then(|| match id {
            Value::Null => ServerMessage::Notification { method, params },
            id => ServerMessage::Request { id, method, params },
        });
    }
    let content = match json.remove("error").filter(is_set) {
        Some(error) => Err(error),
        None if is_set(&id) => Ok(json.remove("result")?),
        None => return None,
    };
    Some(ServerMessage::Response { id, content })
}

/// Value of a header, `None` if it is absent, repeated or not in ASCII.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() { None } else { value.to_str().ok() }
}

/// Decodes the values that a header can't have as they are: `=?base64?...?=`.
fn decode(value: &str) -> Option<String> {
    match value.strip_prefix("=?base64?").and_then(|value| value.strip_suffix("?=")) {
        Some(encoded) => String::from_utf8(STANDARD.decode(encoded).ok()?).ok(),
        None => Some(value.to_owned()),
    }
}

/// Writes a value as `decode` reads it.
pub fn encode(value: &str) -> String {
    let is_plain = value.bytes().all(|c| c == b' ' || c.is_ascii_graphic())
        && value.trim() == value
        && !value.starts_with("=?base64?");
    if is_plain { value.to_owned() } else { format!("=?base64?{}?=", STANDARD.encode(value)) }
}

/// Whether a request follows the revision without sessions. A server may only
/// look at one of these places.
pub fn is_stateless(headers: &HeaderMap, params: &Map<String, Value>) -> bool {
    let is_old = |version: &str| WITH_SESSIONS.contains(&version);
    let mut versions = headers.get_all("mcp-protocol-version").iter().peekable();
    params.get("_meta").is_some_and(|meta| meta.get(VERSION_KEY).is_some())
        // Some clients also send it with the revisions that don't have it. The server
        // never receives it then.
        || headers.contains_key("mcp-method") && versions.peek().is_none()
        || versions.any(|version| !version.to_str().is_ok_and(is_old))
}

/// Checks that the headers of a request without session say the same as its body.
pub fn check_headers(
    headers: &HeaderMap,
    method: &str,
    params: &Map<String, Value>,
) -> Result<(), Rejection> {
    let mismatch =
        |name: &str| Rejection::invalid(HEADER_MISMATCH, &format!("Header mismatch: {name}"));
    let meta = params.get("_meta").unwrap_or(&Value::Null);
    let version = single(headers, "mcp-protocol-version");
    let version = version.ok_or_else(|| mismatch("MCP-Protocol-Version"))?;
    if meta[VERSION_KEY].is_null() {
        return Err(Rejection::invalid(
            INVALID_PARAMS,
            &format!("_meta: {VERSION_KEY} is missing"),
        ));
    }
    if meta[VERSION_KEY] != version {
        return Err(mismatch("MCP-Protocol-Version"));
    }
    if version != STATELESS {
        let supported: Vec<_> = std::iter::once(STATELESS).chain(WITH_SESSIONS).collect();
        let mut rejection = Rejection::invalid(UNSUPPORTED_VERSION, "Unsupported protocol version");
        rejection.data = Some(Box::new(json!({"supported": supported, "requested": version})));
        return Err(rejection);
    }
    if !meta[CAPABILITIES_KEY].is_object() {
        let message = format!("_meta: {CAPABILITIES_KEY} is missing");
        return Err(Rejection::invalid(INVALID_PARAMS, &message));
    }
    if single(headers, "mcp-method") != Some(method) {
        return Err(mismatch("Mcp-Method"));
    }
    let name = match method {
        "tools/call" | "prompts/get" => params.get("name"),
        "resources/read" => params.get("uri"),
        _ => None,
    };
    let sent = headers
        .contains_key("mcp-name")
        .then(|| single(headers, "mcp-name").and_then(decode).map_or(Value::Null, Value::String));
    if name != sent.as_ref() {
        return Err(mismatch("Mcp-Name"));
    }
    Ok(())
}

/// Headers that repeat arguments of a tool, for a client that has not sent them.
pub fn argument_headers(
    mirrored: &[(String, Vec<String>)],
    arguments: &Value,
) -> Vec<(String, String)> {
    let header = |(name, path): &(String, Vec<String>)| {
        let value = match path.iter().fold(arguments, |value, key| &value[key.as_str()]) {
            Value::String(value) => encode(value),
            value @ (Value::Bool(_) | Value::Number(_)) => value.to_string(),
            _ => return None,
        };
        Some((format!("mcp-param-{name}"), value))
    };
    mirrored.iter().filter_map(header).collect()
}

/// Checks the headers that repeat arguments of a tool. `mirrored` gives the name
/// of each header and the path of its argument.
pub fn check_argument_headers(
    headers: &HeaderMap,
    mirrored: &[(String, Vec<String>)],
    arguments: &Value,
) -> Result<(), Rejection> {
    for (name, path) in mirrored {
        let name = format!("mcp-param-{name}");
        let value = path.iter().fold(arguments, |value, key| &value[key.as_str()]);
        let sent = headers.contains_key(&name);
        let is_same = || {
            let sent = single(headers, &name).and_then(decode)?;
            Some(match value {
                Value::String(value) => sent == *value,
                Value::Bool(value) => sent == value.to_string(),
                Value::Number(value) => {
                    sent == value.to_string() || sent.parse::<f64>().ok() == value.as_f64()
                }
                _ => false,
            })
        };
        if sent == value.is_null() || sent && is_same() != Some(true) {
            let message = format!("Header mismatch: {name}");
            return Err(Rejection::invalid(HEADER_MISMATCH, &message));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderName, HeaderValue};

    #[test]
    fn family_of_a_request() {
        let is_stateless = |sent: &[(&'static str, &'static str)], params: Value| {
            let mut headers = HeaderMap::new();
            for (name, value) in sent {
                headers.append(*name, value.parse().unwrap());
            }
            super::is_stateless(&headers, params.as_object().unwrap())
        };
        let (method, old) = (("mcp-method", "initialize"), ("mcp-protocol-version", "2025-11-25"));
        let new = ("mcp-protocol-version", STATELESS);
        assert!(!is_stateless(&[], json!({})));
        assert!(!is_stateless(&[old], json!({})));
        assert!(!is_stateless(&[method, old], json!({})));
        assert!(is_stateless(&[method], json!({})));
        assert!(is_stateless(&[new], json!({})));
        assert!(is_stateless(&[method, old, new], json!({})));
        assert!(is_stateless(&[old], json!({"_meta": {VERSION_KEY: STATELESS}})));
    }

    #[test]
    fn messages() {
        let request = parse(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        let method = "tools/list".to_owned();
        assert_eq!(request, Message::Request { id: json!(1), method, params: Map::new() });
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#),
            Ok(Message::Notification { .. })
        ));
        let response = parse(br#"{"jsonrpc":"2.0","id":"a","result":{"action":"accept"}}"#);
        let content = ("result".to_owned(), json!({"action": "accept"}));
        assert_eq!(response.unwrap(), Message::Response { id: json!("a"), content });
        // The last one wins, and is the only one relayed. The names are unescaped.
        let repeated = br#"{"jsonrpc":"2.0","id":1,"method":"ping","\u006dethod":"tools\/call",
            "params":{"name":"a"},"params":{"name":"\u0062"}}"#;
        let Message::Request { method, params, .. } = parse(repeated).unwrap() else { panic!() };
        assert_eq!((method.as_str(), &params["name"]), ("tools/call", &json!("b")));
    }

    #[test]
    fn messages_of_servers() {
        let parse = |text: &str| parse_server(text.as_bytes());
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":1,"result":{"a":1},"extra":2}"#),
            Some(ServerMessage::Response { id: json!(1), content: Ok(json!({"a": 1})) })
        );
        assert_eq!(
            parse(r#"{"id":null,"error":{"code":1},"result":null}"#),
            Some(ServerMessage::Response { id: Value::Null, content: Err(json!({"code": 1})) })
        );
        assert!(matches!(
            parse(r#"{"id":"a","method":"ping"}"#),
            Some(ServerMessage::Request { .. })
        ));
        assert!(matches!(parse(r#"{"method":"a"}"#), Some(ServerMessage::Notification { .. })));
        for text in ["", "[]", r#"{"id":1}"#, r#"{"result":{}}"#, r#"{"id":[],"result":{}}"#] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn ambiguous_messages_are_refused() {
        for body in [
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
            r#""ping""#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping""#,
            r#"{"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":7}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","paramſ":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","TASK":{}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"x","params":{"ref":{"name":"a","NAME":"b"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"x","params":{"_meta":3}}"#,
        ] {
            assert!(parse(body.as_bytes()).is_err(), "{body}");
        }
    }

    fn headers(values: &[(&str, &str)]) -> HeaderMap {
        let parse = |(name, value): &(&str, &str)| -> (HeaderName, HeaderValue) {
            (name.parse().unwrap(), value.parse().unwrap())
        };
        let mut headers = HeaderMap::new();
        for (name, value) in values.iter().map(parse) {
            headers.append(name, value);
        }
        headers
    }

    #[test]
    fn headers_match_the_body() {
        let params = |name: &str, version: &str| {
            let meta = json!({VERSION_KEY: version, CAPABILITIES_KEY: {}});
            json!({"name": name, "_meta": meta}).as_object().unwrap().clone()
        };
        let version = ("mcp-protocol-version", STATELESS);
        let method = ("mcp-method", "tools/call");
        let check = |values: &[(&str, &str)], name: &str| {
            check_headers(&headers(values), "tools/call", &params(name, STATELESS))
                .map_err(|e| e.code)
        };
        assert_eq!(check(&[version, method, ("mcp-name", "a")], "a"), Ok(()));
        let encoded = ("mcp-name", "=?base64?w6k=?=");
        assert_eq!(check(&[version, method, encoded], "\u{e9}"), Ok(()));
        for values in [
            &[version, method][..],
            &[version, ("mcp-name", "a")],
            &[method, ("mcp-name", "a")],
            &[version, method, ("mcp-name", "b")],
            &[version, method, ("mcp-name", "A")],
            &[version, method, ("mcp-name", "a"), ("mcp-name", "b")],
            &[version, method, ("mcp-name", "=?base64?*?=")],
            &[version, ("mcp-method", "tools/list"), ("mcp-name", "a")],
            &[("mcp-protocol-version", "2025-11-25"), method, ("mcp-name", "a")],
        ] {
            assert_eq!(check(values, "a"), Err(HEADER_MISMATCH), "{values:?}");
        }
        let future = [("mcp-protocol-version", "2030-01-01"), method, ("mcp-name", "a")];
        let refused =
            check_headers(&headers(&future), "tools/call", &params("a", "2030-01-01")).unwrap_err();
        assert_eq!(refused.code, UNSUPPORTED_VERSION);
        assert_eq!(refused.data.unwrap()["supported"][0], STATELESS);
    }

    #[test]
    fn either_place_tells_the_revision() {
        let meta = json!({"_meta": {VERSION_KEY: "2025-11-25"}});
        assert!(is_stateless(&headers(&[]), meta.as_object().unwrap()));
        let none = Map::new();
        assert!(is_stateless(&headers(&[("mcp-protocol-version", STATELESS)]), &none));
        assert!(is_stateless(&headers(&[("mcp-method", "tools/list")]), &none));
        assert!(!is_stateless(&headers(&[("mcp-protocol-version", "2025-06-18")]), &none));
        assert!(!is_stateless(&headers(&[]), &none));
    }

    #[test]
    fn argument_headers() {
        let mirrored = [
            ("Region".to_owned(), vec!["region".to_owned()]),
            ("Size".to_owned(), vec!["options".to_owned(), "size".to_owned()]),
        ];
        let check = |values: &[(&str, &str)], arguments: Value| {
            check_argument_headers(&headers(values), &mirrored, &arguments).is_ok()
        };
        let arguments = json!({"region": "eu", "options": {"size": 42}});
        assert!(check(
            &[("mcp-param-region", "eu"), ("mcp-param-size", "42.0")],
            arguments.clone()
        ));
        assert!(check(&[("mcp-param-other", "x")], json!({"region": null})));
        assert!(!check(&[("mcp-param-region", "us"), ("mcp-param-size", "42")], arguments.clone()));
        assert!(!check(&[("mcp-param-region", "eu")], arguments));
        assert!(!check(&[("mcp-param-region", "eu")], json!({})));
    }
}
