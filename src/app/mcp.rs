// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! MCP servers behind the gateway: who sends a message, and whether it can be
//! relayed. See docs/mcp.md.
//!
//! A message is never relayed as it is: only what has been understood and
//! checked is written again.
mod hub;
pub mod login;
mod response;
mod upstream;

use super::gateway::{BurgonetGateway, GatewayContext, read_body};
use super::relay::client_gone;
use super::reply::Failure;
use super::upstream::Response;
use crate::anonymize::Outcome;
use crate::audit;
use crate::auth::{AccessTokens, Directory};
use crate::config::ServerConf;
use crate::groups::Consumer;
use crate::mcp::accounts::Accounts;
use crate::mcp::content;
use crate::mcp::definitions::Offered;
use crate::mcp::message::{self, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND};
use crate::mcp::message::{Message, Rejection};
use crate::mcp::session::{Session, Sessions, StateKey, Stream, Streams};
use crate::mcp::{Kind, McpServer};
use crate::storage::Backend;
use anyhow::{Context, ensure};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use hub::HubClient;
use log::{error, warn};
use pingora::http::ResponseHeader;
use pingora::prelude::{Error, Result, Session as HttpSession};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use uuid::Uuid;

/// Gathers all the servers.
pub const HUB_PATH: &str = "/mcp";
pub const PREFIX: &str = "/mcp/";

const SESSION_HEADER: HeaderName = HeaderName::from_static("mcp-session-id");
const VERSION_HEADER: HeaderName = HeaderName::from_static("mcp-protocol-version");
const METHOD_HEADER: HeaderName = HeaderName::from_static("mcp-method");
const NAME_HEADER: HeaderName = HeaderName::from_static("mcp-name");

/// Largest message, in both directions.
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Longest exchange, even if the server is not silent. The clients open their
/// streams of notifications again, with the rights that they have then.
const MAX_DURATION: Duration = Duration::from_secs(3600);
/// Length of the names kept in the audit and in the errors.
const MAX_NAME: usize = 200;

/// The configured servers, and what is known of their clients.
pub struct Mcp {
    servers: Vec<McpServer>,
    allowed_origins: Vec<String>,
    sessions: Sessions,
    states: StateKey,
    streams: Streams,
    accounts: Option<Arc<Accounts>>,
    access_tokens: Option<AccessTokens>,
    /// Servers that are only at their own path: their names look like another one.
    ambiguous: Vec<String>,
}

impl Mcp {
    pub fn new(
        conf: &ServerConf,
        backend: &Backend,
        secret: &[u8; 32],
        directory: Option<Arc<Directory>>,
    ) -> anyhow::Result<Self> {
        // The users must be known by the page where they link their accounts.
        let admin_auth = conf.admin_auth.as_ref().filter(|auth| auth.oidc.is_some());
        let public_url = admin_auth.and_then(|auth| auth.public_url.as_deref());
        let accounts =
            Accounts::new(backend, conf.mcp_accounts.as_ref(), &conf.mcp_servers, public_url)?;
        let mut servers: Vec<McpServer> = Vec::new();
        for server in &conf.mcp_servers {
            let name = &server.name;
            ensure!(
                servers.iter().all(|other| other.conf.name != *name),
                "MCP server {name}: two servers have this name"
            );
            let server = McpServer::new(server, accounts.clone(), &conf.pii_detection);
            servers.push(server.with_context(|| format!("MCP server {name}"))?);
        }
        for origin in &conf.mcp_allowed_origins {
            let is_origin =
                Url::parse(origin).is_ok_and(|url| url.origin().ascii_serialization() == *origin);
            ensure!(is_origin, "mcp_allowed_origins: {origin:?} is not like https://example.com");
        }
        let access_tokens = conf.mcp_auth.as_ref();
        let access_tokens =
            access_tokens.map(|auth| AccessTokens::new(auth, conf.admin_auth.as_ref(), directory));
        let names: Vec<_> = conf.mcp_servers.iter().map(|server| server.name.as_str()).collect();
        let ambiguous = crate::mcp::hub::ambiguous(&names);
        if !ambiguous.is_empty() {
            warn!(
                "⚠️ The names of the MCP servers {} are too similar: they are not in {HUB_PATH}, \
                 only at their own path ⚠️",
                ambiguous.join(", ")
            );
        }
        Ok(Self {
            ambiguous: ambiguous.into_iter().map(str::to_owned).collect(),
            streams: Streams::default(),
            access_tokens: access_tokens.transpose().context("mcp_auth")?,
            servers,
            allowed_origins: conf.mcp_allowed_origins.clone(),
            sessions: Sessions::new(&backend.state),
            states: StateKey::new(secret),
            accounts,
        })
    }

    pub fn accounts(&self) -> Option<&Arc<Accounts>> {
        self.accounts.as_ref()
    }

    pub fn access_tokens(&self) -> Option<&AccessTokens> {
        self.access_tokens.as_ref()
    }

    /// Servers where a user has some rights.
    pub fn usable<'a>(&'a self, consumer: &'a Consumer) -> impl Iterator<Item = &'a McpServer> {
        self.servers.iter().filter(|server| server.is_usable_by(consumer))
    }

    /// Whether the name of a server looks like another one.
    pub fn is_ambiguous(&self, server: &McpServer) -> bool {
        self.ambiguous.contains(&server.conf.name)
    }

    /// Whether a path is the one of a server, or of all of them.
    pub fn is_path(&self, path: &str) -> bool {
        path.starts_with(PREFIX) || path == HUB_PATH && !self.servers.is_empty()
    }

    /// Servers where a user can link an account.
    pub fn linkable<'a>(&'a self, consumer: &'a Consumer) -> impl Iterator<Item = &'a str> {
        let servers = self.servers.iter().filter(|server| server.accounts().is_some());
        servers.filter(|s| !s.is_disabled_for(consumer)).map(|server| server.conf.name.as_str())
    }

    /// Forgets what a server has said to an account that is no longer the same.
    pub async fn forget_account(&self, server: &str, user: &str) {
        if let Err(e) = self.sessions.close_all(user, server).await {
            error!("MCP sessions of {user:?} with {server} not closed: {e:#}");
        }
        if let Some(server) = self.servers.iter().find(|other| other.conf.name == server) {
            server.forget_offered(user);
        }
    }
}

/// What the audit is told of a request.
#[derive(Debug, Default, Clone)]
pub struct Trace {
    pub server: Option<String>,
    pub method: Option<String>,
    /// Name of the tool or prompt, or URI of the resource
    pub target: Option<String>,
}

/// Why a message has not been answered normally.
enum Stop {
    Rejected(Rejection),
    /// The connection with the client is lost, or has to be.
    Broken(Box<Error>),
}

impl<T: Into<Rejection>> From<T> for Stop {
    fn from(rejection: T) -> Self {
        Self::Rejected(rejection.into())
    }
}

impl From<Box<Error>> for Stop {
    fn from(e: Box<Error>) -> Self {
        Self::Broken(e)
    }
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused(refusal) => {
                let mut rejection = Rejection::invalid(INVALID_REQUEST, refusal.message());
                rejection.status = refusal.status;
                Self::Rejected(rejection)
            }
            Failure::Broken(e) => Self::Broken(e),
        }
    }
}

/// A message of a client, and the answer that it waits for.
struct Exchange<'a> {
    request_id: Uuid,
    server: &'a McpServer,
    consumer: &'a Consumer,
    /// `None` for the revision without sessions, and for `initialize`
    session: Option<Arc<Session>>,
    is_stateless: bool,
    /// Null if no answer is expected
    id: Value,
    /// Set for the endpoint of all the servers
    hub: Option<HubClient>,
    method: &'a str,
    target: Option<String>,
    /// Personal data replaced in the request, to restore in the answer
    anonymized: Option<Outcome>,
}

impl Exchange<'_> {
    /// Id of the request for the client
    fn client_id(&self) -> &Value {
        self.hub.as_ref().map_or(&self.id, |client| &client.id)
    }

    /// Tools offered to the client. They may depend on its session.
    fn offered(&self) -> Arc<Offered> {
        match &self.session {
            Some(session) => session.offered.clone(),
            None => self.server.offered(&self.consumer.user),
        }
    }

    /// What a state given by the server is about.
    fn state_context(&self) -> [&str; 4] {
        [
            &self.consumer.user,
            &self.server.conf.name,
            self.method,
            self.target.as_deref().unwrap_or_default(),
        ]
    }
}

pub fn shorten(name: &str) -> String {
    name.chars().take(MAX_NAME).collect()
}

fn unknown_method(method: &str, is_stateless: bool) -> Rejection {
    let status = if is_stateless { 404 } else { 200 };
    let message = format!("Method not found: {:?}", shorten(method));
    Rejection::refusal(status, METHOD_NOT_FOUND, audit::Refusal::Method, &message)
}

fn string<'a>(params: &'a Map<String, Value>, name: &str) -> Result<&'a str, Rejection> {
    params
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Rejection::invalid(INVALID_PARAMS, &format!("{name} must be a string")))
}

impl BurgonetGateway {
    /// Origin of a page allowed to use the MCP servers, `None` out of a browser.
    fn mcp_origin(&self, session: &HttpSession) -> Result<Option<HeaderValue>, Rejection> {
        let mut origins = session.req_header().headers.get_all(header::ORIGIN).iter();
        let Some(origin) = origins.next() else { return Ok(None) };
        if origins.next().is_none() && self.mcp.allowed_origins.iter().any(|o| origin == o.as_str())
        {
            return Ok(Some(origin.clone()));
        }
        let refusal = audit::Refusal::Origin;
        Err(Rejection::refusal(403, INVALID_REQUEST, refusal, "Origin not allowed"))
    }

    fn mcp_header(
        &self,
        session: &HttpSession,
        status: u16,
        content_type: Option<&str>,
    ) -> Result<ResponseHeader> {
        let mut header = ResponseHeader::build(status, None)?;
        if let Some(content_type) = content_type {
            header.insert_header(header::CONTENT_TYPE, content_type)?;
        }
        // It depends on the user.
        header.insert_header(header::CACHE_CONTROL, "no-store")?;
        header.insert_header(header::SERVER, "Burgonet")?;
        header.insert_header(header::VARY, "Origin")?;
        if let Ok(Some(origin)) = self.mcp_origin(session) {
            header.insert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin)?;
            header.insert_header(header::ACCESS_CONTROL_EXPOSE_HEADERS, "Mcp-Session-Id")?;
        }
        Ok(header)
    }

    /// Sends a whole answer, empty if it is null.
    async fn mcp_send(
        &self,
        session: &mut HttpSession,
        mut header: ResponseHeader,
        body: &Value,
    ) -> Result<()> {
        let body = if body.is_null() { Bytes::new() } else { Bytes::from(body.to_string()) };
        header.insert_header(header::CONTENT_LENGTH, body.len())?;
        session.write_response_header(Box::new(header), body.is_empty()).await?;
        if !body.is_empty() {
            session.write_response_body(Some(body), true).await?;
        }
        Ok(())
    }

    /// Answers a request on the path of an MCP server.
    pub async fn handle_mcp(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        path: &str,
    ) -> Result<()> {
        let mut id = Value::Null;
        let rejection = match self.serve_mcp(session, ctx, path, &mut id).await {
            Ok(()) => return Ok(()),
            Err(Stop::Broken(e)) => return Err(e),
            Err(Stop::Rejected(rejection)) => rejection,
        };
        let user = ctx.consumer.as_ref().map_or("unknown", |consumer| &consumer.user);
        warn!("MCP request of {user} on {path} refused: {rejection}");
        ctx.refusal = rejection.reason;
        ctx.detail = Some(rejection.detail().to_owned());

        let mut header = self.mcp_header(session, rejection.status, Some("application/json"))?;
        match rejection.status {
            401 => {
                let challenge = self.mcp_challenge(session, path);
                header.insert_header(header::WWW_AUTHENTICATE, challenge)?;
            }
            405 if path == HUB_PATH => header.insert_header(header::ALLOW, "POST")?,
            405 => header.insert_header(header::ALLOW, "GET, POST, DELETE")?,
            _ => {}
        }
        if rejection.status != 200 {
            // The request may not have been read.
            session.set_keepalive(None);
        }
        self.mcp_send(session, header, &rejection.body(&id)).await
    }

    async fn serve_mcp(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        path: &str,
        id: &mut Value,
    ) -> Result<(), Stop> {
        let trace = ctx.mcp.insert(Trace::default());
        let origin = self.mcp_origin(session)?;
        if session.req_header().method == Method::OPTIONS {
            let mut header = self.mcp_header(session, 204, None)?;
            if origin.is_some() {
                header.insert_header("Access-Control-Allow-Methods", "GET, POST, DELETE")?;
                // The names of some of them are chosen by the servers.
                header.insert_header("Access-Control-Allow-Headers", "*, Authorization")?;
                header.insert_header("Access-Control-Max-Age", "86400")?;
            }
            return Ok(session.write_response_header(Box::new(header), true).await?);
        }
        let user = self.authenticate_mcp(session, path).await?;
        let consumer = Consumer::load(&*self.backend.storage, user).await?;
        ctx.consumer = Some(consumer.clone());

        if path == HUB_PATH {
            return self.serve_hub(session, ctx, &consumer, id).await;
        }
        // Same answer whether the server exists or not.
        let unknown =
            |reason| Rejection::refusal(404, INVALID_REQUEST, reason, "Unknown MCP server");
        let name = path.strip_prefix(PREFIX).unwrap_or_default();
        let server = self.mcp.servers.iter().find(|server| server.conf.name == name);
        let server = server.ok_or_else(|| unknown(audit::Refusal::Location))?;
        trace.server = Some(server.conf.name.clone());
        if server.is_disabled_for(&consumer) {
            return Err(unknown(audit::Refusal::Group).into());
        }
        ctx.anonymized = server.personal_data.is_some();
        let arguments_policy = server.personal_data.as_ref().and_then(|p| p.arguments.as_ref());

        match session.req_header().method {
            Method::POST => {}
            Method::GET => return self.open_mcp_stream(session, ctx, server, &consumer).await,
            Method::DELETE => return self.close_mcp_session(session, server, &consumer).await,
            _ => {
                let refusal = audit::Refusal::Method;
                let message = "HTTP method not allowed";
                return Err(Rejection::refusal(405, INVALID_REQUEST, refusal, message).into());
            }
        }
        let body = read_message(session).await?;
        let message = message::parse(&body);
        if arguments_policy.is_none() {
            ctx.request_body = body;
        }
        match message? {
            Message::Request { id: requested, method, mut params } => {
                *id = requested;
                ctx.mcp_trace().method = Some(shorten(&method));
                let mut exchange = Exchange {
                    request_id: ctx.request_id,
                    server,
                    consumer: &consumer,
                    session: None,
                    is_stateless: message::is_stateless(&session.req_header().headers, &params),
                    id: id.clone(),
                    hub: None,
                    method: &method,
                    target: None,
                    anonymized: None,
                };
                let client = &session.req_header().headers;
                let headers = if exchange.is_stateless {
                    if let Err(mut rejection) = message::check_headers(client, &method, &params) {
                        if rejection.code == message::UNSUPPORTED_VERSION
                            && let Some(data) = &mut rejection.data
                        {
                            // The client may choose any of them.
                            data["supported"] = self.versions_of(server, &consumer).await?.into();
                        }
                        return Err(rejection.into());
                    }
                    self.check_mcp_request(ctx, &mut exchange, &mut params).await?;
                    self.stateless_headers(client, &exchange, &params).await?
                } else {
                    if method != "initialize" {
                        exchange.session = Some(self.mcp_session(client, server, &consumer).await?);
                    }
                    self.check_mcp_request(ctx, &mut exchange, &mut params).await?;
                    HeaderMap::new()
                };
                // Until the end of the answer
                let _stream = match method.as_str() {
                    "subscriptions/listen" => Some(self.open_stream(&consumer)?),
                    _ => None,
                };
                self.exchange(session, ctx, &exchange, params, headers).await
            }
            Message::Notification { method, mut params } => {
                let headers = &session.req_header().headers;
                ctx.mcp_trace().method = Some(shorten(&method));
                let is_stateless = message::is_stateless(headers, &params);
                let relayed = if is_stateless {
                    // A client cancels a request by closing its stream.
                    if method != "notifications/cancelled" {
                        return Err(unknown_method(&method, true).into());
                    }
                    None
                } else {
                    let own = self.mcp_session(headers, server, &consumer).await?;
                    match method.as_str() {
                        "notifications/initialized" | "notifications/roots/list_changed" => {
                            Some(own)
                        }
                        // Without session, the server could take the request of another
                        // user, that has the same id, for this one.
                        "notifications/cancelled" | "notifications/progress" => {
                            Some(own).filter(|own| own.upstream_id.is_some())
                        }
                        _ => {
                            let mut rejection = unknown_method(&method, false);
                            rejection.status = 400;
                            return Err(rejection.into());
                        }
                    }
                };
                if let Some(own) = relayed {
                    if let Some(policy) = arguments_policy {
                        let mut value = Value::Object(params);
                        content::protect(policy, &mut value, None).await?;
                        params = value.as_object_mut().map(std::mem::take).unwrap_or_default();
                    }
                    let message = json!({"jsonrpc": "2.0", "method": method, "params": params});
                    self.notify(session, ctx, server, &consumer, &own, message).await?;
                }
                let header = self.mcp_header(session, 202, None)?;
                Ok(self.mcp_send(session, header, &Value::Null).await?)
            }
            Message::Response { id: answered, content: (kind, mut content) } => {
                ctx.mcp_trace().method = Some("response".to_owned());
                let headers = &session.req_header().headers;
                let own = self.mcp_session(headers, server, &consumer).await?;
                if let Some(policy) = arguments_policy
                    && !content::protect(policy, &mut content, None).await?.is_empty()
                {
                    // Nothing could restore the values in what the server does with it.
                    let refusal = audit::Refusal::Pii;
                    let message = "Personal data found in the response";
                    return Err(Rejection::refusal(403, INVALID_REQUEST, refusal, message).into());
                }
                if !self.mcp.sessions.take_answer(&own, &answered).await? {
                    let message = "The server did not ask for this response";
                    return Err(Rejection::invalid(INVALID_REQUEST, message).into());
                }
                let mut message = json!({"jsonrpc": "2.0", "id": answered});
                message[kind] = content;
                self.notify(session, ctx, server, &consumer, &own, message).await?;
                let header = self.mcp_header(session, 202, None)?;
                Ok(self.mcp_send(session, header, &Value::Null).await?)
            }
        }
    }

    fn open_stream(&self, consumer: &Consumer) -> Result<Stream<'_>, Rejection> {
        self.mcp.streams.open(&consumer.user).ok_or_else(|| {
            let refusal = audit::Refusal::RateLimit;
            Rejection::refusal(429, INVALID_REQUEST, refusal, "Too many streams are open")
        })
    }

    /// Finds the session of a request. It must belong to the same user.
    async fn mcp_session(
        &self,
        headers: &HeaderMap,
        server: &McpServer,
        consumer: &Consumer,
    ) -> Result<Arc<Session>, Rejection> {
        let refuse = |status, message: &str| {
            Rejection::refusal(status, INVALID_REQUEST, audit::Refusal::Session, message)
        };
        let mut ids = headers.get_all(SESSION_HEADER).iter();
        let (id, None) = (ids.next(), ids.next()) else {
            return Err(refuse(400, "Repeated Mcp-Session-Id"));
        };
        let id = id.ok_or_else(|| refuse(400, "Mcp-Session-Id is missing"))?;
        let own = match id.to_str() {
            Ok(id) => self.mcp.sessions.find(id, &consumer.user, &server.conf.name).await?,
            Err(_) => None,
        };
        // The client has to open a new one.
        let own = own.ok_or_else(|| refuse(404, "Unknown session"))?;
        if headers.get_all(VERSION_HEADER).iter().any(|version| version != own.version.as_str()) {
            return Err(refuse(400, "MCP-Protocol-Version is not the one of the session"));
        }
        Ok(own)
    }

    /// Checks what a request asks for, and removes what is not relayed.
    async fn check_mcp_request(
        &self,
        ctx: &mut GatewayContext,
        exchange: &mut Exchange<'_>,
        params: &mut Map<String, Value>,
    ) -> Result<(), Rejection> {
        let Exchange { server, consumer, is_stateless, method, .. } = *exchange;
        let conf = &server.conf;
        // Until it is analysed, a name can hold personal data: it is not recorded.
        let is_analysed = server.personal_data.as_ref().is_some_and(|p| p.arguments.is_some());
        let refuse = |name: &str| {
            let mut rejection = not_allowed(name);
            if is_analysed {
                rejection.detail = Some("Not allowed".to_owned());
            }
            rejection
        };
        // Of the client in the server, not shared with others
        let has_own_session =
            exchange.session.as_ref().is_some_and(|session| session.upstream_id.is_some());
        let checked = match method {
            "initialize" if !is_stateless => {
                let version = string(params, "protocolVersion")?;
                if !message::WITH_SESSIONS.contains(&version) {
                    params.insert("protocolVersion".into(), message::WITH_SESSIONS[0].into());
                }
                None
            }
            "server/discover" if is_stateless => None,
            "ping" if !is_stateless => None,
            "logging/setLevel" if has_own_session => None,
            "tools/list" => None,
            "tools/call" => Some((Kind::Tool, "name")),
            "prompts/list" if !conf.prompts.is_empty() => None,
            "prompts/get" if !conf.prompts.is_empty() => Some((Kind::Prompt, "name")),
            "resources/list" | "resources/templates/list" if !conf.resources.is_empty() => None,
            "resources/read" if !conf.resources.is_empty() => Some((Kind::Resource, "uri")),
            "resources/subscribe" | "resources/unsubscribe"
                if has_own_session && !conf.resources.is_empty() =>
            {
                Some((Kind::Resource, "uri"))
            }
            "completion/complete" if !conf.prompts.is_empty() || !conf.resources.is_empty() => {
                let empty = Map::new();
                let reference = params.get("ref").and_then(Value::as_object).unwrap_or(&empty);
                let (kind, name) = match string(reference, "type")? {
                    "ref/prompt" => (Kind::Prompt, string(reference, "name")?),
                    "ref/resource" => (Kind::Resource, string(reference, "uri")?),
                    _ => return Err(Rejection::invalid(INVALID_PARAMS, "Unknown type of ref")),
                };
                exchange.target = Some(shorten(name));
                if !is_analysed {
                    ctx.mcp_trace().target = exchange.target.clone();
                }
                let is_allowed = match kind {
                    Kind::Resource => server.is_template_allowed(consumer, name),
                    _ => server.is_allowed(consumer, kind, name),
                };
                if !is_allowed {
                    return Err(refuse(name));
                }
                server.count_call(&*self.backend.state, consumer, None).await??;
                None
            }
            "subscriptions/listen" if is_stateless => {
                check_subscriptions(server, consumer, params)?;
                None
            }
            _ => return Err(unknown_method(method, is_stateless)),
        };

        // Tasks are not supported: their results would come from other methods.
        params.remove("task");
        if is_stateless {
            if let Some(extensions) = params
                .get_mut("_meta")
                .and_then(|meta| meta.get_mut(message::CAPABILITIES_KEY)?.get_mut("extensions"))
                .and_then(Value::as_object_mut)
            {
                extensions.remove(message::TASKS_EXTENSION);
            }
        } else {
            params.remove("inputResponses");
            params.remove("requestState");
        }

        if let Some((kind, field)) = checked {
            let name = string(params, field)?;
            exchange.target = Some(name.to_owned());
            let is_allowed = server.is_allowed(consumer, kind, name);
            if !is_analysed || is_allowed && kind != Kind::Resource {
                ctx.mcp_trace().target = Some(shorten(name));
            }
            if !is_allowed {
                return Err(refuse(name));
            }
            if !matches!(method, "resources/subscribe" | "resources/unsubscribe") {
                let tool = (kind == Kind::Tool).then_some(name);
                server.count_call(&*self.backend.state, consumer, tool).await??;
            }
            if kind == Kind::Tool {
                server.check_arguments(name, params.get("arguments"))?;
            }
        }
        if let Some(state) = params.get_mut("requestState") {
            let signed = state.as_str().unwrap_or_default();
            let original = self.mcp.states.verify(&exchange.state_context(), signed);
            let original = original
                .ok_or_else(|| Rejection::invalid(INVALID_PARAMS, "Invalid requestState"))?;
            *state = original.into();
        }
        self.protect_request(exchange, params).await?;
        ctx.mcp_trace().target = exchange.target.as_deref().map(shorten);
        Ok(())
    }

    /// Applies the rules on personal data to what the server will receive.
    async fn protect_request(
        &self,
        exchange: &mut Exchange<'_>,
        params: &mut Map<String, Value>,
    ) -> Result<(), Rejection> {
        let server = exchange.server;
        let policy = server.personal_data.as_ref().and_then(|p| p.arguments.as_ref());
        let Some(policy) = policy else { return Ok(()) };
        let named = [params.get("uri").cloned(), params.get("ref").cloned()];
        let mut message = Value::Object(std::mem::take(params));
        let outcome = content::protect(policy, &mut message, None).await?;
        *params = message.as_object_mut().map(std::mem::take).unwrap_or_default();
        if outcome.is_empty() {
            return Ok(());
        }
        if [params.get("uri"), params.get("ref")] != named.each_ref().map(Option::as_ref) {
            // It would name another resource, that nobody has checked.
            let message = "Personal data found in the URI of the resource";
            return Err(Rejection::refusal(200, INVALID_PARAMS, audit::Refusal::Pii, message));
        }
        if let ("tools/call", Some(name)) = (exchange.method, &exchange.target) {
            // The server receives the placeholders.
            server.check_arguments(name, params.get("arguments"))?;
        }
        exchange.anonymized = Some(outcome);
        Ok(())
    }

    /// Headers of a request without session, once checked.
    async fn stateless_headers(
        &self,
        client: &HeaderMap,
        exchange: &Exchange<'_>,
        params: &Map<String, Value>,
    ) -> Result<HeaderMap, Rejection> {
        let mut names = vec![VERSION_HEADER, METHOD_HEADER, NAME_HEADER];
        if let ("tools/call", Some(name)) = (exchange.method, &exchange.target) {
            let tool = self.check_tool(exchange, name).await?;
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            message::check_argument_headers(client, &tool.mirrored, arguments)?;
            names.extend(
                tool.mirrored
                    .iter()
                    .filter_map(|(name, _)| format!("mcp-param-{name}").parse::<HeaderName>().ok()),
            );
        }
        let mut headers = HeaderMap::new();
        for name in names {
            if let Some(value) = client.get(&name) {
                headers.insert(name, value.clone());
            }
        }
        Ok(headers)
    }

    /// Sends a checked request to the server, and its answer to the client.
    async fn exchange(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        params: Map<String, Value>,
        headers: HeaderMap,
    ) -> Result<(), Stop> {
        let response = self.send_request(session, ctx, exchange, params, headers).await?;
        if exchange.method == "initialize" {
            return self.open_mcp_session(session, ctx, exchange, response).await;
        }
        self.relay_answer(session, ctx, exchange, response).await
    }

    /// Sends a checked request, and waits for the header of the response.
    async fn send_request(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        params: Map<String, Value>,
        headers: HeaderMap,
    ) -> Result<Response, Stop> {
        if !exchange.is_stateless
            && let ("tools/call", Some(name)) = (exchange.method, &exchange.target)
        {
            self.check_tool(exchange, name).await?;
        }
        let mut message = json!({"jsonrpc": "2.0", "id": exchange.id, "method": exchange.method});
        if !params.is_empty() {
            message["params"] = params.into();
        }
        let body = Bytes::from(message.to_string());
        ctx.request_body = body.clone();
        let is_listening = exchange.method == "subscriptions/listen";
        let limit = if is_listening { MAX_DURATION } else { exchange.server.timeout() };
        let request = self.ask(exchange, Method::POST, headers, body, limit);
        tokio::select! {
            response = request => Ok(response?),
            gone = session.read_body_or_idle(true) => Err(client_gone(gone).into()),
        }
    }
}

/// Reads the body of a request, which must be in JSON.
async fn read_message(session: &mut HttpSession) -> Result<Bytes, Stop> {
    let content_type = session.req_header().headers.get(header::CONTENT_TYPE);
    let mime = content_type.and_then(|value| value.to_str().ok()?.split(';').next());
    if !mime.is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json")) {
        let mut rejection =
            Rejection::invalid(INVALID_REQUEST, "Content-Type must be application/json");
        rejection.status = 415;
        return Err(rejection.into());
    }
    Ok(read_body(session, MAX_MESSAGE_BYTES).await?)
}

fn not_allowed(name: &str) -> Rejection {
    Rejection::not_available(&shorten(name), audit::Refusal::Access, "not allowed")
}

/// Keeps the notifications that a user can receive.
fn check_subscriptions(
    server: &McpServer,
    consumer: &Consumer,
    params: &mut Map<String, Value>,
) -> Result<(), Rejection> {
    let Some(Value::Object(wanted)) = params.get_mut("notifications") else {
        return Err(Rejection::invalid(INVALID_PARAMS, "notifications must be an object"));
    };
    if let Some(uris) = wanted.get("resourceSubscriptions") {
        for uri in uris.as_array().into_iter().flatten() {
            let uri = uri.as_str().unwrap_or_default();
            if !server.is_allowed(consumer, Kind::Resource, uri) {
                return Err(not_allowed(uri));
            }
        }
    }
    wanted.retain(|name, _| match name.as_str() {
        "toolsListChanged" => true,
        "promptsListChanged" => !server.conf.prompts.is_empty(),
        "resourcesListChanged" | "resourceSubscriptions" => !server.conf.resources.is_empty(),
        _ => false,
    });
    Ok(())
}
