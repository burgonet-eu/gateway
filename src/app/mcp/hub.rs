// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later
//! The endpoint that gathers the tools of all the servers.
//!
//! The gateway is the client of each server here, without any capability, in the
//! revision that the server speaks. The clients of both revisions can then use
//! all of them, but only the tools: what needs a dialogue between a server and
//! the client, or could be taken for something of another server, stays at the path
//! of the server. A call goes through the same checks as there.
use super::upstream::{LIST_TIMEOUT, client_info, gateway_meta};
use super::{Exchange, METHOD_HEADER, NAME_HEADER, PREFIX, SESSION_HEADER, Stop};
use super::{VERSION_HEADER, read_message, shorten, string, unknown_method};
use crate::app::gateway::{BurgonetGateway, GatewayContext};
use crate::app::relay::client_gone;
use crate::audit;
use crate::groups::Consumer;
use crate::mcp::definitions::{FRESHNESS, ReviewedTool};
use crate::mcp::hub::{self, STATUS_TOOL, Upstream};
use crate::mcp::message::{self, INTERNAL_ERROR, INVALID_REQUEST, Message, Rejection, STATELESS};
use crate::mcp::session::Session;
use crate::mcp::{Kind, McpServer};
use anyhow::anyhow;
use bytes::Bytes;
use futures_util::future::join_all;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use log::warn;
use pingora::prelude::{Result, Session as HttpSession};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Time to list the tools of a server. The list is given without those that are
/// slower.
const SERVER_TIMEOUT: Duration = Duration::from_secs(10);

const INSTRUCTIONS: &str = "Tools of several servers, whose names start with the one of their \
    server. If a tool is missing, burgonet_servers tells why.";

/// The client of the endpoint. The server receives other ids, because all the
/// clients of a user share a connection.
pub struct HubClient {
    pub id: Value,
    pub is_stateless: bool,
}

impl HubClient {
    /// Adapts the answer of a server to the revision of the client.
    pub fn adapt(&self, kind: &str, content: &mut Value) {
        if kind == "error" {
            content["code"] = client_code(content["code"].as_i64()).into();
            return;
        }
        let Some(result) = content.as_object_mut() else { return };
        if self.is_stateless {
            result.insert("resultType".to_owned(), "complete".into());
        } else {
            result.remove("resultType");
        }
    }
}

/// The codes reserved by the protocol are about the exchange between the gateway and
/// the server: the client would think that its own request is wrong.
fn client_code(code: Option<i64>) -> i64 {
    code.filter(|code| !(-32099..=-32000).contains(code)).unwrap_or(INTERNAL_ERROR)
}

/// The server asks something, that the gateway can't answer.
pub fn needs_client(server: &McpServer) -> Rejection {
    let name = &server.conf.name;
    let message = format!("This tool has to ask you something: use it at {PREFIX}{name}");
    Rejection::failure(200, &message)
}

/// Tools that a user can use on a server, or why there are none.
struct Listing<'a> {
    server: &'a McpServer,
    /// Their definitions in the endpoint, and the number of those left out
    tools: Result<(Vec<Value>, usize), Rejection>,
}

impl Listing<'_> {
    /// Tells the user what is available, only with words of the gateway.
    fn describe(&self) -> String {
        let name = &self.server.conf.name;
        match &self.tools {
            Ok((tools, 0)) => format!("{name}: {} tools", tools.len()),
            Ok((tools, others)) => format!(
                "{name}: {} tools, and {others} whose names can't be used here: use them at \
                 {PREFIX}{name}",
                tools.len()
            ),
            Err(e) if e.reason == Some(audit::Refusal::Account) => format!("{name}: {}", e.message),
            Err(e) if e.status == 504 => format!("{name}: it did not answer in time, try later"),
            Err(_) => format!("{name}: it does not work for now, try later"),
        }
    }
}

impl BurgonetGateway {
    /// Answers a request on the path of all the servers.
    pub(super) async fn serve_hub(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        consumer: &Consumer,
        id: &mut Value,
    ) -> Result<(), Stop> {
        if session.req_header().method != Method::POST {
            // There are neither sessions nor streams.
            let refusal = audit::Refusal::Method;
            let message = "HTTP method not allowed";
            return Err(Rejection::refusal(405, INVALID_REQUEST, refusal, message).into());
        }
        // Not recorded before it is known which rules on personal data apply.
        let body = read_message(session).await?;
        let (requested, method, params) = match message::parse(&body)? {
            Message::Request { id, method, params } => (id, method, params),
            Message::Notification { method, params } => {
                ctx.mcp_trace().method = Some(shorten(&method));
                let is_stateless = message::is_stateless(&session.req_header().headers, &params);
                if is_stateless && method != "notifications/cancelled" {
                    return Err(unknown_method(&method, true).into());
                }
                // There is nobody to tell it to.
                let header = self.mcp_header(session, 202, None)?;
                return Ok(self.mcp_send(session, header, &Value::Null).await?);
            }
            Message::Response { .. } => {
                let message = "The server did not ask for this response";
                return Err(Rejection::invalid(INVALID_REQUEST, message).into());
            }
        };
        *id = requested;
        ctx.mcp_trace().method = Some(shorten(&method));
        let headers = &session.req_header().headers;
        let is_stateless = message::is_stateless(headers, &params);
        if is_stateless {
            message::check_headers(headers, &method, &params)?;
        }
        let client = HubClient { id: id.clone(), is_stateless };

        let result = match method.as_str() {
            "initialize" if !is_stateless => {
                let version = string(&params, "protocolVersion")?;
                let version = message::WITH_SESSIONS.into_iter().find(|known| *known == version);
                json!({
                    "protocolVersion": version.unwrap_or(message::WITH_SESSIONS[0]),
                    "capabilities": {"tools": {}},
                    "serverInfo": server_info(),
                    "instructions": INSTRUCTIONS,
                })
            }
            "server/discover" if is_stateless => {
                let versions: Vec<_> =
                    std::iter::once(STATELESS).chain(message::WITH_SESSIONS).collect();
                json!({
                    "supportedVersions": versions,
                    "capabilities": {"tools": {}},
                    "instructions": INSTRUCTIONS,
                    "ttlMs": FRESHNESS.as_millis() as u64,
                    "cacheScope": "private",
                    "_meta": {"io.modelcontextprotocol/serverInfo": server_info()},
                })
            }
            "ping" if !is_stateless => json!({}),
            "tools/list" => self.list_hub(session, consumer, is_stateless).await?,
            "tools/call" if string(&params, "name")? == STATUS_TOOL => {
                ctx.mcp_trace().target = Some(STATUS_TOOL.to_owned());
                let listings = self.listings(session, consumer).await?;
                let mut lines: Vec<_> = listings.iter().map(Listing::describe).collect();
                let others = self.mcp.usable(consumer).filter(|s| self.mcp.is_ambiguous(s));
                lines.extend(others.map(|server| {
                    let name = &server.conf.name;
                    format!("{name}: only at {PREFIX}{name}, its name is too close to another one")
                }));
                if lines.is_empty() {
                    lines.push("You have access to no server".to_owned());
                }
                json!({"content": [{"type": "text", "text": lines.join("\n")}]})
            }
            "tools/call" => return self.call_hub(session, ctx, consumer, client, params).await,
            _ => return Err(unknown_method(&method, is_stateless).into()),
        };
        let mut result = result;
        client.adapt("result", &mut result);
        let body = json!({"jsonrpc": "2.0", "id": id, "result": result});
        ctx.audit_response(body.to_string().as_bytes());
        let header = self.mcp_header(session, 200, Some("application/json"))?;
        Ok(self.mcp_send(session, header, &body).await?)
    }

    async fn list_hub(
        &self,
        session: &mut HttpSession,
        consumer: &Consumer,
        is_stateless: bool,
    ) -> Result<Value, Stop> {
        let listings = self.listings(session, consumer).await?;
        let is_complete = listings.iter().all(|listing| listing.tools.is_ok());
        let mut tools = vec![json!({
            "name": STATUS_TOOL,
            "description": "Lists the MCP servers that you can use, and tells why the tools of a \
                server are missing. For instance, an account may have to be linked.",
            "inputSchema": {"type": "object", "additionalProperties": false},
            "annotations": {"readOnlyHint": true},
        })];
        tools
            .extend(listings.into_iter().filter_map(|l| l.tools.ok()).flat_map(|(tools, _)| tools));
        let mut result = json!({ "tools": tools });
        if is_stateless {
            let ttl = if is_complete { FRESHNESS.as_millis() as u64 } else { 0 };
            result["ttlMs"] = ttl.into();
            result["cacheScope"] = "private".into();
        }
        Ok(result)
    }

    /// Asks all the servers of a user at the same time.
    async fn listings<'a>(
        &'a self,
        session: &mut HttpSession,
        consumer: &'a Consumer,
    ) -> Result<Vec<Listing<'a>>, Stop> {
        let servers = self.mcp.usable(consumer);
        let servers = servers.filter(|s| s.has_tools_for(consumer) && !self.mcp.is_ambiguous(s));
        let listings = servers.map(|server| async move {
            let mut exchange = hub_exchange(server, consumer, "tools/list");
            let listed = tokio::time::timeout(SERVER_TIMEOUT, self.hub_tools(&mut exchange)).await;
            let tools = listed.unwrap_or_else(|_| Err(too_slow()));
            let tools = match tools {
                Ok(tools) => self.present_tools(server, consumer, &tools).await,
                Err(e) => Err(e),
            };
            if let Err(e) = &tools {
                warn!("MCP server {} not listed for {}: {e}", server.conf.name, consumer.user);
            }
            Listing { server, tools }
        });
        tokio::select! {
            listings = join_all(listings) => Ok(listings),
            gone = session.read_body_or_idle(true) => Err(client_gone(gone).into()),
        }
    }

    /// Keeps what the user can use at this moment.
    async fn present_tools(
        &self,
        server: &McpServer,
        consumer: &Consumer,
        tools: &[ReviewedTool],
    ) -> Result<(Vec<Value>, usize), Rejection> {
        let (mut visible, mut others) = (Vec::new(), 0);
        let usable = tools.iter().filter_map(|reviewed| Some((reviewed, reviewed.tool.as_ref()?)));
        let usable: Vec<_> =
            usable.filter(|(r, _)| server.is_allowed(consumer, Kind::Tool, &r.name)).collect();
        let names: Vec<_> = usable.iter().map(|(r, tool)| (r.name.as_str(), *tool)).collect();
        let approved = self.are_approved(server, &names).await?;
        for ((ReviewedTool { name, definition, .. }, tool), is_approved) in
            usable.into_iter().zip(approved)
        {
            if !is_approved {
                continue;
            }
            let prefix = &server.conf.name;
            match hub::join(prefix, name) {
                Some(name) => visible.push(hub::present(definition, prefix, name, &tool.mirrored)),
                None => others += 1,
            }
        }
        Ok((visible, others))
    }

    /// Calls the tool of a server, with all the checks of its own path.
    async fn call_hub(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        consumer: &Consumer,
        client: HubClient,
        params: Map<String, Value>,
    ) -> Result<(), Stop> {
        let name = string(&params, "name")?;
        // The same answer for all the names that can't be used. This one could
        // hold personal data.
        let unknown = |reason| {
            let rejection = Rejection::not_available(&shorten(name), reason, "");
            Rejection { detail: Some("Unknown tool or server".to_owned()), ..rejection }
        };
        let mut servers = self.mcp.servers.iter().filter(|server| !self.mcp.is_ambiguous(server));
        let found = servers.find_map(|s| hub::split(name, &s.conf.name).map(|tool| (s, tool)));
        let (server, tool) = found.ok_or_else(|| unknown(audit::Refusal::Access))?;
        ctx.mcp_trace().server = Some(server.conf.name.clone());
        ctx.anonymized = server.personal_data.is_some();
        if server.is_disabled_for(consumer) {
            return Err(unknown(audit::Refusal::Group).into());
        }

        let mut request = Map::from_iter([("name".to_owned(), tool.into())]);
        if let Some(arguments) = params.get("arguments") {
            request.insert("arguments".to_owned(), arguments.clone());
        }
        // The other fields are about the client, that the server doesn't know.
        if let Some(token) = params.get("_meta").and_then(|meta| meta.get("progressToken")) {
            request.insert("_meta".to_owned(), json!({ "progressToken": token }));
        }
        let mut exchange = Exchange {
            request_id: ctx.request_id,
            hub: Some(client),
            ..hub_exchange(server, consumer, "tools/call")
        };
        let checked = self.check_mcp_request(ctx, &mut exchange, &mut request).await;
        checked.map_err(|rejection| same_answer(rejection, name))?;
        let sent = self.send_to_hub_server(session, ctx, &mut exchange, request).await;
        sent.map_err(|stop| match stop {
            Stop::Rejected(mut rejection) => {
                rejection = same_answer(rejection, name);
                rejection.code = match rejection.reason {
                    // Written by the gateway
                    Some(_) => rejection.code,
                    None => client_code(Some(rejection.code)),
                };
                // The status of the server is not about this request.
                if (400..=499).contains(&rejection.status) {
                    rejection.status = 502;
                }
                Stop::Rejected(rejection)
            }
            broken => broken,
        })
    }

    async fn send_to_hub_server(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        exchange: &mut Exchange<'_>,
        request: Map<String, Value>,
    ) -> Result<(), Stop> {
        let server = exchange.server;
        let mut is_retry = false;
        loop {
            let ready = tokio::time::timeout(LIST_TIMEOUT, self.hub_tools(exchange));
            tokio::select! {
                ready = ready => ready.map_err(|_| too_slow())??,
                gone = session.read_body_or_idle(true) => return Err(client_gone(gone).into()),
            };
            let mut request = request.clone();
            let headers = if exchange.is_stateless {
                let meta = request.entry("_meta").or_insert_with(|| json!({}));
                if let (Some(meta), Value::Object(own)) = (meta.as_object_mut(), gateway_meta()) {
                    meta.extend(own);
                }
                self.hub_headers(exchange, &request).await?
            } else {
                HeaderMap::new()
            };
            let response = self.send_request(session, ctx, exchange, request, headers).await?;
            // The server has forgotten the session, and has not done anything.
            if response.header.status == 404 && exchange.session.is_some() && !is_retry {
                server.close_connection(&exchange.consumer.user);
                is_retry = true;
                continue;
            }
            return self.relay_answer(session, ctx, exchange, response).await;
        }
    }

    /// Headers of a call to a server without sessions.
    async fn hub_headers(
        &self,
        exchange: &Exchange<'_>,
        params: &Map<String, Value>,
    ) -> Result<HeaderMap, Rejection> {
        let name = exchange.target.as_deref().unwrap_or_default();
        let tool = self.check_tool(exchange, name).await?;
        let mut headers = HeaderMap::new();
        headers.insert(VERSION_HEADER, HeaderValue::from_static(STATELESS));
        headers.insert(METHOD_HEADER, HeaderValue::from_static("tools/call"));
        let arguments = params.get("arguments").unwrap_or(&Value::Null);
        let mirrored = message::argument_headers(&tool.mirrored, arguments);
        let named = (NAME_HEADER.to_string(), message::encode(name));
        for (name, value) in mirrored.into_iter().chain([named]) {
            let name: HeaderName = name.parse().map_err(|_| anyhow!("invalid header {name:?}"))?;
            let value = HeaderValue::try_from(value).map_err(|_| anyhow!("invalid value"))?;
            headers.insert(name, value);
        }
        Ok(headers)
    }

    /// Returns the tools that the server offers to the user, after having opened
    /// the connection if needed.
    async fn hub_tools(
        &self,
        exchange: &mut Exchange<'_>,
    ) -> Result<Arc<Vec<ReviewedTool>>, Rejection> {
        let is_new = self.connect_hub(exchange).await?;
        match self.list_offered(exchange).await {
            // The server may have restarted, or speak another revision now.
            Err(e) if !is_new && e.reason.is_none() => {
                exchange.server.close_connection(&exchange.consumer.user);
                self.connect_hub(exchange).await?;
                self.list_offered(exchange).await
            }
            listed => listed,
        }
    }

    async fn list_offered(
        &self,
        exchange: &Exchange<'_>,
    ) -> Result<Arc<Vec<ReviewedTool>>, Rejection> {
        let offered = exchange.offered();
        let mut offered = offered.0.lock().await;
        if let Some(list) = offered.list() {
            return Ok(list);
        }
        let tools = self.read_tools(exchange).await?;
        let list = Arc::new(self.review_tools(exchange.server, tools).await?);
        offered.keep(&list);
        Ok(list)
    }

    /// Finds how to speak to the server. Returns whether it was not known.
    async fn connect_hub(&self, exchange: &mut Exchange<'_>) -> Result<bool, Rejection> {
        let connection = exchange.server.connection(&exchange.consumer.user);
        let mut upstream = connection.0.lock().await;
        let is_new = upstream.is_none();
        let known = match upstream.take() {
            Some(known) => known,
            None => self.open_upstream(exchange).await?,
        };
        *upstream = Some(known.clone());
        exchange.is_stateless = matches!(known, Upstream::Stateless);
        exchange.session = match known {
            Upstream::Stateless => None,
            Upstream::Session(session) => Some(session),
        };
        Ok(is_new)
    }

    /// Known revisions that a server announces, none if it only has sessions.
    async fn discover(
        &self,
        server: &McpServer,
        consumer: &Consumer,
    ) -> Result<Vec<&'static str>, Rejection> {
        let probe =
            Exchange { is_stateless: true, ..hub_exchange(server, consumer, "server/discover") };
        let (id, response) = self.ask_for_gateway(&probe, "server/discover", json!({})).await?;
        if !response.header.status.is_success() {
            return Ok(Vec::new());
        }
        let Ok(Ok(result)) = self.read_answer(server, response, &id).await else {
            return Ok(Vec::new());
        };
        let announced = result["supportedVersions"].as_array();
        let is_announced =
            |version: &&str| announced.is_some_and(|all| all.iter().any(|v| v == version));
        let known = std::iter::once(STATELESS).chain(message::WITH_SESSIONS);
        Ok(known.filter(is_announced).collect())
    }

    /// Revisions that a client can use at the path of a server.
    pub(super) async fn versions_of(
        &self,
        server: &McpServer,
        consumer: &Consumer,
    ) -> Result<Vec<String>, Rejection> {
        let find = async {
            let announced = self.discover(server, consumer).await?;
            if !announced.is_empty() {
                return Ok(announced.into_iter().map(str::to_owned).collect());
            }
            let mut exchange = hub_exchange(server, consumer, "initialize");
            self.connect_hub(&mut exchange).await?;
            let version = exchange.session.map(|session| session.version.clone());
            Ok(vec![version.unwrap_or_else(|| STATELESS.to_owned())])
        };
        tokio::time::timeout(LIST_TIMEOUT, find).await.unwrap_or_else(|_| Err(too_slow()))
    }

    /// Tries the last revision, then the previous ones, as the specification asks.
    async fn open_upstream(&self, exchange: &Exchange<'_>) -> Result<Upstream, Rejection> {
        let Exchange { server, consumer, .. } = *exchange;
        if self.discover(server, consumer).await?.contains(&STATELESS) {
            return Ok(Upstream::Stateless);
        }

        let opening = hub_exchange(server, consumer, "initialize");
        let params = json!({
            "protocolVersion": message::WITH_SESSIONS[0],
            "capabilities": {},
            "clientInfo": client_info(),
        });
        let (id, response) = self.ask_for_gateway(&opening, "initialize", params).await?;
        let upstream_id = response.header.headers.get(SESSION_HEADER).cloned().map(|mut id| {
            id.set_sensitive(true);
            id
        });
        let result = self.read_answer(server, response, &id).await?.unwrap_or_default();
        let version = result["protocolVersion"].as_str().unwrap_or_default();
        if !message::WITH_SESSIONS.contains(&version) {
            return Err(Rejection::failure(502, "The MCP server speaks no known revision"));
        }
        let own = Session::new(&consumer.user, &server.conf.name, upstream_id, version);
        let body = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let body = Bytes::from(body.to_string());
        let (headers, limit) = (HeaderMap::new(), server.timeout());
        let sent = self.call(server, consumer, Some(&own), Method::POST, headers, body, limit);
        let response = sent.await?;
        if !response.header.status.is_success() {
            self.read_whole(server, response).await?;
        }
        Ok(Upstream::Session(Arc::new(own)))
    }
}

fn server_info() -> Value {
    json!({"name": "burgonet", "version": env!("CARGO_PKG_VERSION")})
}

fn too_slow() -> Rejection {
    Rejection::failure(504, "The MCP server did not list its tools in time")
}

/// The answer must not tell that the server exists, nor what is not approved.
fn same_answer(mut rejection: Rejection, name: &str) -> Rejection {
    if let Some(reason @ (audit::Refusal::Access | audit::Refusal::Approval)) = rejection.reason {
        rejection.message = Rejection::not_available(&shorten(name), reason, "").message;
    }
    rejection
}

/// A request of the gateway for a user.
fn hub_exchange<'a>(
    server: &'a McpServer,
    consumer: &'a Consumer,
    method: &'a str,
) -> Exchange<'a> {
    Exchange {
        request_id: Uuid::nil(),
        server,
        consumer,
        session: None,
        is_stateless: false,
        id: json!(format!("burgonet-{}", Uuid::new_v4())),
        hub: None,
        method,
        target: None,
        anonymized: None,
    }
}
