// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Answers of the MCP servers, on their way to the client.
use super::upstream::framing;
use super::{Exchange, MAX_DURATION, MAX_MESSAGE_BYTES, SESSION_HEADER, Stop};
use crate::app::gateway::{BurgonetGateway, GatewayContext};
use crate::app::relay::{Body, CLIENT_WRITE_TIMEOUT, client_gone};
use crate::app::upstream::Response;
use crate::audit;
use crate::groups::Consumer;
use crate::mcp::definitions::{FRESHNESS, Part};
use crate::mcp::message::{self, Rejection, ServerMessage, WITH_SESSIONS};
use crate::mcp::session::Session;
use crate::mcp::{Kind, McpServer};
use crate::streaming::{Decoder, Frame, Framing};
use bytes::Bytes;
use http::{HeaderMap, Method, Version, header};
use log::warn;
use pingora::prelude::{Result, Session as HttpSession};
use serde_json::{Map, Value, json};

/// What a server can ask to a client: the user decides there.
const CLIENT_METHODS: [&str; 3] = ["elicitation/create", "roots/list", "sampling/createMessage"];

impl BurgonetGateway {
    /// Opens a session for the user, once the server has accepted it.
    pub(super) async fn open_mcp_session(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        response: Response,
    ) -> Result<(), Stop> {
        let Exchange { server, consumer, id, .. } = exchange;
        let upstream_id = response.header.headers.get(SESSION_HEADER).cloned();
        let answer = tokio::select! {
            answer = self.read_answer(server, response, id) => answer?,
            gone = session.read_body_or_idle(true) => return Err(client_gone(gone).into()),
        };
        let version = answer.as_ref().ok().and_then(|result| result["protocolVersion"].as_str());
        let version = version.map(str::to_owned);
        let body = self.check_answer(ctx, exchange, answer).await;
        let mut header = self.mcp_header(session, 200, Some("application/json"))?;
        if body.get("result").is_some() {
            let upstream_id = upstream_id.map(|mut id| {
                id.set_sensitive(true);
                id
            });
            let own = Session::new(
                &consumer.user,
                &server.conf.name,
                upstream_id,
                &version.unwrap_or_default(),
            );
            header.insert_header(SESSION_HEADER, self.mcp.sessions.open(own))?;
        }
        Ok(self.mcp_send(session, header, &body).await?)
    }

    pub(super) async fn close_mcp_session(
        &self,
        session: &mut HttpSession,
        server: &McpServer,
        consumer: &Consumer,
    ) -> Result<(), Stop> {
        let headers = &session.req_header().headers;
        let own = self.mcp_session(headers, server, consumer)?;
        if let Some(id) = headers.get(SESSION_HEADER).and_then(|id| id.to_str().ok()) {
            self.mcp.sessions.close(id);
        }
        if own.upstream_id.is_some() {
            let exchange = Exchange {
                server,
                consumer,
                session: Some(own),
                is_stateless: false,
                id: Value::Null,
                method: "",
                target: None,
            };
            let (headers, limit) = (HeaderMap::new(), server.timeout());
            // Servers may refuse it. The client can no longer use the session anyway.
            if let Err(e) = self.ask(&exchange, Method::DELETE, headers, Bytes::new(), limit).await
            {
                warn!("MCP session not closed: {e}");
            }
        }
        let header = self.mcp_header(session, 204, None)?;
        Ok(session.write_response_header(Box::new(header), true).await?)
    }

    /// Opens the stream of a session, for the messages that are not about a request.
    pub(super) async fn open_mcp_stream(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        server: &McpServer,
        consumer: &Consumer,
    ) -> Result<(), Stop> {
        let headers = &session.req_header().headers;
        if !headers.contains_key(SESSION_HEADER) {
            // The only answer known by the clients of all the revisions
            let refusal = audit::Refusal::Method;
            let message = "Only the sessions have a stream";
            return Err(Rejection::refusal(405, message::INVALID_REQUEST, refusal, message).into());
        }
        let own = self.mcp_session(headers, server, consumer)?;
        ctx.mcp_trace().method = Some("stream".to_owned());
        let exchange = Exchange {
            server,
            consumer,
            session: Some(own),
            is_stateless: false,
            id: Value::Null,
            method: "stream",
            target: None,
        };
        let request =
            self.ask(&exchange, Method::GET, HeaderMap::new(), Bytes::new(), MAX_DURATION);
        let response = tokio::select! {
            response = request => response?,
            gone = session.read_body_or_idle(true) => return Err(client_gone(gone).into()),
        };
        if response.header.status.is_success() && framing(&response.header).is_none() {
            return Err(Rejection::failure(502, "The MCP server did not open a stream").into());
        }
        self.relay_answer(session, ctx, &exchange, response).await
    }

    /// Sends the response of the server to the client, as it comes.
    pub(super) async fn relay_answer(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        response: Response,
    ) -> Result<(), Stop> {
        session.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT));
        let status = response.header.status;
        if status.is_success() && framing(&response.header).is_some() {
            return self.relay_events(session, ctx, exchange, response).await;
        }
        let read = async {
            if status.is_success() {
                self.read_answer(exchange.server, response, &exchange.id).await
            } else {
                self.read_whole(exchange.server, response).await.map(|_| Err(Value::Null))
            }
        };
        let answer = tokio::select! {
            answer = read => answer,
            gone = session.read_body_or_idle(true) => return Err(client_gone(gone).into()),
        };
        if status == 404 && exchange.session.is_some() {
            // The server has forgotten the session: the client has to open another one.
            if let Some(id) = session.req_header().headers.get(SESSION_HEADER) {
                self.mcp.sessions.close(id.to_str().unwrap_or_default());
            }
        }
        let body = self.check_answer(ctx, exchange, answer?).await;
        let header = self.mcp_header(session, 200, Some("application/json"))?;
        Ok(self.mcp_send(session, header, &body).await?)
    }

    async fn relay_events(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        mut response: Response,
    ) -> Result<(), Stop> {
        let mut header = self.mcp_header(session, 200, Some("text/event-stream"))?;
        if session.req_header().version == Version::HTTP_11 {
            header.insert_header(header::TRANSFER_ENCODING, "chunked")?;
        } else {
            session.set_keepalive(None);
        }
        // Asks nginx not to hold the chunks back.
        header.insert_header("X-Accel-Buffering", "no")?;
        session.write_response_header(Box::new(header), false).await?;

        let mut body = Body::new(&response.header);
        let mut decoder = Decoder::with_limit(Framing::Sse, MAX_MESSAGE_BYTES);
        let end = tokio::time::sleep(MAX_DURATION);
        tokio::pin!(end);
        let interruption = 'stream: loop {
            let chunk = tokio::select! {
                chunk = response.read() => chunk,
                () = &mut end => break "too long".to_owned(),
                gone = session.read_body_or_idle(true) => return Err(client_gone(gone).into()),
            };
            let chunk = match chunk.and_then(|chunk| chunk.map(|c| body.decode(c)).transpose()) {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break "no answer".to_owned(),
                Err(e) => break e.to_string(),
            };
            let frames = match decoder.push(&chunk) {
                Ok(frames) => frames,
                Err(e) => break e.to_string(),
            };
            let mut out = Vec::new();
            for frame in frames {
                let (message, is_last) = match frame {
                    Frame::Comment(_) => {
                        frame.encode(Framing::Sse, &mut out);
                        continue;
                    }
                    Frame::Event { data, .. } => self.check_event(ctx, exchange, &data).await,
                };
                if let Some(message) = message {
                    encode(&message, &mut out);
                }
                if is_last {
                    session.write_response_body(Some(out.into()), true).await?;
                    break 'stream String::new();
                }
            }
            if !out.is_empty() {
                session.write_response_body(Some(out.into()), false).await?;
            }
        };
        if interruption.is_empty() {
            return Ok(());
        }
        let mut out = Vec::new();
        // The clients open the streams of notifications again.
        if !exchange.id.is_null() && exchange.method != "subscriptions/listen" {
            warn!("Stream of the MCP server {} cut: {interruption}", exchange.server.conf.name);
            let rejection =
                Rejection::failure(502, "The response of the MCP server was interrupted");
            ctx.detail = Some(rejection.message.clone());
            encode(&rejection.body(&exchange.id), &mut out);
        }
        Ok(session.write_response_body(Some(out.into()), true).await?)
    }

    /// Checks a message of a stream. Returns what the client receives, and
    /// whether it is the answer that it waits for.
    async fn check_event(
        &self,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        data: &str,
    ) -> (Option<Value>, bool) {
        let Exchange { server, consumer, session, id: expected, .. } = exchange;
        // Some servers start their streams with an empty event.
        if data.trim().is_empty() {
            return (None, false);
        }
        let ignore = |what: &str| {
            warn!("MCP server {}: {what} ignored", server.conf.name);
            (None, false)
        };
        match message::parse_server(data.as_bytes()) {
            Some(ServerMessage::Response { id, content })
                if !expected.is_null() && (id == *expected || id.is_null()) =>
            {
                (Some(self.check_answer(ctx, exchange, content).await), true)
            }
            Some(ServerMessage::Response { .. }) => ignore("unexpected response"),
            Some(ServerMessage::Request { id, method, params }) => {
                let is_known = CLIENT_METHODS.contains(&method.as_str()) || method == "ping";
                // Without session, the servers can't send requests.
                match session {
                    Some(own) if is_known && own.expect_answer(&id) => {}
                    _ => return ignore(&format!("request {method:?}")),
                }
                let message =
                    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
                (Some(message), false)
            }
            Some(ServerMessage::Notification { method, params }) => {
                let is_relayed = match method.as_str() {
                    "notifications/tools/list_changed" => {
                        exchange.offered().0.lock().await.clear();
                        true
                    }
                    "notifications/resources/updated" => params["uri"]
                        .as_str()
                        .is_some_and(|uri| server.is_allowed(consumer, Kind::Resource, uri)),
                    "notifications/prompts/list_changed" => !server.conf.prompts.is_empty(),
                    "notifications/resources/list_changed" => !server.conf.resources.is_empty(),
                    "notifications/cancelled"
                    | "notifications/elicitation/complete"
                    | "notifications/message"
                    | "notifications/progress"
                    | "notifications/subscriptions/acknowledged" => true,
                    _ => false,
                };
                if !is_relayed {
                    return ignore(&format!("notification {method:?}"));
                }
                (Some(json!({"jsonrpc": "2.0", "method": method, "params": params})), false)
            }
            None => ignore("invalid message"),
        }
    }

    /// Checks the answer to a request, and returns what the client receives. All
    /// the results pass here.
    async fn check_answer(
        &self,
        ctx: &mut GatewayContext,
        exchange: &Exchange<'_>,
        answer: Result<Value, Value>,
    ) -> Value {
        let id = &exchange.id;
        let body = match answer {
            Ok(result) => match self.check_result(exchange, result).await {
                Ok(result) => {
                    if result["isError"] == true {
                        ctx.detail = Some("The tool returned an error".to_owned());
                    }
                    json!({"jsonrpc": "2.0", "id": id, "result": result})
                }
                Err(rejection) => {
                    warn!("Answer of the MCP server {}: {rejection}", exchange.server.conf.name);
                    ctx.detail = Some(rejection.detail().to_owned());
                    rejection.body(id)
                }
            },
            Err(error) => {
                // Its message may quote the arguments.
                ctx.detail = Some(format!("Error {} of the MCP server", error["code"]));
                json!({"jsonrpc": "2.0", "id": id, "error": error})
            }
        };
        ctx.audit_response(body.to_string().as_bytes());
        body
    }

    async fn check_result(
        &self,
        exchange: &Exchange<'_>,
        mut result: Value,
    ) -> Result<Value, Rejection> {
        let Exchange { server, consumer, is_stateless, method, .. } = *exchange;
        let invalid = |what: &str| Rejection::failure(502, &format!("The MCP server sent {what}"));
        let Some(fields) = result.as_object_mut() else {
            return Err(invalid("an invalid result"));
        };
        if is_stateless {
            match fields.get("resultType").map(|kind| kind.as_str().unwrap_or_default()) {
                None | Some("complete") => {}
                Some("input_required")
                    if matches!(method, "tools/call" | "prompts/get" | "resources/read") =>
                {
                    self.check_input_request(exchange, fields)?;
                    return Ok(result);
                }
                Some(_) => return Err(invalid("a type of result that is not supported")),
            }
        }

        match method {
            "initialize" | "server/discover" => {
                if method == "initialize" {
                    let version = fields.get("protocolVersion").and_then(Value::as_str);
                    if !version.is_some_and(|version| WITH_SESSIONS.contains(&version)) {
                        return Err(invalid("a protocol version that is not supported"));
                    }
                } else if let Some(Value::Array(versions)) = fields.get_mut("supportedVersions") {
                    versions.retain(|version| {
                        version == message::STATELESS
                            || WITH_SESSIONS.iter().any(|supported| version == supported)
                    });
                }
                let has_own_session = !is_stateless;
                if let Some(Value::Object(capabilities)) = fields.get_mut("capabilities") {
                    keep_capabilities(server, capabilities, has_own_session);
                }
                // Read by the models, as the definitions of the tools
                if let Some(instructions) = fields.remove("instructions")
                    && instructions.as_str().is_some_and(|text| !text.is_empty())
                {
                    let definitions = vec![(String::new(), instructions)];
                    let reviewed =
                        self.review_definitions(server, Part::Instructions, definitions).await?;
                    for (_, instructions, review) in reviewed {
                        if review.is_approved {
                            fields.insert("instructions".to_owned(), instructions);
                        }
                    }
                }
            }
            "tools/list" => {
                let tools = take_list(fields, "tools").ok_or_else(|| invalid("no list"))?;
                let reviewed = self.review_tools(server, tools).await?;
                let mut visible = Vec::new();
                let mut offered = Vec::new();
                for tool in reviewed {
                    if tool.is_approved && server.is_allowed(consumer, Kind::Tool, &tool.name) {
                        visible.push(tool.definition);
                    }
                    offered.push((tool.name, tool.tool));
                }
                exchange.offered().0.lock().await.add(offered);
                fields.insert("tools".to_owned(), visible.into());
            }
            "prompts/list" => filter(fields, "prompts", "name", |name| {
                server.is_allowed(consumer, Kind::Prompt, name)
            }),
            "resources/list" => filter(fields, "resources", "uri", |uri| {
                server.is_allowed(consumer, Kind::Resource, uri)
            }),
            "resources/templates/list" => {
                filter(fields, "resourceTemplates", "uriTemplate", |uri| {
                    server.is_template_allowed(consumer, uri)
                });
            }
            _ => {}
        }

        let is_list = method.ends_with("/list") || method == "server/discover";
        if is_stateless && (is_list || method == "resources/read") {
            // Depends on the rights of the user, which can change at any time.
            fields.insert("cacheScope".to_owned(), "private".into());
            let ttl = fields.get("ttlMs").and_then(Value::as_u64).unwrap_or(0);
            fields.insert("ttlMs".to_owned(), ttl.min(FRESHNESS.as_millis() as u64).into());
        }
        Ok(result)
    }

    /// Checks what the server needs from the client to continue, and signs its state.
    fn check_input_request(
        &self,
        exchange: &Exchange<'_>,
        fields: &mut Map<String, Value>,
    ) -> Result<(), Rejection> {
        let requests = fields.get("inputRequests").and_then(Value::as_object);
        let is_known =
            |request: &Value| CLIENT_METHODS.iter().any(|method| request["method"] == *method);
        if !requests.into_iter().flatten().all(|(_, request)| is_known(request)) {
            return Err(Rejection::failure(502, "The MCP server sent an unknown request"));
        }
        match fields.get_mut("requestState") {
            None => Ok(()),
            Some(Value::String(state)) => {
                *state = self.mcp.states.sign(&exchange.state_context(), state);
                Ok(())
            }
            Some(_) => Err(Rejection::failure(502, "The MCP server sent an invalid state")),
        }
    }
}

fn encode(message: &Value, out: &mut Vec<u8>) {
    let name = Some("message".to_owned());
    Frame::Event { name, data: message.to_string() }.encode(Framing::Sse, out);
}

fn take_list(fields: &mut Map<String, Value>, name: &str) -> Option<Vec<Value>> {
    fields.get_mut(name)?.as_array_mut().map(std::mem::take)
}

/// Keeps the items whose `key` is allowed.
fn filter(
    fields: &mut Map<String, Value>,
    list: &str,
    key: &str,
    is_allowed: impl Fn(&str) -> bool,
) {
    let mut items = take_list(fields, list).unwrap_or_default();
    items.retain(|item| item[key].as_str().is_some_and(&is_allowed));
    fields.insert(list.to_owned(), items.into());
}

/// Removes what the gateway doesn't relay.
fn keep_capabilities(
    server: &McpServer,
    capabilities: &mut Map<String, Value>,
    has_sessions: bool,
) {
    let (prompts, resources) = (!server.conf.prompts.is_empty(), !server.conf.resources.is_empty());
    capabilities.retain(|name, _| match name.as_str() {
        "tools" => true,
        "prompts" => prompts,
        "resources" => resources,
        "completions" => prompts || resources,
        "logging" => has_sessions,
        "extensions" => true,
        _ => false,
    });
    if let Some(Value::Object(extensions)) = capabilities.get_mut("extensions") {
        extensions.remove(message::TASKS_EXTENSION);
    }
}
