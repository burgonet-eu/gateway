// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Requests to the MCP servers.
use super::{Exchange, MAX_DURATION, MAX_MESSAGE_BYTES};
use super::{METHOD_HEADER, SESSION_HEADER, Stop, VERSION_HEADER, shorten};
use crate::app::gateway::{BurgonetGateway, GatewayContext};
use crate::app::relay::{Body, client_gone};
use crate::app::upstream::{self, Response};
use crate::audit::{self, Record};
use crate::groups::Consumer;
use crate::mcp::McpServer;
use crate::mcp::definitions::{self, Part, Review, Tool};
use crate::mcp::message::{self, Rejection, STATELESS, ServerMessage};
use crate::mcp::session::Session;
use crate::streaming::{Decoder, Frame, Framing};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, header};
use log::{error, warn};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::{Result, Session as HttpSession};
use serde_json::{Value, json};
use std::time::Duration;
use url::Position;

/// Time to read the whole list of the tools before a call.
const LIST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PAGES: usize = 100;
const MAX_LIST_BYTES: usize = 2 * MAX_MESSAGE_BYTES;

pub fn framing(header: &ResponseHeader) -> Option<Framing> {
    let content_type = header.headers.get(header::CONTENT_TYPE)?;
    Framing::from_content_type(content_type.to_str().ok()?).filter(|f| *f == Framing::Sse)
}

/// What the client is told when the server answers with an error status.
fn failed(server: &McpServer, status: u16, body: &[u8]) -> Rejection {
    let name = &server.conf.name;
    warn!("MCP server {name}: status {status}");
    match status {
        401 | 403 | 407 => {
            // The client would think that its own token is refused.
            error!("MCP server {name} refused the credentials of the gateway");
            return Rejection::failure(502, "The MCP server refused the gateway");
        }
        // They are not followed: they could lead anywhere.
        300..=399 => return Rejection::failure(502, "Unexpected redirection of the MCP server"),
        _ => {}
    }
    let status = if (400..=499).contains(&status) { status } else { 502 };
    let mut rejection = Rejection::failure(status, "The MCP server refused the request");
    // Tells some clients which revision they have to speak.
    if let Some(ServerMessage::Response { content: Err(error), .. }) = message::parse_server(body)
        && let (Some(code), Some(message)) = (error["code"].as_i64(), error["message"].as_str())
    {
        rejection.code = code;
        rejection.message = message.to_owned();
        rejection.data = error.get("data").cloned().map(Box::new);
        rejection.detail = Some(format!("Error {code} of the MCP server"));
    }
    rejection
}

impl BurgonetGateway {
    /// Sends a message to the server, and waits for the header of its response.
    ///
    /// The only headers of the client are in `headers`, where they have been checked.
    pub(super) async fn ask(
        &self,
        exchange: &Exchange<'_>,
        method: Method,
        headers: HeaderMap,
        body: Bytes,
        limit: Duration,
    ) -> Result<Response, Rejection> {
        let Exchange { server, consumer, session, .. } = exchange;
        let session = session.as_deref();
        let header = self.mcp_request(server, consumer, session, method, headers, &body).await?;
        self.send_to_server(server, header, body, limit).await
    }

    async fn mcp_request(
        &self,
        server: &McpServer,
        consumer: &Consumer,
        session: Option<&Session>,
        method: Method,
        headers: HeaderMap,
        body: &Bytes,
    ) -> Result<RequestHeader, Rejection> {
        let credentials = server.credentials(consumer).await?;
        let build = || -> Result<RequestHeader> {
            let url = &server.url;
            let path = &url[Position::BeforePath..Position::AfterQuery];
            let mut request = RequestHeader::build(method, path.as_bytes(), None)?;
            request.insert_header(header::HOST, &url[Position::BeforeHost..Position::AfterPort])?;
            let agent = concat!("burgonet-gw/", env!("CARGO_PKG_VERSION"));
            request.insert_header(header::USER_AGENT, agent)?;
            request.insert_header(header::ACCEPT, "application/json, text/event-stream")?;
            request.insert_header(header::ACCEPT_ENCODING, "identity")?;
            if !body.is_empty() {
                request.insert_header(header::CONTENT_TYPE, "application/json")?;
                request.insert_header(header::CONTENT_LENGTH, body.len())?;
            }
            if let Some(session) = session {
                request.insert_header(VERSION_HEADER, &session.version)?;
                if let Some(id) = &session.upstream_id {
                    request.insert_header(SESSION_HEADER, id)?;
                }
            }
            for (name, value) in &headers {
                request.insert_header(name, value)?;
            }
            if let Some((name, value)) = credentials {
                request.insert_header(name, value)?;
            }
            Ok(request)
        };
        build().map_err(|e| anyhow::anyhow!("MCP server {}: {e}", server.conf.name).into())
    }

    async fn send_to_server(
        &self,
        server: &McpServer,
        header: RequestHeader,
        body: Bytes,
        limit: Duration,
    ) -> Result<Response, Rejection> {
        loop {
            let sent = match upstream::connect(&self.connector, &server.url, limit).await {
                Ok(connection) => connection.send(header.clone(), body.clone()).await,
                Err(e) => Err(e),
            };
            match sent {
                Ok(response) => return Ok(response),
                // The server had closed this connection. Ends with a new one at the latest.
                Err(e) if e.retry() => {}
                Err(e) => {
                    error!("MCP server {} unavailable: {e}", server.conf.name);
                    let status = upstream::error_status(&e);
                    return Err(Rejection::failure(status, "MCP server unavailable"));
                }
            }
        }
    }

    /// Reads a response to its end, and fails if its status is an error.
    pub(super) async fn read_whole(
        &self,
        server: &McpServer,
        mut response: Response,
    ) -> Result<Vec<u8>, Rejection> {
        let interrupted = |e: String| {
            error!("Response of the MCP server {} interrupted: {e}", server.conf.name);
            Rejection::failure(502, "The response of the MCP server was interrupted")
        };
        let mut decoder = Body::new(&response.header);
        let mut body = Vec::new();
        let read = async {
            while let Some(chunk) = response.read().await.map_err(|e| interrupted(e.to_string()))? {
                let chunk = decoder.decode(chunk).map_err(|e| interrupted(e.to_string()))?;
                if body.len() + chunk.len() > MAX_MESSAGE_BYTES {
                    return Err(Rejection::failure(502, "Response of the MCP server too large"));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(())
        };
        match tokio::time::timeout(MAX_DURATION, read).await {
            Ok(read) => read?,
            Err(_) => return Err(interrupted("too long".to_owned())),
        }
        let status = response.header.status;
        response.release(&self.connector).await;
        if status.is_success() { Ok(body) } else { Err(failed(server, status.as_u16(), &body)) }
    }

    /// Waits for the answer to a request. The other messages are ignored.
    pub(super) async fn read_answer(
        &self,
        server: &McpServer,
        mut response: Response,
        id: &Value,
    ) -> Result<Result<Value, Value>, Rejection> {
        let missing = || Rejection::failure(502, "The MCP server did not answer");
        let is_stream = framing(&response.header).is_some();
        if !is_stream || !response.header.status.is_success() {
            let body = self.read_whole(server, response).await?;
            return match message::parse_server(&body) {
                Some(ServerMessage::Response { id: answered, content }) if answered == *id => {
                    Ok(content)
                }
                _ => Err(missing()),
            };
        }
        let mut body = Body::new(&response.header);
        let mut decoder = Decoder::with_limit(Framing::Sse, MAX_MESSAGE_BYTES);
        while let Ok(Some(chunk)) = response.read().await {
            let frames = body.decode(chunk).ok().and_then(|chunk| decoder.push(&chunk).ok());
            for frame in frames.ok_or_else(missing)? {
                if let Frame::Event { data, .. } = frame
                    && let Some(ServerMessage::Response { id: answered, content }) =
                        message::parse_server(data.as_bytes())
                    && answered == *id
                {
                    return Ok(content);
                }
            }
        }
        Err(missing())
    }

    /// Sends a message that has no answer.
    pub(super) async fn notify(
        &self,
        session: &mut HttpSession,
        ctx: &mut GatewayContext,
        server: &McpServer,
        consumer: &Consumer,
        own: &Session,
        message: Value,
    ) -> Result<(), Stop> {
        let body = Bytes::from(message.to_string());
        ctx.request_body = body.clone();
        let send = async {
            let header = self
                .mcp_request(server, consumer, Some(own), Method::POST, HeaderMap::new(), &body)
                .await?;
            let response = self.send_to_server(server, header, body, server.timeout()).await?;
            if response.header.status.is_success() {
                return Ok(());
            }
            self.read_whole(server, response).await.map(drop)
        };
        tokio::select! {
            sent = send => Ok(sent?),
            gone = session.read_body_or_idle(true) => Err(client_gone(gone).into()),
        }
    }

    /// Checks that a tool is offered at this moment, with an approved definition.
    ///
    /// The gateway asks the server itself if it has not seen the definition
    /// recently: what a client has listed, or not, doesn't matter.
    pub(super) async fn check_tool(
        &self,
        exchange: &Exchange<'_>,
        name: &str,
    ) -> Result<Tool, Rejection> {
        let mut offered = exchange.offered().0.lock().await;
        let found = match offered.get(name) {
            Some(found) => found,
            None => {
                let tools = tokio::time::timeout(LIST_TIMEOUT, self.read_tools(exchange)).await;
                let tools = tools.map_err(|_| {
                    Rejection::failure(504, "The MCP server did not list its tools in time")
                })??;
                let reviewed = self.review_tools(exchange.server, tools).await?;
                offered.replace(reviewed.into_iter().map(|tool| (tool.name, tool.tool)).collect());
                offered.get(name).flatten()
            }
        };
        drop(offered);
        let refuse =
            |reason, detail: &str| Rejection::not_available(&shorten(name), reason, detail);
        let tool = found.ok_or_else(|| {
            refuse(audit::Refusal::Access, "not offered by the server, or invalid")
        })?;
        // Read again at each call: an admin may have removed the approval.
        let server = &exchange.server.conf.name;
        if !definitions::is_approved(&self.db, server, name, &tool.fingerprint)? {
            return Err(refuse(audit::Refusal::Approval, "definition not approved"));
        }
        Ok(tool)
    }

    /// Reads all the pages of the list of the tools.
    async fn read_tools(&self, exchange: &Exchange<'_>) -> Result<Vec<Value>, Rejection> {
        let mut headers = HeaderMap::new();
        let mut params = json!({});
        if exchange.is_stateless {
            headers.insert(VERSION_HEADER, HeaderValue::from_static(STATELESS));
            headers.insert(METHOD_HEADER, HeaderValue::from_static("tools/list"));
            params["_meta"] = json!({
                message::VERSION_KEY: STATELESS,
                message::CLIENT_KEY: {
                    "name": "burgonet-gw", "version": env!("CARGO_PKG_VERSION")
                },
                message::CAPABILITIES_KEY: {},
            });
        }
        let (mut tools, mut size) = (Vec::new(), 0);
        for page in 0..MAX_PAGES {
            // Can't be one of the client.
            let id = json!(format!("burgonet-{}-{page}", uuid::Uuid::new_v4()));
            let body = json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params
            });
            let body = Bytes::from(body.to_string());
            let response =
                self.ask(exchange, Method::POST, headers.clone(), body, LIST_TIMEOUT).await?;
            let answer = self.read_answer(exchange.server, response, &id).await?;
            let mut result = answer
                .map_err(|_| Rejection::failure(502, "The MCP server did not list its tools"))?;
            let Value::Array(items) = result["tools"].take() else {
                return Err(Rejection::failure(502, "Invalid list of tools"));
            };
            size += items.iter().map(|item| item.to_string().len()).sum::<usize>();
            tools.extend(items);
            match result["nextCursor"].take() {
                Value::Null => return Ok(tools),
                cursor if size <= MAX_LIST_BYTES => params["cursor"] = cursor,
                _ => break,
            }
        }
        Err(Rejection::failure(502, "Too many tools"))
    }

    /// Compares definitions with the approved ones, and records what is new.
    pub(super) async fn review_definitions(
        &self,
        server: &McpServer,
        part: Part,
        definitions: Vec<(String, Value)>,
    ) -> Result<Vec<(String, Value, Review)>, Rejection> {
        let (db, name, approval) =
            (self.db.clone(), server.conf.name.clone(), server.conf.approval);
        // May wait for the disk.
        let reviewed = tokio::task::spawn_blocking(move || {
            let items: Vec<_> =
                definitions.iter().map(|(name, item)| (name.as_str(), item)).collect();
            let reviews = definitions::review(&db, &name, approval, part, &items)?;
            let items = definitions.into_iter().zip(reviews);
            Ok::<_, anyhow::Error>(items.map(|((n, d), review)| (n, d, review)).collect::<Vec<_>>())
        });
        let reviewed = reviewed.await.map_err(anyhow::Error::from)??;
        for (name, _, Review { news, .. }) in &reviewed {
            let Some(news) = news else { continue };
            warn!("MCP server {}: {part} {name:?}: {news}", server.conf.name);
            self.audit.record(Record {
                event: audit::Event::McpDefinition,
                request_id: uuid::Uuid::new_v4().to_string(),
                location: format!("{}{}", super::PREFIX, server.conf.name),
                server: Some(server.conf.name.clone()),
                target: Some(if name.is_empty() { part.to_string() } else { shorten(name) }),
                detail: Some(news.clone()),
                status: 200,
                ..Default::default()
            });
        }
        Ok(reviewed)
    }

    pub(super) async fn review_tools(
        &self,
        server: &McpServer,
        tools: Vec<Value>,
    ) -> Result<Vec<ReviewedTool>, Rejection> {
        let mut unusable = Vec::new();
        let mut usable = Vec::new();
        for (name, definition) in definitions::by_name(&tools) {
            match definition {
                // Nobody has access to it: no need of an approval.
                _ if !server.is_exposed(name) => unusable.push(name.to_owned()),
                Some(definition) => match definitions::mirrored_arguments(definition) {
                    Ok(_) => usable.push((name.to_owned(), definition.clone())),
                    Err(e) => {
                        warn!("MCP server {}: tool {name:?} left out: {e}", server.conf.name);
                        unusable.push(name.to_owned());
                    }
                },
                None => {
                    warn!("MCP server {}: tool {name:?} defined twice", server.conf.name);
                    unusable.push(name.to_owned());
                }
            }
        }
        let reviewed = self.review_definitions(server, Part::Tool, usable).await?;
        let unusable = unusable.into_iter().map(|name| ReviewedTool {
            name,
            tool: None,
            definition: Value::Null,
            is_approved: false,
        });
        let reviewed = reviewed.into_iter().map(|(name, definition, review)| ReviewedTool {
            name,
            tool: Some(Tool {
                fingerprint: review.fingerprint,
                mirrored: definitions::mirrored_arguments(&definition).unwrap_or_default(),
            }),
            definition,
            is_approved: review.is_approved,
        });
        Ok(reviewed.chain(unusable).collect())
    }
}

pub struct ReviewedTool {
    pub name: String,
    /// `None` if it can't be used
    pub tool: Option<Tool>,
    pub definition: Value,
    pub is_approved: bool,
}
