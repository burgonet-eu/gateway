// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::auth::is_trusted_peer;
use crate::config::{ModelConfig, ServerConf, split_list};
use crate::groups::Consumer;
use crate::model_access::{Refusal, check_requested_models};
use crate::parsers::parse;
use crate::pii_protection::check_pii_protection;
use crate::rate_limit::{LimitExceeded, check_rate_limits};
use crate::token_limit::{add_usage, check_token_limits};
use crate::tokens;
use async_trait::async_trait;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{Method, Uri, header};
use log::{debug, error, info, warn};
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use redb::Database;
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use uuid::Uuid;

/// Version of the Anthropic API used by requests that don't specify one.
const ANTHROPIC_VERSION: &str = "2026-10-21";

const CORS_HEADERS: [(&str, &str); 4] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS"),
    ("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept"),
    ("Access-Control-Expose-Headers", "Content-Length, Content-Range"),
];

fn insert_cors_headers(response: &mut ResponseHeader) -> Result<()> {
    for (name, value) in CORS_HEADERS {
        response.insert_header(name, value)?;
    }
    Ok(())
}

fn internal_error(e: impl std::fmt::Display) -> Box<Error> {
    error!("{e:#}");
    Error::explain(HTTPStatus(500), "Internal server error")
}

fn find_blacklisted_word<'a>(text: &[u8], words: &'a str) -> Option<&'a str> {
    let text = String::from_utf8_lossy(text).to_lowercase();
    split_list(words).find(|word| text.contains(&word.to_lowercase()))
}

fn is_in_disabled_group(consumer: &Consumer, model: &ModelConfig) -> bool {
    split_list(&model.disabled_groups)
        .any(|disabled| consumer.groups.iter().any(|group| group == disabled))
}

pub struct BurgonetGateway {
    pub req_metric: prometheus::IntCounter,
    pub input_tokens: prometheus::IntCounter,
    pub output_tokens: prometheus::IntCounter,
    pub conf: Arc<ServerConf>,
    pub db: Arc<Database>,
}

pub struct GatewayContext {
    request_id: Uuid,
    time: chrono::DateTime<chrono::Utc>,
    consumer: Option<Consumer>,
    model: Option<ModelConfig>,
    request_body: Vec<u8>,
    response_body: Vec<u8>,
    /// Status of the upstream response, and whether its body is gzipped.
    upstream_status: u16,
    upstream_gzip: bool,
    input_tokens: u64,
    output_tokens: u64,
}

impl GatewayContext {
    fn user(&self) -> &str {
        self.consumer.as_ref().map_or("", |consumer| &consumer.user)
    }
}

impl BurgonetGateway {
    /// Identifies the user from the bearer token, or else from a trusted header.
    fn authenticate(&self, session: &Session) -> anyhow::Result<Option<String>> {
        let headers = &session.req_header().headers;
        let header_value = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());

        if let Some(token) = header_value("Authorization").and_then(|v| v.strip_prefix("Bearer ")) {
            return tokens::find_user(&self.db, token, chrono::Utc::now());
        }
        let peer = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        if !is_trusted_peer(self.conf.trusted_proxies.as_deref(), peer) {
            return Ok(None);
        }
        Ok(self
            .conf
            .trust_header_authentication
            .iter()
            .find_map(|name| header_value(name))
            .filter(|user| !user.is_empty())
            .map(str::to_owned))
    }

    /// Returns the parser and location of each model, used by the chat application.
    async fn respond_models(&self, session: &mut Session) -> Result<()> {
        let models: HashMap<_, _> = self
            .conf
            .models
            .iter()
            .map(|m| {
                let info = HashMap::from([("parser", &m.parser), ("location", &m.location)]);
                (&m.model_name, info)
            })
            .collect();
        let body = serde_json::to_vec(&models).map_err(internal_error)?;

        let mut response = ResponseHeader::build(200, None)?;
        response.insert_header(header::CONTENT_TYPE, "application/json")?;
        response.insert_header(header::CONTENT_LENGTH, body.len())?;
        insert_cors_headers(&mut response)?;
        session.write_response_header(Box::new(response), false).await?;
        session.write_response_body(Some(body.into()), true).await
    }
}

async fn respond_limit_exceeded(
    session: &mut Session,
    kind: &str,
    exceeded: LimitExceeded,
) -> Result<()> {
    let mut response = ResponseHeader::build(429, None)?;
    response.insert_header(format!("X-{kind}-Limit-Limit"), exceeded.limit.to_string())?;
    response.insert_header(format!("X-{kind}-Limit-Remaining"), "0")?;
    response.insert_header(format!("X-{kind}-Limit-Reset"), exceeded.reset_seconds.to_string())?;
    response.insert_header(header::CONTENT_LENGTH, 0)?;
    insert_cors_headers(&mut response)?;
    session.set_keepalive(None);
    session.write_response_header(Box::new(response), true).await
}

#[async_trait]
impl ProxyHttp for BurgonetGateway {
    type CTX = GatewayContext;

    fn new_ctx(&self) -> Self::CTX {
        GatewayContext {
            request_id: Uuid::new_v4(),
            time: chrono::Utc::now(),
            consumer: None,
            model: None,
            request_body: Vec::new(),
            response_body: Vec::new(),
            upstream_status: 0,
            upstream_gzip: false,
            input_tokens: 0,
            output_tokens: 0,
        }
    }

    /// Returns `true` when the response has already been sent.
    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let path = session.req_header().uri.path().to_owned();

        // CORS preflight
        if session.req_header().method == Method::OPTIONS {
            let mut response = ResponseHeader::build(200, None)?;
            insert_cors_headers(&mut response)?;
            response.insert_header("Access-Control-Max-Age", "86400")?; // 24 hours
            response.insert_header(header::CONTENT_LENGTH, 0)?;
            session.write_response_header(Box::new(response), true).await?;
            return Ok(true);
        }

        if path == "/" {
            self.respond_models(session).await?;
            return Ok(true);
        }

        let Some(user) = self.authenticate(session).map_err(internal_error)? else {
            warn!("Unauthenticated request: {path}");
            session.respond_error(401).await?;
            return Ok(true);
        };

        let Some(model) = self.conf.models.iter().find(|m| m.location == path) else {
            session.respond_error(404).await?;
            return Ok(true);
        };
        let consumer = Consumer::load(&self.db, user).map_err(internal_error)?;
        let user = &consumer.user;
        let quotas = model.quotas.as_deref().unwrap_or_default();

        if let Err(exceeded) = check_rate_limits(&consumer, &model.model_name, quotas) {
            warn!("User {user} exceeded a rate limit on {path}: {exceeded:?}");
            respond_limit_exceeded(session, "Rate", exceeded).await?;
            return Ok(true);
        }

        if is_in_disabled_group(&consumer, model) {
            warn!("User {user} in a disabled group for {path}");
            session.respond_error(401).await?;
            return Ok(true);
        }

        if let Err(exceeded) =
            check_token_limits(&self.db, &consumer, &model.model_name, quotas, ctx.time)
                .map_err(internal_error)?
        {
            warn!("User {user} exceeded a token limit on {path}: {exceeded:?}");
            respond_limit_exceeded(session, "Token", exceeded).await?;
            return Ok(true);
        }

        info!(target: "audit", "{} User {user:?} accessed location {path}", ctx.request_id);
        ctx.consumer = Some(consumer);
        ctx.model = Some(model.clone());
        Ok(false)
    }

    /// Holds the body back until it has been entirely received and checked.
    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(chunk) = body {
            ctx.request_body.extend_from_slice(chunk);
            chunk.clear();
        }
        if !end_of_stream {
            return Ok(());
        }

        let text = Bytes::from(std::mem::take(&mut ctx.request_body));
        info!(
            target: "audit", "{} Request ### {}",
            ctx.request_id, String::from_utf8_lossy(&text).replace('\n', "")
        );

        if let Some(model) = &ctx.model {
            match check_requested_models(model, &text) {
                Ok(()) => {}
                Err(Refusal::Model(name)) => {
                    warn!("Model {name:?} refused on {}, user {}", model.location, ctx.user());
                    return Error::e_explain(HTTPStatus(403), "Model not allowed");
                }
                Err(Refusal::InvalidBody(e)) => {
                    warn!("Invalid body on {}, user {}: {e}", model.location, ctx.user());
                    return Error::e_explain(HTTPStatus(400), "Invalid request body");
                }
            }
            if let Some(word) = find_blacklisted_word(&text, &model.blacklist_words) {
                warn!("Blacklisted word found in request body: {word}, user {}", ctx.user());
                return Error::e_explain(HTTPStatus(403), "Blacklisted word found in request body");
            }
            if !model.pii_protection_url.is_empty() {
                check_pii_protection(&model.pii_protection_url, &text)
                    .await
                    .inspect_err(|e| warn!("Request of user {} rejected: {e}", ctx.user()))?;
            }
        }
        *body = Some(text);
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let model = ctx.model.as_ref().ok_or_else(|| internal_error("No model for request"))?;
        let url = parse_proxy_pass(model)?;
        let host = url.host_str().ok_or_else(|| internal_error("No host in proxy_pass"))?;
        let port =
            url.port_or_known_default().ok_or_else(|| internal_error("No port in proxy_pass"))?;
        debug!("Connecting to {host}:{port}");

        // Resolved here because HttpPeer::new panics when the lookup fails.
        let address = tokio::net::lookup_host((host, port))
            .await
            .ok()
            .and_then(|mut addresses| addresses.next())
            .ok_or_else(|| {
                error!("Unable to resolve {host}");
                Error::explain(HTTPStatus(502), "Unable to resolve upstream host")
            })?;
        Ok(Box::new(HttpPeer::new(address, url.scheme() == "https", host.to_owned())))
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let model = ctx.model.as_ref().ok_or_else(|| internal_error("No model for request"))?;
        let url = parse_proxy_pass(model)?;

        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        request.set_uri(path.parse::<Uri>().map_err(internal_error)?);
        request.insert_header(header::HOST, url.host_str().unwrap_or_default())?;

        // The credentials of the user must not reach the provider.
        if model.authorization_header {
            request.insert_header(header::AUTHORIZATION, format!("Bearer {}", model.api_key))?;
        } else {
            request.remove_header(&header::AUTHORIZATION);
        }
        request.remove_header("x-api-key");
        for name in &self.conf.trust_header_authentication {
            request.remove_header(name.as_str());
        }
        // CORS is handled by the gateway, some providers refuse requests of browsers.
        request.remove_header(&header::ORIGIN);

        request.insert_header(header::CONTENT_TYPE, "application/json")?;
        request.insert_header(header::ACCEPT, "text/plain")?;
        if model.parser == "anthropic" {
            request.insert_header(header::ACCEPT, "application/json")?;
            if !request.headers.contains_key("anthropic-version") {
                request.insert_header("anthropic-version", ANTHROPIC_VERSION)?;
            }
        }
        // The response is parsed to count tokens.
        request.insert_header(header::ACCEPT_ENCODING, "identity")?;
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        ctx.upstream_status = response.status.as_u16();
        // Some providers compress the response whatever Accept-Encoding says.
        ctx.upstream_gzip =
            response.headers.get(header::CONTENT_ENCODING).is_some_and(|v| v == "gzip");
        if ctx.upstream_gzip {
            response.remove_header(&header::CONTENT_ENCODING);
        }

        insert_cors_headers(response)?;
        response.insert_header(header::SERVER, "Burgonet")?;
        // Because we don't support h3
        response.remove_header("alt-svc");

        response.remove_header(&header::CONTENT_LENGTH);
        response.insert_header(header::TRANSFER_ENCODING, "chunked")?;
        Ok(())
    }

    /// Holds the body back until the tokens have been counted.
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>> {
        if let Some(chunk) = body {
            ctx.response_body.extend_from_slice(chunk);
            chunk.clear();
        }
        if !end_of_stream {
            return Ok(None);
        }

        let mut buffer = std::mem::take(&mut ctx.response_body);
        if ctx.upstream_gzip {
            let mut decoded = Vec::new();
            GzDecoder::new(&buffer[..])
                .read_to_end(&mut decoded)
                .or_err(ErrorType::InternalError, "Invalid gzip response")?;
            buffer = decoded;
        }

        info!(
            target: "audit", "{} Response ### {} {}",
            ctx.request_id, ctx.upstream_status, String::from_utf8_lossy(&buffer).replace('\n', "")
        );

        // Errors of the provider are forwarded as is, they don't consume tokens.
        if ctx.upstream_status < 400
            && let Some(model) = &ctx.model
        {
            let tokens = serde_json::from_slice(&buffer)
                .map_err(anyhow::Error::from)
                .and_then(|json| parse(&json, &model.parser));
            // Not forwarded: a response that can't be counted would bypass the quotas.
            (ctx.input_tokens, ctx.output_tokens) = tokens.map_err(|e| {
                error!("Error parsing response of {}: {e}", model.location);
                Error::explain(ErrorType::InternalError, "Error parsing response")
            })?;
        }
        *body = Some(Bytes::from(buffer));
        Ok(None)
    }

    async fn logging(&self, session: &mut Session, _e: Option<&Error>, ctx: &mut Self::CTX) {
        let status = session.response_written().map_or(0, |resp| resp.status.as_u16());
        info!("{} response code: {status}", self.request_summary(session, ctx));
        if session.req_header().uri.path() == "/" {
            return;
        }

        self.req_metric.inc();
        self.input_tokens.inc_by(ctx.input_tokens);
        self.output_tokens.inc_by(ctx.output_tokens);

        if let (Some(consumer), Some(model)) = (ctx.consumer.take(), ctx.model.take())
            && ctx.input_tokens + ctx.output_tokens > 0
        {
            let (db, time, input, output) =
                (self.db.clone(), ctx.time, ctx.input_tokens, ctx.output_tokens);
            // Commits wait for the disk.
            let update = tokio::task::spawn_blocking(move || {
                add_usage(&db, &consumer, &model.model_name, time, input, output)
            });
            match update.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => error!("Failed to update usage: {e:#}"),
                Err(e) => error!("Failed to update usage: {e}"),
            }
        }
    }
}

fn parse_proxy_pass(model: &ModelConfig) -> Result<url::Url> {
    // The URL may contain an API key: don't log it.
    url::Url::parse(&model.proxy_pass)
        .map_err(|e| internal_error(format!("Invalid proxy_pass for {}: {e}", model.location)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blacklist_is_case_insensitive_and_ignores_empty_items() {
        assert_eq!(
            find_blacklisted_word(b"A Confidential doc", "x, confidential"),
            Some("confidential")
        );
        assert_eq!(find_blacklisted_word(b"hello", "confidential, "), None);
        assert_eq!(find_blacklisted_word(b"hello", ""), None);
    }
}
