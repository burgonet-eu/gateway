// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Requests of the users: who sends them, which model answers them, and what is
//! checked before they leave.
use super::mcp::{self, Mcp};
use super::relay;
use super::reply::{Api, Failure, Refusal, insert_cors_headers, send};
use super::upstream::{self, Response};
use crate::anonymize::{Outcome, Policy, has_token_ids};
use crate::audit::{self, Audit, Content, Record};
use crate::auth::{ApiTokens, TokenError, is_trusted_peer};
use crate::config::{ContentMode, ModelConfig, ServerConf, split_list};
use crate::convert::{request_to_provider, responses};
use crate::cost::Amount;
use crate::credentials::{self, Credentials, Extensions};
use crate::groups::{self, Consumer};
use crate::model_access::{check_requested_models, is_model_allowed};
use crate::pii_protection::check_pii_protection;
use crate::rate_limit::check_rate_limits;
use crate::streaming::{Provider, Tally, estimate_input_tokens, request_usage};
use crate::token_limit::{add_usage, check_usage_limits};
use crate::tokens;
use anyhow::{Context, anyhow};
use bytes::Bytes;
use http::{Method, header};
use log::{error, info, warn};
use pingora::connectors::http::Connector;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use redb::Database;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;
use uuid::Uuid;

/// Same as the largest limit of the providers.
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

fn find_blacklisted_word<'a>(text: &[u8], words: &'a str) -> Option<&'a str> {
    let text = String::from_utf8_lossy(text).to_lowercase();
    split_list(words).find(|word| text.contains(&word.to_lowercase()))
}

fn is_in_disabled_group(consumer: &Consumer, model: &ModelConfig) -> bool {
    split_list(&model.disabled_groups).any(|disabled| consumer.is_in(disabled))
}

/// `None` for the echo service, whose responses have no usage.
fn provider(model: &ModelConfig) -> anyhow::Result<Option<Provider>> {
    if model.parser == "echo" {
        return Ok(None);
    }
    let provider = Provider::from_parser(&model.parser).ok_or_else(|| {
        anyhow!("Location {}: missing or unknown parser {:?}", model.location, model.parser)
    })?;
    Ok(Some(provider))
}

/// Whether the unified API gives access to a model. The /completion endpoint of
/// llama.cpp has no messages. Embeddings are not converted.
fn is_unified(model: &ModelConfig) -> bool {
    Provider::from_parser(&model.parser).is_some_and(|provider| match model.is_embeddings() {
        true => provider.speaks_openai(),
        false => provider != Provider::LlamaCpp,
    }) && is_model_allowed(model, &model.model_name)
}

/// Whether two locations understand the same requests. The streaming mode of
/// Gemini is in the URL.
fn have_same_format(a: &ModelConfig, b: &ModelConfig) -> bool {
    let format = |model: &ModelConfig| {
        let provider = Provider::from_parser(&model.parser)?;
        let provider = if provider.speaks_openai() { Provider::OpenAi } else { provider };
        let streams =
            provider == Provider::Gemini && model.proxy_pass.contains(":streamGenerateContent");
        Some((provider, streams))
    };
    format(a).is_some() && format(a) == format(b) && !a.is_embeddings() && !b.is_embeddings()
}

/// Body of a request, which is empty or a JSON object.
fn parse_body(body: &[u8]) -> Result<Value, Refusal> {
    if body.is_empty() {
        return Ok(Value::Null);
    }
    let invalid =
        |e: &str| Refusal::new(400, "invalid_body", &format!("Invalid request body: {e}"));
    let json: Value = serde_json::from_slice(body).map_err(|e| invalid(&e.to_string()))?;
    if json.is_object() { Ok(json) } else { Err(invalid("not a JSON object")) }
}

/// Writes a body again if some of its characters are needlessly escaped.
fn unescape(body: &Bytes, json: &Value) -> Bytes {
    let is_escaped = body.windows(2).any(|pair| matches!(pair, b"\\u" | b"\\/"));
    if is_escaped { json.to_string().into() } else { body.clone() }
}

/// Reads the whole body: it is checked before anything is sent to a provider,
/// and may be sent again to a fallback model.
pub async fn read_body(session: &mut Session, max: usize) -> Result<Bytes, Failure> {
    if session.req_header().headers.contains_key(header::EXPECT) {
        session.write_continue_response().await?;
    }
    let mut body = Vec::new();
    while let Some(chunk) = session.read_request_body().await? {
        if body.len() + chunk.len() > max {
            return Err(Refusal::new(413, "request_too_large", "Request body too large").into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.into())
}

/// Checks the anonymization of each location, loading the detector or asking the PII services.
pub fn anonymizers(conf: &ServerConf) -> anyhow::Result<HashMap<String, Policy>> {
    let mut anonymizers = HashMap::new();
    for model in &conf.models {
        let Some(anonymization) = &model.anonymization else { continue };
        let policy = Policy::new(anonymization.clone(), &conf.pii_detection)
            .and_then(|policy| policy.check_service().map(|()| policy))
            .with_context(|| format!("Location {}", model.location))?;
        anonymizers.insert(model.location.clone(), policy);
        for name in split_list(&model.fallback_models) {
            if conf.models.iter().any(|m| m.model_name == name && m.anonymization.is_none()) {
                warn!(
                    "⚠️ {} anonymizes its requests, but not its fallback model {name} ⚠️",
                    model.location
                );
            }
        }
    }
    Ok(anonymizers)
}

/// State of the service with one version of its configuration.
pub struct BurgonetGateway {
    pub req_metric: prometheus::IntCounter,
    pub input_tokens: prometheus::IntCounter,
    pub output_tokens: prometheus::IntCounter,
    pub conf: Arc<ServerConf>,
    pub db: Arc<Database>,
    pub audit: Arc<Audit>,
    /// By location
    pub anonymizers: HashMap<String, Policy>,
    pub extensions: Arc<Extensions>,
    /// By location
    pub credentials: HashMap<String, Arc<dyn Credentials>>,
    pub mcp: Arc<Mcp>,
    /// Tokens of the identity provider that give access to the models
    pub api_tokens: Option<Arc<ApiTokens>>,
    pub connector: Arc<Connector>,
}

pub struct GatewayContext {
    /// Does not change if the configuration is reloaded during the request.
    pub gateway: Arc<BurgonetGateway>,
    pub request_id: Uuid,
    time: chrono::DateTime<chrono::Utc>,
    start: Instant,
    pub consumer: Option<Consumer>,
    /// Model requested, then the one really used.
    model: Option<ModelConfig>,
    requested_model: Option<String>,
    pub refusal: Option<audit::Refusal>,
    /// Message of the refusal
    pub detail: Option<String>,
    /// For the audit: what the provider received, or what the client sent if the
    /// request was refused.
    pub request_body: Bytes,
    /// For the audit: what the provider answered.
    response_body: Vec<u8>,
    pub anonymized: bool,
    /// The content could not be sent to the requested model: it must not be found
    /// in the audit either.
    is_private: bool,
    keep_response: bool,
    pub tally: Tally,
    /// The client expects the format of the Responses API.
    pub responses: Option<responses::Echo>,
    /// Set for the requests to the MCP servers.
    pub mcp: Option<mcp::Trace>,
}

impl GatewayContext {
    pub fn new(gateway: Arc<BurgonetGateway>) -> Self {
        Self {
            request_id: Uuid::new_v4(),
            time: chrono::Utc::now(),
            start: Instant::now(),
            consumer: None,
            model: None,
            requested_model: None,
            refusal: None,
            detail: None,
            request_body: Bytes::new(),
            response_body: Vec::new(),
            anonymized: false,
            is_private: false,
            keep_response: gateway.audit.wants_content(),
            tally: Tally::default(),
            responses: None,
            mcp: None,
            gateway,
        }
    }

    pub fn mcp_trace(&mut self) -> &mut mcp::Trace {
        self.mcp.get_or_insert_default()
    }

    /// Keeps a part of the response, before the personal data is restored.
    pub fn audit_response(&mut self, chunk: &[u8]) {
        if self.keep_response {
            self.response_body.extend_from_slice(chunk);
        }
    }
}

/// A request that has passed the checks of a model, in the format of its provider.
pub struct Outgoing<'a> {
    pub model: &'a ModelConfig,
    pub provider: Option<Provider>,
    /// May contain an API key
    pub url: Url,
    pub body: Bytes,
    pub estimated_input: u64,
    /// The client did not ask for the usage of the stream.
    pub hide_usage: bool,
    /// Personal data to restore in the response, if the model anonymizes it
    pub anonymized: Option<Outcome>,
}

impl BurgonetGateway {
    /// Same service, with the settings that a reload can change.
    pub fn with_conf(&self, conf: ServerConf) -> anyhow::Result<Self> {
        Ok(Self {
            req_metric: self.req_metric.clone(),
            input_tokens: self.input_tokens.clone(),
            output_tokens: self.output_tokens.clone(),
            anonymizers: anonymizers(&conf)?,
            credentials: self.extensions.credentials(&conf)?,
            extensions: self.extensions.clone(),
            conf: Arc::new(conf),
            db: self.db.clone(),
            audit: self.audit.clone(),
            mcp: self.mcp.clone(),
            api_tokens: self.api_tokens.clone(),
            connector: self.connector.clone(),
        })
    }

    /// Identifies the user from the bearer token, or else from a trusted header.
    pub fn authenticate(&self, session: &Session) -> anyhow::Result<Option<String>> {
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

    /// Identifies the user from a token of the identity provider.
    async fn authenticate_api(&self, session: &Session) -> Result<String, Refusal> {
        let invalid = || Refusal::new(401, "invalid_api_key", "Missing or invalid token");
        let (Some(tokens), Some(token)) = (&self.api_tokens, mcp::login::bearer(session)) else {
            return Err(invalid());
        };
        let explain = |mut refusal: Refusal, what: &str, reason: &str| {
            let detail = format!("{what}: {}", mcp::shorten(reason));
            refusal.detail = Some(detail.into());
            refusal
        };
        match tokens.identify(token).await {
            Ok(identity) => {
                groups::remember(&self.db, &identity).await?;
                Ok(identity.user)
            }
            Err(TokenError::Invalid(reason)) => Err(explain(invalid(), "Invalid token", &reason)),
            // Another token would not change anything.
            Err(TokenError::Denied(reason)) => {
                let message = "Your account has no access";
                let refusal = Refusal::new(403, "account_not_allowed", message);
                Err(explain(refusal, "Account refused", &reason))
            }
            Err(TokenError::Unavailable(e)) => {
                error!("Access token not checked: {e:#}");
                let message = "The identity provider is unavailable";
                Err(Refusal::new(503, "identity_provider_unavailable", message))
            }
        }
    }

    /// Returns the parser and location of each model.
    async fn respond_locations(&self, session: &mut Session) -> Result<()> {
        let models: HashMap<_, _> = self
            .conf
            .models
            .iter()
            .map(|m| (&m.model_name, json!({"parser": m.parser, "location": m.location})))
            .collect();
        respond_json(session, &json!(models)).await
    }

    /// Returns the models of the unified API that the user can use.
    async fn respond_models(&self, session: &mut Session, consumer: &Consumer) -> Result<()> {
        let mut names = HashSet::new();
        let models: Vec<Value> = self
            .conf
            .models
            .iter()
            .filter(|model| is_unified(model) && !is_in_disabled_group(consumer, model))
            .filter(|model| names.insert(&model.model_name))
            .map(|model| {
                json!({
                    "id": model.model_name,
                    "object": "model",
                    // Required by the format, but unknown
                    "created": 0,
                    "owned_by": model.parser,
                })
            })
            .collect();
        respond_json(session, &json!({"object": "list", "data": models})).await
    }

    async fn serve(
        &self,
        session: &mut Session,
        ctx: &mut GatewayContext,
        api: Api,
        location: Option<&ModelConfig>,
    ) -> Result<(), Failure> {
        let user = match self.authenticate(session)? {
            Some(user) => user,
            None => self.authenticate_api(session).await?,
        };
        let consumer = Consumer::load(&self.db, user)?;
        ctx.consumer = Some(consumer.clone());

        let named = |json: &Value| json["model"].as_str().map(str::to_owned);
        let (model, json) = match location {
            Some(model) => {
                ctx.model = Some(model.clone());
                self.check_access(&consumer, model, ctx.time)?;
                ctx.request_body = read_body(session, MAX_REQUEST_BYTES).await?;
                let json = parse_body(&ctx.request_body)?;
                ctx.requested_model = named(&json);
                (model, json)
            }
            None => {
                let request = session.req_header();
                let path = request.uri.path().to_owned();
                let embeddings = match (request.method.as_str(), path.as_str()) {
                    ("POST", "/v1/chat/completions" | "/v1/responses") => false,
                    ("POST", "/v1/embeddings") => true,
                    ("GET", "/v1/models") => {
                        return Ok(self.respond_models(session, &consumer).await?);
                    }
                    _ => return Err(Refusal::new(404, "unknown_url", "Unknown URL").into()),
                };
                let is_suitable =
                    |model: &ModelConfig| is_unified(model) && model.is_embeddings() == embeddings;
                ctx.request_body = read_body(session, MAX_REQUEST_BYTES).await?;
                let json = parse_body(&ctx.request_body)?;
                ctx.requested_model = named(&json);
                let name = json["model"].as_str().ok_or_else(|| {
                    Refusal::new(400, "missing_required_parameter", "model: missing")
                })?;
                // Same answer whether the model exists or not.
                let model = self.find_model(name, &consumer, is_suitable).ok_or_else(|| {
                    let message =
                        format!("The model {name:?} does not exist or is not allowed for {path}");
                    let mut refusal = Refusal::new(404, "model_not_found", &message);
                    if self.conf.models.iter().any(|m| m.model_name == name && is_suitable(m)) {
                        refusal.reason = Some(audit::Refusal::Group);
                    }
                    refusal
                })?;
                ctx.model = Some(model.clone());
                self.check_access(&consumer, model, ctx.time)?;
                (model, json)
            }
        };
        let is_responses = location.is_none() && session.req_header().uri.path() == "/v1/responses";
        let (json, body) = if is_responses {
            // Checked and sent as a chat completion.
            let max_tokens = match provider(model)? {
                Some(Provider::DeepSeek) => "max_tokens",
                _ => "max_completion_tokens",
            };
            let converted = responses::request_to_chat(&json, max_tokens);
            if converted.is_err()
                && (self.anonymizers.contains_key(&model.location)
                    || !model.pii_protection_url.is_empty())
            {
                // Not checked: must not be found in the audit.
                ctx.request_body = Bytes::new();
            }
            let (json, echo) = converted.map_err(Refusal::from)?;
            ctx.responses = Some(echo);
            let body = Bytes::from(json.to_string());
            (json, body)
        } else {
            (json, ctx.request_body.clone())
        };
        let outgoing = self.prepare(api, model, &consumer, &body, &json).await;
        if outgoing.is_err() && self.anonymizers.contains_key(&model.location) {
            // Not anonymized: must not be found in the audit.
            ctx.request_body = Bytes::new();
        }
        let refusal = match outgoing {
            Ok(outgoing) => {
                let fallbacks = split_list(&model.fallback_models);
                return self
                    .forward(session, ctx, api, &consumer, &json, model, outgoing, fallbacks)
                    .await;
            }
            Err(refusal) => refusal,
        };
        if !refusal.is_about_content() {
            return Err(refusal.into());
        }
        // The fallback models are not tried: they may be outside of the company.
        let mut names = split_list(&model.private_models);
        let next = self.next_fallback(&mut names, api, model, &consumer, &json, ctx.time).await;
        let Some(next) = next else { return Err(refusal.into()) };
        info!("{} Sent to {} instead: {refusal}", ctx.request_id, next.model.location);
        ctx.is_private = true;
        ctx.detail = Some(format!("Sent to a private model: {}", refusal.message()));
        self.forward(session, ctx, api, &consumer, &json, model, next, names).await
    }

    /// First model with this name, among the locations open to the user.
    fn find_model(
        &self,
        name: &str,
        consumer: &Consumer,
        is_suitable: impl Fn(&ModelConfig) -> bool,
    ) -> Option<&ModelConfig> {
        self.conf.models.iter().find(|model| {
            model.model_name == name && !is_in_disabled_group(consumer, model) && is_suitable(model)
        })
    }

    /// Checks that don't depend on the content of the request.
    fn check_access(
        &self,
        consumer: &Consumer,
        model: &ModelConfig,
        time: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), Refusal> {
        if is_in_disabled_group(consumer, model) {
            return Err(Refusal::new(401, "group_not_allowed", "Group not allowed"));
        }
        let quotas = model.quotas.as_deref().unwrap_or_default();
        check_rate_limits(consumer, &model.model_name, quotas)?;
        check_usage_limits(&self.db, consumer, &model.model_name, quotas, time)??;
        Ok(())
    }

    /// Checks the content of a request with the rules of a model, then converts
    /// it for its provider.
    ///
    /// `json` is the parsed `body`.
    async fn prepare<'a>(
        &self,
        api: Api,
        model: &'a ModelConfig,
        consumer: &Consumer,
        body: &Bytes,
        json: &Value,
    ) -> Result<Outgoing<'a>, Refusal> {
        let provider = provider(model)?;
        check_requested_models(model, body)?;
        // `é` may be written `\u00e9`, which would hide words from the checks.
        let body = &unescape(body, json);
        if let Some(word) = find_blacklisted_word(body, &model.blacklist_words) {
            warn!("Blacklisted word found in request body: {word}, user {}", consumer.user);
            let message = "Blacklisted word found in request body";
            return Err(Refusal::new(403, "content_not_allowed", message));
        }
        let is_checked = !model.blacklist_words.is_empty() || !model.pii_protection_url.is_empty();
        if is_checked && has_token_ids(json) {
            let message = "Token ids can't be checked: send the text";
            return Err(Refusal::new(403, "content_not_allowed", message));
        }
        if !model.pii_protection_url.is_empty() {
            check_pii_protection(&model.pii_protection_url, body).await?;
        }

        let mut request = json.clone();
        let anonymized = match self.anonymizers.get(&model.location) {
            Some(policy) => {
                let format = match api {
                    Api::OpenAi => Provider::OpenAi,
                    Api::Native => provider.unwrap_or(Provider::OpenAi),
                };
                Some(policy.analyze(format, &mut request).await?)
            }
            None => None,
        };
        let stream = request["stream"] == true;
        let (hide_usage, estimated_input);
        match (api, provider) {
            (Api::OpenAi, Some(provider)) if !model.is_embeddings() => {
                hide_usage = request_usage(Provider::OpenAi, &mut request);
                estimated_input = estimate_input_tokens(&request);
                request = request_to_provider(provider, &request, &model.model_name)?;
            }
            (_, provider) => {
                hide_usage = provider.is_some_and(|p| request_usage(p, &mut request));
                estimated_input = estimate_input_tokens(&request);
            }
        }
        // What the client wrote is kept as it is, unless there is a reason to change it.
        // Repeated fields are not in `json`: they have not been anonymized.
        let is_unchanged = anonymized.is_none() && request == *json;
        let body = if is_unchanged || request.is_null() {
            body.clone()
        } else {
            Bytes::from(request.to_string())
        };
        let url = upstream::url(api, provider, &model.proxy_pass, stream)
            .with_context(|| format!("Location {}", model.location))?;
        Ok(Outgoing { model, provider, url, body, estimated_input, hide_usage, anonymized })
    }

    /// Sends the request to the provider, or else to the fallback models, and
    /// the response to the client.
    #[allow(clippy::too_many_arguments)]
    async fn forward<'a>(
        &'a self,
        session: &mut Session,
        ctx: &mut GatewayContext,
        api: Api,
        consumer: &Consumer,
        json: &Value,
        requested: &ModelConfig,
        mut outgoing: Outgoing<'a>,
        mut fallbacks: impl Iterator<Item = &'a str>,
    ) -> Result<(), Failure> {
        loop {
            let model = outgoing.model;
            ctx.model = Some(model.clone());
            ctx.request_body = outgoing.body.clone();
            ctx.anonymized = outgoing.anonymized.is_some();
            if let Some(found) = outgoing.anonymized.as_ref().filter(|found| !found.is_empty()) {
                info!("{} Anonymized: {}", ctx.request_id, found.summary());
            }
            let result = self.send(session, ctx, api, &outgoing).await?;
            let cause = match &result {
                Ok(response) => match response.header.status.as_u16() {
                    status @ (429 | 500..) => Some(format!("status {status}")),
                    _ => None,
                },
                Err(e) => Some(e.to_string()),
            };
            if let Some(cause) = cause {
                warn!("Provider of {} failed: {cause}", model.location);
                let next =
                    self.next_fallback(&mut fallbacks, api, requested, consumer, json, ctx.time);
                if let Some(next) = next.await {
                    info!("{} Falling back to {}", ctx.request_id, next.model.location);
                    outgoing = next;
                    continue;
                }
            }
            return match result {
                Ok(response) => {
                    relay::relay(session, ctx, api, outgoing, response, &self.connector).await
                }
                Err(e) => {
                    let status = upstream::error_status(&e);
                    Err(Refusal::new(status, "provider_unavailable", "Provider unavailable").into())
                }
            };
        }
    }

    /// Waits for the beginning of the response of a provider. The outer error is
    /// the departure of the client.
    async fn send(
        &self,
        session: &mut Session,
        ctx: &mut GatewayContext,
        api: Api,
        outgoing: &Outgoing<'_>,
    ) -> Result<Result<Response>, Failure> {
        let token = match self.credentials.get(&outgoing.model.location) {
            Some(credentials) => match credentials::token(&**credentials).await {
                Ok(token) => Some(token),
                Err(e) => {
                    let message = format!("no credentials: {e:#}");
                    return Ok(Error::e_explain(ErrorType::Custom("Credentials"), message));
                }
            },
            None => None,
        };
        let client = session.req_header();
        let header = upstream::request_header(outgoing, api, client, &self.conf, token.as_deref())?;
        loop {
            let timeout = Duration::from_secs(outgoing.model.timeout_seconds);
            let connection = match upstream::connect(&self.connector, &outgoing.url, timeout).await
            {
                Ok(connection) => connection,
                Err(e) => return Ok(Err(e)),
            };
            tokio::select! {
                response = connection.send(header.clone(), outgoing.body.clone()) => {
                    match response {
                        // Ends with a new connection at the latest.
                        Err(e) if e.retry() => continue,
                        response => return Ok(response),
                    }
                }
                gone = session.read_body_or_idle(true) => {
                    // The provider may well charge the request.
                    if outgoing.provider.is_some() {
                        let input = outgoing.estimated_input;
                        ctx.tally = Tally { input, estimated: true, ..Default::default() };
                    }
                    return Err(relay::client_gone(gone).into());
                }
            }
        }
    }

    /// Next fallback model that accepts the request, with all its own checks.
    async fn next_fallback<'a>(
        &'a self,
        names: &mut impl Iterator<Item = &'a str>,
        api: Api,
        requested: &ModelConfig,
        consumer: &Consumer,
        json: &Value,
        time: chrono::DateTime<chrono::Utc>,
    ) -> Option<Outgoing<'a>> {
        for name in names {
            let is_suitable = |model: &ModelConfig| match api {
                Api::Native => have_same_format(requested, model),
                Api::OpenAi => is_unified(model) && !model.is_embeddings(),
            };
            let Some(model) = self.find_model(name, consumer, is_suitable) else {
                warn!("Fallback model {name} can't be used by {}", consumer.user);
                continue;
            };
            let mut json = json.clone();
            // It is not in the body when the URL sets it.
            if api == Api::OpenAi || json.get("model").is_some() {
                json["model"] = json!(name);
            }
            let body = Bytes::from(json.to_string());
            let outgoing = match self.check_access(consumer, model, time) {
                Ok(()) => self.prepare(api, model, consumer, &body, &json).await,
                Err(refusal) => Err(refusal),
            };
            match outgoing {
                Ok(outgoing) => return Some(outgoing),
                Err(refusal) => {
                    warn!("Fallback model {name} refused to {}: {refusal}", consumer.user);
                }
            }
        }
        None
    }
}

async fn respond_json(session: &mut Session, body: &Value) -> Result<()> {
    let mut response = ResponseHeader::build(200, None)?;
    response.insert_header(header::CONTENT_TYPE, "application/json")?;
    send(session, response, body.to_string().into()).await
}

impl BurgonetGateway {
    /// Answers a request, or breaks the connection if it returns an error.
    pub async fn answer(&self, session: &mut Session, ctx: &mut GatewayContext) -> Result<()> {
        let path = session.req_header().uri.path().to_owned();
        let location = self.conf.models.iter().find(|m| m.location == path);
        if location.is_none() && self.respond_mcp_metadata(session, &path).await? {
            return Ok(());
        }
        if location.is_none() && self.mcp.is_path(&path) {
            // Never in the text log
            ctx.keep_response = self.conf.audit.content == Some(ContentMode::Full);
            self.handle_mcp(session, ctx, &path).await?;
            return Ok(());
        }

        // CORS preflight
        if session.req_header().method == Method::OPTIONS {
            let mut response = ResponseHeader::build(200, None)?;
            insert_cors_headers(&mut response)?;
            response.insert_header("Access-Control-Max-Age", "86400")?; // 24 hours
            response.insert_header(header::CONTENT_LENGTH, 0)?;
            session.write_response_header(Box::new(response), true).await?;
            return Ok(());
        }

        if path == "/" {
            self.respond_locations(session).await?;
            return Ok(());
        }

        // Before the unified API: a location may already have one of its paths.
        let is_unified = location.is_none() && path.starts_with("/v1/");
        let api = if is_unified { Api::OpenAi } else { Api::Native };
        match self.serve(session, ctx, api, location).await {
            Ok(()) => Ok(()),
            Err(Failure::Refused(refusal)) => {
                let user = ctx.consumer.as_ref().map_or("unknown", |consumer| &consumer.user);
                warn!("Request of {user} on {path} refused: {refusal}");
                ctx.refusal = refusal.reason;
                let detail = refusal.detail.as_deref().unwrap_or(refusal.message());
                ctx.detail = Some(detail.to_owned());
                refusal.send(session, api).await?;
                Ok(())
            }
            Err(Failure::Broken(e)) => Err(e),
        }
    }

    /// Counts and audits a request, once it is over.
    pub async fn record(&self, session: &Session, ctx: &mut GatewayContext, status: u16) {
        let path = session.req_header().uri.path();
        let is_public = path == "/" || self.mcp_metadata_path(path).is_some();
        if is_public || session.req_header().method == Method::OPTIONS {
            return;
        }

        let trace = ctx.mcp.take();
        // They only keep the sessions open.
        let is_ping = |trace: &mcp::Trace| trace.method.as_deref() == Some("ping");
        if ctx.refusal.is_none() && trace.as_ref().is_some_and(is_ping) {
            return;
        }

        let tally = ctx.tally;
        self.req_metric.inc();
        self.input_tokens.inc_by(tally.input);
        self.output_tokens.inc_by(tally.output);

        let prices = ctx.model.as_ref().and_then(|model| model.prices.as_ref());
        let cost = prices.map(|prices| prices.cost(&tally));
        if let (Some(consumer), Some(model)) = (&ctx.consumer, &ctx.model)
            && tally.input + tally.output > 0
        {
            let (db, consumer, model, time) =
                (self.db.clone(), consumer.clone(), model.model_name.clone(), ctx.time);
            // Commits wait for the disk.
            let update = tokio::task::spawn_blocking(move || {
                add_usage(&db, &consumer, &model, time, &tally, cost.unwrap_or(Amount(0)))
            });
            match update.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => error!("Failed to update usage: {e:#}"),
                Err(e) => error!("Failed to update usage: {e}"),
            }
        }

        let (request, response) =
            (std::mem::take(&mut ctx.request_body), std::mem::take(&mut ctx.response_body).into());
        let content = match ctx.refusal {
            // It must not be found in the logs either.
            Some(audit::Refusal::Pii | audit::Refusal::CheckUnavailable) => None,
            _ if trace.is_some() && self.conf.audit.content.is_none() => None,
            _ if ctx.is_private => None,
            _ if ctx.anonymized => Some(Content::Anonymized { request, response }),
            _ => Some(Content::Original { request, response }),
        };
        let header =
            |name: &str| Some(session.req_header().headers.get(name)?.to_str().ok()?.to_owned());
        let consumer = ctx.consumer.take().unwrap_or_default();
        let event = if trace.is_some() { audit::Event::McpRequest } else { audit::Event::Request };
        let trace = trace.unwrap_or_default();
        self.audit.record(Record {
            event,
            server: trace.server,
            method: trace.method,
            target: trace.target,
            request_id: ctx.request_id.to_string(),
            user: Some(consumer.user).filter(|user| !user.is_empty()),
            groups: consumer.groups,
            location: path.to_owned(),
            requested_model: ctx.requested_model.take(),
            model: ctx.model.take().map(|model| model.model_name),
            status,
            refusal: ctx.refusal,
            detail: ctx.detail.take(),
            input_tokens: tally.input,
            output_tokens: tally.output,
            cost,
            duration_ms: ctx.start.elapsed().as_millis() as u64,
            client: session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()),
            traceparent: header("traceparent").filter(|value| audit::is_trace_parent(value)),
            content,
            ..Default::default()
        });
    }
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
