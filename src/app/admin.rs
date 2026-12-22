// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

mod accounts;
mod catalogue;

use super::http_util::{json_error, json_response, read_body, static_asset};
use crate::app::mcp::Mcp;
use crate::audit::{Audit, Event, Query, Record};
use crate::auth::{Access, AdminAuth, Caller, protect};
use crate::cost::Amount;
use crate::db::{GROUPS, MODEL_COST, MODEL_USAGE, TOKENS, USAGE};
use crate::mcp::definitions::{self, Choice};
use crate::{groups, tokens};
use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::{Method, Response, StatusCode, header};
use log::{error, info};
use pingora::apps::{HttpPersistentSettings, HttpServerApp, ReusedHttpStream};
use pingora::protocols::http::ServerSession;
use pingora::server::ShutdownWatch;
use prometheus::{IntCounter, register_int_counter};
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use uuid::Uuid;

static REQ_COUNTER: LazyLock<IntCounter> =
    LazyLock::new(|| register_int_counter!("reg_counter", "Number of requests").unwrap());

const MIN_TOKEN_LENGTH: usize = 32;
/// Time left to a client to receive a part of a response.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Records read at once by an export.
const EXPORT_PAGE: usize = 5_000;

pub struct HttpAdminApp {
    pub db: Arc<Database>,
    pub auth: AdminAuth,
    pub currency: String,
    pub audit: Arc<Audit>,
    pub mcp: Arc<Mcp>,
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(task).await?
}

#[derive(Deserialize)]
struct NewTokens {
    /// token -> user
    tokens: HashMap<String, String>,
    /// RFC 3339 date
    expires_at: Option<String>,
}

/// Tokens can be deleted by id, or by value: a leaked token can be revoked.
#[derive(Deserialize)]
struct DeletedTokens {
    ids: Option<HashSet<String>>,
    tokens: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct NewGroups {
    /// user -> groups
    groups: HashMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct DeletedGroups {
    users: Vec<String>,
}

#[derive(Deserialize)]
struct ChosenDefinitions {
    definitions: Vec<Choice>,
}

#[derive(Serialize)]
struct ModelUsage {
    /// Same prefix as the keys of `/usage`.
    period: String,
    time: String,
    /// `user` or `group`
    kind: String,
    name: String,
    model: String,
    input_tokens: u64,
    output_tokens: u64,
    cost: Amount,
    currency: String,
}

fn bad_request(message: &str) -> Response<Vec<u8>> {
    json_error(StatusCode::BAD_REQUEST, message)
}

fn ok() -> Response<Vec<u8>> {
    json_response(StatusCode::OK, &serde_json::json!({"status": "ok"}))
}

/// Prefix of the usage keys of a period, empty for all periods.
fn usage_prefix(path: &str) -> Option<&'static str> {
    Some(match path {
        "/usage" => "",
        "/usage/minutely" => "M:",
        "/usage/hourly" => "H:",
        "/usage/daily" => "d:",
        "/usage/weekly" => "W:",
        "/usage/monthly" => "m:",
        _ => return None,
    })
}

/// Not a `ServeHttp`, which needs the complete response in memory: an export has no limit.
#[async_trait]
impl HttpServerApp for HttpAdminApp {
    async fn process_new_http(
        self: &Arc<Self>,
        mut session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        match session.read_request().await {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => {
                error!("Failed to read a request: {e}");
                return None;
            }
        }
        let keepalive = if *shutdown.borrow() { None } else { Some(60) };
        session.set_keepalive(keepalive);
        session.set_write_timeout(Some(WRITE_TIMEOUT));
        REQ_COUNTER.inc();

        let (response, export) = match self.auth.check(&mut session).await {
            ControlFlow::Break(response) => (response, None),
            ControlFlow::Continue(caller) => match session.req_header().uri.path() {
                "/audit/export" => match self.start_export(&session, &caller).await {
                    Ok((response, export)) => (response, Some(export)),
                    Err(response) => (response, None),
                },
                "/audit" | "/audit/verify" => (self.read_audit(&session, &caller).await, None),
                "/mcp/definitions" if session.req_header().method != Method::GET => {
                    (self.review_definitions(&mut session, &caller).await, None)
                }
                "/mcp/catalogue" if session.req_header().method == Method::GET => {
                    (self.show_catalogue(&caller), None)
                }
                path if accounts::is_endpoint(path) => {
                    (self.serve_accounts(&mut session, &caller).await, None)
                }
                _ => (self.route(&mut session, &caller.access).await, None),
            },
        };

        // Without `finish`, the connection is closed: the client sees that the export failed.
        if let Err(e) = send(&mut session, protect(response), export).await {
            error!("Failed to send a response: {e:#}");
            return None;
        }
        let settings = HttpPersistentSettings::for_session(&session);
        match session.finish().await {
            Ok(stream) => stream.map(|s| ReusedHttpStream::from_reusable_stream(s, settings)),
            Err(e) => {
                error!("Failed to finish a request: {e}");
                None
            }
        }
    }
}

/// An export in progress, read page by page: a slow client holds neither the memory nor a
/// transaction of the audit.
struct Export {
    audit: Arc<Audit>,
    query: Query,
}

async fn send(
    session: &mut ServerSession,
    response: Response<Vec<u8>>,
    export: Option<Export>,
) -> Result<()> {
    let (parts, body) = response.into_parts();
    session.write_response_header(Box::new(parts.into())).await?;
    if !body.is_empty() {
        session.write_response_body(body.into(), export.is_none()).await?;
    }
    let Some(Export { audit, mut query }) = export else {
        return Ok(());
    };
    loop {
        let (audit, page_query) = (audit.clone(), query.clone());
        let (page, next) = tokio::task::spawn_blocking(move || {
            let page = audit.search(&page_query)?;
            Ok::<_, anyhow::Error>((page_query.format.write(&page.records), page.next))
        })
        .await??;
        session.write_response_body(page.into(), next.is_none()).await?;
        if next.is_none() {
            return Ok(());
        }
        query.before = next;
    }
}

impl HttpAdminApp {
    /// Checks the parameters, and records who reads the audit before anything is shown.
    async fn open_audit(
        &self,
        session: &ServerSession,
        caller: &Caller,
        event: Event,
    ) -> Result<Query, Response<Vec<u8>>> {
        let request = session.req_header();
        if request.method != Method::GET {
            return Err(json_error(StatusCode::NOT_FOUND, "Not Found"));
        }
        let Some(user) = &caller.user else {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "The audit can only be read when admin_auth is configured",
            ));
        };
        let parameters = request.uri.query().unwrap_or_default();
        let query = Query::parse(parameters).map_err(|e| bad_request(&e))?;
        if event == Event::AuditExport && query.limit.is_some() {
            return Err(bad_request("An export has no limit, use a period"));
        }

        let record = Record {
            event,
            request_id: Uuid::new_v4().to_string(),
            user: Some(user.clone()),
            location: request.uri.path().to_owned(),
            detail: Some(parameters.to_owned()),
            status: 200,
            client: session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()),
            ..Default::default()
        };
        let audit = self.audit.clone();
        blocking(move || audit.record_access(record)).await.map_err(|e| {
            error!("Audit not shown: {e:#}");
            json_error(StatusCode::SERVICE_UNAVAILABLE, "This access can't be recorded")
        })?;
        Ok(query)
    }

    async fn read_audit(&self, session: &ServerSession, caller: &Caller) -> Response<Vec<u8>> {
        let verify = session.req_header().uri.path() == "/audit/verify";
        let event = if verify { Event::AuditVerify } else { Event::AuditSearch };
        let query = match self.open_audit(session, caller, event).await {
            Ok(query) => query,
            Err(response) => return response,
        };
        let audit = self.audit.clone();
        let result = blocking(move || {
            Ok(if verify {
                json_response(StatusCode::OK, &audit.verify()?)
            } else {
                json_response(StatusCode::OK, &audit.search(&query)?)
            })
        });
        result.await.unwrap_or_else(|e| {
            error!("Unable to read the audit: {e:#}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
        })
    }

    /// Approves the definitions of MCP servers, or removes them. Recorded before it is done.
    async fn review_definitions(
        &self,
        session: &mut ServerSession,
        caller: &Caller,
    ) -> Response<Vec<u8>> {
        let is_approval = match session.req_header().method {
            Method::POST => true,
            Method::DELETE => false,
            _ => return json_error(StatusCode::NOT_FOUND, "Not Found"),
        };
        let Some(admin) = caller.user.clone() else {
            return json_error(
                StatusCode::FORBIDDEN,
                "Definitions can only be approved when admin_auth is configured",
            );
        };
        let body = match read_body(session).await {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Ok(ChosenDefinitions { definitions }) = serde_json::from_slice(&body) else {
            return bad_request("Invalid JSON");
        };
        if definitions.is_empty() {
            return bad_request("No definition");
        }

        let event = if is_approval { Event::McpApproval } else { Event::McpRemoval };
        let client = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let record = |Choice { server, part, name, fingerprint }: &Choice| Record {
            event,
            request_id: Uuid::new_v4().to_string(),
            user: Some(admin.clone()),
            location: "/mcp/definitions".to_owned(),
            server: Some(server.clone()),
            target: Some(if name.is_empty() { part.to_string() } else { name.clone() }),
            detail: is_approval.then(|| fingerprint.clone()),
            status: 200,
            client,
            ..Default::default()
        };
        let records = definitions.iter().map(record).collect();
        let (db, audit, admin) = (self.db.clone(), self.audit.clone(), admin.clone());
        let result = blocking(move || {
            let record = || audit.record_all(records);
            if is_approval {
                definitions::approve(&db, &definitions, &admin, record)
            } else {
                definitions::remove(&db, &definitions, record).map(|()| true)
            }
        });
        match result.await {
            Ok(true) => ok(),
            Ok(false) => json_error(
                StatusCode::CONFLICT,
                "A definition has changed since you read it, read it again",
            ),
            Err(e) => {
                error!("Definitions not changed: {e:#}");
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
            }
        }
    }

    async fn start_export(
        &self,
        session: &ServerSession,
        caller: &Caller,
    ) -> Result<(Response<Vec<u8>>, Export), Response<Vec<u8>>> {
        let mut query = self.open_audit(session, caller, Event::AuditExport).await?;
        query.limit = Some(EXPORT_PAGE);
        let format = query.format;
        let name = format!("attachment; filename=\"burgonet-audit.{}\"", format.extension());
        let response = Response::builder()
            .header(header::CONTENT_TYPE, format.content_type())
            .header(header::CONTENT_DISPOSITION, name)
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(format.header().into_bytes())
            .expect("valid response");
        Ok((response, Export { audit: self.audit.clone(), query }))
    }

    async fn route(&self, session: &mut ServerSession, access: &Access) -> Response<Vec<u8>> {
        let method = session.req_header().method.clone();
        let path = session.req_header().uri.path().to_owned();

        let result = match (method.as_str(), path.as_str()) {
            ("GET", "/tokens") => self.list_tokens(access),
            ("POST", "/tokens") => match read_body(session).await {
                Ok(body) => self.create_tokens(&body, access),
                Err(response) => return response,
            },
            ("DELETE", "/tokens") => match read_body(session).await {
                Ok(body) => self.delete_tokens(&body, access),
                Err(response) => return response,
            },
            ("GET", "/groups") => self.list_groups(),
            ("GET", "/mcp/definitions") => {
                definitions::list(&self.db).map(|rows| json_response(StatusCode::OK, &rows))
            }
            ("POST", "/groups") => match read_body(session).await {
                Ok(body) => self.set_groups(&body),
                Err(response) => return response,
            },
            ("DELETE", "/groups") => match read_body(session).await {
                Ok(body) => self.delete_groups(&body),
                Err(response) => return response,
            },
            ("GET", path) => {
                if let Some(prefix) = path.strip_suffix("/models").and_then(usage_prefix) {
                    self.list_model_usage(prefix, access)
                } else if let Some(prefix) = usage_prefix(path) {
                    self.list_usage(prefix, access)
                } else {
                    let name = if path == "/" { "index.html" } else { &path[1..] };
                    Ok(static_asset(name)
                        .unwrap_or_else(|| json_error(StatusCode::NOT_FOUND, "Not Found")))
                }
            }
            _ => Ok(json_error(StatusCode::NOT_FOUND, "Not Found")),
        };

        result.unwrap_or_else(|e| {
            error!("{method} {path} failed: {e:#}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
        })
    }

    fn list_tokens(&self, access: &Access) -> Result<Response<Vec<u8>>> {
        let mut tokens = tokens::list(&self.db)?;
        tokens.retain(|token| access.allows_user(&token.user));
        Ok(json_response(StatusCode::OK, &tokens))
    }

    fn create_tokens(&self, body: &[u8], access: &Access) -> Result<Response<Vec<u8>>> {
        let Ok(NewTokens { tokens, expires_at }) = serde_json::from_slice(body) else {
            return Ok(bad_request("Invalid JSON"));
        };
        if tokens.keys().any(|token| token.len() < MIN_TOKEN_LENGTH) {
            return Ok(bad_request("Token is too short"));
        }
        if !tokens.values().all(|user| access.allows_user(user)) {
            return Ok(json_error(
                StatusCode::FORBIDDEN,
                "Tokens can only be created for yourself",
            ));
        }
        let now = Utc::now().timestamp();
        let expires = match expires_at.map(|date| DateTime::parse_from_rfc3339(&date)) {
            None => None,
            Some(Ok(date)) if date.timestamp() > now => Some(date.timestamp()),
            Some(Ok(_)) => return Ok(bad_request("expires_at is in the past")),
            Some(Err(_)) => return Ok(bad_request("expires_at is not a valid RFC 3339 date")),
        };

        let mut created = Vec::new();
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TOKENS)?;
            for (token, user) in &tokens {
                // Inserting an existing token would take it from its user.
                let owned = table
                    .get(&tokens::hash(token))?
                    .is_none_or(|record| access.allows_user(record.value().2));
                if !owned {
                    return Ok(json_error(StatusCode::FORBIDDEN, "Token can't be used"));
                }
                created.push(tokens::insert(&mut table, token, user, Some(now), expires)?);
            }
        }
        txn.commit()?;
        for token in &created {
            info!("Token {} created for user {}", token.id, token.user);
        }
        let body = serde_json::json!({"status": "ok", "tokens": created});
        Ok(json_response(StatusCode::OK, &body))
    }

    fn delete_tokens(&self, body: &[u8], access: &Access) -> Result<Response<Vec<u8>>> {
        let deleted = match serde_json::from_slice(body) {
            Ok(DeletedTokens { ids: None, tokens: None }) | Err(_) => {
                return Ok(bad_request("Invalid JSON"));
            }
            Ok(deleted) => deleted,
        };
        let ids = deleted.ids.unwrap_or_default();

        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TOKENS)?;
            for token in deleted.tokens.unwrap_or_default() {
                let hash = tokens::hash(&token);
                let owned =
                    table.get(&hash)?.is_some_and(|record| access.allows_user(record.value().2));
                if owned && let Some(record) = table.remove(&hash)? {
                    let (id, _, user, ..) = record.value();
                    info!("Token {id} of user {user} removed");
                }
            }
            if !ids.is_empty() {
                table.retain(|_, (id, _, user, ..)| {
                    let removed = ids.contains(id) && access.allows_user(user);
                    if removed {
                        info!("Token {id} of user {user} removed");
                    }
                    !removed
                })?;
            }
        }
        txn.commit()?;
        Ok(ok())
    }

    fn list_groups(&self) -> Result<Response<Vec<u8>>> {
        Ok(json_response(StatusCode::OK, &groups::list(&self.db)?))
    }

    /// Replaces the groups of the given users.
    fn set_groups(&self, body: &[u8]) -> Result<Response<Vec<u8>>> {
        let Ok(NewGroups { groups }) = serde_json::from_slice(body) else {
            return Ok(bad_request("Invalid JSON"));
        };
        if groups.keys().any(|user| user.is_empty()) {
            return Ok(bad_request("User is empty"));
        }
        // Stored as a comma separated list
        let is_valid = |group: &String| !group.trim().is_empty() && !group.contains(',');
        if !groups.values().all(|groups| !groups.is_empty() && groups.iter().all(is_valid)) {
            return Ok(bad_request("Groups must be non-empty names without comma"));
        }

        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(GROUPS)?;
            for (user, groups) in &groups {
                let groups: Vec<_> = groups.iter().map(|group| group.trim()).collect();
                let groups = groups.join(", ");
                table.insert(user.as_str(), groups.as_str())?;
                info!("Groups of user {user} set to {groups}");
            }
        }
        txn.commit()?;
        Ok(ok())
    }

    fn delete_groups(&self, body: &[u8]) -> Result<Response<Vec<u8>>> {
        let Ok(DeletedGroups { users }) = serde_json::from_slice(body) else {
            return Ok(bad_request("Invalid JSON"));
        };
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(GROUPS)?;
            for user in &users {
                if table.remove(user.as_str())?.is_some() {
                    info!("User {user} removed from all groups");
                }
            }
        }
        txn.commit()?;
        Ok(ok())
    }

    fn list_model_usage(&self, prefix: &str, access: &Access) -> Result<Response<Vec<u8>>> {
        let txn = self.db.begin_read()?;
        let (table, costs) = (txn.open_table(MODEL_USAGE)?, txn.open_table(MODEL_COST)?);
        let mut usage = Vec::new();
        for entry in table.iter()? {
            let (key, tokens) = entry?;
            let (bucket, kind, name, model) = key.value();
            if let Some((period, time)) = bucket.split_once(':')
                && bucket.starts_with(prefix)
                && access.allows_counter(kind, name)
            {
                let (input_tokens, output_tokens) = tokens.value();
                usage.push(ModelUsage {
                    period: period.to_owned(),
                    time: time.to_owned(),
                    kind: kind.to_owned(),
                    name: name.to_owned(),
                    model: model.to_owned(),
                    input_tokens,
                    output_tokens,
                    cost: Amount(costs.get(key.value())?.map_or(0, |cost| cost.value())),
                    currency: self.currency.clone(),
                });
            }
        }
        Ok(json_response(StatusCode::OK, &usage))
    }

    fn list_usage(&self, prefix: &str, access: &Access) -> Result<Response<Vec<u8>>> {
        let table = self.db.begin_read()?.open_table(USAGE)?;
        let mut usage = Vec::new();
        for entry in table.iter()? {
            let (key, tokens) = entry?;
            if key.value().starts_with(prefix) && access.allows_usage(key.value()) {
                usage.push(HashMap::from([(key.value().to_owned(), tokens.value())]));
            }
        }
        Ok(json_response(StatusCode::OK, &usage))
    }
}
