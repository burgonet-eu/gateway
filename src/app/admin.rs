// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use super::http_util::{json_error, json_response, read_body, static_asset};
use crate::auth::{Access, AdminAuth, protect};
use crate::cost::Amount;
use crate::db::{GROUPS, MODEL_COST, MODEL_USAGE, TOKENS, USAGE};
use crate::{groups, tokens};
use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::{Response, StatusCode};
use log::{error, info};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use prometheus::{IntCounter, register_int_counter};
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::{Arc, LazyLock};

static REQ_COUNTER: LazyLock<IntCounter> =
    LazyLock::new(|| register_int_counter!("reg_counter", "Number of requests").unwrap());

const MIN_TOKEN_LENGTH: usize = 32;

pub struct HttpAdminApp {
    pub db: Arc<Database>,
    pub auth: AdminAuth,
    pub currency: String,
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

#[async_trait]
impl ServeHttp for HttpAdminApp {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        REQ_COUNTER.inc();
        protect(match self.auth.check(session).await {
            ControlFlow::Continue(access) => self.route(session, &access).await,
            ControlFlow::Break(response) => response,
        })
    }
}

impl HttpAdminApp {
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
