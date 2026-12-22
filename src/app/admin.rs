// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use super::http_util::{json_error, json_response, read_body, static_asset};
use crate::auth::{Access, AdminAuth, protect};
use crate::db::{TOKENS, USAGE};
use anyhow::Result;
use async_trait::async_trait;
use http::{Response, StatusCode};
use log::{error, info};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use prometheus::{IntCounter, register_int_counter};
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::Deserialize;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::{Arc, LazyLock};

static REQ_COUNTER: LazyLock<IntCounter> =
    LazyLock::new(|| register_int_counter!("reg_counter", "Number of requests").unwrap());

const MIN_TOKEN_LENGTH: usize = 32;

pub struct HttpAdminApp {
    pub db: Arc<Database>,
    pub auth: AdminAuth,
}

#[derive(Deserialize)]
struct NewTokens {
    /// token -> user
    tokens: HashMap<String, String>,
}

#[derive(Deserialize)]
struct DeletedTokens {
    tokens: Vec<String>,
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
            // The tokens are secrets: only the admins see them until they are stored hashed.
            (_, "/tokens") if *access != Access::All => {
                Ok(json_error(StatusCode::FORBIDDEN, "Forbidden"))
            }
            ("GET", "/tokens") => self.list_tokens(),
            ("POST", "/tokens") => match read_body(session).await {
                Ok(body) => self.create_tokens(&body),
                Err(response) => return response,
            },
            ("DELETE", "/tokens") => match read_body(session).await {
                Ok(body) => self.delete_tokens(&body),
                Err(response) => return response,
            },
            ("GET", path) => {
                if let Some(prefix) = usage_prefix(path) {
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

    fn list_tokens(&self) -> Result<Response<Vec<u8>>> {
        let table = self.db.begin_read()?.open_table(TOKENS)?;
        let mut tokens = Vec::new();
        for entry in table.iter()? {
            let (token, user) = entry?;
            tokens.push(HashMap::from([(token.value().to_owned(), user.value().to_owned())]));
        }
        Ok(json_response(StatusCode::OK, &tokens))
    }

    fn create_tokens(&self, body: &[u8]) -> Result<Response<Vec<u8>>> {
        let Ok(NewTokens { tokens }) = serde_json::from_slice(body) else {
            return Ok(json_error(StatusCode::BAD_REQUEST, "Invalid JSON"));
        };
        if tokens.keys().any(|token| token.len() < MIN_TOKEN_LENGTH) {
            return Ok(json_error(StatusCode::BAD_REQUEST, "Token is too short"));
        }

        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TOKENS)?;
            for (token, user) in &tokens {
                table.insert(token.as_str(), user.as_str())?;
                info!("Token created for user {user}");
            }
        }
        txn.commit()?;
        Ok(json_response(StatusCode::OK, &serde_json::json!({"status": "ok"})))
    }

    fn delete_tokens(&self, body: &[u8]) -> Result<Response<Vec<u8>>> {
        let Ok(DeletedTokens { tokens }) = serde_json::from_slice(body) else {
            return Ok(json_error(StatusCode::BAD_REQUEST, "Invalid JSON"));
        };

        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TOKENS)?;
            for token in &tokens {
                if let Some(user) = table.remove(token.as_str())? {
                    info!("Token of user {} removed", user.value());
                }
            }
        }
        txn.commit()?;
        Ok(json_response(StatusCode::OK, &serde_json::json!({"status": "ok"})))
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
