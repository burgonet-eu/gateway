// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Accounts of the users on the MCP servers. Their own ones are always those of
//! the user of the web session, whatever the request says.
use super::{HttpAdminApp, bad_request};
use crate::app::http_util::{json_error, json_response, read_body};
use crate::audit::{Event, Record};
use crate::auth::{Caller, parameter, redirect};
use crate::groups::Consumer;
use crate::mcp::accounts::{Accounts, CALLBACK_PATH, CLIENT_PATH, Callback, LinkError, Row};
use anyhow::Result;
use http::{Response, StatusCode};
use log::{error, warn};
use pingora::protocols::http::ServerSession;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnAccount {
    server: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SomeAccount {
    server: String,
    user: String,
}

pub fn is_endpoint(path: &str) -> bool {
    path == "/mcp/accounts" || path.starts_with("/mcp/accounts/") || path.starts_with(CLIENT_PATH)
}

pub fn failed(e: anyhow::Error) -> Response<Vec<u8>> {
    error!("MCP accounts: {e:#}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

fn not_found() -> Response<Vec<u8>> {
    json_error(StatusCode::NOT_FOUND, "Not Found")
}

impl HttpAdminApp {
    pub(super) async fn serve_accounts(
        &self,
        session: &mut ServerSession,
        caller: &Caller,
    ) -> Response<Vec<u8>> {
        let request = session.req_header();
        let (method, path) = (request.method.clone(), request.uri.path().to_owned());
        let Some(accounts) = self.mcp.accounts() else {
            let is_list = matches!(path.as_str(), "/mcp/accounts" | "/mcp/accounts/all");
            return if method == "GET" && is_list {
                json_response(StatusCode::OK, &json!([]))
            } else {
                not_found()
            };
        };
        if method == "GET"
            && let Some(server) = path.strip_prefix(CLIENT_PATH)
        {
            let description = accounts.client_description(server);
            return description.map_or_else(not_found, |d| json_response(StatusCode::OK, &d));
        }
        let Some(user) = &caller.user else { return not_found() };
        if method == "GET"
            && let Some(server) = path.strip_prefix(CALLBACK_PATH)
        {
            return self.finish_link(session, caller, accounts, server, user).await;
        }

        let body = match method.as_str() {
            "GET" => Vec::new(),
            _ => match read_body(session).await {
                Ok(body) => body,
                Err(response) => return response,
            },
        };
        match (method.as_str(), path.as_str()) {
            ("GET", "/mcp/accounts") => {
                let rows = self.own_accounts(accounts, user).await;
                rows.map_or_else(failed, |rows| json_response(StatusCode::OK, &rows))
            }
            ("GET", "/mcp/accounts/all") => {
                let rows = accounts.list().await;
                rows.map_or_else(failed, |rows| json_response(StatusCode::OK, &rows))
            }
            ("POST", "/mcp/accounts") => {
                let Ok(OwnAccount { server }) = serde_json::from_slice(&body) else {
                    return bad_request("Invalid JSON");
                };
                self.start_link(caller, accounts, &server, user).await
            }
            ("DELETE", "/mcp/accounts") => {
                let Ok(OwnAccount { server }) = serde_json::from_slice(&body) else {
                    return bad_request("Invalid JSON");
                };
                self.unlink(session, accounts, &server, user, user).await
            }
            ("DELETE", "/mcp/accounts/all") => {
                let Ok(SomeAccount { server, user: owner }) = serde_json::from_slice(&body) else {
                    return bad_request("Invalid JSON");
                };
                self.unlink(session, accounts, &server, &owner, user).await
            }
            _ => not_found(),
        }
    }

    /// Accounts that a user can link, and those already linked, even if the user
    /// no longer has access to the server.
    async fn own_accounts(&self, accounts: &Accounts, user: &str) -> Result<Vec<Row>> {
        let consumer = Consumer::load(&*self.storage, user.to_owned()).await?;
        let linkable: Vec<_> = self.mcp.linkable(&consumer).collect();
        let mut rows = Vec::new();
        for server in &linkable {
            rows.push(accounts.describe(server, user).await?);
        }
        let others = accounts.list().await?.into_iter();
        rows.extend(others.filter(|r| r.user == user && !linkable.contains(&r.server.as_str())));
        Ok(rows)
    }

    async fn start_link(
        &self,
        caller: &Caller,
        accounts: &Accounts,
        server: &str,
        user: &str,
    ) -> Response<Vec<u8>> {
        let Some(web_session) = &caller.web_session else {
            // The holder of the secret is not a known person.
            return json_error(
                StatusCode::FORBIDDEN,
                "Log in with your identity provider to link an account",
            );
        };
        let consumer = match Consumer::load(&*self.storage, user.to_owned()).await {
            Ok(consumer) => consumer,
            Err(e) => return failed(e),
        };
        if !self.mcp.linkable(&consumer).any(|name| name == server) {
            return json_error(StatusCode::NOT_FOUND, "Unknown MCP server");
        }
        match accounts.start(server, user, web_session).await {
            Ok(url) => json_response(StatusCode::OK, &json!({ "redirect": url })),
            Err(e) => {
                // The details would tell what the gateway can reach.
                error!("MCP account of {user:?} on {server} not linked: {e:#}");
                let message =
                    "This server can't be linked for now, the log of the gateway says why";
                json_error(StatusCode::BAD_GATEWAY, message)
            }
        }
    }

    /// The user comes back from the provider.
    async fn finish_link(
        &self,
        session: &ServerSession,
        caller: &Caller,
        accounts: &Accounts,
        server: &str,
        user: &str,
    ) -> Response<Vec<u8>> {
        let query = session.req_header().uri.query();
        let callback = Callback {
            code: parameter(query, "code"),
            state: parameter(query, "state"),
            iss: parameter(query, "iss"),
            error: parameter(query, "error"),
        };
        let web_session = caller.web_session.as_deref().unwrap_or_default();
        // Only these words are shown: the answer may have been written by anybody.
        let result = match accounts.finish(server, user, web_session, callback).await {
            Ok(()) => {
                self.mcp.forget_account(server, user).await;
                self.audit.record(self.link_record(session, Event::McpLink, server, user, user));
                "linked"
            }
            Err(LinkError::Expired) => "expired",
            Err(LinkError::Denied) => "denied",
            Err(LinkError::Failed(e)) => {
                warn!("MCP account of {user:?} on {server} not linked: {e:#}");
                "failed"
            }
        };
        redirect(&format!("/accounts.html?result={result}"))
    }

    async fn unlink(
        &self,
        session: &ServerSession,
        accounts: &Accounts,
        server: &str,
        owner: &str,
        user: &str,
    ) -> Response<Vec<u8>> {
        let record = self.link_record(session, Event::McpUnlink, server, owner, user);
        let audit = self.audit.clone();
        let result =
            accounts.unlink(server, owner, Box::new(move || audit.record_all(vec![record]))).await;
        self.mcp.forget_account(server, owner).await;
        match result {
            Ok(None) => json_error(StatusCode::NOT_FOUND, "No account"),
            Ok(Some(revoked)) => {
                json_response(StatusCode::OK, &json!({"status": "ok", "revoked": revoked}))
            }
            Err(e) => failed(e),
        }
    }

    fn link_record(
        &self,
        session: &ServerSession,
        event: Event,
        server: &str,
        owner: &str,
        user: &str,
    ) -> Record {
        Record {
            event,
            request_id: Uuid::new_v4().to_string(),
            user: Some(user.to_owned()),
            location: "/mcp/accounts".to_owned(),
            server: Some(server.to_owned()),
            target: Some(owner.to_owned()),
            status: 200,
            client: session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()),
            ..Default::default()
        }
    }
}
