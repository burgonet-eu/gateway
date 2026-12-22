// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.
//! What a user can use on the MCP servers, and how to configure a client.
use super::{HttpAdminApp, accounts::failed};
use crate::app::http_util::{json_error, json_response};
use crate::app::mcp::{HUB_PATH, PREFIX};
use crate::auth::Caller;
use crate::groups::Consumer;
use crate::mcp::{Approval, Kind, McpServer, definitions};
use anyhow::Result;
use http::{Response, StatusCode};
use serde_json::{Value, json};

impl HttpAdminApp {
    /// Always for the user of the request, even for an admin.
    pub(super) fn show_catalogue(&self, caller: &Caller) -> Response<Vec<u8>> {
        let Some(user) = &caller.user else {
            return json_error(
                StatusCode::FORBIDDEN,
                "The catalogue can only be read when admin_auth is configured",
            );
        };
        let catalogue = self.catalogue(user);
        catalogue.map_or_else(failed, |catalogue| json_response(StatusCode::OK, &catalogue))
    }

    fn catalogue(&self, user: &str) -> Result<Value> {
        let consumer = Consumer::load(&self.db, user.to_owned())?;
        let mut servers = Vec::new();
        for server in self.mcp.usable(&consumer) {
            let name = &server.conf.name;
            let account = match server.accounts() {
                Some(accounts) => Some(accounts.describe(name, user)?.status),
                None => None,
            };
            servers.push(json!({
                "name": name,
                "path": format!("{PREFIX}{name}"),
                "is_in_hub": server.has_tools_for(&consumer) && !self.mcp.is_ambiguous(server),
                "account": account,
                "tools": self.known_tools(server, &consumer)?,
            }));
        }
        let mut catalogue = json!({"path": HUB_PATH, "servers": servers});
        if let Some(tokens) = self.mcp.access_tokens() {
            catalogue["url"] = tokens.resource("").into();
            catalogue["login"] = json!({"client_id": tokens.conf().client_id});
        }
        Ok(catalogue)
    }

    /// Approved tools that a user can call. `None` if they depend on the account of
    /// the user: the only definitions known may be those of somebody else.
    fn known_tools(&self, server: &McpServer, consumer: &Consumer) -> Result<Option<Vec<Value>>> {
        if server.accounts().is_some() && server.conf.approval == Approval::Automatic {
            return Ok(None);
        }
        let mut tools = definitions::approved_tools(&self.db, &server.conf.name)?;
        tools.retain(|(name, _)| server.is_allowed(consumer, Kind::Tool, name));
        let describe = |(name, definition): (String, Value)| {
            let title = [&definition["title"], &definition["annotations"]["title"]];
            let title = title.into_iter().find(|title| title.is_string());
            json!({"name": name, "title": title, "description": definition["description"].as_str()})
        };
        Ok(Some(tools.into_iter().map(describe).collect()))
    }
}
