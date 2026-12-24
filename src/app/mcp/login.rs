// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who uses the MCP servers: with a token of the gateway, or with one given by
//! the identity provider to the MCP client.
use super::{HUB_PATH, PREFIX, shorten};
use crate::app::gateway::BurgonetGateway;
use crate::audit;
use crate::auth::{RESOURCE_METADATA_PATH, TokenError};
use crate::groups;
use crate::mcp::is_server_name;
use crate::mcp::message::{INVALID_REQUEST, Rejection};
use http::{Method, header};
use log::error;
use pingora::http::ResponseHeader;
use pingora::prelude::{Result, Session as HttpSession};

/// Whether a path can be the one of a server: it doesn't tell whether it exists.
fn is_resource(path: &str) -> bool {
    path == HUB_PATH || path.strip_prefix(PREFIX).is_some_and(is_server_name)
}

pub fn bearer(session: &HttpSession) -> Option<&str> {
    let value = session.req_header().headers.get(header::AUTHORIZATION)?;
    value.to_str().ok()?.strip_prefix("Bearer ")
}

impl BurgonetGateway {
    /// Identifies the user of a request at `path`.
    ///
    /// The tokens of the identity provider made for the models are not accepted here.
    /// They give the same names as the web pages, where somebody can already
    /// create tokens of the gateway with their own name: the same name is the
    /// same person.
    pub(super) async fn authenticate_mcp(
        &self,
        session: &HttpSession,
        path: &str,
    ) -> Result<String, Rejection> {
        if let Some(user) = self.authenticate(session).await? {
            return Ok(user);
        }
        let refuse = |status, message: &str| {
            Rejection::refusal(status, INVALID_REQUEST, audit::Refusal::Authentication, message)
        };
        let invalid = || refuse(401, "Missing or invalid token");
        let Some(tokens) = self.mcp.access_tokens().filter(|_| is_resource(path)) else {
            return Err(invalid());
        };
        let token = bearer(session).ok_or_else(invalid)?;
        match tokens.identify(token, path).await {
            Ok(identity) => {
                groups::remember(&*self.backend.storage, &identity).await?;
                Ok(identity.user)
            }
            Err(TokenError::Invalid(reason)) => {
                let detail = Some(format!("Invalid token: {}", shorten(&reason)));
                Err(Rejection { detail, ..invalid() })
            }
            // Another token would not change anything.
            Err(TokenError::Denied(reason)) => {
                let detail = Some(format!("Account refused: {}", shorten(&reason)));
                Err(Rejection { detail, ..refuse(403, "Your account has no access") })
            }
            Err(TokenError::Unavailable(e)) => {
                error!("Access token not checked: {e:#}");
                Err(Rejection::failure(503, "The identity provider is unavailable"))
            }
        }
    }

    /// Tells a client how to log in.
    pub(super) fn mcp_challenge(&self, session: &HttpSession, path: &str) -> String {
        match self.mcp.access_tokens().filter(|_| is_resource(path)) {
            Some(tokens) => {
                tokens.challenge(path, session.req_header().headers.contains_key("authorization"))
            }
            None => "Bearer".to_owned(),
        }
    }

    /// Path of the resource described at `path`, if the clients can log in.
    pub fn mcp_metadata_path<'a>(&self, path: &'a str) -> Option<&'a str> {
        self.mcp.access_tokens()?;
        path.strip_prefix(RESOURCE_METADATA_PATH).filter(|path| is_resource(path))
    }

    /// Answers a request for the description of a resource, which is public.
    /// Returns `false` for the other ones.
    pub async fn respond_mcp_metadata(
        &self,
        session: &mut HttpSession,
        path: &str,
    ) -> Result<bool> {
        let resource = self.mcp_metadata_path(path);
        let (Some(resource), Some(tokens)) = (resource, self.mcp.access_tokens()) else {
            return Ok(false);
        };
        let (status, body) = match session.req_header().method {
            Method::GET => (200, tokens.describe(resource).to_string()),
            Method::OPTIONS => (204, String::new()),
            _ => (405, String::new()),
        };
        let mut response = ResponseHeader::build(status, None)?;
        // For the clients that run in a browser
        response.insert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")?;
        response.insert_header(header::ACCESS_CONTROL_ALLOW_HEADERS, "*")?;
        if status == 200 {
            response.insert_header(header::CONTENT_TYPE, "application/json")?;
        }
        if status != 204 {
            response.insert_header(header::CONTENT_LENGTH, body.len())?;
        }
        session.write_response_header(Box::new(response), body.is_empty()).await?;
        if !body.is_empty() {
            session.write_response_body(Some(body.into()), true).await?;
        }
        Ok(true)
    }
}
