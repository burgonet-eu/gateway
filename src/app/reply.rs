// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Answers of the gateway itself: errors, and what it needs to write a response.
use crate::convert::{ConvertError, error_body};
use crate::cost::Amount;
use crate::model_access;
use crate::rate_limit::LimitExceeded;
use crate::token_limit::UsageExceeded;
use bytes::Bytes;
use http::header;
use log::error;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use serde_json::{Value, json};
use std::fmt;

const CORS_HEADERS: [(&str, &str); 4] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS"),
    ("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept"),
    ("Access-Control-Expose-Headers", "Content-Length, Content-Range, X-Burgonet-Model"),
];

pub fn insert_cors_headers(response: &mut ResponseHeader) -> Result<()> {
    for (name, value) in CORS_HEADERS {
        response.insert_header(name, value)?;
    }
    Ok(())
}

/// Format spoken with the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    /// The one of the provider, on the location of a model.
    Native,
    /// The one of OpenAI, whatever the provider.
    OpenAi,
}

/// A request that gets an error from the gateway. The error is in the OpenAI
/// format, that the native locations don't send.
#[derive(Debug)]
pub struct Refusal {
    pub status: u16,
    body: Value,
    headers: Vec<(String, String)>,
}

/// Why a request has not been served.
pub enum Failure {
    Refused(Refusal),
    /// The connection with the client is lost, or has to be: a part of the
    /// response has been sent.
    Broken(Box<Error>),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self.body["error"]["message"].as_str().unwrap_or_default();
        write!(f, "{} {message}", self.status)
    }
}

impl Refusal {
    pub fn new(status: u16, code: &str, message: &str) -> Self {
        let kind = match status {
            401 => "authentication_error",
            403 => "permission_error",
            429 => "rate_limit_error",
            400..500 => "invalid_request_error",
            _ => "api_error",
        };
        let body = error_body(message, kind, Value::Null, json!(code));
        Self { status, body, headers: Vec::new() }
    }

    /// The details are only for the log.
    pub fn internal(e: impl fmt::Display) -> Self {
        error!("{e:#}");
        Self::new(500, "internal_error", "Internal server error")
    }

    fn limit(kind: &str, code: &str, limit: String, reset_seconds: u64) -> Self {
        let message = format!("{kind} limit exceeded: {limit} in {reset_seconds} seconds");
        let mut refusal = Self::new(429, code, &message);
        refusal.headers = vec![
            (format!("X-{kind}-Limit-Limit"), limit),
            (format!("X-{kind}-Limit-Remaining"), "0".to_owned()),
            (format!("X-{kind}-Limit-Reset"), reset_seconds.to_string()),
        ];
        refusal
    }

    pub async fn send(self, session: &mut Session, api: Api) -> Result<()> {
        let mut response = ResponseHeader::build(self.status, None)?;
        for (name, value) in self.headers {
            response.insert_header(name, value)?;
        }
        let body = match api {
            Api::Native => Bytes::new(),
            Api::OpenAi => {
                response.insert_header(header::CONTENT_TYPE, "application/json")?;
                self.body.to_string().into()
            }
        };
        // The request may not have been read.
        session.set_keepalive(None);
        send(session, response, body).await
    }
}

/// Sends a whole response.
pub async fn send(session: &mut Session, mut response: ResponseHeader, body: Bytes) -> Result<()> {
    insert_cors_headers(&mut response)?;
    response.insert_header(header::CONTENT_LENGTH, body.len())?;
    session.write_response_header(Box::new(response), body.is_empty()).await?;
    if !body.is_empty() {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

impl From<LimitExceeded> for Refusal {
    fn from(exceeded: LimitExceeded) -> Self {
        let LimitExceeded { limit, reset_seconds } = exceeded;
        Self::limit("Rate", "rate_limit_exceeded", limit.to_string(), reset_seconds)
    }
}

impl From<UsageExceeded> for Refusal {
    fn from(exceeded: UsageExceeded) -> Self {
        let code = "insufficient_quota";
        match exceeded {
            UsageExceeded::Tokens(LimitExceeded { limit, reset_seconds }) => {
                Self::limit("Token", code, limit.to_string(), reset_seconds)
            }
            UsageExceeded::Cost(LimitExceeded { limit, reset_seconds }) => {
                Self::limit("Cost", code, Amount(limit).to_string(), reset_seconds)
            }
        }
    }
}

impl From<model_access::Refusal> for Refusal {
    fn from(refusal: model_access::Refusal) -> Self {
        match refusal {
            model_access::Refusal::Model(name) => {
                Self::new(403, "model_not_allowed", &format!("Model not allowed: {name:?}"))
            }
            model_access::Refusal::InvalidBody(e) => {
                Self::new(400, "invalid_body", &format!("Invalid request body: {e}"))
            }
        }
    }
}

impl From<ConvertError> for Refusal {
    fn from(ConvertError { status, body }: ConvertError) -> Self {
        Self { status, body, headers: Vec::new() }
    }
}

impl From<anyhow::Error> for Refusal {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(e)
    }
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        Self::Refused(e.into())
    }
}

impl From<Box<Error>> for Failure {
    fn from(e: Box<Error>) -> Self {
        Self::Broken(e)
    }
}
