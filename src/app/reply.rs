// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Answers of the gateway itself: errors, and what it needs to write a response.
use crate::anonymize;
use crate::audit;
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
    /// `None` if the gateway or the provider failed.
    pub reason: Option<audit::Refusal>,
    /// For the log and the audit, instead of the message.
    pub detail: Option<Box<str>>,
    body: Value,
    headers: Vec<(String, String)>,
}

/// Reason of a refusal for the audit, from the code given to the client.
fn reason(code: &str) -> Option<audit::Refusal> {
    use audit::Refusal::*;
    Some(match code {
        "invalid_api_key" | "account_not_allowed" => Authentication,
        "unknown_url" => Location,
        "group_not_allowed" => Group,
        "rate_limit_exceeded" => RateLimit,
        "insufficient_quota" => TokenLimit,
        "model_not_allowed" | "model_not_found" => Model,
        "invalid_body" | "missing_required_parameter" | "request_too_large" => InvalidBody,
        "content_not_allowed" => Blacklist,
        "pii_found" => Pii,
        "pii_service_error" => CheckUnavailable,
        _ => return None,
    })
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
        write!(f, "{} {}", self.status, self.detail.as_deref().unwrap_or(self.message()))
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
        Self { status, reason: reason(code), detail: None, body, headers: Vec::new() }
    }

    /// What the client is told.
    pub fn message(&self) -> &str {
        self.body["error"]["message"].as_str().unwrap_or_default()
    }

    /// Whether the content may be sent to a model of the company, but not to this one.
    pub fn is_about_content(&self) -> bool {
        use audit::Refusal::*;
        matches!(self.reason, Some(Blacklist | Pii | CheckUnavailable))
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
                let limit = Amount(limit).to_string();
                let refusal = Self::limit("Cost", code, limit, reset_seconds);
                Self { reason: Some(audit::Refusal::Quota), ..refusal }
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
        // The request can't be converted, or else the response.
        let reason = (400..500).contains(&status).then_some(audit::Refusal::InvalidBody);
        Self { status, reason, detail: None, body, headers: Vec::new() }
    }
}

impl From<anonymize::Refusal> for Refusal {
    fn from(refusal: anonymize::Refusal) -> Self {
        let code = match refusal {
            anonymize::Refusal::Blocked(_) | anonymize::Refusal::Attachment(_) => "pii_found",
            anonymize::Refusal::TooLarge | anonymize::Refusal::Unavailable => "pii_service_error",
        };
        Self::new(refusal.status(), code, &refusal.to_string())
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
