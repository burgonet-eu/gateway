// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Where other modules take part in the requests, on the native locations as on
//! the unified API.
use super::gateway::BurgonetGateway;
use super::reply::Refusal;
use crate::config::ModelConfig;
use crate::cost::Amount;
use crate::groups::Consumer;
use crate::streaming::{Tally, TextFilter};
use bytes::Bytes;
use log::info;
use serde_json::Value;
use std::time::Duration;
use uuid::Uuid;

/// Called when all the checks have accepted a request, before its conversion to
/// the format of the provider.
///
/// `request` is the body sent by the client (an object, or `null` if it is
/// empty) and can be changed. The returned filter is applied to the text of the
/// response, streamed or not. Called again, with the original request, for each
/// fallback model.
pub async fn before_conversion(
    _model: &ModelConfig,
    _consumer: &Consumer,
    _request: &mut Value,
) -> Result<Option<Box<dyn TextFilter>>, Refusal> {
    Ok(None)
}

/// A request and its response, whether it was refused, interrupted or complete.
pub struct Exchange<'a> {
    pub id: Uuid,
    /// Beginning of the request. For the storage of the audit.
    #[allow(dead_code)]
    pub time: chrono::DateTime<chrono::Utc>,
    pub duration: Duration,
    pub path: &'a str,
    /// `None` when the user is unknown.
    pub consumer: Option<&'a Consumer>,
    /// Model really used, or the one requested if none was. `None` if there is
    /// no such model.
    pub model: Option<&'a ModelConfig>,
    /// Sent to the client, 0 if it left before.
    pub status: u16,
    pub tally: Tally,
    pub cost: Amount,
    pub currency: &'a str,
    /// As sent by the client. Empty if the request was refused before reading it.
    pub request_body: Bytes,
    /// As sent to the client. Empty for the errors of the gateway.
    pub response_body: Bytes,
}

/// Called once per request, when it is over and its usage has been recorded.
pub async fn after_exchange(_gateway: &BurgonetGateway, exchange: Exchange<'_>) {
    let Exchange { id, status, tally, .. } = exchange;
    let Some(consumer) = exchange.consumer else { return };
    info!(
        target: "audit",
        "{id} User {:?} accessed location {} (model {}, status {status}, {} + {} tokens, {} {}, {} ms)",
        consumer.user,
        exchange.path,
        exchange.model.map_or("", |model| &model.model_name),
        tally.input,
        tally.output,
        exchange.cost,
        exchange.currency,
        exchange.duration.as_millis(),
    );
    let line = |body: &[u8]| String::from_utf8_lossy(body).replace('\n', "");
    if !exchange.request_body.is_empty() {
        info!(target: "audit", "{id} Request ### {}", line(&exchange.request_body));
    }
    if !exchange.response_body.is_empty() {
        info!(target: "audit", "{id} Response ### {status} {}", line(&exchange.response_body));
    }
}
