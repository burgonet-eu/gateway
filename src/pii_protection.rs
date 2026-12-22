// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::app::reply::Refusal;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use log::error;
use std::sync::LazyLock;
use std::time::Duration;

static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        // Long documents are slow to analyse on CPU.
        .timeout(Duration::from_secs(120))
        .build()
        .expect("Failed to build HTTP client")
});

/// Asks the PII service whether the body can be forwarded.
///
/// Fails closed: the request is rejected if the service can't give an answer.
pub async fn check_pii_protection(pii_url: &str, request_body: &[u8]) -> Result<(), Refusal> {
    let payload = serde_json::json!({ "text": STANDARD.encode(request_body) });

    let response = CLIENT.post(pii_url).json(&payload).send().await.map_err(|e| {
        error!("Failed to contact PII protection service: {e}");
        Refusal::new(500, "pii_service_error", "Failed to contact PII protection service")
    })?;

    match response.status().as_u16() {
        200 => Ok(()),
        400 => Err(Refusal::new(403, "pii_found", "PII found in request body")),
        status => {
            error!("PII protection service answered with status {status}");
            Err(Refusal::new(403, "pii_service_error", "PII protection service error"))
        }
    }
}
