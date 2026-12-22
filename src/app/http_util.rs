// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Helpers shared by the embedded HTTP applications.
use http::{Response, StatusCode, header};
use log::error;
use pingora::prelude::timeout;
use pingora::protocols::http::ServerSession;
use rust_embed::Embed;
use std::time::Duration;

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BODY_SIZE: usize = 10 * 1024 * 1024;

#[derive(Embed)]
#[folder = "www/"]
struct Asset;

pub fn response(status: StatusCode, content_type: &str, body: Vec<u8>) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .body(body)
        .expect("valid response")
}

pub fn json_response(status: StatusCode, body: &impl serde::Serialize) -> Response<Vec<u8>> {
    let body = serde_json::to_vec(body).expect("serializable body");
    response(status, "application/json", body)
}

pub fn json_error(status: StatusCode, message: &str) -> Response<Vec<u8>> {
    json_response(status, &serde_json::json!({ "error": message }))
}

pub fn is_asset(name: &str) -> bool {
    Asset::get(name).is_some()
}

/// Serves a file embedded from `www/`, if it exists.
pub fn static_asset(name: &str) -> Option<Response<Vec<u8>>> {
    let asset = Asset::get(name)?;
    let content_type = mime_guess::from_path(name).first_or_octet_stream();
    Some(response(StatusCode::OK, content_type.as_ref(), asset.data.into_owned()))
}

/// Reads the whole request body, which may arrive in several chunks.
pub async fn read_body(session: &mut ServerSession) -> Result<Vec<u8>, Response<Vec<u8>>> {
    let read = async {
        let mut body = Vec::new();
        while let Some(chunk) = session.read_request_body().await? {
            if body.len() + chunk.len() > MAX_BODY_SIZE {
                return Ok::<_, Box<pingora::Error>>(None);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    };
    match timeout(READ_TIMEOUT, read).await {
        Ok(Ok(Some(body))) => Ok(body),
        Ok(Ok(None)) => Err(json_error(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large")),
        Ok(Err(e)) => {
            error!("Failed to read request body: {e}");
            Err(json_error(StatusCode::BAD_REQUEST, "Failed to read request body"))
        }
        Err(_) => Err(json_error(StatusCode::REQUEST_TIMEOUT, "Timed out reading request body")),
    }
}
