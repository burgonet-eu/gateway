// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use super::http_util::{read_body, response};
use async_trait::async_trait;
use http::{Response, StatusCode};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;

pub struct HttpEchoApp;

#[async_trait]
impl ServeHttp for HttpEchoApp {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        if session.req_header().uri.path() != "/echo" {
            return response(StatusCode::NOT_FOUND, "text/plain", b"Not Found".to_vec());
        }
        match read_body(session).await {
            Ok(body) if body.is_empty() => {
                response(StatusCode::OK, "text/html", b"no body!".to_vec())
            }
            Ok(body) => response(StatusCode::OK, "text/html", body),
            Err(error) => error,
        }
    }
}
