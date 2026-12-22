// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use super::http_util::{json_error, static_asset};
use async_trait::async_trait;
use http::{Response, StatusCode};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use prometheus::{IntCounter, register_int_counter};
use std::sync::LazyLock;

static REQ_COUNTER: LazyLock<IntCounter> =
    LazyLock::new(|| register_int_counter!("chat_req_counter", "Number of chat requests").unwrap());

pub struct HttpChatApp;

#[async_trait]
impl ServeHttp for HttpChatApp {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        REQ_COUNTER.inc();

        let request = session.req_header();
        let asset = match (request.method.as_str(), request.uri.path()) {
            ("GET", "/") => static_asset("chat.html"),
            ("GET", path) => static_asset(path.trim_start_matches('/')),
            _ => None,
        };
        asset.unwrap_or_else(|| json_error(StatusCode::NOT_FOUND, "Not Found"))
    }
}
