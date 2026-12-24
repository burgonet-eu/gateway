// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::app::chat::HttpChatApp;
use pingora::services::listening::Service;

pub fn chat_service_http() -> Service<HttpChatApp> {
    Service::new("Chat Service HTTP".to_string(), HttpChatApp)
}
