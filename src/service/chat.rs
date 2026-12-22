// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::app::chat::HttpChatApp;
use pingora::services::listening::Service;

pub fn chat_service_http() -> Service<HttpChatApp> {
    Service::new("Chat Service HTTP".to_string(), HttpChatApp)
}
