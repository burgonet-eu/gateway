// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::app::echo::HttpEchoApp;
use pingora::services::listening::Service;

pub fn echo_service_http() -> Service<HttpEchoApp> {
    Service::new("Echo Service HTTP".to_string(), HttpEchoApp)
}
