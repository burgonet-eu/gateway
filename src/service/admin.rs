// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::app::admin::HttpAdminApp;
use pingora::services::listening::Service;

pub fn admin_service_http(app: HttpAdminApp) -> Service<HttpAdminApp> {
    Service::new("Admin Service HTTP".to_string(), app)
}
