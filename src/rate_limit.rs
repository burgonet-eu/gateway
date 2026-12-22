// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::config::Quota;
use pingora_limits::rate::Rate;
use std::sync::LazyLock;
use std::time::Duration;

static PER_SECOND: LazyLock<Rate> = LazyLock::new(|| Rate::new(Duration::from_secs(1)));
static PER_MINUTE: LazyLock<Rate> = LazyLock::new(|| Rate::new(Duration::from_secs(60)));

/// A quota that has been exceeded.
#[derive(Debug, PartialEq)]
pub struct LimitExceeded {
    pub limit: u64,
    pub reset_seconds: u64,
}

/// Counts the request and checks it against the `max_requests` quotas.
pub fn check_rate_limits(user: &str, quotas: &[Quota]) -> Result<(), LimitExceeded> {
    let current_second = PER_SECOND.observe(&user, 1);
    let current_minute = PER_MINUTE.observe(&user, 1);

    for max in quotas.iter().filter_map(|q| q.max_requests.as_ref()) {
        for (limit, current, reset_seconds) in
            [(max.second, current_second, 1), (max.minute, current_minute, 60)]
        {
            if limit > 0 && current > limit as isize {
                return Err(LimitExceeded { limit, reset_seconds });
            }
        }
    }
    Ok(())
}
