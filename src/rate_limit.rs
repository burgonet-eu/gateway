// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::config::Quota;
use crate::groups::Consumer;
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

/// Counts the request to the model and checks it against the `max_requests` quotas.
///
/// Requests refused by the quotas of the user don't count for their groups.
pub fn check_rate_limits(
    consumer: &Consumer,
    model: &str,
    quotas: &[Quota],
) -> Result<(), LimitExceeded> {
    for owner in consumer.owners() {
        let current_second = PER_SECOND.observe(&(owner, model), 1);
        let current_minute = PER_MINUTE.observe(&(owner, model), 1);

        let applicable = quotas.iter().filter(|q| q.applies_to(owner));
        for max in applicable.filter_map(|q| q.max_requests.as_ref()) {
            for (limit, current, reset_seconds) in
                [(max.second, current_second, 1), (max.minute, current_minute, 60)]
            {
                if limit > 0 && current > limit as isize {
                    return Err(LimitExceeded { limit, reset_seconds });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_counted_by_model_and_group() {
        let quotas: Vec<Quota> = serde_yaml::from_str(
            "[{max_requests: {minute: 1}}, {group: team, max_requests: {minute: 2}}]",
        )
        .unwrap();
        let check = |user: &str, model: &str| {
            let consumer = Consumer { user: user.into(), groups: vec!["team".into()] };
            check_rate_limits(&consumer, model, &quotas).map_err(|e| e.limit)
        };
        assert_eq!(check("alice", "a"), Ok(()));
        assert_eq!(check("alice", "a"), Err(1));
        assert_eq!(check("alice", "b"), Ok(()));
        assert_eq!(check("bob", "a"), Ok(()));
        assert_eq!(check("carol", "a"), Err(2));
    }
}
