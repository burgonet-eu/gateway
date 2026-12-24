// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::Quota;
use crate::groups::Consumer;
use crate::storage::SharedState;
use anyhow::Result;

/// A quota that has been exceeded.
#[derive(Debug, PartialEq)]
pub struct LimitExceeded {
    pub limit: u64,
    pub reset_seconds: u64,
}

/// Counts the request to the model and checks it against the `max_requests` quotas.
///
/// Requests refused by the quotas of the user don't count for their groups.
pub async fn check_rate_limits(
    state: &dyn SharedState,
    consumer: &Consumer,
    model: &str,
    quotas: &[Quota],
) -> Result<Result<(), LimitExceeded>> {
    for (kind, name) in consumer.owners() {
        let applicable = quotas.iter().filter(|quota| quota.applies_to((kind, name)));
        let limits: Vec<_> = applicable.filter_map(|quota| quota.max_requests.as_ref()).collect();
        if limits.is_empty() {
            continue;
        }
        // The length tells where the name ends.
        let key = format!("{kind} {} {name} {model}", name.len());
        let (current_second, current_minute) = state.count_request(&key).await?;
        for max in limits {
            for (limit, current, reset_seconds) in
                [(max.second, current_second, 1), (max.minute, current_minute, 60)]
            {
                if limit > 0 && current > limit {
                    return Ok(Err(LimitExceeded { limit, reset_seconds }));
                }
            }
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryState;

    #[tokio::test]
    async fn requests_are_counted_by_model_and_group() {
        let quotas: Vec<Quota> = serde_yaml::from_str(
            "[{max_requests: {minute: 1}}, {group: team, max_requests: {minute: 2}}]",
        )
        .unwrap();
        let state = MemoryState::default();
        let check = async |user: &str, model: &str| {
            let consumer = Consumer { user: user.into(), groups: vec!["team".into()] };
            let result = check_rate_limits(&state, &consumer, model, &quotas).await.unwrap();
            result.map_err(|exceeded| exceeded.limit)
        };
        assert_eq!(check("alice", "a").await, Ok(()));
        assert_eq!(check("alice", "a").await, Err(1));
        assert_eq!(check("alice", "b").await, Ok(()));
        assert_eq!(check("bob", "a").await, Ok(()));
        assert_eq!(check("carol", "a").await, Err(2));
    }
}
