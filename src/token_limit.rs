// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tokens and costs used by period, and their quotas.
use crate::config::{Quota, QuotaPeriod};
use crate::cost::Amount;
use crate::groups::{Consumer, Owner};
use crate::rate_limit::LimitExceeded;
use crate::storage::{Storage, Usage, UsageKey, UsageUpdate};
use crate::streaming::Tally;
use anyhow::Result;
use chrono::{DateTime, Utc};

struct Period {
    prefix: &'static str,
    /// strftime format of the time bucket.
    format: &'static str,
    seconds: u64,
}

const PERIODS: [Period; 5] = [
    Period { prefix: "M", format: "%Y%m%d%H%M", seconds: 60 },
    Period { prefix: "H", format: "%Y%m%d%H", seconds: 3600 },
    Period { prefix: "d", format: "%Y%m%d", seconds: 86_400 },
    Period { prefix: "W", format: "%Y%W", seconds: 604_800 },
    Period { prefix: "m", format: "%Y%m", seconds: 2_592_000 },
];

impl Period {
    /// Time bucket containing `time`, e.g. `H:2025012917`.
    fn bucket(&self, time: DateTime<Utc>) -> String {
        format!("{}:{}", self.prefix, time.format(self.format))
    }

    fn limit<T: Copy>(&self, quota: &QuotaPeriod<T>) -> T {
        match self.prefix {
            "M" => quota.minute,
            "H" => quota.hour,
            "d" => quota.day,
            "W" => quota.week,
            _ => quota.month,
        }
    }
}

/// A quota on what has already been used.
#[derive(Debug, PartialEq)]
pub enum UsageExceeded {
    Tokens(LimitExceeded),
    Cost(LimitExceeded),
}

fn usage_key(period: &str, (kind, owner): Owner, model: &str) -> UsageKey {
    let [period, kind, owner, model] = [period, kind, owner, model].map(str::to_owned);
    UsageKey { period, kind, owner, model }
}

/// Checks the tokens and the cost of the model already used by the user and
/// their groups against the `max_tokens` and `max_cost` quotas.
pub async fn check_usage_limits(
    storage: &dyn Storage,
    consumer: &Consumer,
    model: &str,
    quotas: &[Quota],
    time: DateTime<Utc>,
) -> Result<Result<(), UsageExceeded>> {
    if quotas.iter().all(|q| q.max_tokens.is_none() && q.max_cost.is_none()) {
        return Ok(Ok(()));
    }

    let counters = PERIODS.iter().flat_map(|period| consumer.owners().map(move |o| (period, o)));
    let counters: Vec<_> = counters.collect();
    let keys =
        counters.iter().map(|(period, owner)| usage_key(&period.bucket(time), *owner, model));
    let used = storage.usage(keys.collect()).await?;
    for ((period, owner), used) in counters.into_iter().zip(used) {
        let exceeded = |used: u64, limit: u64| {
            let exceeded = LimitExceeded { limit, reset_seconds: period.seconds };
            (limit > 0 && used > limit).then_some(exceeded)
        };
        for quota in quotas.iter().filter(|q| q.applies_to(owner)) {
            if let Some(max) = &quota.max_tokens
                && let Some(exceeded) = exceeded(used.input + used.output, period.limit(max))
            {
                return Ok(Err(UsageExceeded::Tokens(exceeded)));
            }
            if let Some(max) = &quota.max_cost
                && let Some(exceeded) = exceeded(used.cost, period.limit(max).0)
            {
                return Ok(Err(UsageExceeded::Cost(exceeded)));
            }
        }
    }
    Ok(Ok(()))
}

/// What a request adds to the counters of the user and of their groups.
pub fn usage_of(
    consumer: &Consumer,
    model: &str,
    time: DateTime<Utc>,
    tally: &Tally,
    cost: Amount,
) -> UsageUpdate {
    let mut update = UsageUpdate::default();
    let usage = Usage { input: tally.input, output: tally.output, cost: cost.0 };
    for period in &PERIODS {
        let bucket = period.bucket(time);
        for (direction, tokens) in [("in", tally.input), ("out", tally.output)] {
            update.totals.insert(format!("{bucket}:{}:{direction}", consumer.user), tokens);
        }
        for owner in consumer.owners() {
            update.by_model.insert(usage_key(&bucket, owner, model), usage);
        }
    }
    update
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FileStorage;
    use chrono::TimeZone;

    fn storage() -> (tempfile::TempDir, FileStorage) {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::open(&dir.path().join("test.redb")).unwrap();
        (dir, storage)
    }

    fn consumer(user: &str, groups: &[&str]) -> Consumer {
        let groups = groups.iter().map(|g| g.to_string()).collect();
        Consumer { user: user.to_string(), groups }
    }

    fn quota(group: Option<&str>, period: QuotaPeriod) -> Vec<Quota> {
        let group = group.map(str::to_owned);
        vec![Quota { group, max_tokens: Some(period), max_requests: None, max_cost: None }]
    }

    fn tokens(input: u64, output: u64) -> Tally {
        Tally { input, output, ..Default::default() }
    }

    #[tokio::test]
    async fn total_keys_match_existing_databases() {
        let (_dir, storage) = storage();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let alice = consumer("alice", &["it"]);
        let update = usage_of(&alice, "gemma2:2b", time, &tokens(1, 2), Amount(0));
        storage.add_usage(update).await.unwrap();
        let keys: Vec<_> = storage.list_usage("").await.unwrap().totals.into_keys().collect();
        assert_eq!(
            keys,
            [
                "H:2026122210:alice:in",
                "H:2026122210:alice:out",
                "M:202612221023:alice:in",
                "M:202612221023:alice:out",
                "W:202651:alice:in",
                "W:202651:alice:out",
                "d:20261222:alice:in",
                "d:20261222:alice:out",
                "m:202612:alice:in",
                "m:202612:alice:out",
            ]
        );
    }

    #[tokio::test]
    async fn usage_is_accumulated_and_limited() {
        let (_dir, storage) = storage();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let (alice, bob) = (consumer("alice", &["it"]), consumer("bob", &["it", "hr"]));
        let quotas = quota(None, QuotaPeriod { hour: 10, ..Default::default() });
        let check = async |consumer: &Consumer, model: &str, quotas: &[Quota], time| {
            check_usage_limits(&storage, consumer, model, quotas, time).await.unwrap()
        };

        let add = |tally| storage.add_usage(usage_of(&alice, "m", time, &tally, Amount(0)));
        let added = [(); 5].map(|()| add(tokens(1, 1)));
        futures_util::future::join_all(added).await.into_iter().for_each(Result::unwrap);
        assert_eq!(check(&alice, "m", &quotas, time).await, Ok(()));

        add(tokens(1, 0)).await.unwrap();
        let exceeded =
            || Err(UsageExceeded::Tokens(LimitExceeded { limit: 10, reset_seconds: 3600 }));
        assert_eq!(check(&alice, "m", &quotas, time).await, exceeded());
        assert_eq!(check(&alice, "other", &quotas, time).await, Ok(()));
        assert_eq!(check(&bob, "m", &quotas, time).await, Ok(()));
        assert_eq!(check(&alice, "m", &quotas, time + chrono::Duration::hours(1)).await, Ok(()));

        // Shared by the members of the group
        let shared = quota(Some("it"), QuotaPeriod { hour: 10, ..Default::default() });
        assert_eq!(check(&bob, "m", &shared, time).await, exceeded());
        assert_eq!(check(&bob, "other", &shared, time).await, Ok(()));
        assert_eq!(check(&consumer("eve", &["hr"]), "m", &shared, time).await, Ok(()));
        // A user named like a group is not limited by it
        assert_eq!(check(&consumer("it", &[]), "m", &shared, time).await, Ok(()));
    }

    #[tokio::test]
    async fn costs_are_accumulated_and_limited() {
        let (_dir, storage) = storage();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let (alice, bob) = (consumer("alice", &["it"]), consumer("bob", &["it"]));
        let quotas: Vec<Quota> = serde_yaml::from_str(
            "[{max_cost: {day: 0.5}}, {group: it, max_cost: {month: 0.6}}, {max_tokens: {day: 9}}]",
        )
        .unwrap();
        let check = async |consumer: &Consumer, model: &str| {
            check_usage_limits(&storage, consumer, model, &quotas, time).await.unwrap()
        };
        let spend = async |consumer: &Consumer, nanos| {
            let update = usage_of(consumer, "m", time, &tokens(1, 1), Amount(nanos));
            storage.add_usage(update).await.unwrap();
        };
        let exceeded =
            |limit, reset_seconds| Err(UsageExceeded::Cost(LimitExceeded { limit, reset_seconds }));
        spend(&alice, 500_000_000).await;
        assert_eq!(check(&alice, "m").await, Ok(()));
        spend(&alice, 1).await;
        assert_eq!(check(&alice, "m").await, exceeded(500_000_000, 86_400));
        assert_eq!(check(&alice, "other").await, Ok(()));
        assert_eq!(check(&bob, "m").await, Ok(()));
        spend(&bob, 100_000_000).await;
        assert_eq!(check(&bob, "m").await, exceeded(600_000_000, 2_592_000));
    }
}
