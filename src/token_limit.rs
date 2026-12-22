// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Tokens and costs used by period, and their quotas.
use crate::config::{Quota, QuotaPeriod};
use crate::cost::Amount;
use crate::db::{MODEL_COST, MODEL_USAGE, USAGE};
use crate::groups::Consumer;
use crate::rate_limit::LimitExceeded;
use crate::streaming::Tally;
use anyhow::Result;
use chrono::{DateTime, Utc};
use redb::{Database, ReadableDatabase, ReadableTable};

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

/// Checks the tokens and the cost of the model already used by the user and
/// their groups against the `max_tokens` and `max_cost` quotas.
pub fn check_usage_limits(
    db: &Database,
    consumer: &Consumer,
    model: &str,
    quotas: &[Quota],
    time: DateTime<Utc>,
) -> Result<Result<(), UsageExceeded>> {
    if quotas.iter().all(|q| q.max_tokens.is_none() && q.max_cost.is_none()) {
        return Ok(Ok(()));
    }

    let txn = db.begin_read()?;
    let (tokens, costs) = (txn.open_table(MODEL_USAGE)?, txn.open_table(MODEL_COST)?);
    for period in &PERIODS {
        let bucket = period.bucket(time);
        for (kind, owner) in consumer.owners() {
            let key = (bucket.as_str(), kind, owner, model);
            let used = tokens.get(key)?.map_or(0, |tokens| {
                let (input, output) = tokens.value();
                input + output
            });
            let spent = costs.get(key)?.map_or(0, |cost| cost.value());
            let exceeded = |used: u64, limit: u64| {
                let exceeded = LimitExceeded { limit, reset_seconds: period.seconds };
                (limit > 0 && used > limit).then_some(exceeded)
            };
            for quota in quotas.iter().filter(|q| q.applies_to((kind, owner))) {
                if let Some(max) = &quota.max_tokens
                    && let Some(exceeded) = exceeded(used, period.limit(max))
                {
                    return Ok(Err(UsageExceeded::Tokens(exceeded)));
                }
                if let Some(max) = &quota.max_cost
                    && let Some(exceeded) = exceeded(spent, period.limit(max).0)
                {
                    return Ok(Err(UsageExceeded::Cost(exceeded)));
                }
            }
        }
    }
    Ok(Ok(()))
}

/// Adds the tokens and the cost of a request to the counters of the user and of
/// their groups.
///
/// Counters are read and written in the same transaction, so concurrent
/// requests are all accounted for.
pub fn add_usage(
    db: &Database,
    consumer: &Consumer,
    model: &str,
    time: DateTime<Utc>,
    tally: &Tally,
    cost: Amount,
) -> Result<()> {
    let txn = db.begin_write()?;
    {
        let mut totals = txn.open_table(USAGE)?;
        let mut by_model = txn.open_table(MODEL_USAGE)?;
        let mut costs = txn.open_table(MODEL_COST)?;
        for period in &PERIODS {
            let bucket = period.bucket(time);
            for (direction, tokens) in [("in", tally.input), ("out", tally.output)] {
                let key = format!("{bucket}:{}:{direction}", consumer.user);
                let used = totals.get(key.as_str())?.map_or(0, |v| v.value());
                totals.insert(key.as_str(), used + tokens)?;
            }
            for (kind, owner) in consumer.owners() {
                let key = (bucket.as_str(), kind, owner, model);
                let (input, output) = by_model.get(key)?.map_or((0, 0), |v| v.value());
                by_model.insert(key, (input + tally.input, output + tally.output))?;
                if cost > Amount(0) {
                    let spent = costs.get(key)?.map_or(0, |v| v.value());
                    costs.insert(key, spent.saturating_add(cost.0))?;
                }
            }
        }
    }
    txn.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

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

    #[test]
    fn total_keys_match_existing_databases() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("test.redb")).unwrap();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        add_usage(&db, &consumer("alice", &["it"]), "gemma2:2b", time, &tokens(1, 2), Amount(0))
            .unwrap();

        let table = db.begin_read().unwrap().open_table(USAGE).unwrap();
        let keys: Vec<_> = table.iter().unwrap().map(|e| e.unwrap().0.value().to_owned()).collect();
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

    #[test]
    fn usage_is_accumulated_and_limited() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("test.redb")).unwrap();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let (alice, bob) = (consumer("alice", &["it"]), consumer("bob", &["it", "hr"]));
        let quotas = quota(None, QuotaPeriod { hour: 10, ..Default::default() });
        let check = |consumer: &Consumer, model: &str, quotas: &[Quota], time| {
            check_usage_limits(&db, consumer, model, quotas, time).unwrap()
        };

        std::thread::scope(|s| {
            for _ in 0..5 {
                s.spawn(|| add_usage(&db, &alice, "m", time, &tokens(1, 1), Amount(0)).unwrap());
            }
        });
        assert_eq!(check(&alice, "m", &quotas, time), Ok(()));

        add_usage(&db, &alice, "m", time, &tokens(1, 0), Amount(0)).unwrap();
        let exceeded =
            || Err(UsageExceeded::Tokens(LimitExceeded { limit: 10, reset_seconds: 3600 }));
        assert_eq!(check(&alice, "m", &quotas, time), exceeded());
        assert_eq!(check(&alice, "other", &quotas, time), Ok(()));
        assert_eq!(check(&bob, "m", &quotas, time), Ok(()));
        assert_eq!(check(&alice, "m", &quotas, time + chrono::Duration::hours(1)), Ok(()));

        // Shared by the members of the group
        let shared = quota(Some("it"), QuotaPeriod { hour: 10, ..Default::default() });
        assert_eq!(check(&bob, "m", &shared, time), exceeded());
        assert_eq!(check(&bob, "other", &shared, time), Ok(()));
        assert_eq!(check(&consumer("eve", &["hr"]), "m", &shared, time), Ok(()));
        // A user named like a group is not limited by it
        assert_eq!(check(&consumer("it", &[]), "m", &shared, time), Ok(()));
    }

    #[test]
    fn costs_are_accumulated_and_limited() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("test.redb")).unwrap();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let (alice, bob) = (consumer("alice", &["it"]), consumer("bob", &["it"]));
        let quotas: Vec<Quota> = serde_yaml::from_str(
            "[{max_cost: {day: 0.5}}, {group: it, max_cost: {month: 0.6}}, {max_tokens: {day: 9}}]",
        )
        .unwrap();
        let check =
            |consumer, model| check_usage_limits(&db, consumer, model, &quotas, time).unwrap();
        let spend = |consumer, nanos| {
            add_usage(&db, consumer, "m", time, &tokens(1, 1), Amount(nanos)).unwrap();
        };
        let exceeded =
            |limit, reset_seconds| Err(UsageExceeded::Cost(LimitExceeded { limit, reset_seconds }));
        spend(&alice, 500_000_000);
        assert_eq!(check(&alice, "m"), Ok(()));
        spend(&alice, 1);
        assert_eq!(check(&alice, "m"), exceeded(500_000_000, 86_400));
        assert_eq!(check(&alice, "other"), Ok(()));
        assert_eq!(check(&bob, "m"), Ok(()));
        spend(&bob, 100_000_000);
        assert_eq!(check(&bob, "m"), exceeded(600_000_000, 2_592_000));
    }
}
