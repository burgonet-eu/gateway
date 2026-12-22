// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::config::{Quota, QuotaPeriod};
use crate::db::{MODEL_USAGE, USAGE};
use crate::groups::Consumer;
use crate::rate_limit::LimitExceeded;
use anyhow::Result;
use chrono::{DateTime, Utc};
use redb::{Database, ReadableDatabase, ReadableTable};

struct Period {
    prefix: &'static str,
    /// strftime format of the time bucket.
    format: &'static str,
    seconds: u64,
    limit: fn(&QuotaPeriod) -> u64,
}

const PERIODS: [Period; 5] = [
    Period { prefix: "M", format: "%Y%m%d%H%M", seconds: 60, limit: |q| q.minute },
    Period { prefix: "H", format: "%Y%m%d%H", seconds: 3600, limit: |q| q.hour },
    Period { prefix: "d", format: "%Y%m%d", seconds: 86_400, limit: |q| q.day },
    Period { prefix: "W", format: "%Y%W", seconds: 604_800, limit: |q| q.week },
    Period { prefix: "m", format: "%Y%m", seconds: 2_592_000, limit: |q| q.month },
];

impl Period {
    /// Time bucket containing `time`, e.g. `H:2025012917`.
    fn bucket(&self, time: DateTime<Utc>) -> String {
        format!("{}:{}", self.prefix, time.format(self.format))
    }
}

/// Checks the tokens of the model already used by the user and their groups
/// against the `max_tokens` quotas.
pub fn check_token_limits(
    db: &Database,
    consumer: &Consumer,
    model: &str,
    quotas: &[Quota],
    time: DateTime<Utc>,
) -> Result<Result<(), LimitExceeded>> {
    if quotas.iter().all(|q| q.max_tokens.is_none()) {
        return Ok(Ok(()));
    }

    let table = db.begin_read()?.open_table(MODEL_USAGE)?;
    for period in &PERIODS {
        let bucket = period.bucket(time);
        for (kind, owner) in consumer.owners() {
            let used = table.get((bucket.as_str(), kind, owner, model))?.map_or(0, |tokens| {
                let (input, output) = tokens.value();
                input + output
            });
            let applicable = quotas.iter().filter(|q| q.applies_to((kind, owner)));
            for max in applicable.filter_map(|q| q.max_tokens.as_ref()) {
                let limit = (period.limit)(max);
                if limit > 0 && used > limit {
                    return Ok(Err(LimitExceeded { limit, reset_seconds: period.seconds }));
                }
            }
        }
    }
    Ok(Ok(()))
}

/// Adds the tokens of a request to the counters of the user and of their groups.
///
/// Counters are read and written in the same transaction, so concurrent
/// requests are all accounted for.
pub fn add_usage(
    db: &Database,
    consumer: &Consumer,
    model: &str,
    time: DateTime<Utc>,
    input_tokens: u64,
    output_tokens: u64,
) -> Result<()> {
    let txn = db.begin_write()?;
    {
        let mut totals = txn.open_table(USAGE)?;
        let mut by_model = txn.open_table(MODEL_USAGE)?;
        for period in &PERIODS {
            let bucket = period.bucket(time);
            for (direction, tokens) in [("in", input_tokens), ("out", output_tokens)] {
                let key = format!("{bucket}:{}:{direction}", consumer.user);
                let used = totals.get(key.as_str())?.map_or(0, |v| v.value());
                totals.insert(key.as_str(), used + tokens)?;
            }
            for (kind, owner) in consumer.owners() {
                let key = (bucket.as_str(), kind, owner, model);
                let (input, output) = by_model.get(key)?.map_or((0, 0), |v| v.value());
                by_model.insert(key, (input + input_tokens, output + output_tokens))?;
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
        vec![Quota { group, max_tokens: Some(period), max_requests: None }]
    }

    #[test]
    fn total_keys_match_existing_databases() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("test.redb")).unwrap();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        add_usage(&db, &consumer("alice", &["it"]), "gemma2:2b", time, 1, 2).unwrap();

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
            check_token_limits(&db, consumer, model, quotas, time).unwrap()
        };

        std::thread::scope(|s| {
            for _ in 0..5 {
                s.spawn(|| add_usage(&db, &alice, "m", time, 1, 1).unwrap());
            }
        });
        assert_eq!(check(&alice, "m", &quotas, time), Ok(()));

        add_usage(&db, &alice, "m", time, 1, 0).unwrap();
        let exceeded = || Err(LimitExceeded { limit: 10, reset_seconds: 3600 });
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
}
