// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::config::{Quota, QuotaPeriod};
use crate::db::USAGE;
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
    /// Keys of the input and output counters, e.g. `H:2025012917:alice:in`.
    fn keys(&self, user: &str, time: DateTime<Utc>) -> [String; 2] {
        let bucket = time.format(self.format);
        ["in", "out"].map(|direction| format!("{}:{bucket}:{user}:{direction}", self.prefix))
    }
}

/// Checks the tokens already used by the user against the `max_tokens` quotas.
pub fn check_token_limits(
    db: &Database,
    user: &str,
    quotas: &[Quota],
    time: DateTime<Utc>,
) -> Result<Result<(), LimitExceeded>> {
    if quotas.iter().all(|q| q.max_tokens.is_none()) {
        return Ok(Ok(()));
    }

    let table = db.begin_read()?.open_table(USAGE)?;
    for period in &PERIODS {
        let mut used = 0;
        for key in period.keys(user, time) {
            used += table.get(key.as_str())?.map_or(0, |v| v.value());
        }
        for max in quotas.iter().filter_map(|q| q.max_tokens.as_ref()) {
            let limit = (period.limit)(max);
            if limit > 0 && used > limit {
                return Ok(Err(LimitExceeded { limit, reset_seconds: period.seconds }));
            }
        }
    }
    Ok(Ok(()))
}

/// Adds the tokens of a request to the counters of the user.
///
/// Counters are read and written in the same transaction, so concurrent
/// requests of a user are all accounted for.
pub fn add_usage(
    db: &Database,
    user: &str,
    time: DateTime<Utc>,
    input_tokens: u64,
    output_tokens: u64,
) -> Result<()> {
    let txn = db.begin_write()?;
    {
        let mut table = txn.open_table(USAGE)?;
        for period in &PERIODS {
            for (key, tokens) in period.keys(user, time).iter().zip([input_tokens, output_tokens]) {
                let used = table.get(key.as_str())?.map_or(0, |v| v.value());
                table.insert(key.as_str(), used + tokens)?;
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

    fn quota(period: QuotaPeriod) -> Vec<Quota> {
        vec![Quota { max_tokens: Some(period), max_requests: None }]
    }

    #[test]
    fn keys_match_existing_databases() {
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let keys: Vec<_> = PERIODS.iter().map(|p| p.keys("alice", time)[0].clone()).collect();
        assert_eq!(
            keys,
            [
                "M:202612221023:alice:in",
                "H:2026122210:alice:in",
                "d:20261222:alice:in",
                "W:202651:alice:in",
                "m:202612:alice:in",
            ]
        );
    }

    #[test]
    fn usage_is_accumulated_and_limited() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("test.redb")).unwrap();
        let time = Utc.with_ymd_and_hms(2026, 12, 22, 10, 23, 36).unwrap();
        let quotas = quota(QuotaPeriod { hour: 10, ..Default::default() });

        std::thread::scope(|s| {
            for _ in 0..5 {
                s.spawn(|| add_usage(&db, "alice", time, 1, 1).unwrap());
            }
        });
        assert_eq!(check_token_limits(&db, "alice", &quotas, time).unwrap(), Ok(()));

        add_usage(&db, "alice", time, 1, 0).unwrap();
        let exceeded = LimitExceeded { limit: 10, reset_seconds: 3600 };
        assert_eq!(check_token_limits(&db, "alice", &quotas, time).unwrap(), Err(exceeded));
        assert_eq!(check_token_limits(&db, "bob", &quotas, time).unwrap(), Ok(()));
        let next_hour = time + chrono::Duration::hours(1);
        assert_eq!(check_token_limits(&db, "alice", &quotas, next_hour).unwrap(), Ok(()));
    }
}
