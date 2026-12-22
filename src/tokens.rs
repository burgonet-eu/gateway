// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Bearer tokens of the users. Only their SHA-256 is stored: they are random
//! values, long enough not to need a slow hash.
use crate::db::TOKENS;
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use redb::{Database, ReadableDatabase, ReadableTable, Table};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const PREFIX_LENGTH: usize = 6;

/// Id, prefix, user, creation and expiry (seconds since the epoch).
///
/// The creation date of tokens created before version 0.3 is unknown.
pub type TokenRecord = (&'static str, &'static str, &'static str, Option<i64>, Option<i64>);

/// What can be shown of a token.
#[derive(Serialize, PartialEq, Debug)]
pub struct TokenInfo {
    pub id: String,
    pub prefix: String,
    pub user: String,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
}

fn format_time(timestamp: Option<i64>) -> Option<String> {
    let time = DateTime::from_timestamp(timestamp?, 0)?;
    Some(time.to_rfc3339_opts(SecondsFormat::Secs, true))
}

impl TokenInfo {
    fn new(
        (id, prefix, user, created, expires): (&str, &str, &str, Option<i64>, Option<i64>),
    ) -> Self {
        TokenInfo {
            id: id.to_owned(),
            prefix: prefix.to_owned(),
            user: user.to_owned(),
            created_at: format_time(created),
            expires_at: format_time(expires),
        }
    }
}

pub fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Stores the hash of a token, replacing its previous user if it already exists.
pub fn insert(
    table: &mut Table<&'static [u8; 32], TokenRecord>,
    token: &str,
    user: &str,
    created: Option<i64>,
    expires: Option<i64>,
) -> Result<TokenInfo> {
    let id = Uuid::new_v4().to_string();
    let prefix: String = token.chars().take(PREFIX_LENGTH).collect();
    let record = (id.as_str(), prefix.as_str(), user, created, expires);
    table.insert(&hash(token), record)?;
    Ok(TokenInfo::new(record))
}

/// Returns the user of a valid token.
pub fn find_user(db: &Database, token: &str, now: DateTime<Utc>) -> Result<Option<String>> {
    let table = db.begin_read()?.open_table(TOKENS)?;
    let Some(record) = table.get(&hash(token))? else {
        return Ok(None);
    };
    let (_, _, user, _, expires) = record.value();
    let expired = expires.is_some_and(|expires| now.timestamp() >= expires);
    Ok((!expired && !user.is_empty()).then(|| user.to_owned()))
}

/// Lists the tokens by user, oldest first.
pub fn list(db: &Database) -> Result<Vec<TokenInfo>> {
    let table = db.begin_read()?.open_table(TOKENS)?;
    let mut tokens = Vec::new();
    for entry in table.iter()? {
        tokens.push(TokenInfo::new(entry?.1.value()));
    }
    tokens.sort_by(|a, b| (&a.user, &a.created_at, &a.id).cmp(&(&b.user, &b.created_at, &b.id)));
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_tokens_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("test.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TOKENS).unwrap();
            let info = insert(&mut table, "sécret-token", "alice", Some(0), Some(100)).unwrap();
            assert_eq!(info.prefix, "sécret");
            assert_eq!(info.expires_at.unwrap(), "1970-01-01T00:01:40Z");
            insert(&mut table, "eternal-token", "bob", None, None).unwrap();
        }
        txn.commit().unwrap();

        let user =
            |token, now| find_user(&db, token, DateTime::from_timestamp(now, 0).unwrap()).unwrap();
        assert_eq!(user("sécret-token", 99).as_deref(), Some("alice"));
        assert_eq!(user("sécret-token", 100), None);
        assert_eq!(user("eternal-token", 1 << 40).as_deref(), Some("bob"));
        assert_eq!(user("sécret", 0), None);
    }
}
