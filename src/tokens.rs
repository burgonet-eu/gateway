// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bearer tokens of the users. Only their SHA-256 is stored: they are random
//! values, long enough not to need a slow hash.
use crate::storage::{Hash, Storage, TokenRecord};
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const PREFIX_LENGTH: usize = 6;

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

impl From<TokenRecord> for TokenInfo {
    fn from(token: TokenRecord) -> Self {
        TokenInfo {
            id: token.id,
            prefix: token.prefix,
            user: token.user,
            created_at: format_time(token.created),
            expires_at: format_time(token.expires),
        }
    }
}

pub fn hash(token: &str) -> Hash {
    Sha256::digest(token.as_bytes()).into()
}

/// What to store for a new token.
pub fn new(
    token: &str,
    user: &str,
    created: Option<i64>,
    expires: Option<i64>,
) -> (Hash, TokenRecord) {
    let id = Uuid::new_v4().to_string();
    let prefix = token.chars().take(PREFIX_LENGTH).collect();
    (hash(token), TokenRecord { id, prefix, user: user.to_owned(), created, expires })
}

/// Returns the user of a valid token.
pub async fn find_user(
    storage: &dyn Storage,
    token: &str,
    now: DateTime<Utc>,
) -> Result<Option<String>> {
    let Some(token) = storage.token(&hash(token)).await? else {
        return Ok(None);
    };
    let expired = token.expires.is_some_and(|expires| now.timestamp() >= expires);
    Ok((!expired && !token.user.is_empty()).then_some(token.user))
}

/// Lists the tokens by user, oldest first.
pub async fn list(storage: &dyn Storage) -> Result<Vec<TokenInfo>> {
    let tokens = storage.tokens().await?.into_iter();
    let mut tokens: Vec<TokenInfo> = tokens.map(|(_, token)| token.into()).collect();
    tokens.sort_by(|a, b| (&a.user, &a.created_at, &a.id).cmp(&(&b.user, &b.created_at, &b.id)));
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FileStorage;

    #[tokio::test]
    async fn expired_tokens_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::open(&dir.path().join("test.redb")).unwrap();
        let secret = new("sécret-token", "alice", Some(0), Some(100));
        let info = TokenInfo::from(secret.1.clone());
        assert_eq!(info.prefix, "sécret");
        assert_eq!(info.expires_at.unwrap(), "1970-01-01T00:01:40Z");
        let tokens = vec![secret, new("eternal-token", "bob", None, None)];
        assert!(storage.insert_tokens(tokens, None).await.unwrap());

        let user = async |token, now| {
            find_user(&storage, token, DateTime::from_timestamp(now, 0).unwrap()).await.unwrap()
        };
        assert_eq!(user("sécret-token", 99).await.as_deref(), Some("alice"));
        assert_eq!(user("sécret-token", 100).await, None);
        assert_eq!(user("eternal-token", 1 << 40).await.as_deref(), Some("bob"));
        assert_eq!(user("sécret", 0).await, None);
    }
}
