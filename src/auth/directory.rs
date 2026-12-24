// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Asks the groups of a user to the directory of the company, when they are not in
//! its token. How to ask is given by an extension, see docs/extensions.md.
use super::config::OidcConf;
use super::oidc::has_groups;
use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use log::warn;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(10);
/// How long somebody who leaves a group can keep its rights.
const FRESH: Duration = Duration::from_secs(300);
/// The groups are still used for this time if the directory doesn't answer.
const USABLE: Duration = Duration::from_secs(3600);
const PAUSE_AFTER_FAILURE: Duration = Duration::from_secs(30);
const MAX_USERS: usize = 10_000;

/// Finds the groups of the users in a directory.
#[async_trait]
pub trait GroupLookup: Send + Sync {
    /// Groups of the user described by the claims of a verified token, with the same
    /// values as in the claim that they replace. `None` if the directory doesn't know this
    /// account, which is then refused.
    ///
    /// The answer is kept for 5 minutes. After an error or 10 seconds, the previous one is
    /// used for an hour at most. The error is logged: it must not contain any secret.
    async fn groups(&self, claims: &Value) -> Result<Option<Vec<String>>>;
}

#[derive(Clone)]
struct Known {
    groups: Option<Vec<String>>,
    /// In seconds, as in the tokens
    time: u64,
    asked: Instant,
    /// When to ask again.
    renew: Instant,
}

/// Held while the groups of this user are asked: its other requests wait for them.
type Entry = Arc<tokio::sync::Mutex<Option<Known>>>;

pub struct Directory {
    lookup: Arc<dyn GroupLookup>,
    users: Mutex<HashMap<String, Entry>>,
}

impl Directory {
    pub fn new(lookup: Arc<dyn GroupLookup>) -> Self {
        Self { lookup, users: Mutex::default() }
    }

    /// Adds the groups to the claims of a verified token, if they are not there.
    pub async fn complete(&self, conf: &OidcConf, claims: &mut Value) -> Result<()> {
        let Some(name) = conf.groups_claim.as_ref().filter(|name| !has_groups(claims, name)) else {
            return Ok(());
        };
        let Known { groups: Some(groups), time, .. } = self.find(claims).await? else {
            return Ok(());
        };
        let claims = claims.as_object_mut().context("invalid claims")?;
        claims.remove("_claim_names");
        claims.remove("hasgroups");
        claims.insert(name.clone(), json!(groups));
        // These groups can be more recent than the token.
        claims.insert("iat".to_owned(), json!(time));
        Ok(())
    }

    fn entry(&self, user: &str) -> Entry {
        let mut users = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        if users.len() >= MAX_USERS && !users.contains_key(user) {
            // Those in use are kept.
            users.retain(|_, entry| {
                entry.try_lock().map_or(true, |known| {
                    known.as_ref().is_some_and(|known| known.asked.elapsed() < FRESH)
                })
            });
        }
        users.entry(user.to_owned()).or_default().clone()
    }

    async fn find(&self, claims: &Value) -> Result<Known> {
        let user = claims["sub"].as_str().context("no claim \"sub\" in the token")?;
        let entry = self.entry(user);
        let mut entry = entry.lock().await;
        if let Some(known) = entry.as_ref().filter(|known| Instant::now() < known.renew) {
            return Ok(known.clone());
        }
        let time = chrono::Utc::now().timestamp().unsigned_abs();
        let answer = tokio::time::timeout(TIMEOUT, self.lookup.groups(claims))
            .await
            .unwrap_or_else(|_| Err(anyhow!("no answer after {} seconds", TIMEOUT.as_secs())))
            .context("Groups of a user not found in the directory");
        let now = Instant::now();
        let known = match (answer, entry.take()) {
            (Ok(groups), _) => Known { groups, time, asked: now, renew: now + FRESH },
            (Err(e), Some(known)) if known.asked.elapsed() < USABLE => {
                warn!("{e:#}. The previous ones are used");
                Known { renew: now + PAUSE_AFTER_FAILURE, ..known }
            }
            (Err(e), _) => return Err(e),
        };
        *entry = Some(known.clone());
        Ok(known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[derive(Default)]
    struct Mock {
        calls: AtomicUsize,
        is_down: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl GroupLookup for Mock {
        async fn groups(&self, claims: &Value) -> Result<Option<Vec<String>>> {
            let call = self.calls.fetch_add(1, SeqCst);
            tokio::time::sleep(Duration::from_millis(10)).await;
            anyhow::ensure!(!self.is_down.load(SeqCst), "down");
            Ok((claims["sub"] != "app").then(|| vec![format!("g{call}")]))
        }
    }

    fn conf() -> OidcConf {
        serde_yaml::from_str(
            "{issuer: 'https://idp', client_id: a, roles: {}, groups_claim: groups}",
        )
        .unwrap()
    }

    async fn complete(directory: &Directory, mut claims: Value) -> Result<Value> {
        directory.complete(&conf(), &mut claims).await?;
        Ok(claims)
    }

    #[tokio::test(start_paused = true)]
    async fn only_asked_when_needed() {
        let mock = Arc::new(Mock::default());
        let directory = Directory::new(mock.clone());
        for present in [json!(["a"]), json!([]), json!("a")] {
            let claims = json!({"sub": "bob", "iat": 7, "groups": present});
            assert_eq!(complete(&directory, claims.clone()).await.unwrap(), claims);
        }
        assert_eq!(mock.calls.load(SeqCst), 0);

        // Too many groups, or none in the tokens
        let too_many = json!({"sub": "bob", "iat": 7, "_claim_names": {"groups": "src1"}});
        let hidden = json!({"sub": "bob", "iat": 7, "hasgroups": true});
        let absent = json!({"sub": "bob", "iat": 7});
        let (a, b, c) = tokio::join!(
            complete(&directory, too_many),
            complete(&directory, hidden),
            complete(&directory, absent.clone())
        );
        for claims in [a, b, c] {
            let claims = claims.unwrap();
            assert_eq!(claims["groups"], json!(["g0"]));
            assert!(claims["iat"].as_u64().unwrap() > 7);
            assert!(claims.get("_claim_names").is_none() && claims.get("hasgroups").is_none());
        }
        assert_eq!(mock.calls.load(SeqCst), 1);

        tokio::time::advance(FRESH).await;
        assert_eq!(complete(&directory, absent).await.unwrap()["groups"], json!(["g1"]));
        // Another user, that the directory doesn't know
        let app = json!({"sub": "app", "iat": 7});
        assert_eq!(complete(&directory, app.clone()).await.unwrap(), app);
        assert!(complete(&directory, json!({"iat": 7})).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn outage() {
        let mock = Arc::new(Mock::default());
        let directory = Directory::new(mock.clone());
        let bob = json!({"sub": "bob"});
        let groups = async || complete(&directory, bob.clone()).await.map(|c| c["groups"].clone());
        assert_eq!(groups().await.unwrap(), json!(["g0"]));
        mock.is_down.store(true, SeqCst);
        tokio::time::advance(FRESH).await;
        assert_eq!(groups().await.unwrap(), json!(["g0"]));
        assert_eq!(groups().await.unwrap(), json!(["g0"]));
        assert_eq!(mock.calls.load(SeqCst), 2);
        tokio::time::advance(USABLE).await;
        assert!(groups().await.is_err());
        // Nobody knows the groups of alice.
        assert!(complete(&directory, json!({"sub": "alice"})).await.is_err());
        mock.is_down.store(false, SeqCst);
        assert!(groups().await.is_ok());
    }
}
