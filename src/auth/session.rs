// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sessions and pending logins, kept in the shared state of the instances.
use super::policy::Identity;
use crate::crypto;
use crate::storage::{Entry, SharedState, WhenFull, hex};
use anyhow::{Result, ensure};
use openidconnect::CsrfToken;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

/// Random value of 256 bits, in URL-safe base64.
pub fn random_id() -> String {
    CsrfToken::new_random_len(32).into_secret()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub identity: Identity,
    /// To be sent in the `X-CSRF-Token` header of the requests that change something.
    pub csrf_token: String,
    /// Logged in with the identity provider, not with the shared secret.
    pub is_person: bool,
}

/// Values stored under a random id for a limited time.
///
/// Only the hash of the id is stored, and it is also the key of the value: who reads the
/// database can use neither.
pub struct Store<T> {
    state: Arc<dyn SharedState>,
    kind: &'static str,
    lifetime: Duration,
    /// By owner
    capacity: usize,
    values: PhantomData<fn() -> T>,
}

/// Derived from an id, which has enough random bits not to need a slow hash.
fn derive(kind: &str, purpose: &str, id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in ["burgonet entry v1", kind, purpose, id] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

impl<T: Serialize + DeserializeOwned> Store<T> {
    pub fn new(
        state: &Arc<dyn SharedState>,
        kind: &'static str,
        lifetime: Duration,
        capacity: usize,
    ) -> Self {
        Self { state: state.clone(), kind, lifetime, capacity, values: PhantomData }
    }

    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// What identifies an entry in the shared state.
    pub fn stored_id(&self, id: &str) -> String {
        hex(&derive(self.kind, "id", id))
    }

    fn open(&self, id: &str, sealed: Option<Vec<u8>>) -> Result<Option<T>> {
        let Some(sealed) = sealed else { return Ok(None) };
        let value = crypto::open(&derive(self.kind, "key", id), &[], &sealed)?;
        Ok(Some(serde_json::from_slice(&value)?))
    }

    /// Returns the id of the new entry. The oldest entry of the owner is dropped when it has
    /// too many of them.
    pub async fn insert(&self, value: &T, owner: &str, scope: &str) -> Result<String> {
        let id = random_id();
        let key = derive(self.kind, "key", &id);
        let entry = Entry {
            kind: self.kind,
            id: self.stored_id(&id),
            owner: owner.to_owned(),
            scope: scope.to_owned(),
            value: crypto::seal(&key, &[], &serde_json::to_vec(value)?)?,
            lifetime: self.lifetime,
        };
        ensure!(self.state.insert(entry, self.capacity, WhenFull::Replace).await?, "not stored");
        Ok(id)
    }

    pub async fn get(&self, id: &str) -> Result<Option<T>> {
        self.open(id, self.state.get(self.kind, &self.stored_id(id), None).await?)
    }

    /// The same, and the entry has its whole lifetime again.
    pub async fn renew(&self, id: &str) -> Result<Option<T>> {
        let lifetime = Some(self.lifetime);
        self.open(id, self.state.get(self.kind, &self.stored_id(id), lifetime).await?)
    }

    /// Removes the entry: it can be taken only once.
    pub async fn take(&self, id: &str) -> Result<Option<T>> {
        self.open(id, self.state.take(self.kind, &self.stored_id(id)).await?)
    }

    pub async fn remove_all(&self, owner: &str, scope: &str) -> Result<()> {
        self.state.remove_all(self.kind, owner, scope).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryState;

    fn store(lifetime: Duration, capacity: usize) -> Store<String> {
        let state: Arc<dyn SharedState> = Arc::new(MemoryState::default());
        Store::new(&state, "test", lifetime, capacity)
    }

    #[tokio::test]
    async fn entries_expire_and_are_taken_once() {
        let store = store(Duration::from_secs(60), 10);
        let a = "a".to_owned();
        let id = store.insert(&a, "", "").await.unwrap();
        assert!(id.len() >= 43);
        assert_eq!(store.get(&id).await.unwrap().as_ref(), Some(&a));
        assert_eq!(store.renew(&id).await.unwrap().as_ref(), Some(&a));
        assert_eq!(store.take(&id).await.unwrap().as_ref(), Some(&a));
        assert_eq!(store.take(&id).await.unwrap(), None);
        assert_eq!(store.get(&id).await.unwrap(), None);
        assert_eq!(store.get("unknown").await.unwrap(), None);

        let expired = self::store(Duration::ZERO, 10);
        let id = expired.insert(&a, "", "").await.unwrap();
        assert_eq!(expired.get(&id).await.unwrap(), None);
        assert_eq!(expired.take(&id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn neither_the_id_nor_the_value_are_stored() {
        let store = store(Duration::from_secs(60), 10);
        let id = store.insert(&"secret".to_owned(), "", "").await.unwrap();
        let stored_id = store.stored_id(&id);
        assert!(!stored_id.contains(&id));
        let value = store.state.get("test", &stored_id, None).await.unwrap().unwrap();
        assert!(!value.windows(6).any(|part| part == b"secret"));
        assert!(store.get(&stored_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn capacity_is_limited_by_owner() {
        let store = store(Duration::from_secs(60), 2);
        let other = store.insert(&"other".to_owned(), "bob", "x").await.unwrap();
        let mut ids = Vec::new();
        for i in 0..3 {
            ids.push(store.insert(&i.to_string(), "alice", "x").await.unwrap());
        }
        assert_eq!(store.get(&ids[0]).await.unwrap(), None);
        assert_eq!(store.get(&ids[1]).await.unwrap().as_deref(), Some("1"));
        assert_eq!(store.get(&other).await.unwrap().as_deref(), Some("other"));
        store.remove_all("alice", "y").await.unwrap();
        assert!(store.get(&ids[2]).await.unwrap().is_some());
        store.remove_all("alice", "x").await.unwrap();
        assert!(store.get(&ids[2]).await.unwrap().is_none());
        assert!(store.get(&other).await.unwrap().is_some());
    }
}
