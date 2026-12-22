// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Sessions and pending logins, kept in memory: a restart logs everybody out.
use super::policy::Identity;
use openidconnect::CsrfToken;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Random value of 256 bits, in URL-safe base64.
pub fn random_id() -> String {
    CsrfToken::new_random_len(32).into_secret()
}

#[derive(Clone)]
pub struct Session {
    pub identity: Identity,
    /// To be sent in the `X-CSRF-Token` header of the requests that change something.
    pub csrf_token: String,
    /// Logged in with the identity provider, not with the shared secret.
    pub is_person: bool,
}

/// Values stored under a random id for a limited time.
pub struct Store<T> {
    entries: Mutex<HashMap<String, (Instant, T)>>,
    lifetime: Duration,
    capacity: usize,
}

impl<T> Store<T> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        Self { entries: Mutex::default(), lifetime, capacity }
    }

    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, (Instant, T)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the id of the new entry. The oldest entry is dropped when the store is full.
    pub fn insert(&self, value: T) -> String {
        let id = random_id();
        let now = Instant::now();
        let mut entries = self.lock();
        entries.retain(|_, (expiry, _)| *expiry > now);
        if entries.len() >= self.capacity
            && let Some(oldest) =
                entries.iter().min_by_key(|(_, (expiry, _))| *expiry).map(|(id, _)| id.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(id.clone(), (now + self.lifetime, value));
        id
    }

    pub fn get(&self, id: &str) -> Option<T>
    where
        T: Clone,
    {
        let entries = self.lock();
        let (expiry, value) = entries.get(id)?;
        (*expiry > Instant::now()).then(|| value.clone())
    }

    /// Removes the entry: it can be taken only once.
    pub fn take(&self, id: &str) -> Option<T> {
        let (expiry, value) = self.lock().remove(id)?;
        (expiry > Instant::now()).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_expire_and_are_taken_once() {
        let store = Store::new(Duration::from_secs(60), 10);
        let id = store.insert("a");
        assert!(id.len() >= 43);
        assert_eq!(store.get(&id), Some("a"));
        assert_eq!(store.take(&id), Some("a"));
        assert_eq!(store.take(&id), None);
        assert_eq!(store.get(&id), None);

        let expired = Store::new(Duration::ZERO, 10);
        let id = expired.insert("a");
        assert_eq!(expired.get(&id), None);
        assert_eq!(expired.take(&id), None);
    }

    #[test]
    fn capacity_is_limited() {
        let store = Store::new(Duration::from_secs(60), 2);
        let ids: Vec<_> = (0..3).map(|i| store.insert(i)).collect();
        assert_eq!(store.get(&ids[0]), None);
        assert_eq!(store.get(&ids[1]), Some(1));
        assert_eq!(store.get(&ids[2]), Some(2));
    }
}
