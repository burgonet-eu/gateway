// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{Entry, SharedState, WhenFull};
use anyhow::Result;
use async_trait::async_trait;
use openssl::rand::rand_bytes;
use pingora_limits::rate::Rate;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

type Entries = HashMap<String, (Instant, Entry)>;

/// State of a gateway that is alone, in its memory: a restart loses it.
pub struct MemoryState {
    per_second: Rate,
    per_minute: Rate,
    /// By kind, then by id
    entries: Mutex<HashMap<&'static str, Entries>>,
    secrets: Mutex<HashMap<String, [u8; 32]>>,
}

impl Default for MemoryState {
    fn default() -> Self {
        Self {
            per_second: Rate::new(Duration::from_secs(1)),
            per_minute: Rate::new(Duration::from_secs(60)),
            entries: Mutex::default(),
            secrets: Mutex::default(),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MemoryState {
    /// The same as [`SharedState::count_request`], without waiting.
    pub fn count(&self, key: &str) -> (u64, u64) {
        let [second, minute] = [&self.per_second, &self.per_minute]
            .map(|rate| u64::try_from(rate.observe(&key, 1)).unwrap_or(0));
        (second, minute)
    }
}

#[async_trait]
impl SharedState for MemoryState {
    async fn count_request(&self, key: &str) -> Result<(u64, u64)> {
        Ok(self.count(key))
    }

    async fn insert(&self, entry: Entry, max: usize, when_full: WhenFull) -> Result<bool> {
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        let entries = entries.entry(entry.kind).or_default();
        entries.retain(|_, (expiry, _)| *expiry > now);
        if entries.contains_key(&entry.id) {
            return Ok(false);
        }
        let own = entries.iter().filter(|(_, (_, other))| other.owner == entry.owner);
        let own: Vec<_> = own.map(|(id, (expiry, _))| (*expiry, id)).collect();
        if own.len() >= max {
            if when_full == WhenFull::Refuse {
                return Ok(false);
            }
            if let Some(oldest) = own.into_iter().min().map(|(_, id)| id.clone()) {
                entries.remove(&oldest);
            }
        }
        entries.insert(entry.id.clone(), (now + entry.lifetime, entry));
        Ok(true)
    }

    async fn get(
        &self,
        kind: &'static str,
        id: &str,
        lifetime: Option<Duration>,
    ) -> Result<Option<Vec<u8>>> {
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        let entry = entries.get_mut(kind).and_then(|entries| entries.get_mut(id));
        let Some((expiry, entry)) = entry.filter(|(expiry, _)| *expiry > now) else {
            return Ok(None);
        };
        if let Some(lifetime) = lifetime {
            *expiry = now + lifetime;
        }
        Ok(Some(entry.value.clone()))
    }

    async fn take(&self, kind: &'static str, id: &str) -> Result<Option<Vec<u8>>> {
        let mut entries = lock(&self.entries);
        let taken = entries.get_mut(kind).and_then(|entries| entries.remove(id));
        Ok(taken.filter(|(expiry, _)| *expiry > Instant::now()).map(|(_, entry)| entry.value))
    }

    async fn remove_all(&self, kind: &'static str, owner: &str, scope: &str) -> Result<()> {
        if let Some(entries) = lock(&self.entries).get_mut(kind) {
            entries.retain(|_, (_, entry)| entry.owner != owner || entry.scope != scope);
        }
        Ok(())
    }

    async fn lock(&self, _name: &str, _lease: Duration) -> Result<Box<dyn Send>> {
        Ok(Box::new(()))
    }

    async fn secret(&self, name: &str) -> Result<[u8; 32]> {
        let mut secrets = lock(&self.secrets);
        if let Some(secret) = secrets.get(name) {
            return Ok(*secret);
        }
        let mut secret = [0; 32];
        rand_bytes(&mut secret)?;
        secrets.insert(name.to_owned(), secret);
        Ok(secret)
    }
}
