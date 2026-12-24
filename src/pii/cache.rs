// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Results of the last analyses, without the texts.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use super::Span;

/// A few MB at most. A result counts for one, plus one for each of its spans.
const MAX_SIZE: usize = 100_000;

pub type Key = [u8; 32];

struct Entry {
    order: u64,
    used: Instant,
    spans: Box<[Span]>,
}

/// Keeps the position and the type of the personal data, for some time after their last use.
///
/// The texts are only known by a hash, which starts with a random secret that never leaves the
/// memory: it can't be used to check if a text was analysed.
pub struct Cache {
    duration: Duration,
    max_size: usize,
    size: usize,
    next_order: u64,
    entries: HashMap<Key, Entry>,
    /// The least recently used first, which is also the first to expire
    by_use: BTreeMap<u64, Key>,
}

impl Cache {
    pub fn new(duration: Duration) -> Self {
        Self::with_size(duration, MAX_SIZE)
    }

    fn with_size(duration: Duration, max_size: usize) -> Self {
        Self {
            duration,
            max_size,
            size: 0,
            next_order: 0,
            entries: HashMap::new(),
            by_use: BTreeMap::new(),
        }
    }

    pub fn get(&mut self, key: &Key) -> Option<Vec<Span>> {
        let now = Instant::now();
        self.remove_expired(now);
        let entry = self.entries.get_mut(key)?;
        self.by_use.remove(&entry.order);
        self.next_order += 1;
        (entry.order, entry.used) = (self.next_order, now);
        self.by_use.insert(entry.order, *key);
        Some(entry.spans.to_vec())
    }

    pub fn insert(&mut self, key: Key, spans: &[Span]) {
        let now = Instant::now();
        self.remove_expired(now);
        // Another request may have analysed the same text at the same time.
        self.remove(&key);
        // It would remove all the others.
        if 1 + spans.len() > self.max_size {
            return;
        }
        self.next_order += 1;
        self.by_use.insert(self.next_order, key);
        self.entries.insert(key, Entry { order: self.next_order, used: now, spans: spans.into() });
        self.size += 1 + spans.len();
        while self.size > self.max_size {
            let Some((_, &oldest)) = self.by_use.first_key_value() else { break };
            self.remove(&oldest);
        }
    }

    fn remove_expired(&mut self, now: Instant) {
        while let Some((_, &oldest)) = self.by_use.first_key_value() {
            if now.duration_since(self.entries[&oldest].used) < self.duration {
                break;
            }
            self.remove(&oldest);
        }
    }

    fn remove(&mut self, key: &Key) {
        if let Some(entry) = self.entries.remove(key) {
            self.by_use.remove(&entry.order);
            self.size -= 1 + entry.spans.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPAN: Span = Span { start: 0, end: 4, label: 1 };

    #[test]
    fn the_least_recently_used_is_forgotten() {
        let mut cache = Cache::with_size(Duration::from_secs(60), 6);
        for i in 1..=3 {
            cache.insert([i; 32], &[SPAN]);
        }
        assert_eq!(cache.get(&[1; 32]), Some(vec![SPAN]));
        cache.insert([4; 32], &[]);
        assert_eq!(cache.get(&[2; 32]), None);
        assert_eq!(cache.get(&[4; 32]), Some(vec![]));
        // It would remove all the others.
        cache.insert([5; 32], &[SPAN; 6]);
        assert_eq!(cache.get(&[5; 32]), None);
        // The same text counts once.
        cache.insert([1; 32], &[SPAN]);
        assert_eq!((cache.size, cache.entries.len(), cache.by_use.len()), (5, 3, 3));
    }

    #[test]
    fn results_expire_after_their_last_use() {
        let mut cache = Cache::with_size(Duration::from_millis(200), 100);
        cache.insert([1; 32], &[SPAN]);
        cache.insert([2; 32], &[SPAN]);
        std::thread::sleep(Duration::from_millis(120));
        assert!(cache.get(&[2; 32]).is_some());
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(cache.get(&[1; 32]), None);
        assert!(cache.get(&[2; 32]).is_some());
        std::thread::sleep(Duration::from_millis(220));
        assert_eq!(cache.get(&[2; 32]), None);
        assert_eq!((cache.size, cache.entries.len(), cache.by_use.len()), (0, 0, 0));
    }
}
