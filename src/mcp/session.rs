// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Sessions of the revisions before 2026-07-28, kept in memory: after a restart
//! the clients open new ones, as the specification asks.
use super::definitions::Offered;
use crate::auth::random_id;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use http::HeaderValue;
use serde_json::Value;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Time without any request after which a session is forgotten.
const IDLE_TIME: Duration = Duration::from_secs(24 * 3600);
/// The least recently used one is closed beyond that number.
const MAX_BY_USER: usize = 100;
/// Requests of the server waiting for an answer of the client.
const MAX_PENDING: usize = 1_000;

/// The client only knows an id of the gateway. Even if it learns the one of the
/// server, it can't use it.
pub struct Session {
    pub user: String,
    pub server: String,
    pub upstream_id: Option<HeaderValue>,
    pub version: String,
    /// Tools offered in this session
    pub offered: Arc<Offered>,
    pending: Mutex<HashSet<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Session {
    pub fn new(user: &str, server: &str, upstream_id: Option<HeaderValue>, version: &str) -> Self {
        Self {
            user: user.to_owned(),
            server: server.to_owned(),
            upstream_id,
            version: version.to_owned(),
            offered: Arc::default(),
            pending: Mutex::default(),
        }
    }

    /// The server sends a request to the client.
    pub fn expect_answer(&self, id: &Value) -> bool {
        let mut pending = lock(&self.pending);
        pending.len() < MAX_PENDING && pending.insert(id.to_string())
    }

    /// Whether the client can answer this request, only once.
    ///
    /// A server that has no sessions may only look at the id: a user could
    /// otherwise answer in the place of another one.
    pub fn take_answer(&self, id: &Value) -> bool {
        lock(&self.pending).remove(&id.to_string())
    }
}

/// Streams of notifications open at the same time by a user. Each one holds a
/// connection with the server for up to an hour.
const MAX_STREAMS: usize = 100;

/// Number of streams of each user
#[derive(Default)]
pub struct Streams(Mutex<HashMap<String, usize>>);

/// A stream, until it is dropped.
pub struct Stream<'a> {
    streams: &'a Streams,
    user: String,
}

impl Streams {
    /// `None` if the user has too many of them.
    pub fn open(&self, user: &str) -> Option<Stream<'_>> {
        let mut streams = lock(&self.0);
        let count = streams.entry(user.to_owned()).or_default();
        if *count >= MAX_STREAMS {
            return None;
        }
        *count += 1;
        Some(Stream { streams: self, user: user.to_owned() })
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        let mut streams = lock(&self.streams.0);
        if let Some(count) = streams.get_mut(&self.user) {
            *count -= 1;
            if *count == 0 {
                streams.remove(&self.user);
            }
        }
    }
}

#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, (Instant, Arc<Session>)>>);

impl Sessions {
    pub fn open(&self, session: Session) -> String {
        let mut sessions = lock(&self.0);
        sessions.retain(|_, (used, _)| used.elapsed() < IDLE_TIME);
        let own = sessions.iter().filter(|(_, (_, other))| other.user == session.user);
        let own: Vec<_> = own.map(|(id, (used, _))| (*used, id.clone())).collect();
        if own.len() >= MAX_BY_USER
            && let Some((_, oldest)) = own.into_iter().min()
        {
            sessions.remove(&oldest);
        }
        let id = random_id();
        sessions.insert(id.clone(), (Instant::now(), Arc::new(session)));
        id
    }

    /// Returns a session of this user with this server.
    pub fn find(&self, id: &str, user: &str, server: &str) -> Option<Arc<Session>> {
        let mut sessions = lock(&self.0);
        let (used, session) = sessions.get_mut(id)?;
        if session.user != user || session.server != server || used.elapsed() >= IDLE_TIME {
            return None;
        }
        *used = Instant::now();
        Some(session.clone())
    }

    /// Closes the sessions of a user with a server, opened with another account.
    pub fn close_all(&self, user: &str, server: &str) {
        lock(&self.0).retain(|_, (_, other)| other.user != user || other.server != server);
    }

    pub fn close(&self, id: &str) {
        lock(&self.0).remove(id);
    }
}

/// Signs the state that a server gives to a client, which sends it back when it
/// tries a request again. The server only knows the gateway: it can't check that
/// both requests come from the same user.
pub struct StateKey(Hmac<Sha256>);

impl StateKey {
    pub fn new() -> Self {
        Self(Hmac::new_from_slice(random_id().as_bytes()).expect("any length is valid"))
    }

    fn mac(&self, context: &[&str], state: &str) -> Hmac<Sha256> {
        let mut mac = self.0.clone();
        for part in context.iter().chain([&state]) {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        mac
    }

    /// `context`: user, server, and what is requested.
    pub fn sign(&self, context: &[&str], state: &str) -> String {
        let tag = self.mac(context, state).finalize().into_bytes();
        format!("{}.{state}", URL_SAFE_NO_PAD.encode(tag))
    }

    pub fn verify<'a>(&self, context: &[&str], signed: &'a str) -> Option<&'a str> {
        let (tag, state) = signed.split_once('.')?;
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        self.mac(context, state).verify_slice(&tag).ok().map(|()| state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sessions_belong_to_a_user_and_a_server() {
        let sessions = Sessions::default();
        let id = sessions.open(Session::new("alice", "jira", None, "2025-11-25"));
        assert!(sessions.find(&id, "alice", "jira").is_some());
        assert!(sessions.find(&id, "bob", "jira").is_none());
        assert!(sessions.find(&id, "alice", "wiki").is_none());
        // Those of another user don't push it out.
        for _ in 0..MAX_BY_USER + 5 {
            sessions.open(Session::new("bob", "jira", None, "2025-11-25"));
        }
        assert_eq!(lock(&sessions.0).len(), MAX_BY_USER + 1);
        assert!(sessions.find(&id, "alice", "jira").is_some());
        sessions.close(&id);
        assert!(sessions.find(&id, "alice", "jira").is_none());
    }

    #[test]
    fn streams_are_limited_by_user() {
        let streams = Streams::default();
        let mut open: Vec<_> = (0..MAX_STREAMS).map(|_| streams.open("alice").unwrap()).collect();
        assert!(streams.open("alice").is_none());
        assert!(streams.open("bob").is_some());
        open.pop();
        open.push(streams.open("alice").unwrap());
        assert!(streams.open("alice").is_none());
        drop(open);
        assert!(lock(&streams.0).is_empty());
    }

    #[test]
    fn only_expected_answers_are_accepted() {
        let session = Session::new("alice", "jira", None, "2025-11-25");
        assert!(session.expect_answer(&json!(1)));
        assert!(!session.take_answer(&json!("1")));
        assert!(session.take_answer(&json!(1)));
        assert!(!session.take_answer(&json!(1)));
    }

    #[test]
    fn states_belong_to_a_request() {
        let key = StateKey::new();
        let signed = key.sign(&["alice", "jira", "create"], "a.b");
        assert_eq!(key.verify(&["alice", "jira", "create"], &signed), Some("a.b"));
        for context in
            [["bob", "jira", "create"], ["alice", "jira", "delete"], ["alicejira", "", "create"]]
        {
            assert_eq!(key.verify(&context, &signed), None);
        }
        for forged in ["a.b", "", ".a.b", &signed[1..], &format!("{signed}c")] {
            assert_eq!(key.verify(&["alice", "jira", "create"], forged), None);
        }
        assert_eq!(StateKey::new().verify(&["alice", "jira", "create"], &signed), None);
    }
}
