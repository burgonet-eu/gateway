// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sessions of the revisions before 2026-07-28, in the shared state of the instances. When
//! they are lost, the clients open new ones, as the specification asks.
use super::definitions::{FRESHNESS, Offered};
use crate::auth::Store;
use crate::storage::{Entry, SharedState, WhenFull, hex};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use http::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Time without any request after which a session is forgotten.
const IDLE_TIME: Duration = Duration::from_secs(24 * 3600);
/// The least recently used one is closed beyond that number.
const MAX_BY_USER: usize = 100;
/// Requests of the server waiting for an answer of the client.
const MAX_PENDING: usize = 1_000;
const ANSWER: &str = "mcp_answer";

/// The client only knows an id of the gateway. Even if it learns the one of the
/// server, it can't use it.
pub struct Session {
    pub user: String,
    pub server: String,
    pub upstream_id: Option<HeaderValue>,
    pub version: String,
    /// Tools offered in this session. Each instance reads them again.
    pub offered: Arc<Offered>,
    /// In the shared state, empty for the sessions of the gateway itself
    stored_id: String,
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
            stored_id: String::new(),
        }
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

#[derive(Serialize, Deserialize)]
struct StoredSession {
    user: String,
    server: String,
    upstream_id: Option<Vec<u8>>,
    version: String,
}

pub struct Sessions {
    store: Store<StoredSession>,
    state: Arc<dyn SharedState>,
    /// By stored id
    offered: Mutex<HashMap<String, (Instant, Arc<Offered>)>>,
}

impl Sessions {
    pub fn new(state: &Arc<dyn SharedState>) -> Self {
        Self {
            store: Store::new(state, "mcp_session", IDLE_TIME, MAX_BY_USER),
            state: state.clone(),
            offered: Mutex::default(),
        }
    }

    pub async fn open(&self, session: Session) -> Result<String> {
        let stored = StoredSession {
            upstream_id: session.upstream_id.map(|id| id.as_bytes().to_vec()),
            version: session.version,
            user: session.user,
            server: session.server,
        };
        self.store.insert(&stored, &stored.user, &stored.server).await
    }

    /// Returns a session of this user with this server.
    pub async fn find(&self, id: &str, user: &str, server: &str) -> Result<Option<Arc<Session>>> {
        let found = self.store.renew(id).await?;
        let Some(found) = found.filter(|s| s.user == user && s.server == server) else {
            return Ok(None);
        };
        let upstream_id = found.upstream_id.map(|id| HeaderValue::from_bytes(&id)).transpose();
        let mut upstream_id = upstream_id.context("id of the server")?;
        upstream_id.iter_mut().for_each(|id| id.set_sensitive(true));
        let stored_id = self.store.stored_id(id);
        let offered = self.offered(&stored_id);
        let StoredSession { user, server, version, .. } = found;
        Ok(Some(Arc::new(Session { user, server, upstream_id, version, offered, stored_id })))
    }

    fn offered(&self, stored_id: &str) -> Arc<Offered> {
        let mut offered = lock(&self.offered);
        if !offered.contains_key(stored_id) {
            // The others would be too old to be used.
            offered.retain(|_, (used, _)| used.elapsed() < FRESHNESS);
        }
        let (used, offered) =
            offered.entry(stored_id.to_owned()).or_insert_with(|| (Instant::now(), Arc::default()));
        *used = Instant::now();
        offered.clone()
    }

    /// Closes the sessions of a user with a server, opened with another account.
    pub async fn close_all(&self, user: &str, server: &str) -> Result<()> {
        self.store.remove_all(user, server).await
    }

    pub async fn close(&self, id: &str) -> Result<()> {
        self.store.take(id).await?;
        let stored_id = self.store.stored_id(id);
        lock(&self.offered).remove(&stored_id);
        self.state.remove_all(ANSWER, &stored_id, "").await
    }

    fn answer_id(session: &Session, id: &Value) -> String {
        hex(&Sha256::digest(format!("{} {id}", session.stored_id)).into())
    }

    /// The server sends a request to the client.
    pub async fn expect_answer(&self, session: &Session, id: &Value) -> Result<bool> {
        let entry = Entry {
            kind: ANSWER,
            id: Self::answer_id(session, id),
            owner: session.stored_id.clone(),
            scope: String::new(),
            value: Vec::new(),
            lifetime: IDLE_TIME,
        };
        self.state.insert(entry, MAX_PENDING, WhenFull::Refuse).await
    }

    /// Whether the client can answer this request, only once.
    ///
    /// A server that has no sessions may only look at the id: a user could
    /// otherwise answer in the place of another one.
    pub async fn take_answer(&self, session: &Session, id: &Value) -> Result<bool> {
        Ok(self.state.take(ANSWER, &Self::answer_id(session, id)).await?.is_some())
    }
}

/// Signs the state that a server gives to a client, which sends it back when it
/// tries a request again. The server only knows the gateway: it can't check that
/// both requests come from the same user.
pub struct StateKey(Hmac<Sha256>);

impl StateKey {
    /// `secret`: the same for all the instances
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(Hmac::new_from_slice(secret).expect("any length is valid"))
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
    use crate::storage::MemoryState;
    use serde_json::json;

    fn sessions() -> Sessions {
        let state: Arc<dyn SharedState> = Arc::new(MemoryState::default());
        Sessions::new(&state)
    }

    #[tokio::test]
    async fn sessions_belong_to_a_user_and_a_server() {
        let sessions = sessions();
        let new = |user| Session::new(user, "jira", None, "2025-11-25");
        let find =
            async |id: &str, user, server| sessions.find(id, user, server).await.unwrap().is_some();
        let id = sessions.open(new("alice")).await.unwrap();
        assert!(find(&id, "alice", "jira").await);
        assert!(!find(&id, "bob", "jira").await);
        assert!(!find(&id, "alice", "wiki").await);
        // Those of another user don't push it out.
        let first = sessions.open(new("bob")).await.unwrap();
        for _ in 0..MAX_BY_USER {
            sessions.open(new("bob")).await.unwrap();
        }
        assert!(!find(&first, "bob", "jira").await);
        assert!(find(&id, "alice", "jira").await);
        sessions.close(&id).await.unwrap();
        assert!(!find(&id, "alice", "jira").await);
        let id = sessions.open(new("alice")).await.unwrap();
        sessions.close_all("alice", "wiki").await.unwrap();
        assert!(find(&id, "alice", "jira").await);
        sessions.close_all("alice", "jira").await.unwrap();
        assert!(!find(&id, "alice", "jira").await);
    }

    #[tokio::test]
    async fn any_instance_can_continue_a_session() {
        let state: Arc<dyn SharedState> = Arc::new(MemoryState::default());
        let (one, two) = (Sessions::new(&state), Sessions::new(&state));
        let upstream_id = Some(HeaderValue::from_static("abc"));
        let session = Session::new("alice", "jira", upstream_id.clone(), "2025-11-25");
        let id = one.open(session).await.unwrap();
        let on_one = one.find(&id, "alice", "jira").await.unwrap().unwrap();
        let on_two = two.find(&id, "alice", "jira").await.unwrap().unwrap();
        assert_eq!((&on_two.upstream_id, &*on_two.version), (&upstream_id, "2025-11-25"));
        assert!(one.expect_answer(&on_one, &json!(1)).await.unwrap());
        assert!(two.take_answer(&on_two, &json!(1)).await.unwrap());
        assert!(!one.take_answer(&on_one, &json!(1)).await.unwrap());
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

    #[tokio::test]
    async fn only_expected_answers_are_accepted() {
        let sessions = sessions();
        let mut found = Vec::new();
        for user in ["alice", "bob"] {
            let session = Session::new(user, "jira", None, "2025-11-25");
            let id = sessions.open(session).await.unwrap();
            found.push(sessions.find(&id, user, "jira").await.unwrap().unwrap());
        }
        let (alice, bob) = (&*found[0], &*found[1]);
        let take = async |session, id| sessions.take_answer(session, &id).await.unwrap();
        assert!(sessions.expect_answer(alice, &json!(1)).await.unwrap());
        assert!(!sessions.expect_answer(alice, &json!(1)).await.unwrap());
        assert!(!take(bob, json!(1)).await);
        assert!(!take(alice, json!("1")).await);
        assert!(take(alice, json!(1)).await);
        assert!(!take(alice, json!(1)).await);
    }

    #[test]
    fn states_belong_to_a_request() {
        let key = StateKey::new(&[7; 32]);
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
        assert_eq!(StateKey::new(&[8; 32]).verify(&["alice", "jira", "create"], &signed), None);
    }
}
