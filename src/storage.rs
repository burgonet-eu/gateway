// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where the gateway keeps its data. By default a file, and the memory for what is lost by a
//! restart. An extension can replace both, see docs/extensions.md.
mod file;
mod memory;

pub use file::FileStorage;
pub use memory::MemoryState;

pub use crate::audit::file::FileAudit;
pub use crate::audit::store::{
    AuditStore, Bodies, Hash, NewRecord, Position, StoredRecord, Verification, Visitor, chain, hex,
};

use anyhow::Result;
use async_trait::async_trait;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// Everything that a `type` of `storage` provides.
#[derive(Clone)]
pub struct Backend {
    pub storage: Arc<dyn Storage>,
    pub state: Arc<dyn SharedState>,
    pub audit: Arc<dyn AuditStore>,
}

/// A token, without its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRecord {
    pub id: String,
    /// First characters
    pub prefix: String,
    pub user: String,
    /// Seconds since the epoch, unknown for the tokens created before version 0.3
    pub created: Option<i64>,
    pub expires: Option<i64>,
}

/// Groups of a user, separated by commas.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupsRecord {
    /// Given by the admins
    pub own: String,
    /// Given by the identity provider, with the time of the token that contained them
    pub provider: Option<(u64, String)>,
}

/// Counter of a model for a user or a group during a period.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UsageKey {
    /// e.g. `H:2025012917`
    pub period: String,
    /// `user` or `group`
    pub kind: String,
    pub owner: String,
    pub model: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    /// In billionths of the currency
    pub cost: u64,
}

impl Usage {
    pub fn add(&mut self, other: Usage) {
        self.input = self.input.saturating_add(other.input);
        self.output = self.output.saturating_add(other.output);
        self.cost = self.cost.saturating_add(other.cost);
    }
}

/// What to add to the counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UsageUpdate {
    /// Tokens of a user with all the models, by key such as `H:2025012917:alice:in`
    pub totals: BTreeMap<String, u64>,
    pub by_model: BTreeMap<UsageKey, Usage>,
}

/// Server, part of its definitions, and name
pub type DefinitionKey = (String, String, String);

pub struct DefinitionChange {
    pub key: DefinitionKey,
    /// What it replaces
    pub expected: Option<Vec<u8>>,
    /// `None` to remove it
    pub value: Option<Vec<u8>>,
}

/// Called once the change is known to be possible, just before it is committed: after an error,
/// nothing must be changed. It can block, therefore it must not run in an async task.
pub type BeforeCommit = Box<dyn FnOnce() -> Result<()> + Send>;

/// The data that must never be lost.
///
/// A change is on the disk, and visible to the next call, when the method returns.
#[async_trait]
pub trait Storage: Send + Sync {
    /// `hash`: SHA-256 of the token
    async fn token(&self, hash: &Hash) -> Result<Option<TokenRecord>>;
    async fn tokens(&self) -> Result<Vec<(Hash, TokenRecord)>>;
    /// Creates or replaces all the tokens, or none of them if one belongs to another user than
    /// `owner`: returns `false`. Without `owner`, they can be taken from anybody.
    async fn insert_tokens(
        &self,
        tokens: Vec<(Hash, TokenRecord)>,
        owner: Option<&str>,
    ) -> Result<bool>;
    /// Removes the tokens that have one of these ids or hashes, only those of `owner` if there
    /// is one. Returns them.
    async fn delete_tokens(
        &self,
        ids: HashSet<String>,
        hashes: Vec<Hash>,
        owner: Option<&str>,
    ) -> Result<Vec<TokenRecord>>;

    async fn groups(&self, user: &str) -> Result<GroupsRecord>;
    async fn all_groups(&self) -> Result<BTreeMap<String, GroupsRecord>>;
    /// Replaces the groups given by the admins to these users.
    async fn set_groups(&self, groups: BTreeMap<String, String>) -> Result<()>;
    /// Returns the users who had some.
    async fn delete_groups(&self, users: Vec<String>) -> Result<Vec<String>>;
    /// Replaces the groups given by the identity provider, unless they come from a more recent
    /// token. Returns whether they are not the same as before.
    async fn set_provider_groups(&self, user: &str, issued_at: u64, names: &str) -> Result<bool>;
    async fn forget_provider_groups(&self) -> Result<()>;

    /// Counters in the same order, zero if there is none.
    async fn usage(&self, keys: Vec<UsageKey>) -> Result<Vec<Usage>>;
    async fn add_usage(&self, update: UsageUpdate) -> Result<()>;
    /// All the counters whose period starts with `prefix`
    async fn list_usage(&self, prefix: &str) -> Result<UsageUpdate>;

    /// Definitions in the same order.
    async fn definitions(&self, keys: Vec<DefinitionKey>) -> Result<Vec<Option<Vec<u8>>>>;
    /// Definitions of a server or of all of them, in order.
    async fn list_definitions(&self, server: Option<&str>)
    -> Result<Vec<(DefinitionKey, Vec<u8>)>>;
    /// Makes all the changes, or none of them if one of the definitions is no longer the
    /// expected one: returns `false`.
    async fn change_definitions(
        &self,
        changes: Vec<DefinitionChange>,
        before_commit: BeforeCommit,
    ) -> Result<bool>;

    async fn account(&self, server: &str, user: &str) -> Result<Option<Vec<u8>>>;
    /// Server, user and content of all the accounts
    async fn accounts(&self) -> Result<Vec<(String, String, Vec<u8>)>>;
    async fn set_account(&self, server: &str, user: &str, account: Vec<u8>) -> Result<()>;
    /// Replaces an account if it is still the expected one. Returns whether it was.
    async fn replace_account(
        &self,
        server: &str,
        user: &str,
        expected: Vec<u8>,
        account: Vec<u8>,
    ) -> Result<bool>;
    /// Returns whether there was one. `before_commit` is only called in that case.
    async fn delete_account(
        &self,
        server: &str,
        user: &str,
        before_commit: BeforeCommit,
    ) -> Result<bool>;
}

/// Something kept for a limited time, such as a web session. The ids are hashes and the values
/// are encrypted with what the client knows: they can be stored as they are.
#[derive(Debug, Clone)]
pub struct Entry {
    pub kind: &'static str,
    pub id: String,
    /// Limits are by owner.
    pub owner: String,
    /// What the entry is about, to remove all those of an owner about the same thing
    pub scope: String,
    pub value: Vec<u8>,
    pub lifetime: Duration,
}

/// What happens when an owner has the maximum number of entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenFull {
    /// Forgets the entry that would have expired first.
    Replace,
    Refuse,
}

/// What can be lost, but has to be the same for all the instances of the gateway.
#[async_trait]
pub trait SharedState: Send + Sync {
    /// Counts a request, and returns the number of them during the current second and minute.
    async fn count_request(&self, key: &str) -> Result<(u64, u64)>;

    /// Adds an entry. Returns `false` if the owner has `max` of them and `when_full` is
    /// `Refuse`, or if this id is already used.
    async fn insert(&self, entry: Entry, max: usize, when_full: WhenFull) -> Result<bool>;
    /// Returns the value of an entry that has not expired, and gives it a new lifetime if there
    /// is one: it can be a little shorter, to write less often.
    async fn get(
        &self,
        kind: &'static str,
        id: &str,
        lifetime: Option<Duration>,
    ) -> Result<Option<Vec<u8>>>;
    /// Removes an entry and returns its value. Only one caller receives it.
    async fn take(&self, kind: &'static str, id: &str) -> Result<Option<Vec<u8>>>;
    async fn remove_all(&self, kind: &'static str, owner: &str, scope: &str) -> Result<()>;

    /// Waits until no other instance has this lock, which is released when the result is
    /// dropped, or after `lease` if this instance has stopped. The callers in the same instance
    /// already wait for each other.
    async fn lock(&self, name: &str, lease: Duration) -> Result<Box<dyn Send>>;

    /// Random secret with this name, created by the first instance that needs it.
    async fn secret(&self, name: &str) -> Result<[u8; 32]>;
}

#[cfg(test)]
pub fn test_backend(directory: &std::path::Path) -> Backend {
    let storage = FileStorage::open(&directory.join("test.redb")).unwrap();
    let audit = FileAudit::open(&directory.join("audit")).unwrap();
    let state = MemoryState::default();
    Backend { storage: Arc::new(storage), state: Arc::new(state), audit: Arc::new(audit) }
}
