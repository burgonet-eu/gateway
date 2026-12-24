// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    BeforeCommit, DefinitionChange, DefinitionKey, GroupsRecord, Hash, Storage, TokenRecord, Usage,
    UsageKey, UsageUpdate,
};
use crate::db::{
    self, GROUPS, MCP_ACCOUNTS, MCP_DEFINITIONS, MODEL_COST, MODEL_USAGE, PROVIDER_GROUPS, TOKENS,
    USAGE,
};
use anyhow::Result;
use async_trait::async_trait;
use redb::{Database, ReadableDatabase, ReadableTable, WriteTransaction};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// Data in a file, that only one process can open.
pub struct FileStorage(Arc<Database>);

/// Whether the changes of a transaction are kept.
enum End<T> {
    Commit(T),
    Abort(T),
}

impl FileStorage {
    /// Opens the file, or creates it. A file of an older version is backed up and converted.
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self(Arc::new(db::open(path)?)))
    }

    /// Commits wait for the disk.
    async fn write<T: Send + 'static>(
        &self,
        change: impl FnOnce(&WriteTransaction) -> Result<End<T>> + Send + 'static,
    ) -> Result<T> {
        let db = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let txn = db.begin_write()?;
            match change(&txn)? {
                End::Commit(result) => {
                    txn.commit()?;
                    Ok(result)
                }
                End::Abort(result) => {
                    txn.abort()?;
                    Ok(result)
                }
            }
        })
        .await?
    }
}

fn record((id, prefix, user, created, expires): db::StoredToken<'_>) -> TokenRecord {
    TokenRecord {
        id: id.to_owned(),
        prefix: prefix.to_owned(),
        user: user.to_owned(),
        created,
        expires,
    }
}

fn is_provider_groups_known(known: (u64, &str), issued_at: u64, names: &str) -> bool {
    known.0 > issued_at || known == (issued_at, names)
}

#[async_trait]
impl Storage for FileStorage {
    async fn token(&self, hash: &Hash) -> Result<Option<TokenRecord>> {
        let table = self.0.begin_read()?.open_table(TOKENS)?;
        Ok(table.get(hash)?.map(|token| record(token.value())))
    }

    async fn tokens(&self) -> Result<Vec<(Hash, TokenRecord)>> {
        let table = self.0.begin_read()?.open_table(TOKENS)?;
        let mut tokens = Vec::new();
        for entry in table.iter()? {
            let (hash, token) = entry?;
            tokens.push((*hash.value(), record(token.value())));
        }
        Ok(tokens)
    }

    async fn insert_tokens(
        &self,
        tokens: Vec<(Hash, TokenRecord)>,
        owner: Option<&str>,
    ) -> Result<bool> {
        let owner = owner.map(str::to_owned);
        self.write(move |txn| {
            let mut table = txn.open_table(TOKENS)?;
            for (hash, token) in &tokens {
                if let Some(owner) = &owner
                    && table.get(hash)?.is_some_and(|known| known.value().2 != owner)
                {
                    return Ok(End::Abort(false));
                }
                db::insert_token(&mut table, hash, token)?;
            }
            Ok(End::Commit(true))
        })
        .await
    }

    async fn delete_tokens(
        &self,
        ids: HashSet<String>,
        hashes: Vec<Hash>,
        owner: Option<&str>,
    ) -> Result<Vec<TokenRecord>> {
        let owner = owner.map(str::to_owned);
        self.write(move |txn| {
            let is_owned = |user: &str| owner.as_ref().is_none_or(|owner| owner == user);
            let mut table = txn.open_table(TOKENS)?;
            let mut removed = Vec::new();
            for hash in &hashes {
                if table.get(hash)?.is_some_and(|token| is_owned(token.value().2)) {
                    removed.extend(table.remove(hash)?.map(|token| record(token.value())));
                }
            }
            if !ids.is_empty() {
                table.retain(|_, token| {
                    let is_removed = ids.contains(token.0) && is_owned(token.2);
                    if is_removed {
                        removed.push(record(token));
                    }
                    !is_removed
                })?;
            }
            Ok(End::Commit(removed))
        })
        .await
    }

    async fn groups(&self, user: &str) -> Result<GroupsRecord> {
        let txn = self.0.begin_read()?;
        let (own, provider) = (txn.open_table(GROUPS)?, txn.open_table(PROVIDER_GROUPS)?);
        let (own, provider) = (own.get(user)?, provider.get(user)?);
        Ok(GroupsRecord {
            own: own.map_or(String::new(), |groups| groups.value().to_owned()),
            provider: provider.map(|groups| {
                let (issued_at, names) = groups.value();
                (issued_at, names.to_owned())
            }),
        })
    }

    async fn all_groups(&self) -> Result<BTreeMap<String, GroupsRecord>> {
        let txn = self.0.begin_read()?;
        let mut users = BTreeMap::<String, GroupsRecord>::new();
        for entry in txn.open_table(GROUPS)?.iter()? {
            let (user, groups) = entry?;
            users.entry(user.value().to_owned()).or_default().own = groups.value().to_owned();
        }
        for entry in txn.open_table(PROVIDER_GROUPS)?.iter()? {
            let (user, groups) = entry?;
            let (issued_at, names) = groups.value();
            users.entry(user.value().to_owned()).or_default().provider =
                Some((issued_at, names.to_owned()));
        }
        Ok(users)
    }

    async fn set_groups(&self, groups: BTreeMap<String, String>) -> Result<()> {
        self.write(move |txn| {
            let mut table = txn.open_table(GROUPS)?;
            for (user, groups) in &groups {
                table.insert(user.as_str(), groups.as_str())?;
            }
            Ok(End::Commit(()))
        })
        .await
    }

    async fn delete_groups(&self, users: Vec<String>) -> Result<Vec<String>> {
        self.write(move |txn| {
            let mut table = txn.open_table(GROUPS)?;
            let mut removed = Vec::new();
            for user in users {
                if table.remove(user.as_str())?.is_some() {
                    removed.push(user);
                }
            }
            Ok(End::Commit(removed))
        })
        .await
    }

    async fn set_provider_groups(&self, user: &str, issued_at: u64, names: &str) -> Result<bool> {
        {
            // Without waiting for the changes in progress
            let table = self.0.begin_read()?.open_table(PROVIDER_GROUPS)?;
            let known = table.get(user)?;
            if known.is_some_and(|known| is_provider_groups_known(known.value(), issued_at, names))
            {
                return Ok(false);
            }
        }
        let (user, names) = (user.to_owned(), names.to_owned());
        self.write(move |txn| {
            let mut table = txn.open_table(PROVIDER_GROUPS)?;
            let known = table.get(user.as_str())?;
            if known.is_some_and(|known| is_provider_groups_known(known.value(), issued_at, &names))
            {
                return Ok(End::Abort(false));
            }
            let previous = table.insert(user.as_str(), (issued_at, names.as_str()))?;
            Ok(End::Commit(previous.is_none_or(|previous| previous.value().1 != names)))
        })
        .await
    }

    async fn forget_provider_groups(&self) -> Result<()> {
        self.write(|txn| {
            txn.open_table(PROVIDER_GROUPS)?.retain(|_, _| false)?;
            Ok(End::Commit(()))
        })
        .await
    }

    async fn usage(&self, keys: Vec<UsageKey>) -> Result<Vec<Usage>> {
        let txn = self.0.begin_read()?;
        let (tokens, costs) = (txn.open_table(MODEL_USAGE)?, txn.open_table(MODEL_COST)?);
        let read = |key: &UsageKey| {
            let key = (&*key.period, &*key.kind, &*key.owner, &*key.model);
            let (input, output) = tokens.get(key)?.map_or((0, 0), |tokens| tokens.value());
            let cost = costs.get(key)?.map_or(0, |cost| cost.value());
            Ok(Usage { input, output, cost })
        };
        keys.iter().map(read).collect()
    }

    /// Counters are read and written in the same transaction, so concurrent requests are all
    /// accounted for.
    async fn add_usage(&self, update: UsageUpdate) -> Result<()> {
        self.write(move |txn| {
            let mut totals = txn.open_table(USAGE)?;
            let mut by_model = txn.open_table(MODEL_USAGE)?;
            let mut costs = txn.open_table(MODEL_COST)?;
            for (key, tokens) in &update.totals {
                let used = totals.get(key.as_str())?.map_or(0, |used| used.value());
                totals.insert(key.as_str(), used + tokens)?;
            }
            for (key, usage) in &update.by_model {
                let key = (&*key.period, &*key.kind, &*key.owner, &*key.model);
                let (input, output) = by_model.get(key)?.map_or((0, 0), |used| used.value());
                by_model.insert(key, (input + usage.input, output + usage.output))?;
                if usage.cost > 0 {
                    let spent = costs.get(key)?.map_or(0, |spent| spent.value());
                    costs.insert(key, spent.saturating_add(usage.cost))?;
                }
            }
            Ok(End::Commit(()))
        })
        .await
    }

    async fn list_usage(&self, prefix: &str) -> Result<UsageUpdate> {
        let txn = self.0.begin_read()?;
        let mut usage = UsageUpdate::default();
        for entry in txn.open_table(USAGE)?.range(prefix..)? {
            let (key, tokens) = entry?;
            if !key.value().starts_with(prefix) {
                break;
            }
            usage.totals.insert(key.value().to_owned(), tokens.value());
        }
        let costs = txn.open_table(MODEL_COST)?;
        for entry in txn.open_table(MODEL_USAGE)?.range((prefix, "", "", "")..)? {
            let (key, tokens) = entry?;
            let (period, kind, owner, model) = key.value();
            if !period.starts_with(prefix) {
                break;
            }
            let (input, output) = tokens.value();
            let cost = costs.get(key.value())?.map_or(0, |cost| cost.value());
            let [period, kind, owner, model] = [period, kind, owner, model].map(str::to_owned);
            let key = UsageKey { period, kind, owner, model };
            usage.by_model.insert(key, Usage { input, output, cost });
        }
        Ok(usage)
    }

    async fn definitions(&self, keys: Vec<DefinitionKey>) -> Result<Vec<Option<Vec<u8>>>> {
        let table = self.0.begin_read()?.open_table(MCP_DEFINITIONS)?;
        let read = |(server, part, name): &DefinitionKey| {
            let definition = table.get((server.as_str(), part.as_str(), name.as_str()))?;
            Ok(definition.map(|definition| definition.value().to_vec()))
        };
        keys.iter().map(read).collect()
    }

    async fn list_definitions(
        &self,
        server: Option<&str>,
    ) -> Result<Vec<(DefinitionKey, Vec<u8>)>> {
        let table = self.0.begin_read()?.open_table(MCP_DEFINITIONS)?;
        let mut definitions = Vec::new();
        for entry in table.range((server.unwrap_or_default(), "", "")..)? {
            let (key, definition) = entry?;
            let (of, part, name) = key.value();
            if server.is_some_and(|server| server != of) {
                break;
            }
            let key = (of.to_owned(), part.to_owned(), name.to_owned());
            definitions.push((key, definition.value().to_vec()));
        }
        Ok(definitions)
    }

    async fn change_definitions(
        &self,
        changes: Vec<DefinitionChange>,
        before_commit: BeforeCommit,
    ) -> Result<bool> {
        self.write(move |txn| {
            let mut table = txn.open_table(MCP_DEFINITIONS)?;
            for DefinitionChange { key: (server, part, name), expected, value } in &changes {
                let key = (server.as_str(), part.as_str(), name.as_str());
                let is_expected = match (table.get(key)?, expected) {
                    (Some(known), Some(expected)) => known.value() == expected,
                    (None, None) => true,
                    _ => false,
                };
                if !is_expected {
                    return Ok(End::Abort(false));
                }
                match value {
                    Some(value) => table.insert(key, value.as_slice())?,
                    None => table.remove(key)?,
                };
            }
            before_commit()?;
            Ok(End::Commit(true))
        })
        .await
    }

    async fn account(&self, server: &str, user: &str) -> Result<Option<Vec<u8>>> {
        let table = self.0.begin_read()?.open_table(MCP_ACCOUNTS)?;
        Ok(table.get((server, user))?.map(|account| account.value().to_vec()))
    }

    async fn accounts(&self) -> Result<Vec<(String, String, Vec<u8>)>> {
        let table = self.0.begin_read()?.open_table(MCP_ACCOUNTS)?;
        let mut accounts = Vec::new();
        for entry in table.iter()? {
            let (key, account) = entry?;
            let (server, user) = key.value();
            accounts.push((server.to_owned(), user.to_owned(), account.value().to_vec()));
        }
        Ok(accounts)
    }

    async fn set_account(&self, server: &str, user: &str, account: Vec<u8>) -> Result<()> {
        let (server, user) = (server.to_owned(), user.to_owned());
        self.write(move |txn| {
            txn.open_table(MCP_ACCOUNTS)?
                .insert((server.as_str(), user.as_str()), account.as_slice())?;
            Ok(End::Commit(()))
        })
        .await
    }

    async fn replace_account(
        &self,
        server: &str,
        user: &str,
        expected: Vec<u8>,
        account: Vec<u8>,
    ) -> Result<bool> {
        let (server, user) = (server.to_owned(), user.to_owned());
        self.write(move |txn| {
            let mut table = txn.open_table(MCP_ACCOUNTS)?;
            let key = (server.as_str(), user.as_str());
            if table.get(key)?.is_none_or(|known| known.value() != expected) {
                return Ok(End::Abort(false));
            }
            table.insert(key, account.as_slice())?;
            Ok(End::Commit(true))
        })
        .await
    }

    async fn delete_account(
        &self,
        server: &str,
        user: &str,
        before_commit: BeforeCommit,
    ) -> Result<bool> {
        let (server, user) = (server.to_owned(), user.to_owned());
        self.write(move |txn| {
            let mut table = txn.open_table(MCP_ACCOUNTS)?;
            if table.remove((server.as_str(), user.as_str()))?.is_none() {
                return Ok(End::Abort(false));
            }
            before_commit()?;
            Ok(End::Commit(true))
        })
        .await
    }
}
