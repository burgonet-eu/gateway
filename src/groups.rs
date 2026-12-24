// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::auth::{Identity, ProviderGroups};
use crate::config::{Quota, split_list};
use crate::db::{GROUPS, PROVIDER_GROUPS};
use anyhow::Result;
use log::info;
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Who a request is accounted to.
#[derive(Debug, Clone, Default)]
pub struct Consumer {
    pub user: String,
    pub groups: Vec<String>,
}

/// Owner of a counter: `("user", name)` or `("group", name)`.
pub type Owner<'a> = (&'static str, &'a str);

impl Consumer {
    pub fn load(db: &Database, user: String) -> Result<Self> {
        let txn = db.begin_read()?;
        let (own, provider) = (txn.open_table(GROUPS)?, txn.open_table(PROVIDER_GROUPS)?);
        let mut list = own.get(user.as_str())?.map_or(String::new(), |g| g.value().to_owned());
        if let Some(groups) = provider.get(user.as_str())? {
            list.push(',');
            list.push_str(groups.value().1);
        }
        Ok(Consumer { user, groups: parse_groups(&list) })
    }

    pub fn is_in(&self, group: &str) -> bool {
        self.groups.iter().any(|own| own == group)
    }

    /// The user, then each of their groups.
    pub fn owners(&self) -> impl Iterator<Item = Owner<'_>> {
        let groups = self.groups.iter().map(|group| ("group", group.as_str()));
        std::iter::once(("user", self.user.as_str())).chain(groups)
    }
}

impl Quota {
    /// A quota with a group is shared by its members, the others apply to each user.
    pub fn applies_to(&self, (kind, name): Owner) -> bool {
        match &self.group {
            Some(group) => kind == "group" && group.trim() == name,
            None => kind == "user",
        }
    }
}

fn parse_groups(list: &str) -> Vec<String> {
    let mut groups: Vec<String> = split_list(list).map(str::to_owned).collect();
    groups.sort();
    groups.dedup();
    groups
}

/// Keeps the groups given by the identity provider with the token of a user.
///
/// They then apply whatever this user authenticates with: a token of the gateway
/// must not give other rights.
pub async fn remember(db: &Arc<Database>, identity: &Identity) -> Result<()> {
    let Some(groups) = &identity.groups else { return Ok(()) };
    if is_known(&db.begin_read()?.open_table(PROVIDER_GROUPS)?, &identity.user, groups)? {
        return Ok(());
    }
    let (db, user, groups) = (db.clone(), identity.user.clone(), groups.clone());
    // Commits wait for the disk.
    tokio::task::spawn_blocking(move || {
        let txn = db.begin_write()?;
        {
            let mut table = txn.open_table(PROVIDER_GROUPS)?;
            if is_known(&table, &user, &groups)? {
                return Ok(());
            }
            let names = groups.names.join(",");
            let previous = table.insert(user.as_str(), (groups.issued_at, names.as_str()))?;
            if previous.is_none_or(|previous| previous.value().1 != names) {
                info!("Groups of user {user} in the identity provider: {names}");
            }
        }
        Ok(txn.commit()?)
    })
    .await?
}

/// Whether nothing has to change. A token can be used after a more recent one.
fn is_known(
    table: &impl ReadableTable<&'static str, (u64, &'static str)>,
    user: &str,
    groups: &ProviderGroups,
) -> Result<bool> {
    let known = table.get(user)?;
    Ok(known.is_some_and(|known| {
        let (issued_at, names) = known.value();
        issued_at > groups.issued_at
            || (issued_at == groups.issued_at && names == groups.names.join(","))
    }))
}

/// Forgets the groups of the identity provider, when they are no longer used.
pub fn forget_provider(db: &Database) -> Result<()> {
    let txn = db.begin_write()?;
    txn.open_table(PROVIDER_GROUPS)?.retain(|_, _| false)?;
    Ok(txn.commit()?)
}

#[derive(Serialize, Default)]
pub struct UserGroups {
    user: String,
    groups: Vec<String>,
    /// Can't be changed here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    identity_provider_groups: Vec<String>,
}

pub fn list(db: &Database) -> Result<Vec<UserGroups>> {
    let txn = db.begin_read()?;
    let mut users = BTreeMap::<String, UserGroups>::new();
    for entry in txn.open_table(GROUPS)?.iter()? {
        let (user, groups) = entry?;
        users.entry(user.value().to_owned()).or_default().groups = parse_groups(groups.value());
    }
    for entry in txn.open_table(PROVIDER_GROUPS)?.iter()? {
        let (user, groups) = entry?;
        let groups = parse_groups(groups.value().1);
        if !groups.is_empty() {
            users.entry(user.value().to_owned()).or_default().identity_provider_groups = groups;
        }
    }
    Ok(users.into_iter().map(|(user, groups)| UserGroups { user, ..groups }).collect())
}
