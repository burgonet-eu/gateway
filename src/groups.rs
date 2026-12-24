// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::auth::Identity;
use crate::config::{Quota, split_list};
use crate::storage::Storage;
use anyhow::Result;
use log::info;
use serde::Serialize;

/// Who a request is accounted to.
#[derive(Debug, Clone, Default)]
pub struct Consumer {
    pub user: String,
    pub groups: Vec<String>,
}

/// Owner of a counter: `("user", name)` or `("group", name)`.
pub type Owner<'a> = (&'static str, &'a str);

impl Consumer {
    pub async fn load(storage: &dyn Storage, user: String) -> Result<Self> {
        let mut groups = storage.groups(&user).await?;
        if let Some((_, names)) = groups.provider {
            groups.own.push(',');
            groups.own.push_str(&names);
        }
        Ok(Consumer { user, groups: parse_groups(&groups.own) })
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
pub async fn remember(storage: &dyn Storage, identity: &Identity) -> Result<()> {
    let Some(groups) = &identity.groups else { return Ok(()) };
    let names = groups.names.join(",");
    if storage.set_provider_groups(&identity.user, groups.issued_at, &names).await? {
        info!("Groups of user {} in the identity provider: {names}", identity.user);
    }
    Ok(())
}

#[derive(Serialize)]
pub struct UserGroups {
    user: String,
    groups: Vec<String>,
    /// Can't be changed here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    identity_provider_groups: Vec<String>,
}

pub async fn list(storage: &dyn Storage) -> Result<Vec<UserGroups>> {
    let users = storage.all_groups().await?.into_iter().map(|(user, groups)| UserGroups {
        user,
        groups: parse_groups(&groups.own),
        identity_provider_groups: groups
            .provider
            .map_or(Vec::new(), |(_, names)| parse_groups(&names)),
    });
    Ok(users.filter(|u| !(u.groups.is_empty() && u.identity_provider_groups.is_empty())).collect())
}
