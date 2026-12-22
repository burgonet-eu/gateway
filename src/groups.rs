// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use crate::config::{Quota, split_list};
use crate::db::GROUPS;
use anyhow::Result;
use redb::{Database, ReadableDatabase, ReadableTable};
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
    pub fn load(db: &Database, user: String) -> Result<Self> {
        let table = db.begin_read()?.open_table(GROUPS)?;
        let groups = table.get(user.as_str())?.map(|groups| parse_groups(groups.value()));
        Ok(Consumer { user, groups: groups.unwrap_or_default() })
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

#[derive(Serialize)]
pub struct UserGroups {
    user: String,
    groups: Vec<String>,
}

pub fn list(db: &Database) -> Result<Vec<UserGroups>> {
    let table = db.begin_read()?.open_table(GROUPS)?;
    let mut users = Vec::new();
    for entry in table.iter()? {
        let (user, groups) = entry?;
        users.push(UserGroups {
            user: user.value().to_owned(),
            groups: parse_groups(groups.value()),
        });
    }
    Ok(users)
}
