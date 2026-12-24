// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Permissions of the admin service: everything that is not listed here is denied.
use crate::mcp::accounts::CALLBACK_PATH;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Auditor,
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub user: String,
    pub role: Role,
    /// `None` if the groups are only managed in the gateway.
    pub groups: Option<ProviderGroups>,
}

/// Groups given by the identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderGroups {
    /// When the token was issued: the most recent one is right.
    pub issued_at: u64,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    All,
    ReadAll,
    /// Restricted to what belongs to this user.
    Own(String),
    Deny,
}

pub fn is_page(path: &str) -> bool {
    path == "/" || path.ends_with(".html")
}

/// Listed one by one: other usage endpoints may mix the data of several users.
fn is_usage(path: &str) -> bool {
    matches!(
        path,
        "/usage"
            | "/usage/minutely"
            | "/usage/hourly"
            | "/usage/daily"
            | "/usage/weekly"
            | "/usage/monthly"
    )
}

/// Decides what an authenticated identity can do.
///
/// An endpoint added to the admin service is reserved to the admins until it is listed here.
pub fn authorize(method: &str, path: &str, identity: &Identity) -> Access {
    let own = || Access::Own(identity.user.clone());
    let usage = path == "/usage" || path.starts_with("/usage/");
    let audit = matches!(path, "/audit" | "/audit/export" | "/audit/verify");
    match (identity.role, method) {
        (Role::Admin, _) => Access::All,
        (_, "GET") if is_page(path) => Access::ReadAll,
        // Their own accounts, whatever the role
        (_, "GET" | "POST" | "DELETE") if path == "/mcp/accounts" => own(),
        (_, "GET") if path == "/mcp/catalogue" || path.starts_with(CALLBACK_PATH) => own(),
        (Role::Auditor, "GET")
            if usage
                || audit
                || matches!(
                    path,
                    "/tokens" | "/groups" | "/mcp/definitions" | "/mcp/accounts/all"
                ) =>
        {
            Access::ReadAll
        }
        (Role::User, "GET") if is_usage(path.strip_suffix("/models").unwrap_or(path)) => own(),
        (Role::User, "GET" | "POST" | "DELETE") if path == "/tokens" => own(),
        _ => Access::Deny,
    }
}

impl Access {
    /// The only user whose data can be used, if there is one.
    pub fn owner(&self) -> Option<&str> {
        match self {
            Access::All | Access::ReadAll => None,
            Access::Own(user) => Some(user),
            // Belongs to nobody
            Access::Deny => Some(""),
        }
    }

    /// Whether the data of a user can be used.
    pub fn allows_user(&self, name: &str) -> bool {
        match self {
            Access::All | Access::ReadAll => true,
            Access::Own(user) => name == user,
            Access::Deny => false,
        }
    }

    /// Whether the counter of a `user` or `group` can be read.
    pub fn allows_counter(&self, kind: &str, name: &str) -> bool {
        self.allows_user(name) && (kind == "user" || !matches!(self, Access::Own(_)))
    }

    /// Whether a usage counter, e.g. `H:2025012917:alice:in`, can be read.
    pub fn allows_usage(&self, key: &str) -> bool {
        match self {
            Access::All | Access::ReadAll => true,
            Access::Own(user) => key
                .splitn(3, ':')
                .nth(2)
                .and_then(|rest| rest.rsplit_once(':'))
                .is_some_and(|(owner, _)| owner == user),
            Access::Deny => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions() {
        let access = |role, method: &str, path: &str| {
            authorize(method, path, &Identity { user: "bob".to_string(), role, groups: None })
        };
        let own = Access::Own("bob".to_string());
        for (method, path, auditor, user) in [
            ("GET", "/", Access::ReadAll, Access::ReadAll),
            ("GET", "/usage.html", Access::ReadAll, Access::ReadAll),
            ("GET", "/usage", Access::ReadAll, own.clone()),
            ("GET", "/usage/daily", Access::ReadAll, own.clone()),
            ("GET", "/usage/models", Access::ReadAll, own.clone()),
            ("GET", "/usage/daily/models", Access::ReadAll, own.clone()),
            ("GET", "/usage/other/models", Access::ReadAll, Access::Deny),
            ("POST", "/usage", Access::Deny, Access::Deny),
            ("GET", "/tokens", Access::ReadAll, own.clone()),
            ("POST", "/tokens", Access::Deny, own.clone()),
            ("DELETE", "/tokens", Access::Deny, own.clone()),
            ("PUT", "/tokens", Access::Deny, Access::Deny),
            ("GET", "/groups", Access::ReadAll, Access::Deny),
            ("POST", "/groups", Access::Deny, Access::Deny),
            ("GET", "/audit", Access::ReadAll, Access::Deny),
            ("GET", "/audit/export", Access::ReadAll, Access::Deny),
            ("GET", "/audit/verify", Access::ReadAll, Access::Deny),
            ("DELETE", "/audit", Access::Deny, Access::Deny),
            ("GET", "/audit/other", Access::Deny, Access::Deny),
            ("GET", "/mcp/definitions", Access::ReadAll, Access::Deny),
            ("POST", "/mcp/definitions", Access::Deny, Access::Deny),
            ("GET", "/mcp/accounts", own.clone(), own.clone()),
            ("GET", "/mcp/catalogue", own.clone(), own.clone()),
            ("POST", "/mcp/catalogue", Access::Deny, Access::Deny),
            ("POST", "/mcp/accounts", own.clone(), own.clone()),
            ("DELETE", "/mcp/accounts", own.clone(), own.clone()),
            ("GET", "/mcp/accounts/callback/mail", own.clone(), own.clone()),
            ("POST", "/mcp/accounts/callback/mail", Access::Deny, Access::Deny),
            ("GET", "/mcp/accounts/all", Access::ReadAll, Access::Deny),
            ("DELETE", "/mcp/accounts/all", Access::Deny, Access::Deny),
            ("DELETE", "/mcp/definitions", Access::Deny, Access::Deny),
            ("GET", "/tokens/", Access::Deny, Access::Deny),
            ("GET", "//tokens", Access::Deny, Access::Deny),
            ("GET", "/usages", Access::Deny, Access::Deny),
            ("GET", "/future", Access::Deny, Access::Deny),
            ("POST", "/tokens.html", Access::Deny, Access::Deny),
        ] {
            assert_eq!(access(Role::Admin, method, path), Access::All, "{method} {path}");
            assert_eq!(access(Role::Auditor, method, path), auditor, "auditor {method} {path}");
            assert_eq!(access(Role::User, method, path), user, "user {method} {path}");
        }
    }

    #[test]
    fn usage_is_restricted_to_the_owner() {
        let own = Access::Own("bob".to_string());
        assert!(own.allows_usage("H:2025012917:bob:in"));
        for key in
            ["H:2025012917:alice:in", "H:2025012917:bob:x:in", "H:2025012917:x:bob:in", "bob"]
        {
            assert!(!own.allows_usage(key), "{key}");
        }
        assert!(Access::Own("a:b".to_string()).allows_usage("H:2025012917:a:b:out"));
        assert!(!Access::Deny.allows_usage("H:2025012917:bob:in"));
        assert!(own.allows_counter("user", "bob"));
        assert!(!own.allows_counter("group", "bob") && !own.allows_counter("user", "alice"));
        assert!(Access::ReadAll.allows_counter("group", "bob"));
    }
}
