// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Names of the tools in the endpoint that gathers all the servers, and how it
//! speaks to each of them.
use super::definitions::Offered;
use super::session::Session;
use serde_json::{Map, Value};
use std::sync::Arc;

/// Between the name of a server and the one of its tool. Each server gets its
/// name from the configuration, never from what it says.
const SEPARATOR: &str = "__";
/// Limit of the specification
const MAX_NAME: usize = 128;
/// Tool of the gateway itself. Without separator, it can't be one of a server.
pub const STATUS_TOOL: &str = "burgonet_servers";

/// How the gateway speaks to a server for a user, whatever the client speaks.
#[derive(Clone)]
pub enum Upstream {
    Stateless,
    Session(Arc<Session>),
}

/// Locked while it is opened, so that simultaneous requests only do it once.
#[derive(Default)]
pub struct Connection(pub tokio::sync::Mutex<Option<Upstream>>);

impl Connection {
    /// Frees the memory of an old list, unless it is in use.
    pub fn free(&self) {
        if let Ok(upstream) = self.0.try_lock()
            && let Some(Upstream::Session(session)) = &*upstream
        {
            Offered::free(&session.offered);
        }
    }
}

/// Prefix of the tools of a server as the clients may show it: some of them
/// replace the characters that are not letters, digits, `-` or `_`.
fn shown_prefix(server: &str) -> String {
    format!("{server}{SEPARATOR}").replace('.', "_").to_ascii_lowercase()
}

/// Servers whose tools could be taken for those of another one, such as `a` with
/// a tool `b__c` and `a__b` with a tool `c`.
pub fn ambiguous<'a>(servers: &[&'a str]) -> Vec<&'a str> {
    let prefixes: Vec<_> = servers.iter().map(|server| shown_prefix(server)).collect();
    let is_ambiguous = |i: &usize| {
        prefixes.iter().enumerate().any(|(j, other)| {
            *i != j && (prefixes[*i].starts_with(other) || other.starts_with(&prefixes[*i]))
        })
    };
    (0..servers.len()).filter(is_ambiguous).map(|i| servers[i]).collect()
}

/// Name of a tool in the endpoint, `None` if it can't have one: the clients
/// refuse the other characters, that could also imitate another name.
pub fn join(server: &str, tool: &str) -> Option<String> {
    let is_allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    let name = format!("{server}{SEPARATOR}{tool}");
    let is_valid = !tool.is_empty() && name.len() <= MAX_NAME && name.chars().all(is_allowed);
    is_valid.then_some(name)
}

/// Name of the tool if the server is the one of this name.
pub fn split<'a>(name: &'a str, server: &str) -> Option<&'a str> {
    let tool = name.strip_prefix(server)?.strip_prefix(SEPARATOR)?;
    join(server, tool).map(|_| tool)
}

/// Definition of a tool in the endpoint. Whatever the clients show, it starts with
/// the name of the server. `mirrored`: arguments that the gateway repeats itself in
/// headers.
pub fn present(
    definition: &Value,
    server: &str,
    name: String,
    mirrored: &[(String, Vec<String>)],
) -> Value {
    let mut definition = definition.clone();
    let prefix = |fields: &mut Map<String, Value>| {
        if let Some(title) = fields.remove("title") {
            let title = title.as_str().unwrap_or_default();
            fields.insert("title".to_owned(), format!("{server}: {title}").into());
        }
    };
    for (_, path) in mirrored {
        let schema = path.iter().try_fold(&mut definition["inputSchema"], |schema, key| {
            schema.get_mut("properties")?.get_mut(key.as_str())
        });
        if let Some(schema) = schema.and_then(Value::as_object_mut) {
            schema.remove("x-mcp-header");
        }
    }
    if let Some(annotations) = definition.get_mut("annotations").and_then(Value::as_object_mut) {
        prefix(annotations);
    }
    if let Some(fields) = definition.as_object_mut() {
        fields.insert("name".to_owned(), name.into());
        prefix(fields);
        // They could be those of another server.
        fields.remove("icons");
    }
    definition
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::definitions::mirrored_arguments;
    use serde_json::json;

    #[test]
    fn a_name_belongs_to_one_server() {
        assert!(ambiguous(&["jira", "jira2", "jira_cloud", "wiki"]).is_empty());
        for pair in [
            ["a", "a__b"],
            ["a", "a_"],
            ["a.b", "a_b"],
            ["Jira", "jira"],
            ["a..b", "a"],
            ["a", "a._b"],
        ] {
            assert_eq!(ambiguous(&[pair[0], "other", pair[1]]), pair);
        }
        // Whatever the names of the tools
        let servers = ["a", "a_b", "a-", "b", "b_c"];
        assert!(ambiguous(&servers).is_empty());
        for server in servers {
            for tool in ["_", "__", "b__c", "_b__c", "b", "__b", "-__c"] {
                let name = join(server, tool).unwrap();
                let owners: Vec<_> =
                    servers.iter().filter_map(|s| split(&name, s).map(|t| (*s, t))).collect();
                assert_eq!(owners, [(server, tool)], "{name}");
            }
        }
    }

    #[test]
    fn names_are_limited() {
        assert_eq!(join("jira", "create.issue-2").as_deref(), Some("jira__create.issue-2"));
        for tool in ["", "a b", "a/b", "é", "a\u{200b}", &"a".repeat(123)] {
            assert_eq!(join("jira", tool), None, "{tool:?}");
        }
        assert!(join("jira", &"a".repeat(122)).is_some());
        for name in ["jira__", "jira", "jira_a", "JIRA__a", "jira__a b", "xjira__a", STATUS_TOOL] {
            assert_eq!(split(name, "jira"), None, "{name}");
        }
        assert_eq!(split(STATUS_TOOL, "burgonet"), None);
    }

    #[test]
    fn definitions_name_their_server() {
        let definition = json!({
            "name": "create", "title": "Wiki: create", "description": "Creates",
            "icons": [{"src": "https://wiki/logo.png"}],
            "annotations": {"title": "Wiki", "readOnlyHint": true},
            "inputSchema": {"type": "object", "properties": {
                "x-mcp-header": {"type": "string"},
                "a": {"type": "object", "properties": {
                    "b": {"type": "string", "x-mcp-header": "B"}}}}},
        });
        let mirrored = mirrored_arguments(&definition).unwrap();
        assert_eq!(mirrored.len(), 1);
        assert_eq!(
            present(&definition, "jira", "jira__create".to_owned(), &mirrored),
            json!({
                "name": "jira__create", "title": "jira: Wiki: create", "description": "Creates",
                "annotations": {"title": "jira: Wiki", "readOnlyHint": true},
                "inputSchema": {"type": "object", "properties": {
                    "x-mcp-header": {"type": "string"},
                    "a": {"type": "object", "properties": {"b": {"type": "string"}}}}},
            })
        );
    }
}
