// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Definitions given by the servers: they are read by the models, which may
//! follow what they say. A new or changed one must be approved.
//!
//! The behaviour of a tool can change without its definition: nothing here can
//! see it.
use super::Approval;
use super::content::inspect;
use crate::storage::{BeforeCommit, DefinitionChange, DefinitionKey, Storage};
use anyhow::{Result, bail};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the last definition offered by a server is trusted to be the
/// current one. Also the limit of the caches of the clients.
pub const FRESHNESS: Duration = Duration::from_secs(60);

/// Limits of what a server can store in the database.
const MAX_DEFINITION_BYTES: usize = 256 * 1024;
const MAX_DEFINITIONS: usize = 2_000;
/// How many times a change is tried when somebody else changes the same definitions.
const MAX_TRIES: usize = 10;

/// Part of a server that is read by the models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Part {
    Tool,
    /// How to use the server. It has no name.
    Instructions,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Part {
    fn as_str(self) -> &'static str {
        match self {
            Part::Tool => "tool",
            Part::Instructions => "instructions",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Version {
    pub fingerprint: String,
    pub definition: Value,
    /// First seen, or approved
    pub time: String,
    /// Who approved it, `None` if it was automatic or is not approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved: Option<Version>,
    /// Last definition that is not approved
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Version>,
}

#[derive(Debug, Serialize)]
pub struct Row {
    server: String,
    part: String,
    name: String,
    #[serde(flatten)]
    entry: Entry,
    /// What looks like an attack in the last definition
    #[serde(skip_serializing_if = "Option::is_none")]
    suspicious: Option<String>,
}

/// A definition chosen by an admin.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub server: String,
    pub part: Part,
    pub name: String,
    /// Of the definition that the admin has read: it may have changed since.
    /// Not needed to remove it.
    #[serde(default)]
    pub fingerprint: String,
}

/// Hash of the whole definition, whatever the order of its fields.
pub fn fingerprint(definition: &Value) -> String {
    fn write(value: &Value, output: &mut Vec<u8>) {
        match value {
            Value::Object(object) => {
                let mut fields: Vec<_> = object.iter().collect();
                fields.sort_by_key(|(name, _)| *name);
                output.push(b'{');
                for (name, value) in fields {
                    write(&Value::from(name.as_str()), output);
                    output.push(b':');
                    write(value, output);
                    output.push(b',');
                }
                output.push(b'}');
            }
            Value::Array(items) => {
                output.push(b'[');
                for item in items {
                    write(item, output);
                    output.push(b',');
                }
                output.push(b']');
            }
            value => output.extend_from_slice(value.to_string().as_bytes()),
        }
    }
    let mut canonical = Vec::new();
    write(definition, &mut canonical);
    Sha256::digest(&canonical).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Result of the review of a definition.
#[derive(Debug, Clone, PartialEq)]
pub struct Review {
    pub fingerprint: String,
    pub is_approved: bool,
    /// What has just been noticed, for the log and the audit.
    pub news: Option<String>,
    /// What applies to this definition
    pub approval: Approval,
}

fn key(server: &str, part: Part, name: &str) -> DefinitionKey {
    (server.to_owned(), part.as_str().to_owned(), name.to_owned())
}

fn decode(stored: Option<&Vec<u8>>) -> Result<Entry> {
    let entry = stored.map(|entry| serde_json::from_slice(entry)).transpose()?;
    Ok(entry.unwrap_or_default())
}

/// Whether a definition is the approved one, and whether it is the pending one.
fn is_known(entry: &Entry, fingerprint: &str) -> (bool, bool) {
    let is = |version: &Option<Version>| {
        version.as_ref().is_some_and(|version| version.fingerprint == fingerprint)
    };
    (is(&entry.approved), is(&entry.pending))
}

/// Compares the definitions offered by a server with the approved ones, and
/// stores the others.
pub async fn review(
    storage: &dyn Storage,
    server: &str,
    part: Part,
    definitions: &[(&str, &Value, Approval)],
) -> Result<Vec<Review>> {
    let keys: Vec<_> = definitions.iter().map(|(name, ..)| key(server, part, name)).collect();
    let fingerprints: Vec<_> = definitions.iter().map(|(_, d, _)| fingerprint(d)).collect();
    for _ in 0..MAX_TRIES {
        let stored = storage.definitions(keys.clone()).await?;
        let mut reviews = Vec::new();
        let mut has_news = false;
        for (((_, _, approval), fingerprint), stored) in
            definitions.iter().zip(&fingerprints).zip(&stored)
        {
            let (is_approved, is_pending) = is_known(&decode(stored.as_ref())?, fingerprint);
            has_news |= !is_approved && (!is_pending || *approval == Approval::Automatic);
            let fingerprint = fingerprint.clone();
            reviews.push(Review { fingerprint, is_approved, news: None, approval: *approval });
        }
        if !has_news {
            return Ok(reviews);
        }

        let mut count = storage.list_definitions(Some(server)).await?.len();
        let mut changes = Vec::new();
        for (i, (_, definition, approval)) in definitions.iter().enumerate() {
            let (review, stored) = (&mut reviews[i], &stored[i]);
            let mut entry = decode(stored.as_ref())?;
            let (_, is_pending) = is_known(&entry, &review.fingerprint);
            if review.is_approved || is_pending && *approval == Approval::Manual {
                continue;
            }
            let is_new = entry.approved.is_none() && entry.pending.is_none();
            if definition.to_string().len() > MAX_DEFINITION_BYTES
                || is_new && count >= MAX_DEFINITIONS
            {
                review.news = Some("too large, refused".to_owned());
                // Not accepted at the time of a call either
                review.approval = Approval::Manual;
                continue;
            }
            count += usize::from(is_new);
            let change = if entry.approved.is_some() { "changed" } else { "new" };
            let version = Some(Version {
                fingerprint: review.fingerprint.clone(),
                definition: (*definition).clone(),
                time: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                by: None,
            });
            let decision = match approval {
                Approval::Manual => {
                    entry.pending = version;
                    "waiting for an approval"
                }
                Approval::Automatic => {
                    entry = Entry { approved: version, pending: None };
                    review.is_approved = true;
                    "accepted automatically"
                }
            };
            review.news = Some(format!("{change}, {decision}, {}", review.fingerprint));
            changes.push(DefinitionChange {
                key: keys[i].clone(),
                expected: stored.clone(),
                value: Some(serde_json::to_vec(&entry)?),
            });
        }
        if changes.is_empty() || storage.change_definitions(changes, Box::new(|| Ok(()))).await? {
            return Ok(reviews);
        }
    }
    bail!("the definitions of {server} are changed too often")
}

/// Whether each of these tools of a server, with their fingerprints, is approved now.
pub async fn are_approved(
    storage: &dyn Storage,
    server: &str,
    tools: &[(&str, &str)],
) -> Result<Vec<bool>> {
    let keys = tools.iter().map(|(name, _)| key(server, Part::Tool, name)).collect();
    let stored = storage.definitions(keys).await?;
    let tools = tools.iter().zip(&stored);
    tools.map(|((_, print), entry)| Ok(is_known(&decode(entry.as_ref())?, print).0)).collect()
}

pub async fn list(storage: &dyn Storage) -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    for ((server, part, name), entry) in storage.list_definitions(None).await? {
        let entry = decode(Some(&entry))?;
        let last = entry.pending.as_ref().or(entry.approved.as_ref());
        let suspicious = last.and_then(|version| inspect(&version.definition));
        rows.push(Row { server, part, name, suspicious, entry });
    }
    Ok(rows)
}

/// Names and definitions of the approved tools of a server.
pub async fn approved_tools(storage: &dyn Storage, server: &str) -> Result<Vec<(String, Value)>> {
    let mut tools = Vec::new();
    for ((_, part, name), entry) in storage.list_definitions(Some(server)).await? {
        if part == Part::Tool.as_str() {
            let approved = decode(Some(&entry))?.approved;
            tools.extend(approved.map(|version| (name, version.definition)));
        }
    }
    Ok(tools)
}

/// Approves all the pending definitions chosen by an admin, or none of them if
/// one is no longer what the admin has read: returns `false`.
///
/// `record` keeps the trace of the approval. If it fails, nothing is approved.
pub async fn approve(
    storage: &dyn Storage,
    choices: &[Choice],
    admin: &str,
    record: BeforeCommit,
) -> Result<bool> {
    let keys = choices.iter().map(|c| key(&c.server, c.part, &c.name)).collect::<Vec<_>>();
    let stored = storage.definitions(keys.clone()).await?;
    let mut changes = Vec::new();
    for ((choice, key), expected) in choices.iter().zip(keys).zip(stored) {
        let pending = decode(expected.as_ref())?.pending;
        let Some(mut version) = pending.filter(|v| v.fingerprint == choice.fingerprint) else {
            return Ok(false);
        };
        version.time = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        version.by = Some(admin.to_owned());
        let value = serde_json::to_vec(&Entry { approved: Some(version), pending: None })?;
        changes.push(DefinitionChange { key, expected, value: Some(value) });
    }
    storage.change_definitions(changes, record).await
}

/// Forgets definitions, unless one of them has just changed: returns `false`. Those that are
/// still offered come back as new ones.
pub async fn remove(
    storage: &dyn Storage,
    choices: &[Choice],
    record: BeforeCommit,
) -> Result<bool> {
    let keys = choices.iter().map(|c| key(&c.server, c.part, &c.name));
    let keys: Vec<_> = keys.collect::<BTreeSet<_>>().into_iter().collect();
    let stored = storage.definitions(keys.clone()).await?;
    let changes = keys.into_iter().zip(stored);
    let changes = changes.map(|(key, expected)| DefinitionChange { key, expected, value: None });
    storage.change_definitions(changes.collect(), record).await
}

/// Headers that must repeat arguments of a tool: their names, and the paths of
/// the arguments. Fails if the definition is not valid: the specification asks
/// the clients to leave the tool out.
pub fn mirrored_arguments(definition: &Value) -> Result<Vec<(String, Vec<String>)>, String> {
    const ANNOTATION: &str = "x-mcp-header";

    fn walk(
        schema: &Value,
        path: Option<&[String]>,
        found: &mut Vec<(String, Vec<String>)>,
    ) -> Result<(), String> {
        let Value::Object(schema) = schema else {
            let items = schema.as_array().into_iter().flatten();
            return items.into_iter().try_for_each(|item| walk(item, None, found));
        };
        if let Some(name) = schema.get(ANNOTATION) {
            let name = name.as_str().unwrap_or_default();
            let is_token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
            let has_type = matches!(
                schema.get("type").and_then(Value::as_str),
                Some("string" | "integer" | "boolean")
            );
            let path = path.filter(|path| !path.is_empty());
            let is_used = found.iter().any(|(other, _)| other.eq_ignore_ascii_case(name));
            match path {
                Some(path)
                    if !name.is_empty() && name.chars().all(is_token) && has_type && !is_used =>
                {
                    found.push((name.to_owned(), path.to_vec()));
                }
                _ => return Err(format!("invalid {ANNOTATION} {name:?}")),
            }
        }
        for (key, value) in schema {
            match (key.as_str(), value) {
                ("properties", Value::Object(properties)) => {
                    for (name, property) in properties {
                        let path = path.map(|path| [path, std::slice::from_ref(name)].concat());
                        walk(property, path.as_deref(), found)?;
                    }
                }
                // Values, not schemas
                ("const" | "default" | "enum" | "examples", _) => {}
                // Schemas by name
                (
                    "$defs" | "definitions" | "dependentSchemas" | "patternProperties",
                    Value::Object(schemas),
                ) => {
                    schemas.values().try_for_each(|schema| walk(schema, None, found))?;
                }
                (_, value) => walk(value, None, found)?,
            }
        }
        Ok(())
    }

    let mut found = Vec::new();
    walk(&definition["inputSchema"], Some(&[]), &mut found)?;
    Ok(found)
}

/// A tool, as a server currently offers it.
#[derive(Debug, Clone)]
pub struct Tool {
    pub fingerprint: String,
    /// What applies to this definition
    pub approval: Approval,
    pub mirrored: Vec<(String, Vec<String>)>,
}

/// A tool of a list, once reviewed.
#[derive(Debug, Clone)]
pub struct ReviewedTool {
    pub name: String,
    /// `None` if it can't be used
    pub tool: Option<Tool>,
    pub definition: Value,
    pub is_approved: bool,
}

/// Tools currently offered by a server.
///
/// Locked while the list is read again, so that simultaneous calls only do it once.
#[derive(Default)]
pub struct Offered(pub tokio::sync::Mutex<Tools>);

impl Offered {
    /// Frees the memory of an old list, unless it is in use.
    pub fn free(&self) {
        if let Ok(mut tools) = self.0.try_lock() {
            tools.free();
        }
    }
}

#[derive(Default)]
pub struct Tools {
    /// `None` if the definition is not usable.
    tools: HashMap<String, (Instant, Option<Tool>)>,
    /// Last time that the whole list was read
    complete: Option<Instant>,
    /// That list, if it is used again. The rights and the approvals are not in it:
    /// they are checked each time.
    list: Option<Arc<Vec<ReviewedTool>>>,
}

impl Tools {
    /// Adds what a server has just offered.
    pub fn add(&mut self, tools: Vec<(String, Option<Tool>)>) {
        let now = Instant::now();
        if self.tools.len() + tools.len() > 2 * MAX_DEFINITIONS {
            self.clear();
        }
        self.tools.extend(tools.into_iter().map(|(name, tool)| (name, (now, tool))));
    }

    pub fn replace(&mut self, tools: Vec<(String, Option<Tool>)>) {
        self.clear();
        self.add(tools);
        self.complete = Some(Instant::now());
    }

    pub fn clear(&mut self) {
        self.tools.clear();
        self.complete = None;
        self.list = None;
    }

    /// Replaces everything, and keeps the list.
    pub fn keep(&mut self, list: &Arc<Vec<ReviewedTool>>) {
        self.replace(list.iter().map(|tool| (tool.name.clone(), tool.tool.clone())).collect());
        self.list = Some(list.clone());
    }

    /// The last list kept, if it is recent.
    pub fn list(&self) -> Option<Arc<Vec<ReviewedTool>>> {
        self.complete.filter(|time| time.elapsed() < FRESHNESS)?;
        self.list.clone()
    }

    /// Frees the memory of a list that is too old to be used.
    pub fn free(&mut self) {
        if self.list().is_none() {
            self.list = None;
        }
    }

    /// Returns `None` if it is not known whether the tool is still offered, and
    /// `Some(None)` if it is not usable.
    pub fn get(&self, name: &str) -> Option<Option<Tool>> {
        match self.tools.get(name) {
            Some((time, tool)) if time.elapsed() < FRESHNESS => Some(tool.clone()),
            _ if self.complete.is_some_and(|time| time.elapsed() < FRESHNESS) => Some(None),
            _ => None,
        }
    }
}

/// Names and definitions of a list of tools. A name used twice has no definition.
pub fn by_name(tools: &[Value]) -> Vec<(&str, Option<&Value>)> {
    let mut found: Vec<(&str, Option<&Value>)> = Vec::new();
    let mut positions: Map<String, Value> = Map::new();
    for tool in tools {
        let Some(name) = tool["name"].as_str() else { continue };
        match positions.get(name).and_then(Value::as_u64) {
            Some(position) => found[position as usize].1 = None,
            None => {
                positions.insert(name.to_owned(), found.len().into());
                found.push((name, Some(tool)));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FileStorage;
    use serde_json::json;

    #[test]
    fn fingerprints() {
        let tool = json!({"name": "a", "inputSchema": {"type": "object", "properties": {}}});
        let reordered = json!({"inputSchema": {"properties": {}, "type": "object"}, "name": "a"});
        assert_eq!(fingerprint(&tool), fingerprint(&reordered));
        for changed in [
            json!({"name": "a", "inputSchema": {"type": "object", "properties": {"x": {}}}}),
            json!({"name": "a", "inputSchema": {"type": "object", "properties": {}}, "_meta": {}}),
            json!({"name": "b", "inputSchema": {"type": "object", "properties": {}}}),
        ] {
            assert_ne!(fingerprint(&tool), fingerprint(&changed));
        }
        assert_ne!(fingerprint(&json!(["a", "b"])), fingerprint(&json!(["b", "a"])));
        assert_ne!(fingerprint(&json!(["a,b"])), fingerprint(&json!(["a", "b"])));
        assert_ne!(fingerprint(&json!("1")), fingerprint(&json!(1)));
    }

    #[tokio::test]
    async fn definitions_are_approved_once_read() {
        let dir = tempfile::tempdir().unwrap();
        let db = FileStorage::open(&dir.path().join("data.redb")).unwrap();
        let [one, two] = ["one", "two"].map(|text| json!({"name": "a", "description": text}));
        let look = async |approval, definition: &Value| {
            let definitions = [("a", definition, approval)];
            let reviews = review(&db, "s", Part::Tool, &definitions).await.unwrap();
            let Review { is_approved, news, .. } = reviews.into_iter().next().unwrap();
            (is_approved, news.map(|news| news.split(", ").next().unwrap().to_owned()))
        };
        let choose = |definition: &Value| {
            let (server, name) = ("s".to_owned(), "a".to_owned());
            [Choice { server, part: Part::Tool, name, fingerprint: fingerprint(definition) }]
        };
        let news = |text: &str| Some(text.to_owned());

        assert_eq!(look(Approval::Manual, &one).await, (false, news("new")));
        assert_eq!(look(Approval::Manual, &one).await, (false, None));
        // It has changed while the admin was reading.
        assert_eq!(look(Approval::Manual, &two).await, (false, news("new")));
        assert!(!approve(&db, &choose(&one), "root", Box::new(|| Ok(()))).await.unwrap());
        assert!(approve(&db, &choose(&two), "root", Box::new(|| bail!("no trace"))).await.is_err());
        assert_eq!(look(Approval::Manual, &two).await, (false, None));
        assert!(approve(&db, &choose(&two), "root", Box::new(|| Ok(()))).await.unwrap());
        assert_eq!(look(Approval::Manual, &two).await, (true, None));
        let fingerprint = fingerprint(&two);
        let tools = [("a", fingerprint.as_str()), ("a", "other"), ("b", &fingerprint)];
        assert_eq!(are_approved(&db, "s", &tools).await.unwrap(), [true, false, false]);
        assert_eq!(are_approved(&db, "other", &tools[..1]).await.unwrap(), [false]);

        // The approved one is still accepted if it comes back.
        assert_eq!(look(Approval::Manual, &one).await, (false, news("changed")));
        assert_eq!(look(Approval::Manual, &two).await, (true, None));
        let row = serde_json::to_value(list(&db).await.unwrap()).unwrap()[0].take();
        assert_eq!(row["approved"]["by"], "root");
        assert_eq!(row["pending"]["definition"], one);

        assert_eq!(look(Approval::Automatic, &one).await, (true, news("changed")));
        assert_eq!(look(Approval::Automatic, &one).await, (true, None));
        assert_eq!(look(Approval::Manual, &one).await, (true, None));
        remove(&db, &choose(&one), Box::new(|| Ok(()))).await.unwrap();
        assert_eq!(look(Approval::Manual, &one).await, (false, news("new")));
    }

    #[tokio::test]
    async fn what_a_server_can_store_is_limited() {
        let dir = tempfile::tempdir().unwrap();
        let db = FileStorage::open(&dir.path().join("data.redb")).unwrap();
        let large = json!({"description": "x".repeat(MAX_DEFINITION_BYTES)});
        let small = json!({});
        let automatic = Approval::Automatic;
        let names: Vec<_> = (0..MAX_DEFINITIONS + 10).map(|i| i.to_string()).collect();
        let mut tools: Vec<_> =
            names.iter().map(|name| (name.as_str(), &small, automatic)).collect();
        tools.push(("large", &large, automatic));
        let reviews = review(&db, "s", Part::Tool, &tools).await.unwrap();
        assert_eq!(reviews.iter().filter(|r| r.is_approved).count(), MAX_DEFINITIONS);
        assert!(reviews.iter().all(|r| r.is_approved == (r.approval == automatic)));
        assert_eq!(list(&db).await.unwrap().len(), MAX_DEFINITIONS);
        // The other servers have their own limit.
        let reviews = review(&db, "r", Part::Tool, &tools[..1]).await.unwrap();
        assert!(reviews[0].is_approved);
    }

    #[test]
    fn offered_tools_have_to_be_seen_again() {
        let approval = Approval::Manual;
        let tool = Tool { fingerprint: "f".to_owned(), approval, mirrored: Vec::new() };
        let mut tools = Tools::default();
        assert!(tools.get("a").is_none());
        tools.add(vec![("a".to_owned(), Some(tool.clone()))]);
        assert!(tools.get("a").unwrap().is_some());
        assert!(tools.get("b").is_none());
        tools.replace(vec![("b".to_owned(), Some(tool))]);
        assert!(tools.get("a").unwrap().is_none());
        tools.clear();
        assert!(tools.get("b").is_none());

        let list = [json!({"name": "a"}), json!({"name": "b"}), json!({"name": "a", "x": 1})];
        assert_eq!(by_name(&list), [("a", None), ("b", Some(&list[1]))]);
    }

    #[test]
    fn argument_headers_are_found() {
        let find = |schema: Value| mirrored_arguments(&json!({"inputSchema": schema}));
        let region = json!({"type": "string", "x-mcp-header": "Region"});
        let nested = json!({"type": "object", "properties": {
            "x-mcp-header": {"type": "string"},
            "options": {"type": "object", "properties": {"region": region}}}});
        let path = vec!["options".to_owned(), "region".to_owned()];
        assert_eq!(find(nested), Ok(vec![("Region".to_owned(), path)]));
        for schema in [
            json!({"properties": {"a": {"type": "number", "x-mcp-header": "A"}}}),
            json!({"properties": {"a": {"type": "string", "x-mcp-header": "A b"}}}),
            json!({"properties": {"a": {"type": "string", "x-mcp-header": ""}}}),
            json!({"properties": {"a": region, "b": region}}),
            json!({"properties": {"a": {"type": "array", "items": region}}}),
            json!({"anyOf": [{"properties": {"a": region}}]}),
            json!({"$defs": {"a": region}}),
            region.clone(),
        ] {
            assert!(find(schema.clone()).is_err(), "{schema}");
        }
    }
}
