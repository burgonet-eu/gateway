// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Servers of the Model Context Protocol: their configuration, and what each
//! user can do with them. See docs/mcp.md.
pub mod accounts;
pub mod arguments;
pub mod content;
pub mod definitions;
pub mod hub;
pub mod message;
pub mod session;

use crate::audit;
use crate::auth::Secret;
use crate::config::{Quota, QuotaPeriod, split_list};
use crate::groups::Consumer;
use crate::pii::DetectionConf;
use crate::rate_limit::{LimitExceeded, check_rate_limits};
use crate::storage::SharedState;
use accounts::{Accounts, OAuthConf};
use anyhow::{Context, Result, bail, ensure};
use arguments::ArgumentRule;
use content::{PersonalData, PersonalDataConf, Suspicious};
use definitions::Offered;
use http::{HeaderName, HeaderValue, header};
use hub::Connection;
use log::warn;
use message::Rejection;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use url::{Host, Url};

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct McpServerConf {
    /// The server is exposed at `/mcp/<name>`.
    pub name: String,
    pub url: String,
    /// Shared by all the users.
    #[serde(default, skip_serializing)]
    pub api_key: Option<Secret>,
    /// Header of the key, sent as it is. `Authorization: Bearer <key>` if it is not set.
    #[serde(default)]
    pub api_key_header: Option<String>,
    /// Instead of `api_key`: each user links an account.
    #[serde(default)]
    pub oauth: Option<OAuthConf>,
    #[serde(default)]
    pub disabled_groups: String,
    /// Nothing is allowed but what these rules say.
    pub tools: Vec<Rule>,
    #[serde(default)]
    pub prompts: Vec<Rule>,
    /// By URI
    #[serde(default)]
    pub resources: Vec<Rule>,
    #[serde(default)]
    pub approval: Approval,
    #[serde(default)]
    pub quotas: Vec<CallQuota>,
    /// Limits on the arguments of the tools
    #[serde(default)]
    pub arguments: Vec<ArgumentRule>,
    #[serde(default)]
    pub personal_data: Option<PersonalDataConf>,
    #[serde(default)]
    pub suspicious_content: Suspicious,
    /// How long the server can stay silent.
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
}

fn default_timeout_seconds() -> u64 {
    300
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Names separated by commas. A final `*` stands for any end.
    pub allow: String,
    /// Everybody if it is empty.
    #[serde(default)]
    pub groups: String,
}

/// What happens to a new or changed definition.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    /// It is hidden and refused until an admin approves it.
    #[default]
    Manual,
    /// It is accepted, logged and recorded.
    Automatic,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CallQuota {
    /// Shares the quota between the members of a group, instead of applying it to each user.
    pub group: Option<String>,
    /// Applies to each of these tools separately, instead of all the calls together.
    pub tools: Option<String>,
    pub max_calls: MaxCalls,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct MaxCalls {
    #[serde(default)]
    pub second: u64,
    #[serde(default)]
    pub minute: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tool,
    Prompt,
    Resource,
}

/// A configured server, ready to be used.
pub struct McpServer {
    pub conf: McpServerConf,
    pub url: Url,
    credentials: Option<(HeaderName, HeaderValue)>,
    accounts: Option<Arc<Accounts>>,
    pub personal_data: Option<PersonalData>,
    /// Tools offered to the clients without session. By user if they have their
    /// own accounts, under an empty name otherwise: a server can then offer
    /// different tools to each of them.
    offered: ByUser<Offered>,
    /// How the endpoint of all the servers speaks to this one, for each user
    connections: ByUser<Connection>,
}

/// Something kept for each user of a server.
struct ByUser<T>(Mutex<HashMap<String, Arc<T>>>);

/// Users for whom something is kept.
const MAX_USERS: usize = 10_000;

impl<T> Default for ByUser<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<T: Default> ByUser<T> {
    /// `on_new`: called with the others when a user is added.
    fn get(&self, user: &str, on_new: impl Fn(&T)) -> Arc<T> {
        let mut users = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !users.contains_key(user) {
            if users.len() >= MAX_USERS {
                users.clear();
            }
            users.values().for_each(|other| on_new(other));
        }
        users.entry(user.to_owned()).or_default().clone()
    }

    fn remove(&self, user: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(user);
    }
}

/// Whether a name is in a list whose items can end with `*`.
fn matches(list: &str, name: &str) -> bool {
    split_list(list).any(|item| match item.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == item,
    })
}

/// How many times the characters of a URI can be escaped again.
const MAX_ESCAPE_LAYERS: usize = 4;

/// Whether the server could understand a URI as one that has another prefix:
/// `file:///public/../private`, or the same with escaped characters.
fn is_ambiguous(uri: &str) -> bool {
    let mut uri = uri.as_bytes().to_vec();
    let mut layers = 0;
    loop {
        let decoded = percent_decode(&uri);
        if decoded == uri {
            break;
        }
        // Nobody needs so many, and each one costs a pass over the whole URI.
        layers += 1;
        if layers > MAX_ESCAPE_LAYERS {
            return true;
        }
        uri = decoded;
    }
    uri.windows(2).any(|pair| pair == b"..") || uri.iter().any(|c| *c == b'\\' || *c < b' ')
}

fn percent_decode(text: &[u8]) -> Vec<u8> {
    let digit = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16)).map(|d| d as u8);
    let mut decoded = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match (text[i], digit(text.get(i + 1)), digit(text.get(i + 2))) {
            (b'%', Some(high), Some(low)) => {
                decoded.push(high << 4 | low);
                i += 3;
            }
            (c, ..) => {
                decoded.push(c);
                i += 1;
            }
        }
    }
    decoded
}

pub fn is_server_name(name: &str) -> bool {
    let is_valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    !name.is_empty() && name.chars().all(is_valid)
}

impl McpServer {
    /// `accounts`: those of the users, required by `oauth`.
    pub fn new(
        conf: &McpServerConf,
        accounts: Option<Arc<Accounts>>,
        detection: &DetectionConf,
    ) -> Result<Self> {
        ensure!(is_server_name(&conf.name), "name must only have letters, digits, -, _ and .");
        let url = Url::parse(&conf.url).context("url")?;
        ensure!(matches!(url.scheme(), "http" | "https"), "url must start with https://");
        ensure!(
            url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
            "url can't have credentials: use api_key"
        );

        let rules = [&conf.tools, &conf.prompts, &conf.resources].into_iter().flatten();
        let lists = rules.map(|rule| Some(rule.allow.as_str()));
        let lists = lists.chain(conf.quotas.iter().map(|quota| quota.tools.as_deref()));
        let lists = lists.chain(conf.arguments.iter().map(|rule| Some(rule.tools.as_str())));
        for list in lists.flatten() {
            ensure!(split_list(list).next().is_some(), "empty list of names");
            if let Some(item) = split_list(list).find(|i| i.trim_end_matches('*').contains('*')) {
                bail!("{item}: * is only possible at the end");
            }
            if let Some(item) = split_list(list).find(|item| item.ends_with("**")) {
                bail!("{item}: * is only possible once");
            }
        }
        for CallQuota { max_calls, .. } in &conf.quotas {
            ensure!(max_calls.second + max_calls.minute > 0, "max_calls has no limit");
        }
        for rule in &conf.arguments {
            rule.check_configuration().context("arguments")?;
        }
        ensure!(
            conf.oauth.is_none() || conf.api_key.is_none(),
            "api_key and oauth can't be used together"
        );
        ensure!(conf.timeout_seconds > 0, "timeout_seconds must be positive");

        let credentials = match &conf.api_key {
            Some(key) => {
                let key = key.resolve().context("api_key")?;
                let (name, value) = match &conf.api_key_header {
                    Some(name) => (name.parse().context("api_key_header")?, key),
                    None => (header::AUTHORIZATION, format!("Bearer {key}")),
                };
                // The error would contain the key.
                let Ok(mut value) = HeaderValue::from_str(&value) else {
                    bail!("api_key has invalid characters");
                };
                value.set_sensitive(true);
                Some((name, value))
            }
            None => {
                ensure!(conf.api_key_header.is_none(), "api_key_header requires api_key");
                None
            }
        };
        let is_local = match url.host() {
            Some(Host::Domain(name)) => name == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        if url.scheme() == "http" && !is_local {
            warn!("⚠️ MCP server {}: its key and data are sent without encryption ⚠️", conf.name);
        }
        let personal_data = conf
            .personal_data
            .as_ref()
            .map(|personal_data| PersonalData::new(personal_data, detection))
            .transpose();
        Ok(Self {
            conf: conf.clone(),
            url,
            credentials,
            accounts: accounts.filter(|_| conf.oauth.is_some()),
            personal_data: personal_data.context("personal_data")?,
            offered: ByUser::default(),
            connections: ByUser::default(),
        })
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.conf.timeout_seconds)
    }

    pub fn is_disabled_for(&self, consumer: &Consumer) -> bool {
        split_list(&self.conf.disabled_groups).any(|disabled| consumer.is_in(disabled))
    }

    pub fn rules(&self, kind: Kind) -> &[Rule] {
        match kind {
            Kind::Tool => &self.conf.tools,
            Kind::Prompt => &self.conf.prompts,
            Kind::Resource => &self.conf.resources,
        }
    }

    /// Whether at least one user may have access to a tool.
    pub fn is_exposed(&self, tool: &str) -> bool {
        self.conf.tools.iter().any(|rule| matches(&rule.allow, tool))
    }

    /// Whether a user can use a tool or a prompt, or read a resource.
    pub fn is_allowed(&self, consumer: &Consumer, kind: Kind, name: &str) -> bool {
        self.rules_of(consumer, kind).any(|rule| {
            // `*` doesn't rely on the start of the URI.
            let is_safe = kind != Kind::Resource || matches(&rule.allow, "") || !is_ambiguous(name);
            is_safe && matches(&rule.allow, name)
        })
    }

    /// Whether a user can read all the resources of a template, such as `file:///logs/{day}`.
    pub fn is_template_allowed(&self, consumer: &Consumer, template: &str) -> bool {
        let Some((start, _)) = template.split_once('{') else {
            return self.is_allowed(consumer, Kind::Resource, template);
        };
        self.rules_of(consumer, Kind::Resource).any(|rule| {
            if is_ambiguous(template) && !matches(&rule.allow, "") {
                return false;
            }
            let prefixes = split_list(&rule.allow).filter_map(|item| item.strip_suffix('*'));
            prefixes.into_iter().any(|prefix| start.starts_with(prefix))
        })
    }

    fn rules_of(&self, consumer: &Consumer, kind: Kind) -> impl Iterator<Item = &Rule> {
        self.rules(kind).iter().filter(|rule| {
            split_list(&rule.groups).next().is_none()
                || split_list(&rule.groups).any(|group| consumer.is_in(group))
        })
    }

    /// Counts a call, of a tool or not.
    pub async fn count_call(
        &self,
        state: &dyn SharedState,
        consumer: &Consumer,
        tool: Option<&str>,
    ) -> anyhow::Result<Result<(), LimitExceeded>> {
        let quotas = |is_applicable: &dyn Fn(&CallQuota) -> bool| -> Vec<Quota> {
            let quotas = self.conf.quotas.iter().filter(|quota| is_applicable(quota));
            quotas.map(CallQuota::to_quota).collect()
        };
        // Can't be the name of a model: they share the counters.
        let counter = format!("/mcp/{}", self.conf.name);
        let general = quotas(&|quota| quota.tools.is_none());
        let result = check_rate_limits(state, consumer, &counter, &general).await?;
        if result.is_err() {
            return Ok(result);
        }
        if let Some(tool) = tool {
            let quotas = quotas(&|q| q.tools.as_ref().is_some_and(|tools| matches(tools, tool)));
            return check_rate_limits(state, consumer, &format!("{counter}\n{tool}"), &quotas)
                .await;
        }
        Ok(Ok(()))
    }

    /// Checks the arguments of a call. The client is told what is expected.
    pub fn check_arguments(
        &self,
        tool: &str,
        arguments: Option<&serde_json::Value>,
    ) -> Result<(), Rejection> {
        let mut rules = self.conf.arguments.iter().filter(|rule| rule.applies_to(tool));
        rules.try_for_each(|rule| rule.check(arguments)).map_err(|message| {
            let refusal = audit::Refusal::Arguments;
            Rejection::refusal(200, message::INVALID_PARAMS, refusal, &message)
        })
    }

    /// The accounts of the users, if this server has them.
    pub fn accounts(&self) -> Option<&Arc<Accounts>> {
        self.accounts.as_ref()
    }

    /// Tools offered to a user without session.
    pub fn offered(&self, user: &str) -> Arc<Offered> {
        let user = if self.accounts.is_some() { user } else { "" };
        self.offered.get(user, Offered::free)
    }

    /// Connection of the endpoint of all the servers, for a user.
    pub fn connection(&self, user: &str) -> Arc<Connection> {
        self.connections.get(user, Connection::free)
    }

    pub fn close_connection(&self, user: &str) {
        self.connections.remove(user);
    }

    /// Whether a user has some rights on this server.
    pub fn is_usable_by(&self, consumer: &Consumer) -> bool {
        let has_rights = |kind| self.rules_of(consumer, kind).next().is_some();
        !self.is_disabled_for(consumer)
            && [Kind::Tool, Kind::Prompt, Kind::Resource].into_iter().any(has_rights)
    }

    pub fn has_tools_for(&self, consumer: &Consumer) -> bool {
        !self.is_disabled_for(consumer) && self.rules_of(consumer, Kind::Tool).next().is_some()
    }

    /// Forgets what was offered to an account that has changed.
    pub fn forget_offered(&self, user: &str) {
        self.offered.remove(user);
        self.close_connection(user);
    }

    /// What to do with a definition that is new, or has changed.
    pub fn approval_of(&self, is_suspicious: bool) -> Approval {
        match self.conf.suspicious_content {
            Suspicious::Block if is_suspicious => Approval::Manual,
            _ => self.conf.approval,
        }
    }

    /// What identifies the gateway for a request of a user. The only place that
    /// knows the credentials. `rejected`: those that the server has just refused.
    pub async fn credentials(
        &self,
        consumer: &Consumer,
        rejected: Option<&HeaderValue>,
    ) -> Result<Option<(HeaderName, HeaderValue)>, Rejection> {
        let Some(accounts) = &self.accounts else { return Ok(self.credentials.clone()) };
        let rejected = rejected.and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
        let token = accounts.token(&self.conf.name, &consumer.user, rejected).await?;
        let value = HeaderValue::try_from(format!("Bearer {token}"));
        let mut value = value.map_err(|_| anyhow::anyhow!("invalid token"))?;
        value.set_sensitive(true);
        Ok(Some((header::AUTHORIZATION, value)))
    }
}

impl CallQuota {
    fn to_quota(&self) -> Quota {
        let MaxCalls { second, minute } = self.max_calls;
        Quota {
            group: self.group.clone(),
            max_tokens: None,
            max_requests: Some(QuotaPeriod { second, minute, ..Default::default() }),
            max_cost: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::McpAuthConf;

    fn server(settings: &str) -> Result<McpServer> {
        let yaml = format!("{{name: s, url: 'https://example.eu/mcp', {settings}}}");
        McpServer::new(&serde_yaml::from_str(&yaml)?, None, &Default::default())
    }

    fn member(groups: &[&str]) -> Consumer {
        let groups = groups.iter().map(|group| group.to_string()).collect();
        Consumer { user: "alice".to_owned(), groups }
    }

    #[test]
    fn uris_escaped_many_times() {
        assert!(!is_ambiguous("file:///public/a%2520b"));
        assert!(is_ambiguous("file:///public/%25252e%25252e/private"));
        let start = std::time::Instant::now();
        assert!(is_ambiguous(&format!("file:///public/%{}41", "25".repeat(500_000))));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn only_what_is_allowed_is_accessible() {
        let server = server(
            "tools: [{allow: 'search, get_*'}, {allow: create, groups: 'it, support'}], \
             disabled_groups: interns",
        )
        .unwrap();
        let can =
            |groups: &[&str], name: &str| server.is_allowed(&member(groups), Kind::Tool, name);
        assert!(can(&[], "search") && can(&[], "get_") && can(&[], "get_issue"));
        for name in ["", "Search", "search2", "get", "delete", "create", "search, get_*"] {
            assert!(!can(&[], name), "{name}");
        }
        assert!(can(&["hr", "support"], "create") && !can(&["hr"], "create"));
        assert!(server.is_exposed("create") && !server.is_exposed("delete"));
        assert!(server.is_disabled_for(&member(&["it", "interns"])));
        assert!(!server.is_disabled_for(&member(&["it"])));
        // Nothing was said about them.
        assert!(!server.is_allowed(&member(&["it"]), Kind::Prompt, "search"));
        assert!(!server.is_allowed(&member(&["it"]), Kind::Resource, "search"));
    }

    #[test]
    fn resources_stay_under_their_prefix() {
        let limited =
            server("tools: [], resources: [{allow: 'file:///public/*, db://one'}]").unwrap();
        let can = |uri: &str| limited.is_allowed(&member(&[]), Kind::Resource, uri);
        assert!(can("file:///public/a%20b.txt") && can("db://one"));
        for uri in [
            "file:///private/a",
            "file:///public/../private/a",
            "file:///public/%2e%2E/private/a",
            "file:///public/%252e%252e/private/a",
            "file:///public/.%2e/private/a",
            "file:///public/..\\private",
            "file:///public/a%00",
            "db://one/two",
        ] {
            assert!(!can(uri), "{uri}");
        }
        let template = |uri: &str| limited.is_template_allowed(&member(&[]), uri);
        assert!(template("file:///public/{name}") && template("db://one"));
        assert!(!template("file:///public/../private/{name}"));
        assert!(!template("file:///{directory}/a") && !template("db://one{x}"));

        let all = server("tools: [], resources: [{allow: '*'}]").unwrap();
        assert!(all.is_allowed(&member(&[]), Kind::Resource, "git://repository?range=a..b"));
    }

    #[test]
    fn example_is_valid() {
        let example = include_str!("../../conf.yml");
        let start = example.find("#mcp_servers:").unwrap();
        let end = example.find("# Web pages that can use").unwrap();
        let lines = example[start..end].lines().filter(|line| !line.starts_with("# Login"));
        let lines = lines.map(|line| line.strip_prefix('#').unwrap());
        let yaml: String = lines.flat_map(|line| [line, "\n"]).collect();
        let yaml = yaml.replace("$TICKETS_KEY", "key");
        let conf: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        serde_yaml::from_value::<McpAuthConf>(conf["mcp_auth"].clone()).unwrap();
        let conf: Vec<McpServerConf> = serde_yaml::from_value(conf["mcp_servers"].clone()).unwrap();
        let server = McpServer::new(&conf[0], None, &Default::default()).unwrap();
        assert!(server.is_allowed(&member(&["it"]), Kind::Tool, "create_ticket"));
        assert!(!server.is_allowed(&member(&[]), Kind::Tool, "create_ticket"));
    }

    #[test]
    fn invalid_configurations_are_refused() {
        for settings in [
            // What is allowed must be said.
            "disabled_groups: it",
            "tools: [{allow: ''}]",
            "tools: [{allow: '*_issue'}]",
            "tools: [{allow: 'a**'}]",
            "tools: [{allow: a, group: it}]",
            "tools: [], quotas: [{max_calls: {day: 5}}]",
            "tools: [], quotas: [{max_calls: {}}]",
            "tools: [], api_key: $BURGONET_UNSET_VARIABLE",
            "tools: [], api_key_header: X-Key",
            "tools: [], timeout_seconds: 0",
            "tools: [], api_key: key, oauth: {}",
            "tools: [], arguments: [{tools: '', argument: a, max: 1}]",
            "tools: [], arguments: [{tools: a, argument: a}]",
            "tools: [], suspicious_content: ignore",
            "tools: [], personal_data: {url: 'http://127.0.0.1:1'}",
        ] {
            assert!(server(settings).is_err(), "{settings}");
        }
        for (name, url) in [
            ("a/b", "https://example.eu"),
            ("a", "ftp://example.eu"),
            ("a", "https://user:password@example.eu"),
            ("a", "example.eu"),
        ] {
            let conf = serde_yaml::from_str(&format!("{{name: {name}, url: '{url}', tools: []}}"));
            assert!(
                McpServer::new(&conf.unwrap(), None, &Default::default()).is_err(),
                "{name} {url}"
            );
        }
        let key = server("tools: [], api_key: \"secret\\n\"").err().unwrap();
        assert!(!format!("{key:?}").contains("secret"));
    }

    #[tokio::test]
    async fn calls_are_counted_by_user_group_and_tool() {
        let server = server(
            "tools: [{allow: '*'}], quotas: [{max_calls: {minute: 3}}, \
             {tools: 'create_*', max_calls: {minute: 1}}, \
             {group: team, tools: delete, max_calls: {minute: 1}}]",
        )
        .unwrap();
        let state = crate::storage::MemoryState::default();
        let call = async |user: &str, tool: &str| {
            let consumer = Consumer { user: user.to_owned(), groups: vec!["team".to_owned()] };
            let result = server.count_call(&state, &consumer, Some(tool)).await.unwrap();
            result.map_err(|e| e.limit)
        };
        assert_eq!(call("alice", "create_a").await, Ok(()));
        assert_eq!(call("alice", "create_a").await, Err(1));
        assert_eq!(call("alice", "create_b").await, Ok(()));
        assert_eq!(call("alice", "search").await, Err(3));
        assert_eq!(call("bob", "delete").await, Ok(()));
        assert_eq!(call("carol", "delete").await, Err(1));
    }
}
