// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::anonymize::AnonymizationConf;
use crate::audit::ExportConf;
use crate::auth::{AdminAuthConf, ApiAuthConf, McpAuthConf, TrustedProxy, is_loopback};
use crate::cost::{Amount, Prices};
use crate::credentials::ExtensionConf;
use crate::mcp::McpServerConf;
use crate::mcp::accounts::AccountsConf;
use crate::pii::DetectionConf;
use anyhow::{Context, Result, bail};
use log::warn;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Limit for each period, none where it is zero.
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
#[serde(bound(deserialize = "T: Deserialize<'de> + Default"))]
pub struct QuotaPeriod<T = u64> {
    #[serde(default)]
    pub second: T,
    #[serde(default)]
    pub minute: T,
    #[serde(default)]
    pub hour: T,
    #[serde(default)]
    pub day: T,
    #[serde(default)]
    pub week: T,
    #[serde(default)]
    pub month: T,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Quota {
    /// Shares the quota between the members of a group, instead of applying it to each user.
    pub group: Option<String>,
    pub max_tokens: Option<QuotaPeriod>,
    pub max_requests: Option<QuotaPeriod>,
    /// In `currency`, requires the prices of the model.
    pub max_cost: Option<QuotaPeriod<Amount>>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ModelConfig {
    pub location: String,
    /// Name of the model, also used to count its usage.
    pub model_name: String,
    /// Models that requests can name: only `model_name` if empty, any if `*`.
    #[serde(default)]
    pub allowed_models: String,
    pub proxy_pass: String,
    #[serde(default = "default_authorization_header")]
    pub authorization_header: bool,
    #[serde(default)]
    pub api_key: String,
    /// Instead of `api_key`, when it changes while the gateway is running.
    #[serde(default)]
    pub credentials: Option<ExtensionConf>,
    #[serde(default)]
    pub disabled_groups: String,
    #[serde(default)]
    pub blacklist_words: String,
    #[serde(default)]
    pub pii_protection_url: String,
    #[serde(default)]
    pub parser: String,
    #[serde(default)]
    pub quotas: Option<Vec<Quota>>,
    #[serde(default)]
    pub prices: Option<Prices>,
    /// `model_name` of the models to try in turn when the provider of this one
    /// is unreachable, too slow, overloaded or broken.
    #[serde(default)]
    pub fallback_models: String,
    /// `model_name` of the models to try in turn, instead of refusing a request
    /// whose content can't be sent to the provider of this one.
    #[serde(default)]
    pub private_models: String,
    /// How long the provider can stay silent.
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Replaces the personal data of the requests, see docs/pii-protection.md.
    #[serde(default)]
    pub anonymization: Option<AnonymizationConf>,
}

/// What the audit keeps of the bodies of the requests and responses.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ContentMode {
    /// Metadata only.
    None,
    Full,
}

/// Storage of the audit, see docs/audit.md.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct AuditConf {
    /// `audit`, next to the database, if it is not set.
    pub directory: Option<PathBuf>,
    pub retention_days: u16,
    /// If it is not set, only the metadata are stored, and the complete exchanges are still
    /// written in the `audit` text log, as before version 0.4.
    pub content: Option<ContentMode>,
    /// Larger bodies are shortened, in bytes.
    pub max_body_size: usize,
    /// Other systems that receive the records.
    pub exports: Vec<ExportConf>,
}

impl Default for AuditConf {
    fn default() -> Self {
        // Six months, whatever their length
        Self {
            directory: None,
            retention_days: 184,
            content: None,
            max_body_size: 65_536,
            exports: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ServerConf {
    pub models: Vec<ModelConfig>,
    #[serde(default = "default_db_filepath")]
    pub db_filepath: String,
    /// Replaces the files of the data and of the audit, see docs/extensions.md
    #[serde(default, skip_serializing)]
    pub storage: Option<ExtensionConf>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_prometheus_host")]
    pub prometheus_host: String,
    #[serde(default = "default_prometheus_port")]
    pub prometheus_port: u16,
    #[serde(default = "default_admin_host")]
    pub admin_host: String,
    #[serde(default = "default_admin_port")]
    pub admin_port: u16,
    #[serde(default = "default_chat_host")]
    pub chat_host: String,
    #[serde(default = "default_chat_port")]
    pub chat_port: u16,
    #[serde(default = "default_echo_host")]
    pub echo_host: String,
    #[serde(default = "default_echo_port")]
    pub echo_port: u16,
    #[serde(default = "default_trust_headers")]
    pub trust_header_authentication: Vec<String>,
    /// Peers allowed to send the trusted headers, all of them if it is not set.
    #[serde(default)]
    pub trusted_proxies: Option<Vec<TrustedProxy>>,
    #[serde(default, skip_serializing)]
    pub admin_auth: Option<AdminAuthConf>,
    #[serde(default = "default_log_config_file")]
    pub log_config_file: String,
    /// Label of the prices and costs.
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default)]
    pub audit: AuditConf,
    /// Used by `anonymization` and `personal_data` without `url`.
    #[serde(default)]
    pub pii_detection: DetectionConf,
    /// See docs/mcp.md
    #[serde(default)]
    pub mcp_servers: Vec<McpServerConf>,
    /// Required by the MCP servers with `oauth`.
    #[serde(default, skip_serializing)]
    pub mcp_accounts: Option<AccountsConf>,
    /// Lets the MCP clients log in with the identity provider of `admin_auth`.
    #[serde(default, skip_serializing)]
    pub mcp_auth: Option<McpAuthConf>,
    /// Lets the applications call the models with a token of the identity provider of
    /// `admin_auth`.
    #[serde(default, skip_serializing)]
    pub api_auth: Option<ApiAuthConf>,
    /// Web pages that can use the MCP servers, e.g. `https://chat.example.com`.
    #[serde(default)]
    pub mcp_allowed_origins: Vec<String>,
    /// What the file contains, to find what has changed since.
    #[serde(skip)]
    settings: serde_yaml::Mapping,
}

/// Settings that apply without restarting.
const RELOADABLE: &[&str] = &["models", "trust_header_authentication", "trusted_proxies"];

/// Iterates over the items of a comma separated list.
pub fn split_list(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').map(str::trim).filter(|item| !item.is_empty())
}

fn default_authorization_header() -> bool {
    true
}

/// Same as the SDKs of OpenAI and Anthropic.
fn default_timeout_seconds() -> u64 {
    600
}

fn default_currency() -> String {
    "EUR".to_string()
}

fn default_trust_headers() -> Vec<String> {
    Vec::new()
}

fn default_port() -> u16 {
    6191
}

fn default_host() -> String {
    "localhost".to_string()
}

fn default_prometheus_host() -> String {
    "127.0.0.1".to_string()
}

fn default_prometheus_port() -> u16 {
    6192
}

fn default_db_filepath() -> String {
    "database.redb".to_string()
}

fn default_admin_host() -> String {
    "127.0.0.1".to_string()
}

fn default_admin_port() -> u16 {
    6189
}

fn default_chat_port() -> u16 {
    6190
}

fn default_echo_port() -> u16 {
    6193
}

fn default_chat_host() -> String {
    "127.0.0.1".to_string()
}

fn default_echo_host() -> String {
    "127.0.0.1".to_string()
}

fn default_log_config_file() -> String {
    "log4rs.yml".to_string()
}

impl ServerConf {
    /// Load configuration from a YAML file, resolving API keys given as `$VARIABLE`
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conf_str = fs::read_to_string(&path).with_context(|| {
            format!("Unable to read conf file from {}", path.as_ref().display())
        })?;

        let mut conf: Self = serde_yaml::from_str(&conf_str).with_context(|| {
            format!("Unable to parse yaml conf from {}", path.as_ref().display())
        })?;

        // Already parsed: it can't fail.
        conf.settings = serde_yaml::from_str(&conf_str)?;
        for model in &mut conf.models {
            model.resolve_api_key(|name| std::env::var(name).ok());
        }
        conf.check()?;
        Ok(conf)
    }

    /// Refuses the settings that would silently have no effect.
    pub fn check(&self) -> Result<()> {
        if self.storage.is_some()
            && (self.audit.directory.is_some() || self.settings.contains_key("db_filepath"))
        {
            bail!("storage replaces db_filepath and audit.directory: remove them");
        }
        let mut names = BTreeSet::new();
        for export in &self.audit.exports {
            export.check().with_context(|| format!("audit.exports {}", export.name))?;
            if !names.insert(&export.name) {
                bail!("audit.exports: the name {} is used twice", export.name);
            }
            if export.bodies && self.audit.content != Some(ContentMode::Full) {
                bail!("audit.exports {}: bodies requires audit.content: full", export.name);
            }
        }
        for model in &self.models {
            if let Some(server) =
                self.mcp_servers.iter().find(|s| model.location == format!("/mcp/{}", s.name))
            {
                bail!("MCP server {}: {} is the location of a model", server.name, model.location);
            }
            if model.credentials.is_some()
                && !(model.api_key.is_empty() && model.authorization_header)
            {
                bail!(
                    "Location {}: credentials can't be used with api_key or \
                     authorization_header: false",
                    model.location
                );
            }
            let others =
                || split_list(&model.fallback_models).chain(split_list(&model.private_models));
            if model.is_embeddings() && others().next().is_some() {
                bail!(
                    "Location {}: no fallback is possible for embeddings, the vectors of \
                     different models can't be compared",
                    model.location
                );
            }
            let quotas = model.quotas.as_deref().unwrap_or_default();
            if model.prices.is_none() && quotas.iter().any(|quota| quota.max_cost.is_some()) {
                bail!("Location {}: max_cost requires prices", model.location);
            }
            if let Some(unknown) =
                others().find(|name| !self.models.iter().any(|model| model.model_name == *name))
            {
                bail!("Location {}: unknown fallback or private model {unknown}", model.location);
            }
        }
        Ok(())
    }

    /// Names of the settings that differ, and that a reload can't apply.
    pub fn changes_needing_restart(&self, started: &Self) -> Vec<String> {
        let names = self.settings.keys().chain(started.settings.keys());
        let changed: BTreeSet<_> = names
            .filter(|name| self.settings.get(*name) != started.settings.get(*name))
            .filter_map(|name| name.as_str())
            .filter(|name| !RELOADABLE.contains(name))
            .map(str::to_owned)
            .collect();
        changed.into_iter().collect()
    }

    /// The settings of `started`, except those that a reload can apply.
    pub fn reloadable_over(self, started: &Self) -> Self {
        Self {
            models: self.models,
            trust_header_authentication: self.trust_header_authentication,
            trusted_proxies: self.trusted_proxies,
            ..started.clone()
        }
    }

    /// Warns if the clients can choose who they are.
    pub fn warn_impersonation(&self) {
        if !self.trust_header_authentication.is_empty()
            && self.trusted_proxies.is_none()
            && !is_loopback(&self.host)
        {
            warn!(
                "⚠️ Any client that can reach {}:{} can impersonate a user with the headers of \
                 trust_header_authentication. Set trusted_proxies ⚠️",
                self.host, self.port
            );
        }
    }

    pub fn audit_directory(&self) -> PathBuf {
        let default = || Path::new(&self.db_filepath).with_file_name("audit");
        self.audit.directory.clone().unwrap_or_else(default)
    }
}

impl ModelConfig {
    /// Whether the provider computes vectors, instead of answering messages.
    pub fn is_embeddings(&self) -> bool {
        let path = self.proxy_pass.split(['?', '#']).next().unwrap_or_default();
        path.trim_end_matches('/').ends_with("/embeddings")
    }

    /// Replaces `$VARIABLE` by its value in `api_key` and `proxy_pass`.
    ///
    /// When the key is part of the URL, it is not sent in the Authorization header.
    fn resolve_api_key(&mut self, lookup: impl Fn(&str) -> Option<String>) {
        let Some(name) = self.api_key.strip_prefix('$').map(str::to_owned) else {
            return;
        };
        // Runs before the logger is configured. Never print the key itself.
        let api_key = lookup(&name).unwrap_or_else(|| {
            eprintln!("Location {}: environment variable {name} not found", self.location);
            String::new()
        });

        let placeholder = format!("${name}");
        if self.proxy_pass.contains(&placeholder) {
            self.authorization_header = false;
            self.proxy_pass = self.proxy_pass.replace(&placeholder, &api_key);
        }
        self.api_key = api_key;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_configuration_is_valid() {
        let conf: ServerConf = serde_yaml::from_str(include_str!("../conf.yml")).unwrap();
        let mut locations: Vec<_> = conf.models.iter().map(|m| &m.location).collect();
        locations.sort();
        locations.dedup();
        assert_eq!(locations.len(), conf.models.len(), "duplicate locations are unreachable");
        conf.check().unwrap();
    }

    #[test]
    fn settings_without_effect_are_refused() {
        let check = |settings: &str| {
            let yaml =
                format!("models: [{{location: /m, model_name: m, proxy_pass: '', {settings}}}]");
            serde_yaml::from_str::<ServerConf>(&yaml).unwrap().check().map_err(|e| e.to_string())
        };
        let credentials = "credentials: {type: file, path: /key}";
        assert_eq!(check(credentials), Ok(()));
        for other in ["api_key: key", "authorization_header: false"] {
            assert!(check(&format!("{credentials}, {other}")).unwrap_err().contains("api_key"));
        }
        let quotas = "quotas: [{max_cost: {month: 0.5}}]";
        assert_eq!(check(&format!("{quotas}, prices: {{input: 1, output: 2}}")), Ok(()));
        assert!(check(quotas).unwrap_err().contains("requires prices"));
        assert_eq!(check("fallback_models: 'm'"), Ok(()));
        assert!(check("fallback_models: 'm, other'").unwrap_err().ends_with("model other"));
        assert!(check("private_models: 'm, other'").unwrap_err().ends_with("model other"));
    }

    #[test]
    fn embeddings_have_no_fallback() {
        let conf = |proxy_pass: &str, settings: &str| {
            let model = format!("location: /m, model_name: m, proxy_pass: '{proxy_pass}'");
            serde_yaml::from_str::<ServerConf>(&format!("models: [{{{model}, {settings}}}]"))
                .unwrap()
        };
        for url in ["https://a.eu/v1/embeddings", "https://a.eu/embeddings?api-version=1"] {
            let error = conf(url, "fallback_models: m").check().unwrap_err().to_string();
            assert!(error.contains("no fallback"), "{error}");
            assert!(conf(url, "private_models: m").check().is_err());
            conf(url, "").check().unwrap();
        }
        assert!(!conf("https://a.eu/chat?next=/embeddings", "").models[0].is_embeddings());
    }

    #[test]
    fn reload_keeps_what_needs_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conf.yml");
        let load = |yaml: &str| {
            fs::write(&path, yaml).unwrap();
            ServerConf::from_file(&path).unwrap()
        };
        let started = load("{models: [], port: 1, currency: EUR, echo_port: 7}");
        let model = "{location: /m, model_name: m, proxy_pass: ''}";
        let new = load(&format!(
            "{{models: [{model}], port: 2, currency: EUR, trust_header_authentication: [X-User]}}"
        ));
        assert_eq!(new.changes_needing_restart(&started), ["echo_port", "port"]);
        let merged = new.reloadable_over(&started);
        assert_eq!((merged.models.len(), merged.port, merged.echo_port), (1, 1, 7));
        assert_eq!(merged.trust_header_authentication, ["X-User"]);
    }

    #[test]
    fn audit_configuration() {
        let parse =
            |yaml: &str| serde_yaml::from_str::<ServerConf>(&format!("{{models: [], {yaml}}}"));
        let conf = parse("db_filepath: /data/burgonet.redb").unwrap();
        assert_eq!(conf.audit_directory(), Path::new("/data/audit"));
        assert_eq!((conf.audit.retention_days, conf.audit.content), (184, None));
        let conf = parse("audit: {content: none, directory: /var/audit}").unwrap();
        assert_eq!(conf.audit_directory(), Path::new("/var/audit"));
        assert_eq!(conf.audit.content, Some(ContentMode::None));
        assert_eq!(conf.audit.max_body_size, 65_536);
        for invalid in ["{contents: full}", "{content: metadata}", "{retention_days: -1}"] {
            assert!(parse(&format!("audit: {invalid}")).is_err(), "{invalid}");
        }
    }

    #[test]
    fn api_key_is_resolved() {
        let parse = |proxy_pass: &str| {
            let yaml = format!(
                "{{location: /m, model_name: m, proxy_pass: '{proxy_pass}', api_key: $KEY}}"
            );
            let mut model: ModelConfig = serde_yaml::from_str(&yaml).unwrap();
            model.resolve_api_key(|name| (name == "KEY").then(|| "secret".to_string()));
            model
        };
        let header = parse("https://example.com/chat");
        assert!(header.authorization_header);
        assert_eq!(header.api_key, "secret");

        let query = parse("https://example.com/chat?key=$KEY");
        assert!(!query.authorization_header);
        assert_eq!(query.proxy_pass, "https://example.com/chat?key=secret");
    }
}
