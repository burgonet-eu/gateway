// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Credentials that change while the gateway is running, for the providers of
//! the models, and what else can be added by extensions, see docs/extensions.md.
mod renewal;

pub use renewal::{Renewed, Token, TokenError, TokenSource};

use crate::auth::{Directory, GroupLookup, OidcConf};
use crate::config::ServerConf;
use crate::storage::Backend;
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

/// Requests wait for the credentials.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Gives the token of the requests to a provider.
#[async_trait]
pub trait Credentials: Send + Sync {
    /// Token to send in the `Authorization: Bearer` header.
    ///
    /// Called for each request, possibly several times at once: keep the token
    /// until it is about to expire. After an error or 10 seconds, the provider is
    /// considered as unavailable and the fallback models are tried. The error is
    /// logged: it must not contain any secret.
    async fn token(&self) -> Result<String>;
}

/// Signs the requests that export the audit, for the systems that don't accept a token.
#[async_trait]
pub trait RequestSigner: Send + Sync {
    /// Headers to add to a `POST` request. The names of `headers`, already in the request,
    /// are in lowercase.
    ///
    /// Called for each request. After an error or 10 seconds, the request is tried again
    /// later. The error is logged: it must not contain any secret.
    async fn sign(
        &self,
        url: &Url,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Vec<(String, String)>>;
}

/// The other fields in the configuration of an extension, besides `type`.
#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq)]
#[serde(transparent)]
pub struct Settings(serde_yaml::Mapping);

impl Settings {
    /// Use `#[serde(deny_unknown_fields)]` to refuse the misspelled settings.
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_yaml::from_value(serde_yaml::Value::Mapping(self.0.clone()))?)
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct ExtensionConf {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub settings: Settings,
}

type Factory<T> = Box<dyn Fn(&Settings) -> Result<Arc<T>> + Send + Sync>;
type StorageFactory = Box<dyn Fn(&Settings) -> Result<Backend> + Send + Sync>;
type Factories<T> = BTreeMap<String, Factory<T>>;

/// What authorizes the exports of the audit
pub(crate) enum Authorization {
    Token(Arc<dyn Credentials>),
    Signature(Arc<dyn RequestSigner>),
}

/// What is added to the gateway when it is compiled.
pub struct Extensions {
    credentials: Factories<dyn Credentials>,
    signers: Factories<dyn RequestSigner>,
    group_lookups: Factories<dyn GroupLookup>,
    storages: BTreeMap<String, StorageFactory>,
}

impl Default for Extensions {
    fn default() -> Self {
        let none = Self {
            credentials: BTreeMap::new(),
            signers: BTreeMap::new(),
            group_lookups: BTreeMap::new(),
            storages: BTreeMap::new(),
        };
        none.with_credentials("file", |settings| {
            let file: TokenFile = settings.parse()?;
            file.read()?;
            Ok(Arc::new(file))
        })
    }
}

impl Extensions {
    /// Adds a `type` of `credentials`.
    ///
    /// `factory` is called at startup and at each reload of the configuration, which
    /// is refused if it returns an error. It runs outside of any async runtime.
    pub fn with_credentials(
        mut self,
        kind: &str,
        factory: impl Fn(&Settings) -> Result<Arc<dyn Credentials>> + Send + Sync + 'static,
    ) -> Self {
        self.credentials.insert(kind.to_owned(), Box::new(factory));
        self
    }

    /// Adds a `type` of `credentials`, only for `audit.exports`.
    ///
    /// `factory` is called at startup.
    pub fn with_signer(
        mut self,
        kind: &str,
        factory: impl Fn(&Settings) -> Result<Arc<dyn RequestSigner>> + Send + Sync + 'static,
    ) -> Self {
        self.signers.insert(kind.to_owned(), Box::new(factory));
        self
    }

    /// Adds a `type` of `groups_lookup`.
    ///
    /// `factory` is called at startup.
    pub fn with_group_lookup(
        mut self,
        kind: &str,
        factory: impl Fn(&Settings) -> Result<Arc<dyn GroupLookup>> + Send + Sync + 'static,
    ) -> Self {
        self.group_lookups.insert(kind.to_owned(), Box::new(factory));
        self
    }

    /// Adds a `type` of `storage`, that replaces the files.
    ///
    /// `factory` is called at startup, outside of any async runtime.
    pub fn with_storage(
        mut self,
        kind: &str,
        factory: impl Fn(&Settings) -> Result<Backend> + Send + Sync + 'static,
    ) -> Self {
        self.storages.insert(kind.to_owned(), Box::new(factory));
        self
    }

    /// `None` if the data are in files.
    pub(crate) fn backend(&self, conf: &ServerConf) -> Result<Option<Backend>> {
        let Some(conf) = &conf.storage else { return Ok(None) };
        Ok(Some(factory(&self.storages, &conf.kind)?(&conf.settings)?))
    }

    /// Credentials of each location that has some. Those with the same settings
    /// share their token.
    pub(crate) fn credentials(
        &self,
        conf: &ServerConf,
    ) -> Result<HashMap<String, Arc<dyn Credentials>>> {
        let mut created: Vec<(&ExtensionConf, Arc<dyn Credentials>)> = Vec::new();
        let mut by_location = HashMap::new();
        for model in &conf.models {
            let Some(conf) = &model.credentials else { continue };
            let known = created.iter().find(|(other, _)| *other == conf);
            let credentials = match known {
                Some((_, credentials)) => credentials.clone(),
                None => {
                    let credentials = create(&self.credentials, conf)
                        .with_context(|| format!("Location {}: credentials", model.location))?;
                    created.push((conf, credentials.clone()));
                    credentials
                }
            };
            by_location.insert(model.location.clone(), credentials);
        }
        Ok(by_location)
    }

    /// What authorizes an export of the audit
    pub(crate) fn authorization(&self, conf: &ExtensionConf) -> Result<Authorization> {
        Ok(match self.signers.contains_key(&conf.kind) {
            true => Authorization::Signature(create(&self.signers, conf)?),
            false => Authorization::Token(create(&self.credentials, conf)?),
        })
    }

    /// Where to find the groups that are not in the tokens
    pub(crate) fn directory(&self, conf: Option<&OidcConf>) -> Result<Option<Arc<Directory>>> {
        let Some(conf) = conf else { return Ok(None) };
        let Some(lookup) = &conf.groups_lookup else { return Ok(None) };
        ensure!(conf.groups_claim.is_some(), "requires groups_claim");
        Ok(Some(Arc::new(Directory::new(create(&self.group_lookups, lookup)?))))
    }
}

fn factory<'a, F>(factories: &'a BTreeMap<String, F>, kind: &str) -> Result<&'a F> {
    factories.get(kind).ok_or_else(|| {
        let known: Vec<_> = factories.keys().map(String::as_str).collect();
        anyhow!(
            "unknown type {kind:?}. This gateway has: {}. The others need an extension, see \
             docs/extensions.md",
            if known.is_empty() { "none".to_owned() } else { known.join(", ") }
        )
    })
}

fn create<T: ?Sized>(factories: &Factories<T>, conf: &ExtensionConf) -> Result<Arc<T>> {
    factory(factories, &conf.kind)?(&conf.settings)
}

/// Token of a request, checked before it is put in a header.
pub(crate) async fn token(credentials: &dyn Credentials) -> Result<String> {
    let token = tokio::time::timeout(TIMEOUT, credentials.token())
        .await
        .map_err(|_| anyhow!("no answer after {} seconds", TIMEOUT.as_secs()))??;
    check(&token)?;
    Ok(token)
}

/// Signature of a request, with the same limit.
pub(crate) async fn sign(
    signer: &dyn RequestSigner,
    url: &Url,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Vec<(String, String)>> {
    tokio::time::timeout(TIMEOUT, signer.sign(url, headers, body))
        .await
        .map_err(|_| anyhow!("no answer after {} seconds", TIMEOUT.as_secs()))?
}

fn check(token: &str) -> Result<()> {
    ensure!(!token.is_empty(), "the token is empty");
    ensure!(token.bytes().all(|b| b.is_ascii_graphic()), "the token has invalid characters");
    Ok(())
}

/// Token kept up to date by something else, such as a secret of Kubernetes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFile {
    path: PathBuf,
}

impl TokenFile {
    fn read(&self) -> Result<String> {
        let read = || {
            let token = std::fs::read_to_string(&self.path)?.trim().to_owned();
            check(&token)?;
            Ok::<_, anyhow::Error>(token)
        };
        read().with_context(|| format!("Unable to read a token in {}", self.path.display()))
    }
}

#[async_trait]
impl Credentials for TokenFile {
    /// Read each time: it is small, and already in the memory of the system.
    async fn token(&self) -> Result<String> {
        self.read()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(String);

    #[async_trait]
    impl Credentials for Fixed {
        async fn token(&self) -> Result<String> {
            Ok(self.0.clone())
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FixedSettings {
        value: String,
    }

    fn extensions() -> Extensions {
        Extensions::default().with_credentials("fixed", |settings| {
            Ok(Arc::new(Fixed(settings.parse::<FixedSettings>()?.value)))
        })
    }

    fn conf(credentials: &[&str]) -> ServerConf {
        let models: Vec<_> = credentials
            .iter()
            .enumerate()
            .map(|(i, credentials)| {
                format!("{{location: /{i}, model_name: m, proxy_pass: '', {credentials}}}")
            })
            .collect();
        serde_yaml::from_str(&format!("models: [{}]", models.join(", "))).unwrap()
    }

    #[tokio::test]
    async fn extensions_add_types() {
        let conf = conf(&[
            "credentials: {type: fixed, value: one}",
            "api_key: static",
            "credentials: {type: fixed, value: one}",
            "credentials: {type: fixed, value: two}",
        ]);
        conf.check().unwrap();
        let found = extensions().credentials(&conf).unwrap();
        assert_eq!(found.len(), 3);
        assert_eq!(token(&*found["/0"]).await.unwrap(), "one");
        assert_eq!(token(&*found["/3"]).await.unwrap(), "two");
        assert!(Arc::ptr_eq(&found["/0"], &found["/2"]));
    }

    #[test]
    fn wrong_settings_are_refused() {
        let error = |credentials: &str| {
            format!("{:#}", extensions().credentials(&conf(&[credentials])).err().unwrap())
        };
        let unknown = error("credentials: {type: some-cloud}");
        assert!(unknown.contains("Location /0") && unknown.contains("file, fixed"), "{unknown}");
        assert!(error("credentials: {type: fixed, values: one}").contains("values"));
        assert!(error("credentials: {type: file, path: /nowhere}").contains("/nowhere"));
    }

    #[test]
    fn directory() {
        struct Nobody;
        #[async_trait]
        impl GroupLookup for Nobody {
            async fn groups(&self, _: &serde_json::Value) -> Result<Option<Vec<String>>> {
                Ok(None)
            }
        }
        let extensions = Extensions::default().with_group_lookup("nobody", |settings| {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct NoSettings {}
            settings.parse::<NoSettings>()?;
            Ok(Arc::new(Nobody))
        });
        let directory = |yaml: &str| {
            let yaml = format!("{{issuer: 'https://idp', client_id: a, roles: {{}}, {yaml}}}");
            extensions.directory(Some(&serde_yaml::from_str(&yaml).unwrap()))
        };
        assert!(directory("groups_claim: g").unwrap().is_none());
        assert!(directory("groups_claim: g, groups_lookup: {type: nobody}").unwrap().is_some());
        for wrong in [
            "groups_lookup: {type: nobody}",
            "groups_claim: g, groups_lookup: {type: other}",
            "groups_claim: g, groups_lookup: {type: nobody, x: 1}",
        ] {
            assert!(directory(wrong).is_err(), "{wrong}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unusable_tokens_are_refused() {
        for value in ["", "two words", "a\r\nX-Other: b", "é"] {
            let error = token(&Fixed(value.to_owned())).await.unwrap_err().to_string();
            assert!(value.is_empty() || !error.contains(value), "{error}");
        }

        struct Stuck;
        #[async_trait]
        impl Credentials for Stuck {
            async fn token(&self) -> Result<String> {
                std::future::pending().await
            }
        }
        assert!(token(&Stuck).await.unwrap_err().to_string().contains("no answer"));
    }
}
