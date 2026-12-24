// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Credentials that change while the gateway is running, for the providers of
//! the models. Other kinds can be added by extensions, see docs/extensions.md.
use crate::config::ServerConf;
use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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

/// The other fields of `credentials` in the configuration, besides `type`.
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
pub struct CredentialsConf {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub settings: Settings,
}

type Factory = Box<dyn Fn(&Settings) -> Result<Arc<dyn Credentials>> + Send + Sync>;

/// What is added to the gateway when it is compiled.
pub struct Extensions {
    credentials: BTreeMap<String, Factory>,
}

impl Default for Extensions {
    fn default() -> Self {
        Self { credentials: BTreeMap::new() }.with_credentials("file", |settings| {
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

    /// Credentials of each location that has some. Those with the same settings
    /// share their token.
    pub(crate) fn credentials(
        &self,
        conf: &ServerConf,
    ) -> Result<HashMap<String, Arc<dyn Credentials>>> {
        let mut created: Vec<(&CredentialsConf, Arc<dyn Credentials>)> = Vec::new();
        let mut by_location = HashMap::new();
        for model in &conf.models {
            let Some(conf) = &model.credentials else { continue };
            let known = created.iter().find(|(other, _)| *other == conf);
            let credentials = match known {
                Some((_, credentials)) => credentials.clone(),
                None => {
                    let credentials = self
                        .create(conf)
                        .with_context(|| format!("Location {}: credentials", model.location))?;
                    created.push((conf, credentials.clone()));
                    credentials
                }
            };
            by_location.insert(model.location.clone(), credentials);
        }
        Ok(by_location)
    }

    fn create(&self, conf: &CredentialsConf) -> Result<Arc<dyn Credentials>> {
        let Some(factory) = self.credentials.get(&conf.kind) else {
            let known: Vec<_> = self.credentials.keys().map(String::as_str).collect();
            bail!(
                "unknown type {:?}. This gateway has: {}. The others need an extension, see \
                 docs/extensions.md",
                conf.kind,
                known.join(", ")
            );
        };
        factory(&conf.settings)
    }
}

/// Token of a request, checked before it is put in a header.
pub(crate) async fn token(credentials: &dyn Credentials) -> Result<String> {
    let token = tokio::time::timeout(TIMEOUT, credentials.token())
        .await
        .map_err(|_| anyhow!("no answer after {} seconds", TIMEOUT.as_secs()))??;
    check(&token)?;
    Ok(token)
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
