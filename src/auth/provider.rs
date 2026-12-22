// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! The identity provider: its description and its keys.
use super::config::is_loopback;
use anyhow::{Context, Result, bail};
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreProviderMetadata};
use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse, IssuerUrl};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A key withdrawn by the provider is no longer accepted after this delay.
const METADATA_LIFETIME: Duration = Duration::from_secs(3600);
/// Time between two requests to the provider, when anybody can cause them.
const RETRY_DELAY: Duration = Duration::from_secs(10);

/// Symmetric algorithms and `none` are refused, even if the provider announces them.
pub const SIGNING_ALGORITHMS: [CoreJwsSigningAlgorithm; 9] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha384,
    CoreJwsSigningAlgorithm::RsaSsaPssSha512,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EdDsa,
];

/// Lets the openidconnect crate use the version of reqwest of the gateway.
pub struct HttpClient(reqwest::Client);

impl<'c> AsyncHttpClient<'c> for HttpClient {
    type Error = reqwest::Error;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, reqwest::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let mut response = self.0.execute(request.try_into()?).await?;
            let mut answer = HttpResponse::default();
            *answer.status_mut() = response.status();
            *answer.headers_mut() = std::mem::take(response.headers_mut());
            *answer.body_mut() = response.bytes().await?.to_vec();
            Ok(answer)
        })
    }
}

pub struct Provider {
    issuer: IssuerUrl,
    pub http: HttpClient,
    /// Fetched when needed: the gateway starts without them.
    metadata: Mutex<Option<(Instant, Arc<CoreProviderMetadata>)>>,
    /// Last request of `metadata_at_most`
    attempt: tokio::sync::Mutex<Option<Instant>>,
}

impl Provider {
    pub fn new(issuer: &str) -> Result<Self> {
        let issuer = IssuerUrl::new(issuer.to_owned()).context("Invalid OIDC issuer")?;
        let url = issuer.url();
        if url.scheme() != "https" && !url.host_str().is_some_and(is_loopback) {
            bail!("The OIDC issuer must use https");
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            issuer,
            http: HttpClient(http),
            metadata: Mutex::default(),
            attempt: tokio::sync::Mutex::default(),
        })
    }

    /// What is known, and since when.
    fn known(&self) -> Option<(Instant, Arc<CoreProviderMetadata>)> {
        let metadata = self.metadata.lock().unwrap_or_else(PoisonError::into_inner);
        metadata.clone().filter(|(time, _)| time.elapsed() < METADATA_LIFETIME)
    }

    pub async fn metadata(&self, refresh: bool) -> Result<Arc<CoreProviderMetadata>> {
        if !refresh && let Some((_, metadata)) = self.known() {
            return Ok(metadata);
        }
        let metadata = CoreProviderMetadata::discover_async(self.issuer.clone(), &self.http)
            .await
            .context("OIDC discovery failed")?;
        let metadata = Arc::new(metadata);
        *self.metadata.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), metadata.clone()));
        Ok(metadata)
    }

    /// The same for the requests that anybody can send: whatever they contain,
    /// the provider is rarely asked. A refresh may then return what is known.
    pub async fn metadata_at_most(&self, refresh: bool) -> Result<Arc<CoreProviderMetadata>> {
        let is_enough = |time: &Instant| !refresh || time.elapsed() < RETRY_DELAY;
        if let Some((_, metadata)) = self.known().filter(|(time, _)| is_enough(time)) {
            return Ok(metadata);
        }
        let mut attempt = self.attempt.lock().await;
        let known = self.known();
        if known.as_ref().is_some_and(|(time, _)| is_enough(time))
            || attempt.is_some_and(|time| time.elapsed() < RETRY_DELAY)
        {
            return Ok(known.context("the identity provider did not answer")?.1);
        }
        let fetched = self.metadata(true).await;
        // After the request, which may be as long as the delay
        *attempt = Some(Instant::now());
        match (fetched, known) {
            (Err(e), Some((_, metadata))) => {
                log::warn!("Keys of the identity provider not refreshed: {e:#}");
                Ok(metadata)
            }
            (fetched, _) => fetched,
        }
    }
}
