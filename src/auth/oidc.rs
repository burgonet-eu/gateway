// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! OpenID Connect login: authorization code flow with PKCE.
//!
//! The protocol and the verification of the ID tokens are left to the openidconnect crate.
use super::config::{OidcConf, RoleMapping, is_loopback};
use super::policy::{Identity, Role};
use super::session::{Store, random_id};
use anyhow::{Context, Result, anyhow, bail};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreClientAuthMethod,
    CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AdditionalClaims, AsyncHttpClient, AuthType, AuthorizationCode, ClaimsVerificationError,
    Client, ClientId, ClientSecret, CsrfToken, EmptyExtraTokenFields, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IdTokenClaims, IdTokenFields,
    IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope,
    StandardErrorResponse, StandardTokenResponse, TokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const LOGIN_LIFETIME: Duration = Duration::from_secs(600);
const MAX_PENDING_LOGINS: usize = 10_000;
/// A key withdrawn by the provider is no longer accepted after this delay.
const METADATA_LIFETIME: Duration = Duration::from_secs(3600);

/// Symmetric algorithms and `none` are refused, even if the provider announces them.
const SIGNING_ALGORITHMS: [CoreJwsSigningAlgorithm; 9] = [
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

/// Claims that are not part of the standard, such as the groups.
#[derive(Debug, Clone, Deserialize, Serialize)]
struct ExtraClaims(HashMap<String, Value>);
impl AdditionalClaims for ExtraClaims {}

type Claims = IdTokenClaims<ExtraClaims, CoreGenderClaim>;
type OidcTokenResponse = StandardTokenResponse<
    IdTokenFields<
        ExtraClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    CoreTokenType,
>;
type OidcClient = Client<
    ExtraClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    OidcTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Lets the openidconnect crate use the version of reqwest of the gateway.
struct HttpClient(reqwest::Client);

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

/// What is remembered between the redirection to the provider and the callback.
struct PendingLogin {
    state: String,
    nonce: Nonce,
    pkce_verifier: PkceCodeVerifier,
    return_to: String,
}

/// Parameters added to the callback URL by the provider.
#[derive(Default)]
pub struct Callback {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
}

pub enum LoginError {
    /// Unknown, expired or already used login attempt.
    Expired,
    /// The account has no role here, or the provider or its user refused the login.
    Denied(String),
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for LoginError {
    fn from(e: anyhow::Error) -> Self {
        LoginError::Failed(e)
    }
}

pub struct Oidc {
    conf: OidcConf,
    issuer: IssuerUrl,
    client_secret: Option<ClientSecret>,
    redirect_url: RedirectUrl,
    http: HttpClient,
    /// Provider description and keys, fetched when needed: the gateway starts without them.
    metadata: Mutex<Option<(Instant, Arc<CoreProviderMetadata>)>>,
    logins: Store<PendingLogin>,
}

impl Oidc {
    pub fn new(conf: &OidcConf, public_url: &url::Url) -> Result<Self> {
        let issuer = IssuerUrl::new(conf.issuer.clone()).context("Invalid OIDC issuer")?;
        let url = issuer.url();
        if url.scheme() != "https" && !url.host_str().is_some_and(is_loopback) {
            bail!("The OIDC issuer must use https");
        }
        if conf.client_id.is_empty() {
            bail!("The OIDC client_id is empty");
        }
        let RoleMapping { admin, auditor, user } = &conf.roles;
        if admin.iter().chain(auditor).any(|value| value == "*") {
            bail!("Only the user role can be given to everybody with *");
        }
        if admin.is_empty() && auditor.is_empty() && user.is_empty() {
            bail!("The OIDC roles are empty: nobody could log in");
        }
        Ok(Self {
            issuer,
            client_secret: match &conf.client_secret {
                Some(secret) => {
                    Some(ClientSecret::new(secret.resolve().context("OIDC client_secret")?))
                }
                None => None,
            },
            redirect_url: RedirectUrl::from_url(public_url.join("/auth/callback")?),
            http: HttpClient(
                reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(5))
                    .timeout(Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?,
            ),
            metadata: Mutex::default(),
            logins: Store::new(LOGIN_LIFETIME, MAX_PENDING_LOGINS),
            conf: conf.clone(),
        })
    }

    pub fn login_lifetime(&self) -> Duration {
        self.logins.lifetime()
    }

    async fn metadata(&self, refresh: bool) -> Result<Arc<CoreProviderMetadata>> {
        if !refresh
            && let Some((time, metadata)) =
                &*self.metadata.lock().unwrap_or_else(PoisonError::into_inner)
            && time.elapsed() < METADATA_LIFETIME
        {
            return Ok(metadata.clone());
        }
        let metadata = CoreProviderMetadata::discover_async(self.issuer.clone(), &self.http)
            .await
            .context("OIDC discovery failed")?;
        let metadata = Arc::new(metadata);
        *self.metadata.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), metadata.clone()));
        Ok(metadata)
    }

    fn client(&self, metadata: &CoreProviderMetadata) -> OidcClient {
        // HTTP Basic is the default method when the provider announces nothing.
        let post_only = metadata.token_endpoint_auth_methods_supported().is_some_and(|methods| {
            methods.contains(&CoreClientAuthMethod::ClientSecretPost)
                && !methods.contains(&CoreClientAuthMethod::ClientSecretBasic)
        });
        Client::from_provider_metadata(
            metadata.clone(),
            ClientId::new(self.conf.client_id.clone()),
            self.client_secret.clone(),
        )
        .set_redirect_uri(self.redirect_url.clone())
        .set_auth_type(if post_only { AuthType::RequestBody } else { AuthType::BasicAuth })
    }

    /// Returns the URL of the provider, and the id of this login to keep in the browser.
    pub async fn start(&self, return_to: String) -> Result<(String, String)> {
        let client = self.client(&*self.metadata(false).await?);
        let (challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                || CsrfToken::new(random_id()),
                || Nonce::new(random_id()),
            )
            .add_scopes(self.conf.scopes.iter().cloned().map(Scope::new))
            .set_pkce_challenge(challenge)
            .url();
        let login = PendingLogin { state: state.into_secret(), nonce, pkce_verifier, return_to };
        Ok((url.into(), self.logins.insert(login)))
    }

    /// Checks the answer of the provider, returns the identity and the page to show.
    pub async fn finish(
        &self,
        login_id: Option<&str>,
        callback: Callback,
    ) -> Result<(Identity, String), LoginError> {
        // Taken whatever happens next: a login can't be tried twice.
        let login = login_id.and_then(|id| self.logins.take(id)).ok_or(LoginError::Expired)?;
        let state = callback.state.unwrap_or_default();
        if !bool::from(state.as_bytes().ct_eq(login.state.as_bytes())) {
            return Err(LoginError::Failed(anyhow!("state mismatch")));
        }
        if callback.iss.is_some_and(|iss| iss != *self.conf.issuer) {
            return Err(LoginError::Failed(anyhow!("answer of another issuer")));
        }
        if let Some(error) = callback.error {
            return Err(LoginError::Denied(format!("the identity provider answered {error:?}")));
        }
        let code = callback.code.context("no authorization code")?;

        let metadata = self.metadata(false).await?;
        let tokens = self
            .client(&metadata)
            .exchange_code(AuthorizationCode::new(code))
            .context("no token endpoint")?
            .set_pkce_verifier(login.pkce_verifier)
            .request_async(&self.http)
            .await
            .map_err(|e| match e {
                // The content of the response is left out: it may contain tokens.
                RequestTokenError::Parse(..) => anyhow!("invalid response of the token endpoint"),
                RequestTokenError::Request(e) => anyhow!(e).context("token request failed"),
                e => anyhow!("token request refused: {:?}", e.to_string()),
            })?;

        let claims = match self.verify(&metadata, &tokens, &login.nonce) {
            // The keys may have been rotated since they were fetched.
            Err(ClaimsVerificationError::SignatureVerification(_)) => {
                let metadata = self.metadata(true).await?;
                self.verify(&metadata, &tokens, &login.nonce)
            }
            result => result,
        }
        .context("ID token refused")?;
        let claims = serde_json::to_value(claims).context("claims")?;
        Ok((identify(&self.conf, &claims)?, login.return_to))
    }

    /// Checks the signature, issuer, audience, expiry and nonce of the ID token.
    fn verify(
        &self,
        metadata: &CoreProviderMetadata,
        tokens: &OidcTokenResponse,
        nonce: &Nonce,
    ) -> Result<Claims, ClaimsVerificationError> {
        let client = self.client(metadata);
        let verifier = client.id_token_verifier().set_allowed_algs(SIGNING_ALGORITHMS);
        let id_token = tokens
            .id_token()
            .ok_or_else(|| ClaimsVerificationError::Other("no ID token".to_string()))?;
        id_token.clone().into_claims(&verifier, nonce)
    }
}

/// Finds a claim by its name, or by its path in nested objects.
fn find_claim<'a>(claims: &'a Value, name: &str) -> Option<&'a Value> {
    claims.get(name).or_else(|| name.split('.').try_fold(claims, |value, key| value.get(key)))
}

/// Maps the claims of a verified ID token to a user and a role.
fn identify(conf: &OidcConf, claims: &Value) -> Result<Identity, LoginError> {
    // Otherwise anybody could pick the address of somebody else in their profile.
    if [&conf.username_claim, &conf.roles_claim].contains(&&"email".to_string())
        && claims.get("email_verified") != Some(&Value::Bool(true))
    {
        return Err(LoginError::Denied("the email address is not verified".to_string()));
    }

    let user = find_claim(claims, &conf.username_claim)
        .and_then(Value::as_str)
        .filter(|user| !user.is_empty() && !user.contains(char::is_control))
        .with_context(|| format!("no usable claim {:?} in the ID token", conf.username_claim))?;

    let values: Vec<&str> = match find_claim(claims, &conf.roles_claim) {
        Some(Value::String(value)) => vec![value],
        Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let has = |accepted: &[String]| accepted.iter().any(|v| values.contains(&v.as_str()));
    let role = if has(&conf.roles.admin) {
        Role::Admin
    } else if has(&conf.roles.auditor) {
        Role::Auditor
    } else if has(&conf.roles.user) || conf.roles.user.iter().any(|v| v == "*") {
        Role::User
    } else {
        return Err(LoginError::Denied(format!("no role for user {user:?}")));
    };
    Ok(Identity { user: user.to_owned(), role })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn conf(yaml: &str) -> OidcConf {
        serde_yaml::from_str(&format!("{{issuer: 'https://idp', client_id: a, {yaml}}}")).unwrap()
    }

    fn role(conf: &OidcConf, claims: Value) -> Option<Role> {
        identify(conf, &claims).ok().map(|identity| identity.role)
    }

    #[test]
    fn roles_are_mapped() {
        let conf = conf("roles: {admin: [ops], auditor: [audit], user: [staff]}");
        let role = |groups: Value| {
            role(&conf, json!({"preferred_username": "bob", "groups": groups, "admin": true}))
        };
        assert_eq!(role(json!(["staff", "audit", "ops"])), Some(Role::Admin));
        assert_eq!(role(json!(["staff", "audit"])), Some(Role::Auditor));
        assert_eq!(role(json!("staff")), Some(Role::User));
        for groups in
            [json!([]), json!(null), json!(["OPS", "ops ", "admin", "*"]), json!([["ops"]])]
        {
            assert_eq!(role(groups.clone()), None, "{groups}");
        }
    }

    #[test]
    fn nested_and_missing_claims() {
        let conf = conf("roles_claim: realm_access.roles, roles: {admin: [ops], user: ['*']}");
        let nested = json!({"preferred_username": "bob", "realm_access": {"roles": ["ops"]}});
        assert_eq!(role(&conf, nested), Some(Role::Admin));
        assert_eq!(role(&conf, json!({"preferred_username": "bob"})), Some(Role::User));
        assert_eq!(role(&conf, json!({"realm_access": {"roles": ["ops"]}})), None);
        assert_eq!(role(&conf, json!({"preferred_username": "bob\nadmin"})), None);
        assert_eq!(role(&conf, json!({"preferred_username": ""})), None);
    }

    #[test]
    fn unverified_emails_are_refused() {
        let conf = conf("username_claim: email, roles_claim: email, roles: {admin: [a@b.c]}");
        assert_eq!(
            role(&conf, json!({"email": "a@b.c", "email_verified": true})),
            Some(Role::Admin)
        );
        assert_eq!(role(&conf, json!({"email": "a@b.c", "email_verified": false})), None);
        assert_eq!(role(&conf, json!({"email": "a@b.c"})), None);
    }

    #[test]
    fn invalid_configurations_are_refused() {
        let url = "https://admin.example.com".parse().unwrap();
        let new = |issuer: &str, roles: &str| {
            let mut conf = conf(&format!("roles: {roles}"));
            conf.issuer = issuer.to_string();
            Oidc::new(&conf, &url).is_ok()
        };
        assert!(new("https://idp", "{admin: [a]}"));
        assert!(new("http://127.0.0.1:8080/realms/a", "{admin: [a]}"));
        assert!(!new("http://idp", "{admin: [a]}"));
        assert!(!new("https://idp", "{}"));
        assert!(!new("https://idp", "{admin: ['*']}"));
    }
}
