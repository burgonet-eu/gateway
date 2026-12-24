// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! OpenID Connect login: authorization code flow with PKCE.
//!
//! The protocol and the verification of the ID tokens are left to the openidconnect crate.
use super::config::{OidcConf, RoleMapping};
use super::directory::Directory;
use super::policy::{Identity, ProviderGroups, Role};
use super::provider::{Provider, SIGNING_ALGORITHMS};
use super::session::{Store, random_id};
use crate::storage::SharedState;
use anyhow::{Context, Result, anyhow, bail};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreClientAuthMethod,
    CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AdditionalClaims, AuthType, AuthorizationCode, ClaimsVerificationError, Client, ClientId,
    ClientSecret, CsrfToken, EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    IdTokenClaims, IdTokenFields, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RequestTokenError, Scope, StandardErrorResponse, StandardTokenResponse, TokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

const LOGIN_LIFETIME: Duration = Duration::from_secs(600);
const MAX_PENDING_LOGINS: usize = 10_000;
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

/// What is remembered between the redirection to the provider and the callback.
#[derive(Serialize, Deserialize)]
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
    client_secret: Option<ClientSecret>,
    redirect_url: RedirectUrl,
    provider: Provider,
    logins: Store<PendingLogin>,
    directory: Option<Arc<Directory>>,
}

impl Oidc {
    pub fn new(
        conf: &OidcConf,
        public_url: &url::Url,
        directory: Option<Arc<Directory>>,
        state: &Arc<dyn SharedState>,
    ) -> Result<Self> {
        let provider = Provider::new(&conf.issuer)?;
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
            provider,
            client_secret: match &conf.client_secret {
                Some(secret) => {
                    Some(ClientSecret::new(secret.resolve().context("OIDC client_secret")?))
                }
                None => None,
            },
            redirect_url: RedirectUrl::from_url(public_url.join("/auth/callback")?),
            logins: Store::new(state, "web_login", LOGIN_LIFETIME, MAX_PENDING_LOGINS),
            conf: conf.clone(),
            directory,
        })
    }

    pub fn login_lifetime(&self) -> Duration {
        self.logins.lifetime()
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
        let client = self.client(&*self.provider.metadata(false).await?);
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
        Ok((url.into(), self.logins.insert(&login, "", "").await?))
    }

    /// Checks the answer of the provider, returns the identity and the page to show.
    pub async fn finish(
        &self,
        login_id: Option<&str>,
        callback: Callback,
    ) -> Result<(Identity, String), LoginError> {
        // Taken whatever happens next: a login can't be tried twice.
        let login = match login_id {
            Some(id) => self.logins.take(id).await?,
            None => None,
        };
        let login = login.ok_or(LoginError::Expired)?;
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

        let metadata = self.provider.metadata(false).await?;
        let tokens = self
            .client(&metadata)
            .exchange_code(AuthorizationCode::new(code))
            .context("no token endpoint")?
            .set_pkce_verifier(login.pkce_verifier)
            .request_async(&self.provider.http)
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
                let metadata = self.provider.metadata(true).await?;
                self.verify(&metadata, &tokens, &login.nonce)
            }
            result => result,
        }
        .context("ID token refused")?;
        let mut claims = serde_json::to_value(claims).context("claims")?;
        if let Some(directory) = &self.directory {
            directory.complete(&self.conf, &mut claims).await?;
        }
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

/// Maps the claims of a verified token to a user and a role.
pub(super) fn identify(conf: &OidcConf, claims: &Value) -> Result<Identity, LoginError> {
    // Otherwise anybody could pick the address of somebody else in their profile.
    if [&conf.username_claim, &conf.roles_claim].contains(&&"email".to_string())
        && claims.get("email_verified") != Some(&Value::Bool(true))
    {
        return Err(LoginError::Denied("the email address is not verified".to_string()));
    }

    let user = find_claim(claims, &conf.username_claim)
        .and_then(Value::as_str)
        .filter(|user| !user.is_empty() && !user.contains(char::is_control))
        .with_context(|| format!("no usable claim {:?} in the token", conf.username_claim))?;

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
    Ok(Identity { user: user.to_owned(), role, groups: provider_groups(conf, claims)? })
}

/// Entra ID replaces a list that is too long by a link.
fn is_too_long(claims: &Value, name: &str) -> bool {
    claims["_claim_names"].get(name).is_some() || name == "groups" && claims["hasgroups"] == true
}

/// Whether the token contains the groups of the user, even if there are none.
pub(super) fn has_groups(claims: &Value, name: &str) -> bool {
    !is_too_long(claims, name) && find_claim(claims, name).is_some_and(|groups| !groups.is_null())
}

/// Reads the groups of the user, if they come from the provider.
///
/// Groups can take rights away: without the claim, the account is refused rather
/// than considered as being in no group.
fn provider_groups(conf: &OidcConf, claims: &Value) -> Result<Option<ProviderGroups>, LoginError> {
    let Some(name) = &conf.groups_claim else { return Ok(None) };
    let denied = |reason: String| Err(LoginError::Denied(reason));
    if is_too_long(claims, name) {
        return denied(format!("too many groups for the claim {name:?}"));
    }
    let values: Vec<&str> = match find_claim(claims, name) {
        Some(Value::String(value)) => vec![value],
        Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
        _ => return denied(format!("no usable claim {name:?} in the token")),
    };
    let known = values.into_iter().filter_map(|value| match conf.groups.is_empty() {
        true => Some(value),
        false => conf.groups.get(value).map(String::as_str),
    });
    // The configuration can't name the others.
    let is_usable =
        |name: &&str| !name.is_empty() && !name.contains(|c: char| c == ',' || c.is_control());
    let mut names: Vec<_> = known.map(str::trim).filter(is_usable).map(str::to_owned).collect();
    names.sort();
    names.dedup();
    let issued_at = claims["iat"].as_f64().unwrap_or_default() as u64;
    Ok(Some(ProviderGroups { issued_at, names }))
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
    fn groups_of_the_provider() {
        let groups = |yaml: &str, claims: Value| {
            let conf = conf(&format!("roles: {{user: ['*']}}, {yaml}"));
            let mut all = json!({"preferred_username": "bob", "iat": 7});
            all.as_object_mut().unwrap().extend(claims.as_object().unwrap().clone());
            match identify(&conf, &all) {
                Ok(identity) => Ok(identity.groups.map(|groups| groups.names)),
                Err(LoginError::Denied(reason)) => Err(reason),
                Err(_) => panic!(),
            }
        };
        let names = |names: &[&str]| Ok(Some(names.iter().map(|n| n.to_string()).collect()));
        assert_eq!(groups("scopes: []", json!({"groups": ["it"]})), Ok(None));
        let all = "groups_claim: groups";
        let claims = json!({"groups": ["it", " hr", "it", "a,b", "", 3]});
        assert_eq!(groups(all, claims), names(&["hr", "it"]));
        assert_eq!(groups(all, json!({"groups": []})), names(&[]));
        assert_eq!(groups(all, json!({"groups": "it"})), names(&["it"]));
        let mapped = "groups_claim: a.b, groups: {id-1: it}";
        assert_eq!(groups(mapped, json!({"a": {"b": ["id-1", "id-2", "it2"]}})), names(&["it"]));

        // Being in no group could give rights: an incomplete token is refused.
        assert!(groups(all, json!({})).unwrap_err().contains("no usable claim"));
        for claims in [json!({"_claim_names": {"groups": "src1"}}), json!({"hasgroups": true})] {
            assert!(groups(all, claims).unwrap_err().contains("too many groups"));
        }
        let roles = json!({"roles": ["it"], "_claim_names": {"groups": "src1"}});
        assert_eq!(groups("groups_claim: roles", roles), names(&["it"]));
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
            let state: Arc<dyn SharedState> = Arc::new(crate::storage::MemoryState::default());
            Oidc::new(&conf, &url, None, &state).is_ok()
        };
        assert!(new("https://idp", "{admin: [a]}"));
        assert!(new("http://127.0.0.1:8080/realms/a", "{admin: [a]}"));
        assert!(!new("http://idp", "{admin: [a]}"));
        assert!(!new("https://idp", "{}"));
        assert!(!new("https://idp", "{admin: ['*']}"));
    }
}
