// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Access tokens given by the identity provider to the MCP clients of the users.
//! The gateway is only a protected resource (RFC 9728): it doesn't issue any.
use super::config::{AdminAuthConf, OidcConf, is_loopback};
use super::directory::Directory;
use super::oidc::{LoginError, identify};
use super::policy::Identity;
use super::provider::{Provider, SIGNING_ALGORITHMS};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreProviderMetadata};
use openidconnect::{JsonWebKey, JsonWebKeyId};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Difference accepted between the clocks, for tokens that are not valid yet.
const CLOCK_SKEW: f64 = 60.0;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct McpAuthConf {
    /// Address of the gateway for the MCP clients.
    pub public_url: String,
    /// Accepted in the tokens for all the MCP servers, besides the URL of each one.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// What the clients have to ask for.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Client registered for the users, shown in the catalogue.
    #[serde(default)]
    pub client_id: Option<String>,
}

pub enum TokenError {
    /// The client has to get another one.
    Invalid(String),
    /// This person has no access.
    Denied(String),
    Unavailable(anyhow::Error),
}

/// Lets the applications of the users call the models with the tokens of the
/// identity provider, see docs/authentication.md.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ApiAuthConf {
    /// Accepted in the tokens: they must have been made for the gateway.
    pub audiences: Vec<String>,
}

/// Checks the tokens of the identity provider of the web pages.
struct Verifier {
    oidc: OidcConf,
    provider: Provider,
    directory: Option<Arc<Directory>>,
}

/// Tokens accepted by the models
pub struct ApiTokens {
    audiences: Vec<String>,
    verifier: Verifier,
}

/// Tokens accepted by the MCP servers
pub struct AccessTokens {
    conf: McpAuthConf,
    verifier: Verifier,
    /// Without final slash
    public_url: String,
}

/// A token whose signature has not been checked.
struct Unverified<'a> {
    algorithm: CoreJwsSigningAlgorithm,
    key_id: Option<JsonWebKeyId>,
    claims: Value,
    signed: &'a str,
    signature: Vec<u8>,
}

/// Reads a token in the compact form of the RFC 7515.
fn parse(token: &str) -> Result<Unverified<'_>, &'static str> {
    let (signed, signature) = token.rsplit_once('.').ok_or("not a JWT")?;
    let (header, claims) = signed.split_once('.').ok_or("not a JWT")?;
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| "not a JWT");
    let read = |part: &str| serde_json::from_slice::<Value>(&decode(part)?).map_err(|_| "not JSON");
    let (header, claims) = (read(header)?, read(claims)?);
    let algorithm = serde_json::from_value(header["alg"].clone()).ok();
    let algorithm = algorithm.filter(|algorithm| SIGNING_ALGORITHMS.contains(algorithm));
    if header.get("crit").is_some() {
        return Err("unknown critical header");
    }
    if !is_access_token(&header, &claims) {
        return Err("not an access token");
    }
    Ok(Unverified {
        algorithm: algorithm.ok_or("algorithm not allowed")?,
        key_id: header["kid"].as_str().map(|id| JsonWebKeyId::new(id.to_owned())),
        claims,
        signed,
        signature: decode(signature)?,
    })
}

/// Whether a token is not an ID token, which only tells to a client who has
/// logged in. The type of the RFC 9068 says it, but few providers use it: the
/// others add a scope, or their own type.
fn is_access_token(header: &Value, claims: &Value) -> bool {
    let kind = header["typ"].as_str().unwrap_or_default().to_ascii_lowercase();
    match kind.strip_prefix("application/").unwrap_or(&kind) {
        "at+jwt" => true,
        "jwt" | "" => match claims["typ"].as_str() {
            Some(kind) => kind.eq_ignore_ascii_case("bearer"),
            None => {
                claims["scope"].is_string() || claims["scp"].is_string() || claims["scp"].is_array()
            }
        },
        _ => false,
    }
}

/// Checks everything but the signature.
fn check_claims(claims: &Value, issuer: &str, audiences: &[&str], now: f64) -> Result<(), String> {
    if claims["iss"] != issuer {
        return Err(format!("issuer {}", claims["iss"]));
    }
    let is_accepted = |audience: &Value| audiences.iter().any(|accepted| audience == accepted);
    if !match &claims["aud"] {
        Value::Array(list) => list.iter().any(is_accepted),
        audience => is_accepted(audience),
    } {
        return Err(format!("audience {}", claims["aud"]));
    }
    if claims["exp"].as_f64().is_none_or(|expiry| now >= expiry) {
        return Err("expired".to_owned());
    }
    match claims.get("nbf").map(Value::as_f64) {
        None => Ok(()),
        Some(Some(start)) if now + CLOCK_SKEW >= start => Ok(()),
        Some(_) => Err("not valid yet".to_owned()),
    }
}

fn has_valid_signature(token: &Unverified, metadata: &CoreProviderMetadata) -> bool {
    metadata.jwks().keys().iter().any(|key| {
        (token.key_id.is_none() || key.key_id() == token.key_id.as_ref())
            // Also checks the usage and the algorithm of the key
            && key
                .verify_signature(&token.algorithm, token.signed.as_bytes(), &token.signature)
                .is_ok()
    })
}

impl Verifier {
    /// The provider and the names of the users are those of the web pages.
    fn new(
        audiences: &[String],
        admin_auth: Option<&AdminAuthConf>,
        directory: Option<Arc<Directory>>,
    ) -> Result<Self> {
        let oidc = admin_auth.and_then(|auth| auth.oidc.clone());
        let oidc = oidc.context("requires admin_auth.oidc")?;
        ensure!(audiences.iter().all(|audience| !audience.is_empty()), "audiences: empty audience");
        // Every application that logs users in with it gets such tokens.
        ensure!(
            !audiences.contains(&oidc.client_id),
            "audiences: {} is the client of the web pages, register another application",
            oidc.client_id
        );
        Ok(Self { provider: Provider::new(&oidc.issuer)?, oidc, directory })
    }

    /// Returns who a token represents, if it was made for one of the `audiences`.
    async fn identify(&self, token: &str, audiences: &[&str]) -> Result<Identity, TokenError> {
        let invalid = |reason: &str| TokenError::Invalid(reason.to_owned());
        let mut token = parse(token).map_err(invalid)?;
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        check_claims(&token.claims, &self.oidc.issuer, audiences, now)
            .map_err(TokenError::Invalid)?;

        let metadata = self.provider.metadata_at_most(false).await;
        let metadata = metadata.map_err(TokenError::Unavailable)?;
        if !has_valid_signature(&token, &metadata) {
            // The keys may have been rotated since they were fetched.
            let metadata = self.provider.metadata_at_most(true).await;
            let metadata = metadata.map_err(TokenError::Unavailable)?;
            if !has_valid_signature(&token, &metadata) {
                return Err(invalid("signature"));
            }
        }
        if let Some(directory) = &self.directory {
            let completed = directory.complete(&self.oidc, &mut token.claims).await;
            completed.map_err(TokenError::Unavailable)?;
        }
        identify(&self.oidc, &token.claims).map_err(|e| match e {
            LoginError::Denied(reason) => TokenError::Denied(reason),
            LoginError::Failed(e) => TokenError::Denied(format!("{e:#}")),
            LoginError::Expired => invalid("expired"),
        })
    }
}

impl ApiTokens {
    pub fn new(
        conf: &ApiAuthConf,
        admin_auth: Option<&AdminAuthConf>,
        directory: Option<Arc<Directory>>,
    ) -> Result<Self> {
        ensure!(!conf.audiences.is_empty(), "audiences: empty list, no token could be accepted");
        let verifier = Verifier::new(&conf.audiences, admin_auth, directory)?;
        Ok(Self { audiences: conf.audiences.clone(), verifier })
    }

    pub async fn identify(&self, token: &str) -> Result<Identity, TokenError> {
        let audiences: Vec<_> = self.audiences.iter().map(String::as_str).collect();
        self.verifier.identify(token, &audiences).await
    }
}

impl AccessTokens {
    pub fn new(
        conf: &McpAuthConf,
        admin_auth: Option<&AdminAuthConf>,
        directory: Option<Arc<Directory>>,
    ) -> Result<Self> {
        let verifier = Verifier::new(&conf.audiences, admin_auth, directory)?;
        let public_url = super::parse_public_url(&conf.public_url).context("public_url")?;
        ensure!(
            public_url.scheme() == "https" || public_url.host_str().is_some_and(is_loopback),
            "public_url must start with https://"
        );
        let is_scope = |scope: &String| {
            !scope.is_empty()
                && scope.bytes().all(|c| c.is_ascii_graphic() && !b"\"\\".contains(&c))
        };
        ensure!(conf.scopes.iter().all(is_scope), "scopes: invalid scope");
        Ok(Self {
            conf: conf.clone(),
            verifier,
            public_url: public_url.as_str().trim_end_matches('/').to_owned(),
        })
    }

    pub fn conf(&self) -> &McpAuthConf {
        &self.conf
    }

    /// Identifies the resource at `path`: the URL used by the clients.
    pub fn resource(&self, path: &str) -> String {
        format!("{}{path}", self.public_url)
    }

    /// Description of the resource at `path`, defined by the RFC 9728.
    pub fn describe(&self, path: &str) -> Value {
        let mut description = json!({
            "resource": self.resource(path),
            "authorization_servers": [self.verifier.oidc.issuer],
            "bearer_methods_supported": ["header"],
            "resource_name": "Burgonet",
        });
        if !self.conf.scopes.is_empty() {
            description["scopes_supported"] = json!(self.conf.scopes);
        }
        description
    }

    /// Value of `WWW-Authenticate` for the resource at `path`.
    pub fn challenge(&self, path: &str, has_token: bool) -> String {
        let mut challenge = format!(
            "Bearer resource_metadata=\"{}{}{path}\"",
            self.public_url,
            super::RESOURCE_METADATA_PATH
        );
        if !self.conf.scopes.is_empty() {
            challenge.push_str(&format!(", scope=\"{}\"", self.conf.scopes.join(" ")));
        }
        if has_token {
            challenge.push_str(", error=\"invalid_token\"");
        }
        challenge
    }

    /// Returns who a token represents, if it was made for the resource at `path`.
    pub async fn identify(&self, token: &str, path: &str) -> Result<Identity, TokenError> {
        let resource = self.resource(path);
        let audiences: Vec<_> =
            self.conf.audiences.iter().chain([&resource]).map(|a| &**a).collect();
        self.verifier.identify(token, &audiences).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_tokens_are_not_access_tokens() {
        let is_access = |header: Value, claims: Value| is_access_token(&header, &claims);
        assert!(is_access(json!({"typ": "at+jwt"}), json!({})));
        assert!(is_access(json!({"typ": "application/AT+JWT"}), json!({})));
        assert!(is_access(json!({"typ": "JWT"}), json!({"typ": "Bearer"})));
        assert!(is_access(json!({"typ": "JWT"}), json!({"scp": "mcp.access"})));
        assert!(is_access(json!({}), json!({"scope": "openid"})));
        assert!(!is_access(json!({"typ": "JWT"}), json!({})));
        assert!(!is_access(json!({"typ": "JWT"}), json!({"typ": "ID", "scope": "openid"})));
        assert!(!is_access(json!({"typ": "JWT"}), json!({"typ": "Refresh", "scope": "openid"})));
        for kind in ["logout+jwt", "dpop+jwt", "id+jwt"] {
            assert!(!is_access(json!({"typ": kind}), json!({"scope": "openid"})), "{kind}");
        }
    }

    #[test]
    fn algorithms() {
        let token = |header: &str| {
            let [header, claims] =
                [header, r#"{"scope": "mcp"}"#].map(|part| URL_SAFE_NO_PAD.encode(part));
            parse(&format!("{header}.{claims}.AAAA")).map(drop)
        };
        assert_eq!(token(r#"{"alg": "RS256"}"#), Ok(()));
        for algorithm in ["none", "None", "HS256", "HS512", "rs256", "RSA-OAEP", ""] {
            let header = json!({ "alg": algorithm }).to_string();
            assert_eq!(token(&header), Err("algorithm not allowed"), "{algorithm}");
        }
        assert_eq!(token("{}"), Err("algorithm not allowed"));
        assert!(token(r#"{"alg": "RS256", "crit": ["exp"]}"#).is_err());
    }

    #[test]
    fn claims() {
        let check = |changes: Value| {
            let mut claims = json!({"iss": "https://idp", "aud": "https://gw/mcp", "exp": 1000});
            for (name, value) in changes.as_object().unwrap() {
                claims[name] = value.clone();
            }
            check_claims(&claims, "https://idp", &["https://gw/mcp"], 900.0).is_ok()
        };
        assert!(check(json!({})));
        assert!(check(json!({"aud": ["other", "https://gw/mcp"], "nbf": 950})));
        for refused in [
            json!({"iss": "https://idp/"}),
            json!({"iss": null}),
            json!({"aud": "https://gw/mcp/"}),
            json!({"aud": "https://gw/mcp/jira"}),
            json!({"aud": []}),
            json!({"aud": null}),
            json!({"aud": {"a": "https://gw/mcp"}}),
            json!({"exp": 900}),
            json!({"exp": null}),
            json!({"exp": "1000"}),
            json!({"nbf": 961}),
            json!({"nbf": "0"}),
        ] {
            assert!(!check(refused.clone()), "{refused}");
        }
    }

    #[test]
    fn configurations() {
        let admin_auth: AdminAuthConf = serde_yaml::from_str(
            "{public_url: 'https://admin', oidc: {issuer: 'https://idp', client_id: gw, \
             roles: {user: ['*']}}}",
        )
        .unwrap();
        let new = |yaml: &str| {
            let conf: McpAuthConf = serde_yaml::from_str(yaml).unwrap();
            AccessTokens::new(&conf, Some(&admin_auth), None)
        };
        let tokens = new("{public_url: 'https://gw.example.eu/', scopes: [mcp, a]}").ok().unwrap();
        assert_eq!(tokens.resource("/mcp"), "https://gw.example.eu/mcp");
        assert_eq!(
            tokens.challenge("/mcp/jira", true),
            "Bearer resource_metadata=\"https://gw.example.eu/.well-known/\
             oauth-protected-resource/mcp/jira\", scope=\"mcp a\", error=\"invalid_token\""
        );
        assert!(new("{public_url: 'http://localhost:6191'}").is_ok());
        for refused in [
            "{public_url: 'http://gw.example.eu'}",
            "{public_url: 'https://gw.example.eu/prefix'}",
            "{public_url: gw}",
            "{public_url: 'https://gw', audiences: [gw]}",
            "{public_url: 'https://gw', audiences: ['']}",
            "{public_url: 'https://gw', scopes: ['a\"b']}",
        ] {
            assert!(new(refused).is_err(), "{refused}");
        }
        let conf = serde_yaml::from_str("{public_url: 'https://gw'}").unwrap();
        assert!(AccessTokens::new(&conf, None, None).is_err());
    }
}
