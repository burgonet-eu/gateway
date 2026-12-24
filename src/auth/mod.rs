// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Authentication and permissions of the admin service.
mod access_token;
mod config;
mod directory;
mod oidc;
mod policy;
mod provider;
mod session;

pub use access_token::{AccessTokens, ApiAuthConf, ApiTokens, McpAuthConf, TokenError};
pub use config::{AdminAuthConf, OidcConf, Secret, TrustedProxy, is_loopback, is_trusted_peer};
pub use directory::{Directory, GroupLookup};
pub use policy::{Access, Identity};
pub use session::{Store, random_id};

use crate::app::http_util::{is_asset, json_error, json_response, read_body, response};
use crate::groups;
use crate::mcp::accounts::{CALLBACK_PATH, CLIENT_PATH};
use crate::storage::{Backend, Storage};
use anyhow::{Context, Result, bail};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use log::{error, info, warn};
use oidc::{Callback, LoginError, Oidc};
use pingora::protocols::http::ServerSession;
use policy::{Role, authorize, is_page};
use serde::Deserialize;
use serde_json::json;
use session::Session;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use url::Url;

/// Where the MCP clients find how to log in, before the path of the resource.
pub const RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

const MIN_SECRET_LENGTH: usize = 32;
const MAX_SESSIONS: usize = 100_000;
const LOGIN_PAGE: &str = "/login.html";
const SESSION_COOKIE: &str = "burgonet_session";
const LOGIN_COOKIE: &str = "burgonet_login";

type HttpResponse = Response<Vec<u8>>;

pub struct AdminAuth {
    /// `None` when no authentication is configured.
    methods: Option<Methods>,
    /// The browser of the users reaches the service with https.
    https: bool,
    sessions: Store<Session>,
    storage: Arc<dyn Storage>,
}

struct Methods {
    secret: Option<String>,
    oidc: Option<Oidc>,
}

/// Who sent an accepted request.
pub struct Caller {
    /// `None` without authentication, or for a public file.
    pub user: Option<String>,
    pub access: Access,
    /// Identifies the web session of somebody known by the identity provider.
    pub web_session: Option<String>,
}

impl Caller {
    fn public() -> Self {
        Self { user: None, access: Access::All, web_session: None }
    }
}

#[derive(Deserialize)]
struct SecretLogin {
    secret: String,
    #[serde(default)]
    return_to: String,
}

/// The sessions can't be read.
fn unavailable(e: anyhow::Error) -> HttpResponse {
    error!("Unable to read or write the sessions: {e:#}");
    json_error(StatusCode::SERVICE_UNAVAILABLE, "Unavailable for now, try later")
}

impl AdminAuth {
    /// Fails when the service would be open to the network.
    pub fn new(
        conf: Option<&AdminAuthConf>,
        admin_host: &str,
        backend: &Backend,
        directory: Option<Arc<Directory>>,
    ) -> Result<Self> {
        let Backend { storage, state, .. } = backend;
        let Some(conf) = conf else {
            if !is_loopback(admin_host) {
                bail!(
                    "admin_auth is not configured and admin_host is {admin_host}: anybody could \
                     create tokens. Configure admin_auth or set admin_host to 127.0.0.1"
                );
            }
            warn!(
                "⚠️ The admin service has NO AUTHENTICATION: every user and program of this \
                 machine can create tokens. Configure admin_auth ⚠️"
            );
            return Ok(Self {
                methods: None,
                https: false,
                sessions: Store::new(state, "web_session", Duration::ZERO, 1),
                storage: storage.clone(),
            });
        };

        let secret = match &conf.secret {
            Some(secret) => Some(secret.resolve().context("admin_auth.secret")?),
            None => None,
        };
        if secret.as_ref().is_some_and(|secret| secret.len() < MIN_SECRET_LENGTH) {
            bail!("admin_auth.secret must have at least {MIN_SECRET_LENGTH} characters");
        }
        if conf.session_minutes == 0 {
            bail!("admin_auth.session_minutes must be positive");
        }

        let public_url = conf.public_url.as_deref().map(parse_public_url);
        let public_url = public_url.transpose().context("admin_auth.public_url")?;
        let https = public_url.as_ref().is_some_and(|url| url.scheme() == "https");
        if let Some(url) = &public_url
            && !https
            && !url.host_str().is_some_and(is_loopback)
        {
            warn!("admin_auth.public_url is not in https: sessions can be stolen on the network");
        }
        let oidc = match &conf.oidc {
            Some(oidc) => {
                let url = public_url.context("admin_auth.oidc requires admin_auth.public_url")?;
                Some(Oidc::new(oidc, &url, directory, state)?)
            }
            None => None,
        };
        if secret.is_none() && oidc.is_none() {
            bail!("admin_auth must contain a secret or an oidc section");
        }
        let lifetime = Duration::from_secs(u64::from(conf.session_minutes) * 60);
        Ok(Self {
            methods: Some(Methods { secret, oidc }),
            https,
            sessions: Store::new(state, "web_session", lifetime, MAX_SESSIONS),
            storage: storage.clone(),
        })
    }

    /// Checks a request before it is routed.
    ///
    /// Breaks with the response to send if the request is refused or concerns the login.
    pub async fn check(&self, session: &mut ServerSession) -> ControlFlow<HttpResponse, Caller> {
        let method = session.req_header().method.clone();
        let path = session.req_header().uri.path().to_owned();
        let read_only = matches!(method, Method::GET | Method::HEAD);

        if !read_only && is_cross_site(&session.req_header().headers) {
            warn!("Cross-site request refused: {method} {path}");
            return ControlFlow::Break(json_error(StatusCode::FORBIDDEN, "Cross-site request"));
        }
        if path.starts_with("/auth/") {
            return ControlFlow::Break(self.login_api(&method, &path, session).await);
        }
        let Some(methods) = &self.methods else {
            return ControlFlow::Continue(Caller::public());
        };
        if method == Method::GET
            && (path == LOGIN_PAGE
                || path.starts_with(CLIENT_PATH)
                || !is_page(&path) && is_asset(path.trim_start_matches('/')))
        {
            return ControlFlow::Continue(Caller::public());
        }

        let headers = &session.req_header().headers;
        let mut web_session = None;
        let current = match bearer(headers) {
            Some(_) => None,
            None => match self.session(headers).await {
                Ok(current) => current,
                Err(e) => return ControlFlow::Break(unavailable(e)),
            },
        };
        let identity = if let Some(token) = bearer(headers) {
            methods.check_secret(token).then(secret_identity)
        } else if let Some(current) = current {
            if !read_only && !has_csrf_token(headers, &current) {
                warn!("Missing CSRF token: {method} {path}, user {:?}", current.identity.user);
                return ControlFlow::Break(json_error(StatusCode::FORBIDDEN, "Invalid CSRF token"));
            }
            web_session = current.is_person.then_some(current.csrf_token);
            Some(current.identity)
        } else if method == Method::GET && (is_page(&path) || path.starts_with(CALLBACK_PATH)) {
            return ControlFlow::Break(redirect(&login_page("return_to", &path)));
        } else {
            None
        };
        let Some(identity) = identity else {
            return ControlFlow::Break(json_error(
                StatusCode::UNAUTHORIZED,
                "Authentication required",
            ));
        };

        match authorize(method.as_str(), &path, &identity) {
            Access::Deny => {
                warn!("Forbidden: {method} {path}, user {:?}", identity.user);
                ControlFlow::Break(json_error(StatusCode::FORBIDDEN, "Forbidden"))
            }
            access => {
                if !read_only {
                    info!(target: "audit", "Admin {:?}: {method} {path}", identity.user);
                }
                ControlFlow::Continue(Caller { user: Some(identity.user), access, web_session })
            }
        }
    }

    /// Whether the cookies must be limited to https, also when a proxy says so.
    fn is_https(&self, headers: &HeaderMap) -> bool {
        self.https || headers.get("X-Forwarded-Proto").is_some_and(|proto| proto == "https")
    }

    /// The `__Host-` prefix prevents other hosts of the domain from setting the cookie.
    fn cookie_name(&self, headers: &HeaderMap, name: &str) -> String {
        if self.is_https(headers) { format!("__Host-{name}") } else { name.to_owned() }
    }

    fn cookie<'a>(&self, headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        let name = self.cookie_name(headers, name);
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|cookie| cookie.trim().split_once('='))
            .find_map(|(key, value)| (key == name).then_some(value))
    }

    /// Adds a cookie to the response, or deletes it if its lifetime is zero.
    fn set_cookie(
        &self,
        headers: &HeaderMap,
        response: &mut HttpResponse,
        name: &str,
        value: &str,
        lifetime: Duration,
    ) {
        let secure = if self.is_https(headers) { "; Secure" } else { "" };
        let cookie = format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
            self.cookie_name(headers, name),
            lifetime.as_secs()
        );
        let mut cookie = HeaderValue::try_from(cookie).expect("valid cookie");
        cookie.set_sensitive(true);
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }

    async fn session(&self, headers: &HeaderMap) -> Result<Option<Session>> {
        match self.cookie(headers, SESSION_COOKIE) {
            Some(id) => self.sessions.get(id).await,
            None => Ok(None),
        }
    }

    async fn open_session(
        &self,
        headers: &HeaderMap,
        response: &mut HttpResponse,
        identity: Identity,
        is_person: bool,
    ) -> Result<()> {
        info!(target: "audit", "Admin login of {:?} as {:?}", identity.user, identity.role);
        if let Some(previous) = self.cookie(headers, SESSION_COOKIE) {
            self.sessions.take(previous).await?;
        }
        let session = Session { identity, csrf_token: random_id(), is_person };
        let id = self.sessions.insert(&session, "", "").await?;
        self.set_cookie(headers, response, SESSION_COOKIE, &id, self.sessions.lifetime());
        Ok(())
    }

    async fn login_api(
        &self,
        method: &Method,
        path: &str,
        session: &mut ServerSession,
    ) -> HttpResponse {
        let headers = session.req_header().headers.clone();
        let uri = session.req_header().uri.clone();
        let secret = self.methods.as_ref().and_then(|methods| methods.secret.as_deref());
        let oidc = self.methods.as_ref().and_then(|methods| methods.oidc.as_ref());

        match (method.as_str(), path, oidc) {
            ("GET", "/auth/me", _) => self.describe(&headers).await.unwrap_or_else(unavailable),
            ("POST", "/auth/logout", _) => self.logout(&headers).await.unwrap_or_else(unavailable),
            ("GET", "/auth/login", Some(oidc)) => {
                self.start_oidc(oidc, &headers, uri.query()).await
            }
            ("GET", "/auth/callback", Some(oidc)) => {
                self.finish_oidc(oidc, &headers, uri.query()).await
            }
            ("POST", "/auth/login", _) if secret.is_some() => {
                // A form of another site can't send this type.
                if !headers
                    .get(header::CONTENT_TYPE)
                    .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
                {
                    return json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "JSON expected");
                }
                match read_body(session).await {
                    Ok(body) => {
                        let response = self.login_with_secret(&headers, &body).await;
                        response.unwrap_or_else(unavailable)
                    }
                    Err(response) => response,
                }
            }
            _ => json_error(StatusCode::NOT_FOUND, "Not Found"),
        }
    }

    /// Tells the web pages who is logged in and how to log in.
    async fn describe(&self, headers: &HeaderMap) -> Result<HttpResponse> {
        let Some(methods) = &self.methods else {
            return Ok(json_response(StatusCode::OK, &json!({"open": true, "role": Role::Admin})));
        };
        let mut body = json!({
            "open": false,
            "methods": {"secret": methods.secret.is_some(), "oidc": methods.oidc.is_some()},
        });
        if let Some(Session { identity, csrf_token, .. }) = self.session(headers).await? {
            body["user"] = json!(identity.user);
            body["role"] = json!(identity.role);
            body["csrf_token"] = json!(csrf_token);
        }
        Ok(json_response(StatusCode::OK, &body))
    }

    async fn login_with_secret(&self, headers: &HeaderMap, body: &[u8]) -> Result<HttpResponse> {
        let Ok(login) = serde_json::from_slice::<SecretLogin>(body) else {
            return Ok(json_error(StatusCode::BAD_REQUEST, "Invalid JSON"));
        };
        if !self.methods.as_ref().is_some_and(|methods| methods.check_secret(&login.secret)) {
            warn!("Admin login with a wrong secret");
            return Ok(json_error(StatusCode::UNAUTHORIZED, "Wrong secret"));
        }
        let redirect = json!({"redirect": local_path(&login.return_to)});
        let mut response = json_response(StatusCode::OK, &redirect);
        self.open_session(headers, &mut response, secret_identity(), false).await?;
        Ok(response)
    }

    async fn logout(&self, headers: &HeaderMap) -> Result<HttpResponse> {
        let mut response = json_response(StatusCode::OK, &json!({"redirect": LOGIN_PAGE}));
        if let Some(session) = self.session(headers).await? {
            if !has_csrf_token(headers, &session) {
                return Ok(json_error(StatusCode::FORBIDDEN, "Invalid CSRF token"));
            }
            if let Some(id) = self.cookie(headers, SESSION_COOKIE) {
                self.sessions.take(id).await?;
            }
            info!(target: "audit", "Admin logout of {:?}", session.identity.user);
        }
        self.set_cookie(headers, &mut response, SESSION_COOKIE, "", Duration::ZERO);
        Ok(response)
    }

    async fn start_oidc(
        &self,
        oidc: &Oidc,
        headers: &HeaderMap,
        query: Option<&str>,
    ) -> HttpResponse {
        let return_to = parameter(query, "return_to").unwrap_or_default();
        match oidc.start(local_path(&return_to)).await {
            Ok((url, login_id)) => {
                let mut response = redirect(&url);
                let lifetime = oidc.login_lifetime();
                self.set_cookie(headers, &mut response, LOGIN_COOKIE, &login_id, lifetime);
                response
            }
            Err(e) => {
                error!("Unable to start the login: {e:#}");
                redirect(&login_page("error", "failed"))
            }
        }
    }

    async fn finish_oidc(
        &self,
        oidc: &Oidc,
        headers: &HeaderMap,
        query: Option<&str>,
    ) -> HttpResponse {
        let callback = Callback {
            code: parameter(query, "code"),
            state: parameter(query, "state"),
            iss: parameter(query, "iss"),
            error: parameter(query, "error"),
        };
        let result = oidc.finish(self.cookie(headers, LOGIN_COOKIE), callback).await;
        let result = match result {
            Ok((identity, return_to)) => match groups::remember(&*self.storage, &identity).await {
                Ok(()) => Ok((identity, return_to)),
                Err(e) => Err(LoginError::Failed(e)),
            },
            result => result,
        };
        let result = match result {
            Ok((identity, return_to)) => {
                let mut response = redirect(&return_to);
                let opened = self.open_session(headers, &mut response, identity, true).await;
                opened.map(|()| response).map_err(LoginError::Failed)
            }
            Err(e) => Err(e),
        };
        let mut response = match result {
            Ok(response) => response,
            Err(e) => {
                let code = match e {
                    LoginError::Expired => "expired",
                    LoginError::Denied(reason) => {
                        warn!("Login denied: {reason}");
                        "denied"
                    }
                    LoginError::Failed(e) => {
                        error!("Login failed: {e:#}");
                        "failed"
                    }
                };
                redirect(&login_page("error", code))
            }
        };
        self.set_cookie(headers, &mut response, LOGIN_COOKIE, "", Duration::ZERO);
        response
    }
}

impl Methods {
    fn check_secret(&self, candidate: &str) -> bool {
        self.secret
            .as_ref()
            .is_some_and(|secret| secret.as_bytes().ct_eq(candidate.as_bytes()).into())
    }
}

/// The holder of the secret is not a known person.
fn secret_identity() -> Identity {
    Identity { user: "admin".to_string(), role: Role::Admin, groups: None }
}

fn parse_public_url(url: &str) -> Result<Url> {
    let url = Url::parse(url)?;
    if !matches!(url.scheme(), "http" | "https") || url.path() != "/" || url.query().is_some() {
        bail!("{url} must look like https://burgonet.example.com");
    }
    Ok(url)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")
}

fn has_csrf_token(headers: &HeaderMap, session: &Session) -> bool {
    headers
        .get("X-CSRF-Token")
        .is_some_and(|token| token.as_bytes().ct_eq(session.csrf_token.as_bytes()).into())
}

/// Browsers tell where a request comes from. Other clients don't send this header.
fn is_cross_site(headers: &HeaderMap) -> bool {
    headers.get("Sec-Fetch-Site").is_some_and(|site| site != "same-origin" && site != "none")
}

pub fn parameter(query: Option<&str>, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
}

fn login_page(key: &str, value: &str) -> String {
    let query =
        url::form_urlencoded::Serializer::new(String::new()).append_pair(key, value).finish();
    format!("{LOGIN_PAGE}?{query}")
}

/// Returns the page to show after the login, `/` unless it is a path of this service.
fn local_path(return_to: &str) -> String {
    let base = Url::parse("http://local.invalid/").expect("valid URL");
    // Parsed as a browser does: backslashes, tabs or `/.//` could lead to another host.
    Some(return_to)
        .filter(|path| path.starts_with('/'))
        .and_then(|path| base.join(path).ok())
        .filter(|url| url.origin() == base.origin())
        .map(|url| url[url::Position::BeforePath..url::Position::AfterQuery].to_owned())
        .filter(|path| !path.starts_with("//") && !path.starts_with(LOGIN_PAGE))
        .unwrap_or_else(|| "/".to_string())
}

pub fn redirect(location: &str) -> HttpResponse {
    let mut redirection = response(StatusCode::FOUND, "text/plain", Vec::new());
    let location = HeaderValue::try_from(location).unwrap_or(HeaderValue::from_static("/"));
    redirection.headers_mut().insert(header::LOCATION, location);
    redirection
}

/// Adds the security headers common to all the responses of the admin service.
pub fn protect(mut response: HttpResponse) -> HttpResponse {
    const HEADERS: [(HeaderName, &str); 5] = [
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'; base-uri 'none'"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ];
    for (name, value) in HEADERS {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(conf: Option<&AdminAuthConf>, host: &str) -> Result<AdminAuth> {
        let dir = tempfile::tempdir().unwrap();
        AdminAuth::new(conf, host, &crate::storage::test_backend(dir.path()), None)
    }

    #[test]
    fn return_path_stays_on_the_service() {
        for path in ["/", "/usage.html", "/tokens.html?a=b"] {
            assert_eq!(local_path(path), path);
        }
        for path in [
            "",
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "\\\\evil.example",
            "/\t/evil.example",
            "/.//evil.example",
            "/a/..//evil.example",
            "/%2e//evil.example",
            "javascript:alert(1)",
            "evil.example",
            "/login.html?return_to=/",
        ] {
            assert_eq!(local_path(path), "/", "{path:?}");
        }
        assert!(!local_path("/a\r\nSet-Cookie: a=b").contains(['\r', '\n']));
    }

    #[test]
    fn configurations() {
        let is_valid = |yaml: &str, host: &str| {
            let conf: AdminAuthConf = serde_yaml::from_str(yaml).unwrap();
            new(Some(&conf), host).is_ok()
        };
        let secret = "s".repeat(32);
        assert!(is_valid(&format!("secret: {secret}"), "0.0.0.0"));
        assert!(!is_valid("secret: short", "127.0.0.1"));
        assert!(!is_valid("secret: $BURGONET_UNSET_VARIABLE", "127.0.0.1"));
        assert!(!is_valid("session_minutes: 5", "127.0.0.1"));
        assert!(!is_valid(&format!("{{secret: {secret}, session_minutes: 0}}"), "127.0.0.1"));
        assert!(!is_valid(
            &format!("{{secret: {secret}, public_url: 'https://a/b'}}"),
            "127.0.0.1"
        ));
        let oidc = "oidc: {issuer: 'https://idp', client_id: a, roles: {admin: [a]}}";
        assert!(!is_valid(oidc, "127.0.0.1"));
        assert!(is_valid(&format!("{{public_url: 'https://a', {oidc}}}"), "0.0.0.0"));
        assert!(serde_yaml::from_str::<AdminAuthConf>("secrets: a").is_err());

        assert!(new(None, "127.0.0.1").is_ok());
        assert!(new(None, "0.0.0.0").is_err());
    }
}
