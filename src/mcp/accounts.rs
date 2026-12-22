// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Personal accounts of the users on the MCP servers: the gateway is a client
//! OAuth 2.1 of each server, for each user. See docs/mcp.md.
//!
//! Nothing that holds a token implements `Debug`, and no answer of an
//! authorization server is logged: it could contain one.
mod discovery;
mod http;
mod vault;

pub use discovery::challenge;

use super::McpServerConf;
use super::message::Rejection;
use crate::auth::{Secret, Store, random_id};
use crate::db::MCP_ACCOUNTS;
use ::http::HeaderValue;
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use discovery::{ClientAuth, Discovered, discover, split_scopes};
use log::{error, info, warn};
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use url::Url;
use vault::Vault;

/// Paths of the admin service. The name of the server follows.
pub const CALLBACK_PATH: &str = "/mcp/accounts/callback/";
pub const CLIENT_PATH: &str = "/mcp/clients/";
const PAGE_PATH: &str = "/accounts.html";

/// Time left to the user on the pages of the provider.
const LINK_LIFETIME: Duration = Duration::from_secs(600);
const MAX_PENDING_LINKS: usize = 10_000;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// A token is renewed a little before its end.
const MARGIN_SECONDS: i64 = 30;
/// Time before another attempt, when the provider fails or its new token is refused.
const PAUSE: Duration = Duration::from_secs(10);

/// `mcp_accounts` of the configuration.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AccountsConf {
    /// 32 random bytes in base64
    pub encryption_key: Secret,
    /// Former keys: what they encrypted is encrypted again at startup.
    #[serde(default)]
    pub previous_keys: Vec<Secret>,
    /// Private networks where the authorization servers can be.
    #[serde(default)]
    pub private_networks: Vec<String>,
}

/// `oauth` of a server.
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct OAuthConf {
    /// The only authorization server accepted. Required with `client_id`, that only it knows.
    pub issuer: Option<String>,
    /// Without it, the gateway presents itself with the address of its description.
    pub client_id: Option<String>,
    #[serde(skip_serializing)]
    pub client_secret: Option<Secret>,
    /// Never asks for others. By default, those that the server asks for.
    pub scopes: Option<Vec<String>>,
}

impl OAuthConf {
    fn check(&self) -> Result<()> {
        ensure!(self.client_id.is_none() || self.issuer.is_some(), "client_id requires issuer");
        ensure!(
            self.client_secret.is_none() || self.client_id.is_some(),
            "client_secret requires client_id"
        );
        for scope in self.scopes.iter().flatten() {
            ensure!(split_scopes(scope).contains(scope), "invalid scope {scope:?}");
        }
        Ok(())
    }
}

/// A server where the users have their own accounts.
struct Client {
    url: Url,
    conf: OAuthConf,
    secret: Option<String>,
}

/// Where the tokens come from, and where they can go.
#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    /// Address of the MCP server
    url: String,
    issuer: String,
    resource: String,
    client_id: String,
    client_auth: ClientAuth,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Tokens {
    access: String,
    refresh: Option<String>,
    /// Unix time, `None` if the provider did not say it
    expires: Option<i64>,
}

/// Content of a row, always encrypted: somebody who writes in the database can
/// neither read the tokens nor send them elsewhere.
#[derive(Clone, Serialize, Deserialize)]
struct Account {
    grant: Grant,
    /// `None` once the provider has refused to renew them.
    tokens: Option<Tokens>,
    /// Scopes asked or given
    scopes: BTreeSet<String>,
    /// Scopes that the server asked for since
    missing_scopes: BTreeSet<String>,
    linked_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    NotLinked,
    Linked,
    /// Works, but the server asked for more rights.
    MissingScopes,
    /// Has to be linked again: refused by the provider, or changed configuration.
    Expired,
}

/// What can be shown of an account.
#[derive(Debug, Serialize)]
pub struct Row {
    pub user: String,
    pub server: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub scopes: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub missing_scopes: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked_at: Option<String>,
}

/// Remembered between the redirection to the provider and the callback.
struct PendingLink {
    /// Web session that started it
    session: String,
    user: String,
    server: String,
    verifier: String,
    sends_issuer: bool,
    grant: Grant,
    scopes: BTreeSet<String>,
}

/// Parameters added to the callback URL by the provider.
#[derive(Default)]
pub struct Callback {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
}

pub enum LinkError {
    /// Unknown, already used, or started by somebody else.
    Expired,
    /// By the user, or by the provider
    Denied,
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for LinkError {
    fn from(e: anyhow::Error) -> Self {
        Self::Failed(e)
    }
}

/// Changes of an account, one at a time.
#[derive(Default)]
struct Slot {
    /// Last failure of the provider
    failed: Option<Instant>,
    renewed: Option<Instant>,
}

type Key = (String, String);

pub struct Accounts {
    db: Arc<Database>,
    vault: Vault,
    http: http::Fetcher,
    /// By name of server
    clients: HashMap<String, Client>,
    public_url: Url,
    pending: Store<PendingLink>,
    slots: Mutex<HashMap<Key, Arc<tokio::sync::Mutex<Slot>>>>,
}

enum RenewError {
    /// The provider no longer accepts the refresh token.
    Refused,
    Failed(anyhow::Error),
}

fn is_expired(tokens: &Tokens, margin: i64) -> bool {
    tokens.expires.is_some_and(|time| time <= Utc::now().timestamp() + margin)
}

/// Error code of a provider, only if it is a known one: the rest is not trusted.
fn error_code(answer: &Value) -> &'static str {
    const CODES: [&str; 7] = [
        "invalid_client",
        "invalid_grant",
        "invalid_request",
        "invalid_scope",
        "invalid_target",
        "unauthorized_client",
        "unsupported_grant_type",
    ];
    CODES.into_iter().find(|code| answer["error"] == *code).unwrap_or("no known error code")
}

/// Reads the answer of a token endpoint. Its content is never in the errors.
fn read_tokens(answer: &Value) -> Result<(Tokens, Option<BTreeSet<String>>)> {
    let token = |name: &str| match &answer[name] {
        Value::Null => Ok(None),
        Value::String(token)
            if !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()) =>
        {
            Ok(Some(token.clone()))
        }
        _ => bail!("invalid {name}"),
    };
    let is_bearer = answer["token_type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
    ensure!(is_bearer, "the token is not of the type Bearer");
    let lifetime = match &answer["expires_in"] {
        Value::String(seconds) => seconds.parse().ok(),
        seconds => seconds.as_f64().map(|seconds| seconds as i64),
    };
    let tokens = Tokens {
        access: token("access_token")?.context("no access_token")?,
        refresh: token("refresh_token")?,
        expires: lifetime.map(|seconds: i64| Utc::now().timestamp().saturating_add(seconds)),
    };
    Ok((tokens, answer["scope"].as_str().map(split_scopes)))
}

impl Accounts {
    /// `None` if no server has personal accounts.
    pub fn new(
        db: Arc<Database>,
        conf: Option<&AccountsConf>,
        servers: &[McpServerConf],
        public_url: Option<&str>,
    ) -> Result<Option<Arc<Self>>> {
        let mut clients = HashMap::new();
        for server in servers {
            let Some(oauth) = &server.oauth else { continue };
            let client = || {
                oauth.check()?;
                let url = Url::parse(&server.url)?;
                let secret = oauth.client_secret.as_ref().map(Secret::resolve).transpose();
                let secret = secret.context("client_secret")?;
                Ok::<_, anyhow::Error>(Client { url, conf: oauth.clone(), secret })
            };
            let client = client().with_context(|| format!("MCP server {}: oauth", server.name))?;
            clients.insert(server.name.clone(), client);
        }
        let Some(conf) = conf else {
            ensure!(clients.is_empty(), "oauth requires mcp_accounts.encryption_key");
            return Ok(None);
        };
        let public_url = match public_url {
            Some(url) => Url::parse(url).context("admin_auth.public_url")?,
            None if clients.is_empty() => return Ok(None),
            None => bail!("the personal accounts of the MCP servers require admin_auth.oidc"),
        };
        let vault = |key: &Secret| Vault::new(&key.resolve()?);
        let accounts = Self {
            db,
            vault: vault(&conf.encryption_key).context("mcp_accounts.encryption_key")?,
            http: http::Fetcher::new(&conf.private_networks)
                .context("mcp_accounts.private_networks")?,
            clients,
            public_url,
            pending: Store::new(LINK_LIFETIME, MAX_PENDING_LINKS),
            slots: Mutex::default(),
        };
        for (name, client) in &accounts.clients {
            let check = || {
                accounts.http.check(client.url.as_str())?;
                client.conf.issuer.as_deref().map(|url| accounts.http.check(url)).transpose()
            };
            check().with_context(|| format!("MCP server {name}: oauth"))?;
        }
        let previous = conf.previous_keys.iter().map(vault).collect::<Result<Vec<_>>>();
        accounts.change_key(&previous.context("mcp_accounts.previous_keys")?)?;
        Ok(Some(Arc::new(accounts)))
    }

    /// Encrypts with the current key what is encrypted with a former one.
    fn change_key(&self, previous: &[Vault]) -> Result<()> {
        let (mut changed, mut unreadable) = (0, 0);
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(MCP_ACCOUNTS)?;
            let mut rows = Vec::new();
            for entry in table.iter()? {
                let (key, row) = entry?;
                let (server, user) = key.value();
                if self.vault.open(server, user, row.value()).is_ok() {
                    continue;
                }
                match previous.iter().find_map(|v| v.open(server, user, row.value()).ok()) {
                    Some(content) => rows.push((
                        server.to_owned(),
                        user.to_owned(),
                        self.vault.seal(server, user, &content)?,
                    )),
                    None => unreadable += 1,
                }
            }
            for (server, user, row) in rows {
                table.insert((server.as_str(), user.as_str()), row.as_slice())?;
                changed += 1;
            }
        }
        txn.commit()?;
        if changed > 0 {
            info!("{changed} MCP accounts encrypted with the new key: remove previous_keys");
        }
        if unreadable > 0 {
            warn!(
                "{unreadable} MCP accounts can't be read with the keys of mcp_accounts: they have \
                 to be linked again"
            );
        }
        Ok(())
    }

    pub fn page(&self) -> String {
        self.public_url.join(PAGE_PATH).map(String::from).unwrap_or_default()
    }

    fn redirect_uri(&self, server: &str) -> String {
        format!("{}{}{server}", self.public_url.origin().ascii_serialization(), CALLBACK_PATH)
    }

    fn client_url(&self, server: &str) -> String {
        format!("{}{}{server}", self.public_url.origin().ascii_serialization(), CLIENT_PATH)
    }

    /// Description of the gateway for the authorization servers that read it at
    /// the address given as `client_id`.
    pub fn client_description(&self, server: &str) -> Option<Value> {
        let client = self.clients.get(server)?;
        client.conf.client_id.is_none().then(|| {
            json!({
                "client_id": self.client_url(server),
                "client_name": "Burgonet Gateway",
                "client_uri": self.public_url.as_str(),
                "redirect_uris": [self.redirect_uri(server)],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            })
        })
    }

    // -----------------------------------------------------------------------
    // Storage

    fn slot(&self, server: &str, user: &str) -> Arc<tokio::sync::Mutex<Slot>> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots.len() > MAX_PENDING_LINKS {
            slots.retain(|_, slot| Arc::strong_count(slot) > 1);
        }
        slots.entry((server.to_owned(), user.to_owned())).or_default().clone()
    }

    /// `None` if there is no account, or if it can't be read.
    fn read(&self, server: &str, user: &str) -> Result<Option<Account>> {
        let table = self.db.begin_read()?.open_table(MCP_ACCOUNTS)?;
        let row = table.get((server, user))?;
        Ok(row.and_then(|row| self.decode(server, user, row.value())))
    }

    fn decode(&self, server: &str, user: &str, row: &[u8]) -> Option<Account> {
        let content = self.vault.open(server, user, row);
        let account = content.and_then(|content| Ok(serde_json::from_slice(&content)?));
        account.inspect_err(|e| warn!("MCP account of {user:?} on {server}: {e}")).ok()
    }

    /// Waits for the disk: a renewed token replaces the only valid one.
    async fn write(&self, server: &str, user: &str, account: &Account) -> Result<()> {
        let row = self.vault.seal(server, user, &serde_json::to_vec(account)?)?;
        let (db, server, user) = (self.db.clone(), server.to_owned(), user.to_owned());
        tokio::task::spawn_blocking(move || {
            let txn = db.begin_write()?;
            txn.open_table(MCP_ACCOUNTS)?
                .insert((server.as_str(), user.as_str()), row.as_slice())?;
            txn.commit()?;
            Ok(())
        })
        .await?
    }

    /// Whether the tokens can still be used with the configuration.
    fn is_current(&self, server: &str, grant: &Grant) -> bool {
        self.clients.get(server).is_some_and(|Client { url, conf, .. }| {
            grant.url == url.as_str()
                && conf.issuer.as_ref().is_none_or(|issuer| *issuer == grant.issuer)
                && match &conf.client_id {
                    Some(id) => *id == grant.client_id,
                    None => grant.client_id == self.client_url(server),
                }
        })
    }

    fn status(&self, server: &str, account: Option<&Account>) -> Status {
        match account {
            Some(Account { grant, tokens: Some(_), missing_scopes, .. })
                if self.is_current(server, grant) =>
            {
                if missing_scopes.is_empty() {
                    Status::Linked
                } else {
                    Status::MissingScopes
                }
            }
            _ => Status::Expired,
        }
    }

    fn row(&self, server: &str, user: &str, account: Option<Account>) -> Row {
        let status = self.status(server, account.as_ref());
        let mut row = Row {
            user: user.to_owned(),
            server: server.to_owned(),
            status,
            issuer: None,
            scopes: BTreeSet::new(),
            missing_scopes: BTreeSet::new(),
            linked_at: None,
        };
        if let Some(account) = account {
            row.issuer = Some(account.grant.issuer);
            row.scopes = account.scopes;
            row.missing_scopes = account.missing_scopes;
            row.linked_at = Some(account.linked_at);
        }
        row
    }

    /// Accounts of all the users.
    pub fn list(&self) -> Result<Vec<Row>> {
        let table = self.db.begin_read()?.open_table(MCP_ACCOUNTS)?;
        let mut rows = Vec::new();
        for entry in table.iter()? {
            let (key, row) = entry?;
            let (server, user) = key.value();
            rows.push(self.row(server, user, self.decode(server, user, row.value())));
        }
        Ok(rows)
    }

    /// The account of a user on a server, linked or not.
    pub fn describe(&self, server: &str, user: &str) -> Result<Row> {
        let table = self.db.begin_read()?.open_table(MCP_ACCOUNTS)?;
        let stored = table.get((server, user))?;
        let account = stored.as_ref().and_then(|row| self.decode(server, user, row.value()));
        let mut row = self.row(server, user, account);
        if stored.is_none() {
            row.status = Status::NotLinked;
        }
        Ok(row)
    }

    // -----------------------------------------------------------------------
    // Link

    /// Returns the page of the provider where the user has to go.
    ///
    /// `session` identifies the web session: only it can finish.
    pub async fn start(&self, server: &str, user: &str, session: &str) -> Result<String> {
        let client = self.clients.get(server).context("unknown server")?;
        let found = discover(&self.http, &client.url, client.conf.issuer.as_deref());
        let found = tokio::time::timeout(DISCOVERY_TIMEOUT, found).await.context("too slow")??;
        let (client_id, client_auth) = self.identify(server, client, &found)?;
        let scopes = match &client.conf.scopes {
            Some(scopes) => scopes.iter().cloned().collect(),
            None => {
                let mut scopes = found.scopes.clone().unwrap_or_default();
                // Keeps the rights that it already has: the server only names the missing ones.
                if let Some(account) = self.read(server, user)?
                    && account.grant.issuer == found.issuer
                    && !account.missing_scopes.is_empty()
                {
                    scopes.extend(account.scopes);
                    scopes.extend(account.missing_scopes);
                }
                if found.has_offline_access {
                    // Otherwise the user would have to come back every hour.
                    scopes.insert("offline_access".to_owned());
                }
                scopes
            }
        };

        let verifier = random_id();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
        let pending = PendingLink {
            session: session.to_owned(),
            user: user.to_owned(),
            server: server.to_owned(),
            verifier,
            sends_issuer: found.sends_issuer,
            grant: Grant {
                url: client.url.to_string(),
                issuer: found.issuer,
                resource: found.resource.clone(),
                client_id: client_id.clone(),
                client_auth,
                token_endpoint: found.token_endpoint,
                revocation_endpoint: found.revocation_endpoint,
            },
            scopes: scopes.clone(),
        };
        let state = self.pending.insert(pending);
        let mut url = found.authorization_endpoint;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &self.redirect_uri(server))
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &found.resource);
        if !scopes.is_empty() {
            let scopes: Vec<_> = scopes.into_iter().collect();
            url.query_pairs_mut().append_pair("scope", &scopes.join(" "));
        }
        Ok(url.into())
    }

    /// The client of the configuration comes first, then the address of the
    /// description of the gateway.
    fn identify(
        &self,
        server: &str,
        client: &Client,
        found: &Discovered,
    ) -> Result<(String, ClientAuth)> {
        if let Some(id) = &client.conf.client_id {
            let auth = match (&client.secret, found.needs_post) {
                (None, _) => ClientAuth::None,
                (Some(_), true) => ClientAuth::Post,
                (Some(_), false) => ClientAuth::Basic,
            };
            return Ok((id.clone(), auth));
        }
        ensure!(
            found.accepts_client_urls && self.public_url.scheme() == "https",
            "{} needs a client: register the gateway there with the redirect URI {}, then set \
             oauth.client_id and oauth.issuer",
            found.issuer,
            self.redirect_uri(server)
        );
        Ok((self.client_url(server), ClientAuth::None))
    }

    /// Checks the answer of the provider and stores the tokens. Returns the user
    /// whose account is linked.
    pub async fn finish(
        &self,
        server: &str,
        user: &str,
        session: &str,
        callback: Callback,
    ) -> Result<(), LinkError> {
        // Taken whatever happens next: a state can't be tried twice.
        let state = callback.state.as_deref().unwrap_or_default();
        let link = self.pending.take(state).ok_or(LinkError::Expired)?;
        let is_same_session = bool::from(link.session.as_bytes().ct_eq(session.as_bytes()));
        if !is_same_session || link.user != user || link.server != server {
            warn!("MCP account of {:?} on {}: finished by {user:?}", link.user, link.server);
            return Err(LinkError::Expired);
        }
        // Before anything else is read: the answer may come from another provider.
        match &callback.iss {
            Some(issuer) if *issuer != link.grant.issuer => {
                return Err(anyhow!("answer of another authorization server").into());
            }
            None if link.sends_issuer => return Err(anyhow!("iss is missing").into()),
            _ => {}
        }
        if let Some(error) = callback.error {
            return Err(match error.as_str() {
                "access_denied" => LinkError::Denied,
                _ => anyhow!("refused by the authorization server").into(),
            });
        }
        let code = callback.code.context("no authorization code")?;

        let redirect_uri = self.redirect_uri(server);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &link.verifier),
            ("resource", &link.grant.resource),
        ];
        let endpoint = &link.grant.token_endpoint;
        let (status, answer) = self.call(server, &link.grant, endpoint, &form).await?;
        if status != 200 {
            return Err(anyhow!("code refused, status {status}: {}", error_code(&answer)).into());
        }
        let (tokens, given) = read_tokens(&answer)?;
        let mut scopes = link.scopes;
        scopes.extend(given.into_iter().flatten());
        let account = Account {
            grant: link.grant,
            tokens: Some(tokens),
            scopes,
            missing_scopes: BTreeSet::new(),
            linked_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        let slot = self.slot(server, user);
        let mut slot = slot.lock().await;
        self.write(server, user, &account).await?;
        *slot = Slot::default();
        Ok(())
    }

    /// Sends a form to the authorization server, with the identity of the gateway.
    async fn call(
        &self,
        server: &str,
        grant: &Grant,
        endpoint: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, Value)> {
        let secret = self.clients.get(server).and_then(|client| client.secret.as_deref());
        let secret = secret.unwrap_or_default();
        let mut form = form.to_vec();
        let mut authorization = None;
        match grant.client_auth {
            ClientAuth::Basic => {
                let encode = |text: &str| -> String {
                    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
                };
                let pair = format!("{}:{}", encode(&grant.client_id), encode(secret));
                let mut value = HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(pair)))?;
                value.set_sensitive(true);
                authorization = Some(value);
            }
            ClientAuth::Post => {
                form.extend([("client_id", grant.client_id.as_str()), ("client_secret", secret)]);
            }
            ClientAuth::None => form.push(("client_id", &grant.client_id)),
        }
        self.http.post_form(endpoint, authorization, &form).await
    }

    /// Forgets the tokens, then asks the provider to revoke them. `record` keeps
    /// the trace of it: if it fails, nothing is done.
    ///
    /// Returns `None` if there was no account, or else whether the provider has
    /// revoked the tokens.
    pub async fn unlink(
        &self,
        server: &str,
        user: &str,
        record: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> Result<Option<bool>> {
        let slot = self.slot(server, user);
        let account = {
            // A token being renewed would otherwise be written after.
            let _slot = slot.lock().await;
            let account = self.read(server, user)?;
            let (db, server, user) = (self.db.clone(), server.to_owned(), user.to_owned());
            let is_removed = tokio::task::spawn_blocking(move || {
                let txn = db.begin_write()?;
                let is_removed = txn
                    .open_table(MCP_ACCOUNTS)?
                    .remove((server.as_str(), user.as_str()))?
                    .is_some();
                if is_removed {
                    record()?;
                }
                txn.commit()?;
                Ok::<_, anyhow::Error>(is_removed)
            });
            if !is_removed.await?? {
                return Ok(None);
            }
            account
        };
        let Some(Account { grant, tokens: Some(tokens), .. }) = account else {
            return Ok(Some(false));
        };
        let Some(endpoint) = grant.revocation_endpoint.as_deref() else { return Ok(Some(false)) };
        if !self.is_current(server, &grant) {
            return Ok(Some(false));
        }
        let mut is_revoked = true;
        let refresh = tokens.refresh.as_deref().map(|token| ("refresh_token", token));
        for (kind, token) in refresh.into_iter().chain([("access_token", tokens.access.as_str())]) {
            let form = [("token", token), ("token_type_hint", kind)];
            match self.call(server, &grant, endpoint, &form).await {
                Ok((200, _)) => {}
                Ok((status, _)) => {
                    warn!(
                        "MCP account of {user:?} on {server}: {kind} not revoked, status {status}"
                    );
                    is_revoked = false;
                }
                Err(e) => {
                    warn!("MCP account of {user:?} on {server}: {kind} not revoked: {e:#}");
                    is_revoked = false;
                }
            }
        }
        Ok(Some(is_revoked))
    }

    // -----------------------------------------------------------------------
    // Use

    /// Tells the user what is wrong with an account, and where to link it.
    pub fn refuse(&self, server: &str, what: &str) -> Rejection {
        Rejection::account(server, what, &self.page())
    }

    /// The account, if its tokens can be used.
    fn usable(&self, server: &str, user: &str) -> Result<(Account, Tokens), Rejection> {
        let account = self.read(server, user)?;
        let account = account.ok_or_else(|| self.refuse(server, "is not linked"))?;
        match account.tokens.clone() {
            Some(tokens) if self.is_current(server, &account.grant) => Ok((account, tokens)),
            _ => Err(self.refuse(server, "has to be linked again")),
        }
    }

    /// Access token of a user, renewed if needed. `rejected`: the one that the
    /// server has just refused.
    pub async fn token(
        self: &Arc<Self>,
        server: &str,
        user: &str,
        rejected: Option<&str>,
    ) -> Result<String, Rejection> {
        let (_, tokens) = self.usable(server, user)?;
        if !is_expired(&tokens, MARGIN_SECONDS) && rejected != Some(tokens.access.as_str()) {
            return Ok(tokens.access);
        }
        // Goes on if the client leaves: the provider may already have replaced the token.
        let (accounts, server, user) = (self.clone(), server.to_owned(), user.to_owned());
        let rejected = rejected.map(str::to_owned);
        tokio::spawn(async move { accounts.renew(&server, &user, rejected.as_deref()).await })
            .await
            .map_err(anyhow::Error::from)?
    }

    async fn renew(
        &self,
        server: &str,
        user: &str,
        rejected: Option<&str>,
    ) -> Result<String, Rejection> {
        let slot = self.slot(server, user);
        let mut slot = slot.lock().await;
        // Somebody else may have renewed it, or unlinked the account, in the meantime.
        let (mut account, tokens) = self.usable(server, user)?;
        let is_rejected = rejected == Some(tokens.access.as_str());
        if !is_expired(&tokens, MARGIN_SECONDS) && !is_rejected {
            return Ok(tokens.access);
        }
        let is_recent = |time: Option<Instant>| time.is_some_and(|time| time.elapsed() < PAUSE);
        if is_rejected && is_recent(slot.renewed) {
            return Err(self.refuse(server, "is refused by this server"));
        }
        let failure = || Rejection::failure(502, "The account can't be renewed for now, try later");
        let still_works = !is_rejected && !is_expired(&tokens, 0);
        // Some providers give tokens that live less than the margin.
        if still_works && is_recent(slot.renewed) {
            return Ok(tokens.access);
        }
        let renewed = match &tokens.refresh {
            None if still_works => return Ok(tokens.access),
            None => Err(RenewError::Refused),
            Some(_) if is_recent(slot.failed) => {
                return if still_works { Ok(tokens.access) } else { Err(failure()) };
            }
            Some(refresh) => self.refresh(server, &account.grant, refresh).await,
        };
        match renewed {
            Ok((mut renewed, scopes)) => {
                // The provider may keep the same one.
                renewed.refresh = renewed.refresh.or(tokens.refresh);
                account.tokens = Some(renewed.clone());
                account.scopes.extend(scopes.into_iter().flatten());
                self.write(server, user, &account).await?;
                *slot = Slot { failed: None, renewed: Some(Instant::now()) };
                Ok(renewed.access)
            }
            Err(RenewError::Refused) => {
                warn!("MCP account of {user:?} on {server}: has to be linked again");
                account.tokens = None;
                self.write(server, user, &account).await?;
                Err(self.refuse(server, "has to be linked again"))
            }
            Err(RenewError::Failed(e)) => {
                error!("MCP account of {user:?} on {server} not renewed: {e:#}");
                slot.failed = Some(Instant::now());
                if still_works { Ok(tokens.access) } else { Err(failure()) }
            }
        }
    }

    async fn refresh(
        &self,
        server: &str,
        grant: &Grant,
        token: &str,
    ) -> Result<(Tokens, Option<BTreeSet<String>>), RenewError> {
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token),
            ("resource", &grant.resource),
        ];
        let answer = self.call(server, grant, &grant.token_endpoint, &form).await;
        let (status, answer) = answer.map_err(RenewError::Failed)?;
        match status {
            200 => read_tokens(&answer).map_err(RenewError::Failed),
            400 | 401 if answer["error"] == "invalid_grant" => Err(RenewError::Refused),
            status => Err(RenewError::Failed(anyhow!("status {status}: {}", error_code(&answer)))),
        }
    }

    /// The server asks for more rights than the account has given.
    pub async fn ask_scopes(&self, server: &str, user: &str, scopes: &str) -> Rejection {
        let is_limited = self.clients.get(server).is_none_or(|c| c.conf.scopes.is_some());
        if is_limited {
            let what = "lacks rights that the configuration of the gateway doesn't ask for, on";
            return Rejection::failure(502, &format!("Your account {what} {server}"));
        }
        let slot = self.slot(server, user);
        let _slot = slot.lock().await;
        let mut account = match self.usable(server, user) {
            Ok((account, _)) => account,
            Err(rejection) => return rejection,
        };
        // Those that it already has are not enough either: only the server knows why.
        let asked = split_scopes(scopes);
        if !asked.is_subset(&account.missing_scopes) {
            account.missing_scopes = split_scopes(
                &account.missing_scopes.union(&asked).cloned().collect::<Vec<_>>().join(" "),
            );
            if let Err(e) = self.write(server, user, &account).await {
                return e.into();
            }
        }
        self.refuse(server, "needs more rights for this")
    }
}
