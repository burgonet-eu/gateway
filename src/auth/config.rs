// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Configuration of the authentication, see docs/authentication.md.
use crate::credentials::ExtensionConf;
use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

/// A value that is never printed.
#[derive(Deserialize, Clone)]
#[serde(transparent)]
pub struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Secret {
    /// Returns the secret, read from the environment if it is given as `$VARIABLE`.
    pub fn resolve(&self) -> Result<String> {
        let secret = match self.0.strip_prefix('$') {
            Some(name) => std::env::var(name)
                .ok()
                .with_context(|| format!("environment variable {name} not found"))?,
            None => self.0.clone(),
        };
        if secret.is_empty() {
            bail!("empty secret");
        }
        Ok(secret)
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AdminAuthConf {
    /// Gives the admin role, from the login page or as a Bearer token.
    pub secret: Option<Secret>,
    /// Address of the admin service in the browser of the users.
    pub public_url: Option<String>,
    #[serde(default = "default_session_minutes")]
    pub session_minutes: u32,
    pub oidc: Option<OidcConf>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct OidcConf {
    pub issuer: String,
    pub client_id: String,
    /// Not needed for a public client: PKCE is always used.
    pub client_secret: Option<Secret>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Must give the same names as the ones used by the gateway for tokens and trusted headers.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// Name of the claim, or path in nested objects such as `realm_access.roles`.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    pub roles: RoleMapping,
    /// Claim that contains the groups of the user, which are then those of the gateway too.
    pub groups_claim: Option<String>,
    /// Names of the groups for the gateway, from the values of the claim. The other
    /// values are ignored, unless it is empty: all of them are then used as they are.
    #[serde(default)]
    pub groups: BTreeMap<String, String>,
    /// How to find the groups when they are not in the token, given by an extension.
    pub groups_lookup: Option<ExtensionConf>,
}

/// Values of the claim that give each role. Accounts matching none can't log in.
#[derive(Debug, Default, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RoleMapping {
    #[serde(default)]
    pub admin: Vec<String>,
    #[serde(default)]
    pub auditor: Vec<String>,
    /// `*` accepts every account of the identity provider.
    #[serde(default)]
    pub user: Vec<String>,
}

fn default_session_minutes() -> u32 {
    480
}

fn default_scopes() -> Vec<String> {
    vec!["profile".to_string(), "email".to_string()]
}

fn default_username_claim() -> String {
    "preferred_username".to_string()
}

fn default_roles_claim() -> String {
    "groups".to_string()
}

/// Address or network (CIDR) of a proxy allowed to send trusted headers.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(try_from = "String", into = "String")]
pub struct TrustedProxy(IpNet);

impl TryFrom<String> for TrustedProxy {
    type Error = String;

    fn try_from(value: String) -> Result<Self, String> {
        value
            .parse::<IpNet>()
            .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
            .map(Self)
            .map_err(|_| format!("invalid address or network: {value}"))
    }
}

impl From<TrustedProxy> for String {
    fn from(proxy: TrustedProxy) -> String {
        proxy.0.to_string()
    }
}

impl TrustedProxy {
    fn contains(&self, address: IpAddr) -> bool {
        // An IPv4 peer is seen as ::ffff:a.b.c.d by a dual-stack listener.
        self.0.contains(&address.to_canonical())
    }
}

/// Whether the trusted headers sent by `peer` can be used.
///
/// Every peer is trusted when there is no list, and none when the list is empty.
pub fn is_trusted_peer(proxies: Option<&[TrustedProxy]>, peer: Option<IpAddr>) -> bool {
    match (proxies, peer) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(proxies), Some(peer)) => proxies.iter().any(|proxy| proxy.contains(peer)),
    }
}

/// Whether a host of the configuration is only reachable from this machine.
pub fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|address| address.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_peers() {
        let proxies: Vec<TrustedProxy> =
            serde_yaml::from_str("['10.0.0.0/8', '192.168.1.1', 'fd00::/8']").unwrap();
        let trusted = |peer: &str| is_trusted_peer(Some(&proxies), Some(peer.parse().unwrap()));
        assert!(trusted("10.1.2.3"));
        assert!(trusted("::ffff:10.1.2.3"));
        assert!(trusted("192.168.1.1"));
        assert!(trusted("fd00::1"));
        assert!(!trusted("192.168.1.2"));
        assert!(!trusted("127.0.0.1"));
        assert!(!trusted("::1"));
        assert!(!is_trusted_peer(Some(&proxies), None));
        assert!(!is_trusted_peer(Some(&[]), Some("127.0.0.1".parse().unwrap())));
        assert!(is_trusted_peer(None, Some("8.8.8.8".parse().unwrap())));
        assert!(serde_yaml::from_str::<Vec<TrustedProxy>>("['10.0.0.0/33']").is_err());
    }

    #[test]
    fn loopback_hosts() {
        for host in ["localhost", "127.0.0.1", "127.1.2.3", "::1", "[::1]"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["0.0.0.0", "::", "[::]", "192.168.1.1", "localhost.example.com", ""] {
            assert!(!is_loopback(host), "{host}");
        }
    }

    #[test]
    fn secrets_are_not_printed() {
        let conf: AdminAuthConf = serde_yaml::from_str("secret: hunter2").unwrap();
        assert!(!format!("{conf:?}").contains("hunter2"));
        assert!(Secret("$BURGONET_UNSET_VARIABLE".to_string()).resolve().is_err());
        assert!(Secret(String::new()).resolve().is_err());
    }
}
