// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Finds the authorization server of an MCP server, and what it can do:
//! RFC 9728, then RFC 8414 or OpenID Connect Discovery.
use super::http::Fetcher;
use crate::mcp::message::{CAPABILITIES_KEY, CLIENT_KEY, STATELESS, VERSION_KEY};
use anyhow::{Context, Result, bail, ensure};
use http::{HeaderMap, HeaderValue, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use url::{Position, Url};

/// More would only be an attempt to fill the database.
const MAX_SCOPES: usize = 100;
const MAX_SCOPE_BYTES: usize = 200;

/// What a server says in `WWW-Authenticate`, about the `Bearer` scheme.
#[derive(Debug, Default, PartialEq)]
pub struct Challenge {
    pub resource_metadata: Option<String>,
    pub scope: Option<String>,
    pub error: Option<String>,
}

pub fn challenge(headers: &HeaderMap) -> Challenge {
    let mut found = Challenge::default();
    for value in headers.get_all(header::WWW_AUTHENTICATE) {
        let mut rest = value.to_str().unwrap_or_default();
        let mut is_bearer = false;
        loop {
            rest = rest.trim_start_matches([' ', '\t', ',']);
            if rest.is_empty() {
                break;
            }
            let end = rest.find([' ', '\t', ',', '=', '"']).unwrap_or(rest.len());
            let name = &rest[..end];
            rest = rest[end..].trim_start_matches([' ', '\t']);
            let Some(after) = rest.strip_prefix('=') else {
                is_bearer = name.eq_ignore_ascii_case("bearer");
                // Can't be there: skipped to go on.
                rest = rest.strip_prefix('"').unwrap_or(rest);
                continue;
            };
            rest = after.trim_start_matches([' ', '\t']);
            let mut value = String::new();
            if let Some(quoted) = rest.strip_prefix('"') {
                let mut chars = quoted.chars();
                while let Some(c) = chars.next().filter(|c| *c != '"') {
                    value.extend(if c == '\\' { chars.next() } else { Some(c) });
                }
                rest = chars.as_str();
            } else {
                let end = rest.find([' ', '\t', ',']).unwrap_or(rest.len());
                value.push_str(&rest[..end]);
                rest = &rest[end..];
            }
            let field = match name.to_ascii_lowercase().as_str() {
                "resource_metadata" => &mut found.resource_metadata,
                "scope" => &mut found.scope,
                "error" => &mut found.error,
                _ => continue,
            };
            if is_bearer && field.is_none() {
                *field = Some(value);
            }
        }
    }
    found
}

/// Valid scopes of a list separated by spaces.
pub fn split_scopes(scopes: &str) -> BTreeSet<String> {
    let is_valid = |scope: &&str| {
        scope.len() <= MAX_SCOPE_BYTES
            && scope.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
    };
    let scopes = scopes.split(' ').filter(|scope| !scope.is_empty()).filter(is_valid);
    scopes.take(MAX_SCOPES).map(str::to_owned).collect()
}

fn scopes_of(document: &Value) -> Option<BTreeSet<String>> {
    let scopes = document["scopes_supported"].as_array()?;
    let scopes: Vec<_> = scopes.iter().filter_map(Value::as_str).collect();
    Some(split_scopes(&scopes.join(" ")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientAuth {
    /// Public client: PKCE is always used.
    None,
    Basic,
    Post,
}

/// An authorization server whose description has been checked.
#[derive(Debug)]
pub struct Discovered {
    pub issuer: String,
    /// The server says that it adds `iss` to its answers.
    pub sends_issuer: bool,
    pub resource: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    pub accepts_client_urls: bool,
    /// The client can only send its secret in the body.
    pub needs_post: bool,
    /// `None` if the server says nothing about them.
    pub scopes: Option<BTreeSet<String>>,
    pub has_offline_access: bool,
}

/// Whether a resource described by the server contains its address. Many servers
/// describe their whole host.
fn contains(resource: &str, url: &Url) -> bool {
    Url::parse(resource).is_ok_and(|resource| {
        let path = resource.path().trim_end_matches('/');
        let rest = url.path().strip_prefix(path);
        resource.origin() == url.origin()
            && resource.username().is_empty()
            && resource.password().is_none()
            && resource.fragment().is_none()
            && (resource.query().is_none() || resource.query() == url.query())
            && rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Address of a document, whose name is inserted before the path of `url`.
fn well_known(url: &Url, name: &str, path: &str) -> String {
    let origin = &url[..Position::BeforePath];
    format!("{origin}/.well-known/{name}{}", path.trim_end_matches('/'))
}

/// `configured`: the only issuer that the admin accepts.
pub async fn discover(http: &Fetcher, url: &Url, configured: Option<&str>) -> Result<Discovered> {
    // Any request does: the server refuses it without token.
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": {
            VERSION_KEY: STATELESS,
            CLIENT_KEY: {"name": "burgonet-gw", "version": env!("CARGO_PKG_VERSION")},
            CAPABILITIES_KEY: {},
        }},
    });
    let mut headers = HeaderMap::new();
    let accept = HeaderValue::from_static("application/json, text/event-stream");
    headers.insert(header::ACCEPT, accept);
    headers.insert("mcp-protocol-version", HeaderValue::from_static(STATELESS));
    headers.insert("mcp-method", HeaderValue::from_static("server/discover"));
    let (status, headers) = http.post_json(url.as_str(), headers, &request).await?;
    let challenge = if status == 401 { challenge(&headers) } else { Challenge::default() };

    let candidates = match &challenge.resource_metadata {
        Some(address) => vec![address.clone()],
        None => {
            let name = "oauth-protected-resource";
            let mut candidates = vec![well_known(url, name, url.path())];
            candidates.push(well_known(url, name, ""));
            candidates.dedup();
            candidates
        }
    };
    let mut description = Value::Null;
    for candidate in candidates {
        if let Some(found) = http.get(&candidate).await.context("description of the resource")? {
            description = found;
            break;
        }
    }

    let (resource, issuer) = if description.is_null() {
        let issuer = configured
            .context("the server does not describe its authorization server: set oauth.issuer")?;
        let canonical = url.as_str();
        let canonical = if url.path() == "/" && url.query().is_none() {
            canonical.trim_end_matches('/')
        } else {
            canonical
        };
        (canonical.to_owned(), issuer.to_owned())
    } else {
        let resource = description["resource"].as_str().context("no resource")?;
        ensure!(contains(resource, url), "the server describes another resource: {resource:?}");
        let issuers = description["authorization_servers"].as_array();
        let mut issuers = issuers.into_iter().flatten().filter_map(Value::as_str);
        let issuer = match configured {
            Some(issuer) => issuers.find(|other| *other == issuer).with_context(|| {
                format!("the server does not use the authorization server {issuer} any more")
            })?,
            None => issuers.next().context("no authorization server")?,
        };
        (resource.to_owned(), issuer.to_owned())
    };

    let metadata = read_metadata(http, &issuer).await?;
    let endpoint = |name: &str| -> Result<Url> {
        let address = metadata[name].as_str().with_context(|| format!("no {name}"))?;
        http.check(address).with_context(|| name.to_owned())
    };
    let lists = |name: &str, value: &str| {
        metadata[name].as_array().is_some_and(|items| items.iter().any(|item| item == value))
    };
    ensure!(
        lists("code_challenge_methods_supported", "S256"),
        "{issuer} does not support PKCE with S256"
    );
    let methods = "token_endpoint_auth_methods_supported";
    let has_offline_access = lists("scopes_supported", "offline_access");
    Ok(Discovered {
        sends_issuer: metadata["authorization_response_iss_parameter_supported"] == true,
        authorization_endpoint: endpoint("authorization_endpoint")?,
        token_endpoint: endpoint("token_endpoint")?.into(),
        revocation_endpoint: match metadata["revocation_endpoint"] {
            Value::Null => None,
            _ => Some(endpoint("revocation_endpoint")?.into()),
        },
        accepts_client_urls: metadata["client_id_metadata_document_supported"] == true,
        needs_post: lists(methods, "client_secret_post") && !lists(methods, "client_secret_basic"),
        scopes: challenge.scope.as_deref().map(split_scopes).or_else(|| scopes_of(&description)),
        has_offline_access,
        resource,
        issuer,
    })
}

async fn read_metadata(http: &Fetcher, issuer: &str) -> Result<Value> {
    let url = http.check(issuer).context("authorization server")?;
    ensure!(url.query().is_none(), "invalid authorization server {issuer:?}");
    let mut candidates = vec![
        well_known(&url, "oauth-authorization-server", url.path()),
        well_known(&url, "openid-configuration", url.path()),
    ];
    if url.path() != "/" {
        let base = issuer.trim_end_matches('/');
        candidates.push(format!("{base}/.well-known/openid-configuration"));
    }
    for candidate in candidates {
        let Some(metadata) = http.get(&candidate).await.context("authorization server")? else {
            continue;
        };
        // Otherwise a server could speak in the name of another one.
        ensure!(metadata["issuer"] == issuer, "{candidate} describes another authorization server");
        return Ok(metadata);
    }
    bail!("{issuer} does not describe itself")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges() {
        let parse = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::WWW_AUTHENTICATE, value.parse().unwrap());
            }
            let Challenge { resource_metadata, scope, error } = challenge(&headers);
            [resource_metadata, scope, error].map(Option::unwrap_or_default)
        };
        assert_eq!(
            parse(&[r#"Bearer resource_metadata="https://a/b?c=d", scope="files:read  x""#]),
            ["https://a/b?c=d", "files:read  x", ""]
        );
        assert_eq!(
            parse(&[
                r#"Basic realm="scope=\"a\", Bearer", bearer  error = insufficient_scope,scope=b"#
            ]),
            ["", "b", "insufficient_scope"]
        );
        // Of another scheme, or repeated
        assert_eq!(
            parse(&["Basic abc==, DPoP scope=\"no\"", "Bearer scope=yes, scope=no"]),
            ["", "yes", ""]
        );
        for odd in ["", ",,,", "\"\"\"", "Bearer scope=\"open", "Bearer scope=", "= = =", "\\"] {
            parse(&[odd]);
        }
        let long = "\",=".repeat(20_000);
        let start = std::time::Instant::now();
        parse(&[&long]);
        assert!(start.elapsed().as_secs() < 2);
    }

    #[test]
    fn scopes_are_limited() {
        let scopes = split_scopes("b a  a \"c\" d\\e é");
        assert_eq!(scopes.into_iter().collect::<Vec<_>>(), ["a", "b"]);
        let many: Vec<_> = (0..1000).map(|i| i.to_string()).collect();
        assert_eq!(split_scopes(&many.join(" ")).len(), MAX_SCOPES);
    }

    #[test]
    fn resources_contain_the_address_of_the_server() {
        let url = Url::parse("https://a.eu/team/mcp").unwrap();
        for resource in
            ["https://a.eu", "https://a.eu/", "https://A.eu/team", "https://a.eu/team/mcp"]
        {
            assert!(contains(resource, &url), "{resource}");
        }
        for resource in [
            "https://b.eu/team/mcp",
            "http://a.eu/team/mcp",
            "https://a.eu:8443/team/mcp",
            "https://a.eu/te",
            "https://a.eu/team/mcp/admin",
            "https://a.eu/team?x",
            "https://x@a.eu/team",
            "https://a.eu/#x",
            "urn:a",
        ] {
            assert!(!contains(resource, &url), "{resource}");
        }
    }
}
