// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Connections through the proxy of the company, with the same environment variables
//! and rules as most programs: `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`.
//!
//! The proxy only sees the name of the provider: the exchange stays encrypted.
use crate::config::ServerConf;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use http::HeaderValue;
use hyper_util::client::proxy::matcher::Matcher;
use pingora::connectors::l4::Connect;
use pingora::prelude::{Error, ErrorType, HttpPeer};
use pingora::protocols::l4::socket::SocketAddr;
use pingora::protocols::l4::stream::Stream;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, LazyLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

const MAX_ANSWER: usize = 8 * 1024;

static MATCHER: LazyLock<Matcher> = LazyLock::new(Matcher::from_env);

/// Proxy to use to reach a server.
pub struct Tunnel {
    pub host: String,
    pub port: u16,
    authorization: Option<HeaderValue>,
    /// Host and port of the server
    target: String,
}

/// The value of the header is a secret.
impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} through {}:{}", self.target, self.host, self.port)
    }
}

/// Proxy of a server, if it needs one.
pub fn to(url: &Url) -> Result<Option<Tunnel>> {
    find(&MATCHER, url)
}

fn find(matcher: &Matcher, url: &Url) -> Result<Option<Tunnel>> {
    // Without encryption, the servers can only be in the network of the company.
    if url.scheme() != "https" {
        return Ok(None);
    }
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Ok(None);
    };
    let target = format!("{host}:{port}");
    // Without the path, which may contain an API key.
    let destination = format!("https://{target}/").parse().context("Invalid address")?;
    let Some(proxy) = matcher.intercept(&destination) else { return Ok(None) };
    let uri = proxy.uri();
    let scheme = uri.scheme_str().unwrap_or_default();
    ensure!(scheme == "http", "HTTPS_PROXY: only http:// is supported, not {scheme}://");
    Ok(Some(Tunnel {
        host: uri.host().context("HTTPS_PROXY: no host")?.trim_matches(['[', ']']).to_owned(),
        port: uri.port_u16().unwrap_or(80),
        authorization: proxy.basic_auth().cloned(),
        target,
    }))
}

/// Refuses to start with a proxy that can't be used, and tells what goes through it.
pub fn check(conf: &ServerConf) -> Result<()> {
    let models = conf.models.iter().map(|model| (&model.location, &model.proxy_pass));
    let servers = conf.mcp_servers.iter().map(|server| (&server.name, &server.url));
    for (name, url) in models.chain(servers) {
        // The other errors are found elsewhere.
        let Ok(url) = Url::parse(url) else { continue };
        if let Some(tunnel) = to(&url).with_context(|| name.clone())? {
            log::info!("{name}: {tunnel:?}");
        }
    }
    Ok(())
}

impl Tunnel {
    /// Makes the connections of a peer, whose address is the one of the proxy.
    pub fn set(self, peer: &mut HttpPeer) {
        // The connections to different servers have the same address, and must not be mixed.
        let mut hasher = DefaultHasher::new();
        self.target.hash(&mut hasher);
        peer.group_key = hasher.finish();
        peer.options.custom_l4 = Some(Arc::new(self));
    }

    async fn open(&self, stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let target = &self.target;
        let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n").into_bytes();
        if let Some(value) = &self.authorization {
            request.extend_from_slice(b"Proxy-Authorization: ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        stream.write_all(&request).await?;
        let mut answer = Vec::new();
        // The server doesn't speak first: nothing follows the answer.
        while !answer.ends_with(b"\r\n\r\n") && answer.len() < MAX_ANSWER {
            if stream.read_buf(&mut answer).await? == 0 {
                break;
            }
        }
        Ok(answer)
    }
}

/// Status of the answer of a proxy, if it is complete.
fn status(answer: &[u8]) -> Option<u16> {
    let line = answer.ends_with(b"\r\n\r\n").then(|| answer.split(|b| *b == b'\r').next())??;
    let line = std::str::from_utf8(line).ok()?;
    let rest = line.strip_prefix("HTTP/1.")?;
    rest.split(' ').nth(1)?.parse().ok()
}

#[async_trait]
impl Connect for Tunnel {
    /// The caller limits the time.
    async fn connect(&self, address: &SocketAddr) -> pingora::Result<Stream> {
        let failed =
            |reason: String| Error::explain(ErrorType::ConnectError, format!("{self:?}: {reason}"));
        let address = address.as_inet().ok_or_else(|| failed("no address".to_owned()))?;
        let mut stream = TcpStream::connect(address).await.map_err(|e| failed(e.to_string()))?;
        let answer = self.open(&mut stream).await.map_err(|e| failed(e.to_string()))?;
        match status(&answer) {
            Some(200..=299) => Ok(stream.into()),
            Some(407) => Err(failed("the proxy asks for a valid user and password".to_owned())),
            Some(status) => Err(failed(format!("the proxy refused, with the status {status}"))),
            None => Err(failed("the proxy gave no valid answer".to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_of_the_proxy() {
        let find = |proxy: &str, url: &str| {
            let matcher = Matcher::builder().all(proxy).no("internal.eu, 10.0.0.0/8").build();
            find(&matcher, &Url::parse(url).unwrap())
        };
        let proxy = "http://user:p%40ss@proxy.eu:3128";
        let tunnel = find(proxy, "https://api.openai.com/v1?key=secret").unwrap().unwrap();
        assert_eq!(format!("{tunnel:?}"), "api.openai.com:443 through proxy.eu:3128");
        // user:p@ss
        assert_eq!(tunnel.authorization.unwrap(), "Basic dXNlcjpwQHNz");
        for direct in ["https://a.internal.eu/", "https://10.1.2.3/", "http://vllm:8000/"] {
            assert!(find(proxy, direct).unwrap().is_none(), "{direct}");
        }
        assert!(find("socks5://proxy.eu:1080", "https://api.openai.com/").is_err());
        assert!(find("https://proxy.eu", "https://api.openai.com/").is_err());
    }

    #[test]
    fn answers_of_proxies() {
        assert_eq!(status(b"HTTP/1.1 200 Connection established\r\n\r\n"), Some(200));
        assert_eq!(status(b"HTTP/1.0 407 Auth\r\nA: b\r\n\r\n"), Some(407));
        assert_eq!(status(b"HTTP/1.1 200 OK\r\n"), None);
        assert_eq!(status(b"SSH-2.0\r\n\r\n"), None);
    }
}
