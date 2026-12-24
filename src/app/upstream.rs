// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Requests to the providers, and connections.
use super::gateway::Outgoing;
use super::reply::Api;
use super::tunnel;
use crate::config::ServerConf;
use crate::convert::ANTHROPIC_VERSION;
use crate::streaming::Provider;
use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http::{Method, Version, header};
use log::warn;
use pingora::connectors::http::Connector;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::{Error, ErrorType, HttpPeer, timeout};
use pingora::protocols::http::client::HttpSession;
use std::time::Duration;
use url::{Position, Url};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Headers of the client that the providers must not receive: credentials,
/// those of the connection, and those that no longer describe the body.
const PRIVATE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "cookie",
    "cf-access-jwt-assertion",
    // CORS is handled by the gateway, some providers refuse requests of browsers.
    "origin",
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
    "content-length",
    "content-encoding",
    "content-type",
    "accept",
];

/// An open connection, on which nothing has been sent.
pub struct Connection {
    session: HttpSession,
    peer: HttpPeer,
    timeout: Duration,
    /// Kept from a previous request: the provider may have closed it since.
    reused: bool,
}

/// A provider that has started to answer.
pub struct Response {
    pub header: ResponseHeader,
    connection: Connection,
}

/// Status to give to the client when the provider doesn't answer.
pub fn error_status(e: &Error) -> u16 {
    match e.etype() {
        ErrorType::ConnectTimedout
        | ErrorType::TLSHandshakeTimedout
        | ErrorType::ReadTimedout
        | ErrorType::WriteTimedout => 504,
        _ => 502,
    }
}

/// URL of the provider for a request. It may contain an API key: don't log it.
pub fn url(api: Api, provider: Option<Provider>, proxy_pass: &str, stream: bool) -> Result<Url> {
    let mut url = Url::parse(proxy_pass).context("Invalid proxy_pass")?;
    // The other providers read the streaming mode in the body.
    if api == Api::OpenAi && provider == Some(Provider::Gemini) {
        let (model, _) = url
            .path()
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("proxy_pass must end with :generateContent"))?;
        let method = if stream { "streamGenerateContent" } else { "generateContent" };
        let path = format!("{model}:{method}");
        let others: Vec<(String, String)> =
            url.query_pairs().into_owned().filter(|(name, _)| name != "alt").collect();
        url.set_path(&path);
        url.set_query(None);
        if stream {
            url.query_pairs_mut().append_pair("alt", "sse");
        }
        if !others.is_empty() {
            url.query_pairs_mut().extend_pairs(others);
        }
    }
    Ok(url)
}

/// Header of the request to the provider, from the one of the client.
///
/// `token` replaces the API key of the configuration.
pub fn request_header(
    outgoing: &Outgoing,
    api: Api,
    client: &RequestHeader,
    conf: &ServerConf,
    token: Option<&str>,
) -> pingora::Result<RequestHeader> {
    let url = &outgoing.url;
    let path = &url[Position::BeforePath..Position::AfterQuery];
    let mut request = match api {
        Api::Native => client.clone(),
        // The headers of the client are not meant for this provider.
        Api::OpenAi => {
            let mut request = RequestHeader::build(Method::POST, path.as_bytes(), None)?;
            let agent = concat!("burgonet-gw/", env!("CARGO_PKG_VERSION"));
            request.insert_header(header::USER_AGENT, agent)?;
            request
        }
    };
    request.set_version(Version::HTTP_11);
    request.set_uri(path.parse().map_err(|_| Error::new_str("Invalid proxy_pass"))?);

    let connection = client.headers.get(header::CONNECTION).and_then(|value| value.to_str().ok());
    for name in connection.into_iter().flat_map(|names| names.split(',')) {
        request.remove_header(name.trim());
    }
    for name in PRIVATE_HEADERS.iter().copied() {
        request.remove_header(name);
    }
    for name in &conf.trust_header_authentication {
        request.remove_header(name.as_str());
    }

    request.insert_header(header::HOST, &url[Position::BeforeHost..Position::AfterPort])?;
    if outgoing.model.authorization_header {
        let key = token.unwrap_or(&outgoing.model.api_key);
        let credentials = format!("Bearer {key}");
        request.insert_header(header::AUTHORIZATION, credentials)?;
    }
    request.insert_header(header::CONTENT_TYPE, "application/json")?;
    request.insert_header(header::ACCEPT, "application/json, text/event-stream")?;
    // The response is read to count its tokens.
    request.insert_header(header::ACCEPT_ENCODING, "identity")?;
    if !outgoing.body.is_empty() || request.method == Method::POST {
        request.insert_header(header::CONTENT_LENGTH, outgoing.body.len())?;
    }
    if outgoing.provider == Some(Provider::Anthropic)
        && !request.headers.contains_key("anthropic-version")
    {
        request.insert_header("anthropic-version", ANTHROPIC_VERSION)?;
    }
    Ok(request)
}

/// `timeout`: how long the other side can stay silent.
pub async fn connect(
    connector: &Connector,
    url: &Url,
    timeout: Duration,
) -> pingora::Result<Connection> {
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Error::e_explain(ErrorType::ConnectError, "No host or port in the URL");
    };
    let tunnel =
        tunnel::to(url).map_err(|e| Error::explain(ErrorType::ConnectError, e.to_string()))?;
    let (next_host, next_port) =
        tunnel.as_ref().map_or((host, port), |tunnel| (tunnel.host.as_str(), tunnel.port));
    // Resolved here because HttpPeer::new panics when the lookup fails.
    let address = pingora::prelude::timeout(
        CONNECTION_TIMEOUT,
        tokio::net::lookup_host((next_host, next_port)),
    )
    .await
    .ok()
    .and_then(|addresses| addresses.ok()?.next())
    .ok_or_else(|| {
        Error::explain(ErrorType::ConnectError, format!("Unable to resolve {next_host}"))
    })?;
    let mut peer = HttpPeer::new(address, url.scheme() == "https", host.to_owned());
    if let Some(tunnel) = tunnel {
        tunnel.set(&mut peer);
    }
    peer.options.connection_timeout = Some(CONNECTION_TIMEOUT);
    peer.options.total_connection_timeout = Some(CONNECTION_TIMEOUT);

    let (mut session, reused) = connector.get_http_session(&peer).await?;
    session.set_read_timeout(Some(timeout));
    session.set_write_timeout(Some(timeout));
    Ok(Connection { session, peer, timeout, reused })
}

impl Connection {
    /// Sends the request, and waits for the header of the response.
    ///
    /// `Error::retry` tells that another connection has to be tried, because the
    /// provider had closed this one.
    pub async fn send(mut self, header: RequestHeader, body: Bytes) -> pingora::Result<Response> {
        let (limit, reused) = (self.timeout, self.reused);
        let exchange = async {
            let sent = async {
                self.session.write_request_header(Box::new(header)).await?;
                if !body.is_empty() {
                    self.session.write_request_body(body, true).await?;
                }
                self.session.finish_request_body().await
            }
            .await;
            // The provider may refuse the request without reading it entirely.
            if let Err(e) = &sent {
                warn!("Request not entirely sent: {e}");
            }
            loop {
                if let Err(mut e) = self.session.read_response_header().await {
                    e.retry.decide_reuse(reused);
                    return Err(if e.retry() { e } else { sent.err().unwrap_or(e) });
                }
                match self.session.response_header() {
                    Some(header) if header.status.is_informational() => {}
                    Some(header) => return Ok(header.clone()),
                    None => return Error::e_explain(ErrorType::InvalidHTTPHeader, "No response"),
                }
            }
        };
        let header = match timeout(limit, exchange).await {
            Ok(header) => header?,
            Err(_) => return Error::e_explain(ErrorType::ReadTimedout, "No response in time"),
        };
        Ok(Response { header, connection: self })
    }
}

impl Response {
    pub async fn read(&mut self) -> pingora::Result<Option<Bytes>> {
        self.connection.session.read_response_body().await
    }

    /// Keeps the connection for the next requests. The response must have been
    /// entirely read.
    pub async fn release(self, connector: &Connector) {
        let Connection { session, peer, .. } = self.connection;
        connector.release_http_session(session, &peer, None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_has_its_streaming_mode_in_the_url() {
        let url = |api, proxy_pass: &str, stream| {
            url(api, Some(Provider::Gemini), proxy_pass, stream).map(String::from)
        };
        let configured = "https://g.eu/v1beta/models/gemini-4:generateContent?key=a%2Bb";
        let streamed =
            "https://g.eu/v1beta/models/gemini-4:streamGenerateContent?alt=sse&key=a%2Bb";
        for proxy_pass in [configured, streamed] {
            assert_eq!(url(Api::OpenAi, proxy_pass, true).unwrap(), streamed);
            assert_eq!(url(Api::OpenAi, proxy_pass, false).unwrap(), configured);
            assert_eq!(url(Api::Native, proxy_pass, true).unwrap(), proxy_pass);
        }
        assert!(url(Api::OpenAi, "https://g.eu/v1beta/models", false).is_err());
    }
}
