// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Requests to the authorization servers. Their addresses are given by third
//! parties, who could make the gateway reach the private network.
use anyhow::{Context, Result, bail, ensure};
use http::{HeaderMap, HeaderValue, header};
use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::Value;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use url::{Host, Url};

const TIMEOUT: Duration = Duration::from_secs(10);
/// Descriptions of servers and tokens are much smaller.
const MAX_BYTES: usize = 256 * 1024;

fn networks(list: &[&str]) -> Vec<IpNet> {
    list.iter().map(|network| network.parse().expect("valid network")).collect()
}

/// Addresses that are not on the internet, or that lead to other ones (NAT64,
/// 6to4, Teredo). From the special-purpose registries of the IANA.
static RESERVED: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    networks(&[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/3",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    ])
});
/// All the other IPv6 addresses are reserved, private, link-local or multicast.
static GLOBAL_IPV6: LazyLock<IpNet> = LazyLock::new(|| networks(&["2000::/3"])[0]);

/// Which addresses can be reached.
#[derive(Clone)]
struct Guard(Arc<Vec<IpNet>>);

impl Guard {
    fn allows(&self, address: IpAddr) -> bool {
        // ::ffff:127.0.0.1 is 127.0.0.1.
        let address = address.to_canonical();
        self.0.iter().any(|network| network.contains(&address))
            || (address.is_ipv4() || GLOBAL_IPV6.contains(&address))
                && !RESERVED.iter().any(|network| network.contains(&address))
    }
}

/// The connection is made to the addresses that have been checked: a name can't
/// have another address in the meantime.
impl Resolve for Guard {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = self.clone();
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let allowed: Vec<_> = found.filter(|address| guard.allows(address.ip())).collect();
            if allowed.is_empty() {
                return Err("no public address, see mcp_accounts.private_networks".into());
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

pub struct Fetcher {
    guard: Guard,
    client: reqwest::Client,
}

impl Fetcher {
    /// `private_networks`: those that can be reached anyway.
    pub fn new(private_networks: &[String]) -> Result<Self> {
        let parse = |network: &String| {
            let network = network.trim();
            let address = || network.parse::<IpAddr>().map(IpNet::from);
            network.parse().or_else(|_| address()).with_context(|| format!("network {network:?}"))
        };
        let networks: Vec<IpNet> = private_networks.iter().map(parse).collect::<Result<_>>()?;
        let guard = Guard(Arc::new(networks));
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(guard.clone()))
            // A proxy would resolve the names itself.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // The connections can't outlive the runtime that opened them, and there are several.
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(5))
            .timeout(TIMEOUT)
            .user_agent(concat!("burgonet-gw/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { guard, client })
    }

    /// Checks an address given by a server. Numeric hosts are never resolved:
    /// they must be checked here.
    pub fn check(&self, url: &str) -> Result<Url> {
        let shown: String = url.chars().take(200).collect();
        let url = Url::parse(url).with_context(|| format!("invalid address {shown:?}"))?;
        let (is_local, address) = match url.host() {
            Some(Host::Domain(name)) => (name == "localhost", None),
            Some(Host::Ipv4(ip)) => (ip.is_loopback(), Some(IpAddr::from(ip))),
            Some(Host::Ipv6(ip)) => (ip.is_loopback(), Some(IpAddr::from(ip))),
            None => bail!("no host in {shown:?}"),
        };
        ensure!(
            url.scheme() == "https" || url.scheme() == "http" && is_local,
            "{shown:?} is not in https"
        );
        ensure!(
            url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
            "unexpected credentials or fragment in {shown:?}"
        );
        if let Some(address) = address {
            ensure!(self.guard.allows(address), "{shown:?} is in a private network");
        }
        Ok(url)
    }

    /// Reads a JSON document, `None` if there is none at this address.
    pub async fn get(&self, url: &str) -> Result<Option<Value>> {
        let request = self.client.get(self.check(url)?);
        let (status, _, body) = send(request.header(header::ACCEPT, "application/json")).await?;
        Ok(if status == 200 { serde_json::from_slice(&body).ok() } else { None })
    }

    /// Returns the header of the answer.
    pub async fn post_json(
        &self,
        url: &str,
        headers: HeaderMap,
        body: &Value,
    ) -> Result<(u16, HeaderMap)> {
        let request = self.client.post(self.check(url)?).headers(headers).json(body);
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        Ok((response.status().as_u16(), response.headers().clone()))
    }

    /// Returns the status, and the body if it is JSON. It contains tokens, or may
    /// quote them: it must not be logged.
    pub async fn post_form(
        &self,
        url: &str,
        authorization: Option<HeaderValue>,
        form: &[(&str, &str)],
    ) -> Result<(u16, Value)> {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        let mut request = self
            .client
            .post(self.check(url)?)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body);
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let (status, _, body) = send(request).await?;
        Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
    }
}

async fn send(request: reqwest::RequestBuilder) -> Result<(u16, HeaderMap, Vec<u8>)> {
    let mut response = request.send().await.map_err(reqwest::Error::without_url)?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(reqwest::Error::without_url)? {
        ensure!(body.len() + chunk.len() <= MAX_BYTES, "response too large");
        body.extend_from_slice(&chunk);
    }
    Ok((response.status().as_u16(), response.headers().clone(), body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_reached() {
        let guard = Guard(Arc::default());
        let allows = |guard: &Guard, address: &str| guard.allows(address.parse().unwrap());
        for address in ["1.1.1.1", "172.32.0.1", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert!(allows(&guard, address), "{address}");
        }
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.31.255.255",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:0:1::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!allows(&guard, address), "{address}");
        }
        let own = Guard(Arc::new(networks(&["10.0.0.0/8"])));
        assert!(allows(&own, "10.1.2.3") && allows(&own, "::ffff:10.1.2.3"));
        assert!(!allows(&own, "192.168.1.1") && allows(&own, "1.1.1.1"));
    }

    #[test]
    fn addresses_of_third_parties_are_checked() {
        let fetcher = Fetcher::new(&[]).unwrap();
        assert!(fetcher.check("https://auth.example.com/token?a=b").is_ok());
        for url in [
            "http://auth.example.com/token",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/",
            // The same address, written otherwise
            "https://2852039166/",
            "https://0xa9.0xfe.0xa9.0xfe/",
            "https://0251.0376.0251.0376/",
            "https://[::ffff:a9fe:a9fe]/",
            "https://127.1/",
            "http://127.0.0.1/",
            "https://user:password@auth.example.com/",
            "https://auth.example.com/#a",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "auth.example.com",
            "",
        ] {
            assert!(fetcher.check(url).is_err(), "{url}");
        }
        let local = Fetcher::new(&["127.0.0.0/8".to_owned()]).unwrap();
        assert!(local.check("http://127.0.0.1:8080/").is_ok());
        assert!(local.check("http://10.0.0.1/").is_err());
        assert!(Fetcher::new(&["10.0.0.0/33".to_owned()]).is_err());
    }

    /// `localhost` passes the check of the text, not the one of the connection.
    #[test]
    fn names_are_checked_once_resolved() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://localhost:{}/", listener.local_addr().unwrap().port());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let error = runtime.block_on(Fetcher::new(&[]).unwrap().get(&url)).unwrap_err();
        assert!(format!("{error:?}").contains("private_networks"), "{error:?}");
        assert!(listener.accept().is_err(), "the gateway has connected");
    }
}
