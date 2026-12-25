---
title: "Write an extension in Rust"
description: "Add credentials, storage or signatures to the Burgonet AI gateway with an extension in Rust, without any change to its source code."
---

# Extensions

What is specific to a cloud or to a company is not in the gateway, but in extensions: Rust code added when the program is compiled. The gateway knows nothing about them, and they only use what its library exports.

An extension is a program of its own, which depends on the gateway and replaces its binary: the configuration, the command line and the web pages are the same.

## Credentials of the providers

An extension can add a `type` to the [`credentials`](configuration.md#credentials-of-the-providers) of the models. This one asks a service of the company for a token:

```toml
[dependencies]
anyhow = "1"
async-trait = "0.1"
burgonet-gw = { git = "https://github.com/burgonet-eu/gateway", rev = "<commit>" }
reqwest = "0.13"
serde = { version = "1", features = ["derive"] }
```

```rust
use burgonet_gw::{Credentials, Extensions};
use std::sync::Arc;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenService {
    url: String,
}

#[async_trait::async_trait]
impl Credentials for TokenService {
    async fn token(&self) -> anyhow::Result<String> {
        let response = reqwest::get(&self.url).await?.error_for_status()?;
        Ok(response.text().await?.trim().to_owned())
    }
}

fn main() -> anyhow::Result<()> {
    let extensions = Extensions::default().with_credentials("token-service", |settings| {
        Ok(Arc::new(settings.parse::<TokenService>()?))
    });
    burgonet_gw::run(extensions)
}
```

```yaml
    credentials:
      type: token-service
      url: "https://tokens.example.com/llm"
```

- `token` is called for each request, possibly several times at once. If the tokens expire, implement `TokenSource` instead, which only asks for a new one, and give it to `Renewed::new`: it keeps the token, renews it halfway through its life, and goes on with it if the renewal fails.
- After an error or 10 seconds without an answer, nothing is sent to the provider and the [fallback models](configuration.md#fallback) are tried. The error is written in the log: don't put any secret in it.
- `run` must be called before starting any thread, therefore not from `#[tokio::main]`.
- The function given to `with_credentials` is called at startup and at each reload. If it returns an error, the gateway doesn't start, or keeps its previous configuration.
- The models with the same `credentials` share the same object, therefore its token.

## Signature of the exports

Some systems don't accept a token for the [exports of the audit](audit.md#continuous-export), but a signature of each request. `with_signer` adds a `type` of `credentials` for them, that the models can't use:

```rust
#[async_trait::async_trait]
impl RequestSigner for Company {
    async fn sign(
        &self,
        url: &url::Url,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> anyhow::Result<Vec<(String, String)>> {
        Ok(vec![("x-signature".to_owned(), self.hmac(body))])
    }
}
```

The headers returned are added to the request, which is a `POST`. After an error or 10 seconds, it is sent again later.

## Groups of the users

`with_group_lookup` adds a `type` of `groups_lookup`, to find the [groups](authentication.md#groups-of-the-identity-provider) of a user when they are not in its token:

```rust
#[async_trait::async_trait]
impl GroupLookup for Directory {
    async fn groups(&self, claims: &serde_json::Value) -> anyhow::Result<Option<Vec<String>>> {
        let Some(user) = claims["sub"].as_str() else { return Ok(None) };
        self.find(user).await
    }
}
```

```yaml
admin_auth:
  oidc:
    # ...
    groups_claim: groups
    groups_lookup:
      type: company-directory
```

- `claims` are those of a token that has already been checked. The values returned replace the claim `groups_claim`: `groups` and `roles_claim` then apply as usual.
- `None` means that the directory doesn't know this account: it is refused. An error means that it is unavailable: the previous groups are used for an hour at most, then the requests with the tokens of the provider get a 503.
- The answers are kept for 5 minutes for each user.

## Storage

`with_storage` adds a `type` of `storage`, that replaces the files and the memory of the gateway. Several instances can then share the same data:

```rust
let extensions = Extensions::default().with_storage("company-database", |settings| {
    let database = Arc::new(Database::connect(settings.parse()?)?);
    Ok(Backend { storage: database.clone(), state: database.clone(), audit: database })
});
```

```yaml
storage:
  type: company-database
  # ...
```

| Trait | What it keeps |
|---|---|
| `Storage` | Tokens, groups, usage, MCP definitions and accounts |
| `SharedState` | Web and MCP sessions, request counters, locks: they can be lost |
| `AuditStore` | Records of the audit, and position of the exports |

- What each method must guarantee is written in the [source code](https://github.com/burgonet-eu/gateway/blob/main/src/storage.rs). `FileStorage`, `MemoryState` and `FileAudit` are the ones used by default.
- The function is called once, at startup and outside any async runtime. `storage` replaces `db_filepath` and `audit.directory`, can't be reloaded, and doesn't allow `--daemon`.

A paid extension stores everything in PostgreSQL: see [High availability](high-availability.md).

## Several extensions

A program can add several ones: write each of them as a library with a function that receives the `Extensions` and returns them.

```rust
burgonet_gw::run(company_vault::extend(company_storage::extend(Extensions::default())))
```

## Compatibility

Only what the library exports is meant to be used. They can change with a minor version until 1.0, and the [changelog](https://github.com/burgonet-eu/gateway/blob/main/CHANGELOG.md) says so: depend on an exact commit or tag.
