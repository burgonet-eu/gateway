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

## Compatibility

Only what the library exports is meant to be used. They can change with a minor version until 1.0, and the [changelog](https://github.com/burgonet-eu/gateway/blob/main/CHANGELOG.md) says so: depend on an exact commit or tag.
