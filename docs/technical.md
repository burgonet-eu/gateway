
# Technical Architecture

## Ports Configuration

Burgonet Gateway uses several ports for different services:

| Port | Service              | Description                                              |
|------|----------------------|----------------------------------------------------------|
| 6189 | Admin Service        | Provides web UI and API for configuration and monitoring |
| 6190 | Chat Service         | Chat web UI with local storage                           |
| 6191 | Main Gateway Service | Handles all API requests and routing (default)           |
| 6192 | Prometheus Metrics   | Exposes monitoring metrics for scraping                  |
| 6193 | Echo Service         | Echo used to configure and tests                         |

These ports can be configured in the `conf.yml` file:

```yaml
port: 6191  # Main gateway port
prometheus_port: 6192  # Metrics endpoint
```

## Request Flow

```mermaid
sequenceDiagram
    participant 🤓 User
    participant 🛡️ Gateway
    participant 💿 Database
    participant 💬 Provider
    
    🤓 User->>🛡️ Gateway: API Request
    🛡️ Gateway->>💿 Database: Validate token
    💿 Database-->>🛡️ Gateway: Token status
    🛡️ Gateway->>🛡️ Gateway: Verify group access
    🛡️ Gateway->>🛡️ Gateway: Check rate limits
    🛡️ Gateway->>🛡️ Gateway: Check token and cost quotas
    🛡️ Gateway->>🛡️ Gateway: Check requested model
    🛡️ Gateway->>🛡️ Gateway: Check blacklisted words
    🛡️ Gateway->>🛡️ Gateway: Detect the personal data, refuse or replace it
    🛡️ Gateway->>🛡️ Gateway: Convert (unified API)
    🛡️ Gateway->>💬 Provider: Forward request
    Note over 🛡️ Gateway,💬 Provider: On failure, same checks with the next fallback model
    💬 Provider-->>🛡️ Gateway: Response
    🛡️ Gateway-->>🤓 User: Return response, chunk by chunk if streamed
    🛡️ Gateway->>💿 Database: Record tokens and cost
    🛡️ Gateway->>Prometheus: Export metrics
```

## Source code

| File in `src/app` | |
|------|---|
| `proxy.rs` | Entry point of the requests, and reload of the configuration |
| `gateway.rs` | Path of a request: authentication, choice of the model, checks, fallback |
| `mcp.rs`, `mcp/` | Same path for the MCP servers: login of the clients, checks of the requests, exchanges with the servers, checks of the answers. `hub.rs` gathers all the servers, and calls them through this path |
| `admin.rs`, `admin/` | Admin service: API and web pages |
| `upstream.rs` | Connections and requests to the providers |
| `relay.rs` | Response to the client, streamed or not |
| `reply.rs` | Errors of the gateway |

`src/lib.rs` starts the services. `src/main.rs` only calls it, as the programs that add [extensions](extensions.md) do.

`src/mcp/` has what the MCP servers need: rights, definitions, sessions, `accounts/` (OAuth client, encryption of the tokens, protected requests), rules on the arguments, checks of the contents.

`pii.rs` and `pii/` detect the personal data: cutting of the texts, model, cache. `anonymize.rs` chooses the texts of a request to analyse, applies the actions, and restores the values in the response.

`streaming.rs` reads the usage and the text of each provider, `convert.rs` converts from and to the format of OpenAI, and `convert/responses.rs` from and to its Responses API.

