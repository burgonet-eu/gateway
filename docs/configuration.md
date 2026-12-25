---
title: "LLM quotas, budgets, fallback: configuration"
description: "Configure the Burgonet AI gateway: LLM providers, unified OpenAI-compatible API, token quotas, budgets, fallback models, Azure OpenAI and Anthropic."
---

# Configuration example 

The configuration file is a YAML file that contains all the settings for the gateway.

```yaml
--8<-- "conf.yml"
```

## Reload

Send SIGHUP to the gateway to apply the changes of the file without a restart:

```bash
kill -HUP <pid>                          # or
docker compose kill -s HUP gateway
```

- `models` (with their quotas, prices and protections), `trust_header_authentication` and `trusted_proxies` are applied to the next requests. Those in progress end with the previous configuration.
- **The other settings need a restart**, including `pii_detection`, `mcp_servers`, `admin_auth` and `api_auth`. The log gives the names of those that have changed.
- If the file has an error, the log explains it and the gateway goes on with the previous configuration.
- Environment variables are those of the start: a new `$VARIABLE` for an `api_key` needs a restart.

## Credentials of the providers

`api_key` is a fixed key, given in the file or, better, as a `$VARIABLE`. It is read at startup.

Use `credentials` instead for a key that changes while the gateway is running:

```yaml
    credentials:
      type: file
      path: /run/secrets/provider-token
```

- `type: file` reads the key in a file that something else keeps up to date, such as a mounted secret of Kubernetes, the agent of Vault or a scheduled task. A new key is used from the next request. Replace the file in one operation (write another one, then rename it): a request could read half of it.
- The other types, such as the identities of the clouds, are added by [extensions](extensions.md). The gateway doesn't start with a type that it doesn't have.
- The key is sent in the `Authorization: Bearer` header. `credentials` can't be used with `api_key`.
- If the key can't be obtained, nothing is sent to the provider: the [fallback models](#fallback) are tried, and the log explains why.

## Models that requests can name

`model_name` is the name of the model, as expected by the provider. A request that names another one is refused with a 403: the API key of the provider usually gives access to costlier models. To accept several models, list them in `allowed_models`:

```yaml
    model_name: "gpt-6-luna"
    allowed_models: "gpt-6-luna, gpt-6.1-terra"   # "*" accepts any model
```

- `allowed_models` replaces `model_name`: include it in the list.
- Requests that don't name a model are accepted: either the URL determines it (Gemini, llama.cpp) or the provider refuses them.
- Use `"*"` when the URL determines the model and clients send arbitrary names.
- The models named in `fallbacks` and `tools` (Anthropic) or `models` (OpenRouter) are checked too. `"fallbacks": "default"` lets the provider choose: it requires `"*"`.

## Quotas

Tokens and requests are counted by `model_name`, whatever the location: two locations with the same `model_name` share their counters. To limit the models of `allowed_models` separately, use one location for each.

```yaml
    quotas:
      - max_tokens:         # for each user
          day: 10000
      - group: "it"         # shared by all the members of the group
        max_tokens:
          month: 10000000
        max_requests:
          minute: 100
```

`max_tokens` and `max_cost` accept `minute`, `hour`, `day`, `week` and `month`, `max_requests` accepts `second` and `minute`. Users who are not in a group are not limited by its quotas. Groups are managed in the web UI or with the [admin API](api-reference.md).

A request is refused once the limit is exceeded: the one that exceeds it is answered, as well as those in progress. Interrupted streams are counted too, with an estimate when the provider has not given the usage.

## Prices and budgets

```yaml
currency: EUR             # a label, there is no conversion

models:
  - model_name: "gpt-6-luna"
    # ...
    prices:               # per million tokens. EXAMPLES: use those of your contract
      input: 1.00
      cached_input: 0.10  # same as input by default
      output: 4.00
    quotas:
      - max_cost:
          day: 2.50
      - group: "it"
        max_cost:
          month: 500
```

- The cost of a request is computed with the prices at that time: changing them doesn't change the past costs.
- `max_cost` requires `prices`. Without prices, costs are zero.
- `cached_input` applies to the tokens read from the cache. Those written to the cache of Anthropic are counted at the price of `input`, although it charges more for them.
- The prices belong to a location. When `allowed_models` has models with different prices, use one location for each.
- It is an estimate, to compare with the invoice of the provider: images, tools and discounts are not included.

The *Usage* page of the web UI shows the tokens and costs by user, group and model:

![Usage page, with the totals, a chart by day and the detail by model](images/ui/usage.webp)

## Unified API

`POST /v1/chat/completions` and `GET /v1/models` give access to all the models with the [API of OpenAI](api-reference.md#unified-api). There is nothing to configure: the `model` of the request is compared to each `model_name`, and the location found applies all its settings: groups, quotas, blacklist, PII protection, prices.

- `proxy_pass` must be the chat URL of the provider: `/chat/completions` (OpenAI, DeepSeek and compatible), `/v1/messages` (Anthropic), `...:generateContent` (Gemini, the gateway replaces the method for streams), `/api/chat` (Ollama).
- The locations with the parsers `llamacpp` (`/completion` has no messages) and `echo` are left out. The server of llama.cpp also has a `/v1/chat/completions`: use it with `parser: "openai"`.
- If several locations have the same `model_name`, the first one that the groups of the user can access is used.
- The other models of `allowed_models` are only available on the location. Declare them with their own `model_name` to have them here.
- A location named `/v1/chat/completions` replaces the unified API.

## Embeddings

```yaml
  - location: "/openai/embeddings"
    model_name: "text-embedding-3-small"
    proxy_pass: "https://api.openai.com/v1/embeddings"
    api_key: "$OPENAI_API_KEY"
    parser: "openai"
```

A location whose `proxy_pass` ends with `/embeddings` is served by `POST /v1/embeddings`, and not by `/v1/chat/completions`.

- The provider must have the API of OpenAI. It is also the case of Mistral, Ollama (`http://127.0.0.1:11434/v1/embeddings`), vLLM and the server of llama.cpp. Use `parser: "openai"` for all of them.
- Some libraries send token ids instead of the text. They are refused with a 403 if the location has `blacklist_words`, `pii_protection_url` or `anonymization`, which can't check them. With LangChain, set `check_embedding_ctx_length=False`.
- With `anonymization`, the vectors are those of the text with its placeholders: a search by name won't find much. Use the same setting for the documents and the searches.
- `fallback_models` is refused: the vectors of different models can't be compared.

## Fallback

```yaml
  - model_name: "gpt-6-luna"
    # ...
    fallback_models: "claude-haiku-5-5, gemma2:2b-instruct-q6_K"
    timeout_seconds: 60
```

When the provider can't be reached, doesn't answer within `timeout_seconds` (default: 600), or answers with a 429 or 5xx, the models of `fallback_models` are tried in turn. They are the `model_name` of other locations.

- **All the checks of the fallback model apply**: disabled groups, quotas, blacklist, PII protection. If it refuses the request, the next one is tried. A model without `anonymization` doesn't check the personal data, even if the first model does: configure it on the external providers.
- When no model can answer, the client receives the error of the last provider tried.
- The `X-Burgonet-Model` response header names the model that answered. Usage and costs are counted on it.
- Nothing is tried once the response has started: an interrupted stream stays interrupted.
- The fallbacks of a fallback are ignored.
- On a location, whose requests are not converted, only the models with the same format are tried: the same provider, or two providers compatible with OpenAI. The unified API has no such limit.

`timeout_seconds` also limits the silences during a response. Without streaming, a provider is silent until the answer is complete: leave enough time to the models that think.

## Azure OpenAI

```yaml
  - location: "/azure/chat"
    model_name: "<name of the deployment>"
    parser: "openai"
    proxy_pass: "https://<resource>.openai.azure.com/openai/v1/chat/completions"
    api_key: "$AZURE_OPENAI_API_KEY"
```

The [v1 API](https://learn.microsoft.com/azure/foundry/openai/api-version-lifecycle) has the format of OpenAI, without `api-version`. The `model` of the requests is the name of the deployment, not the one of the model. To do without a key, see the [integrations](integrations.md).

## Anthropic

With `parser: "anthropic"`:

- The API key is sent in the `Authorization: Bearer` header, which [replaces `x-api-key`](https://platform.claude.com/docs/en/api/overview). Use a key scoped to one workspace.
- `anthropic-version: 2023-06-01` is added to the requests that don't have this header, and used by the unified API. The [next version](https://platform.claude.com/docs/en/api/versioning), 2026-10-21, refuses `temperature`, `top_p` and `top_k`, which most OpenAI clients send.
- Input tokens are the sum of `input_tokens`, `cache_creation_input_tokens` and `cache_read_input_tokens`. `max_tokens` therefore limits the volume, whereas `max_cost` takes into account that tokens read from the cache are cheaper.
- The tokens of all `usage.iterations` are counted: compaction, advisor and refused attempts are missing from the main counts.

## Proxy of the company

If the servers can only reach the Internet through a proxy, use the same environment variables as for most programs, for example in the `.env` of Docker:

```bash
HTTPS_PROXY=http://user:password@proxy.example.com:3128
NO_PROXY=localhost,127.0.0.1,.example.com,10.0.0.0/8
```

They apply to the models and [MCP servers](mcp.md) in `https`, to the identity provider and to the [exports of the audit](audit.md#continuous-export). The proxy sees the names of the servers, but neither the requests nor the keys: the exchanges stay encrypted, and the certificates are checked. If your proxy decrypts them, give its authority to the gateway with `SSL_CERT_FILE`.

- Models and MCP servers in `http` are always reached directly, since they have to be in your network.
- `HTTP_PROXY` and `ALL_PROXY` also apply to [another service](pii-protection.md#another-service) that detects personal data: add its name to `NO_PROXY`, so that the texts don't go through the proxy.
- The address of the proxy must start with `http://`. The gateway doesn't start with `socks5://` or `https://`.
- The [personal accounts](mcp.md#personal-accounts) of the MCP servers need a direct access to their login servers: the gateway checks their addresses itself.

The log tells at startup which models use the proxy.
