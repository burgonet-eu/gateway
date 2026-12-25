---
title: "OpenAI-compatible API reference"
description: "Reference of the unified API of the Burgonet AI gateway, compatible with OpenAI: chat completions, Responses API, embeddings, models and admin API."
---

# API Reference

## Unified API

Served on `host:port` (default: `127.0.0.1:6191`), compatible with the SDKs of OpenAI. Authenticate with `Authorization: Bearer <token of the gateway>`.

| Request | |
|---------|---|
| `GET /v1/models` | Models that the user can use |
| `POST /v1/chat/completions` | [Chat completion](https://platform.openai.com/docs/api-reference/chat/create), streamed with `"stream": true` |
| `POST /v1/responses` | [Responses API](#responses-api), streamed with `"stream": true` |
| `POST /v1/embeddings` | [Embeddings](configuration.md#embeddings), for the providers compatible with OpenAI |

```bash
curl http://localhost:6191/v1/chat/completions \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -d '{"model": "claude-haiku-5-5", "stream": true, "messages": [{"role": "user", "content": "Bonjour"}]}'
```

Chat completions are converted for Anthropic, Gemini and Ollama: messages, images, tools, structured outputs and sampling parameters. A parameter without equivalent is refused with a 400 rather than ignored, except `user` and `safety_identifier`, which only identify the end user.

The `X-Burgonet-Model` header of the response names the model that answered, which can be a [fallback](configuration.md#fallback).

Errors have the format of OpenAI, `{"error": {"message", "type", "param", "code"}}`:

| Status | `code` | |
|--------|--------|---|
| 400 | `invalid_body`, `missing_required_parameter` | |
| 401 | `invalid_api_key` | Unknown or expired token |
| 403 | `model_not_allowed`, `content_not_allowed`, `pii_found` | |
| 404 | `model_not_found` | Unknown model, excluded for the groups of the user, or made for another endpoint |
| 429 | `rate_limit_exceeded` | See the `X-Rate-Limit-*` headers |
| 429 | `insufficient_quota` | Tokens (`X-Token-Limit-*`) or cost (`X-Cost-Limit-*`) |
| 413 | `request_too_large` | More than 128 MB |
| 403, 413, 500, 503 | `pii_service_error` | The detection of personal data is too slow or unavailable, or a text is too long for it |
| 500, 502, 504 | `provider_unavailable`, `bad_response` | The provider can't be reached, is too slow, or its response can't be read |

Errors of the providers keep their status and message. An error during a stream is sent as a last event, `data: {"error": ...}`, without `data: [DONE]`.

On the other locations, the errors of the gateway have the same statuses with an empty body, except for an excluded group, which is a 401.

### Responses API

`POST /v1/responses` accepts the requests of the [Responses API](https://platform.openai.com/docs/api-reference/responses/create) for all the models of `/v1/chat/completions`, whatever their provider. They are converted to chat completions, then checked, counted and audited as such: the audit has the converted request.

- **Nothing is stored**: the client sends the whole conversation in `input`. `previous_response_id`, `conversation`, `prompt`, references to items and `"store": true` are refused with a 400, and so is `background`.
- Only the functions defined by the client are available, including in namespaces. The tools hosted by OpenAI (web search, file search, code interpreter, remote MCP servers...) and the custom tools are refused.
- The reasoning of a model is returned if its provider gives it in clear. The encrypted reasoning of OpenAI is not available: its models don't find their previous reasoning from one call to the next.
- `prompt_cache_key`, `client_metadata` and `reasoning.summary` are accepted, but not sent to the provider.
- In a stream, the items are declared complete at the end of the response, all together.

Configuration of Codex, in `~/.codex/config.toml`:

```toml
model = "claude-haiku-5-5"
model_provider = "burgonet"
web_search = "disabled"          # hosted by OpenAI

[model_providers.burgonet]
name = "Burgonet"
base_url = "http://127.0.0.1:6191/v1"
env_key = "BURGONET_TOKEN"       # variable that contains your token
wire_api = "responses"
```

Some models of OpenAI, such as `gpt-6-luna`, refuse the functions in chat completions while they reason, and Codex always sends functions. For them, add `model_reasoning_effort = "none"` before `[model_providers.burgonet]`. In the other applications, send `"reasoning": {"effort": "none"}`, or `"reasoning_effort": "none"` to `/v1/chat/completions`.

## Admin API

Served on `admin_host:admin_port` (default: `127.0.0.1:6189`). Bodies are in JSON. Errors are returned as `{"error": "message"}`.

### Tokens

Only the SHA-256 of the tokens is stored: they can't be displayed again after their creation.

| Request | Body |
|---------|------|
| `GET /tokens` | |
| `POST /tokens` | `{"tokens": {"<token>": "<user>"}, "expires_at": "2027-01-31T00:00:00Z"}` |
| `DELETE /tokens` | `{"ids": ["<id>"]}` |

- Tokens have at least 32 characters. Use random values, e.g. `openssl rand -hex 32`.
- `expires_at` is optional. Expired tokens are refused with a 401.
- A token can also be deleted by its value: `{"tokens": ["<token>"]}`.

`GET` returns a list of tokens, `POST` returns the created ones in `tokens`:

```json
[{
  "id": "0b8f6c5e-3c1f-4d0e-9c43-0a4f3d1f2b11",
  "prefix": "3fa9c1",
  "user": "alice",
  "created_at": "2026-12-22T10:23:36Z",
  "expires_at": null
}]
```

`created_at` is `null` for tokens created before version 0.3.

### Groups

| Request | Body |
|---------|------|
| `GET /groups` | |
| `POST /groups` | `{"groups": {"alice": ["it", "hr"]}}` |
| `DELETE /groups` | `{"users": ["alice"]}` |

`GET` returns `[{"user": "alice", "groups": ["hr", "it"]}]`. `identity_provider_groups` is added for the [groups of the identity provider](authentication.md#groups-of-the-identity-provider), that can't be changed here. `POST` replaces all the groups of the given users. `DELETE` removes the users from all their groups.

### Usage

`<period>` is `minutely`, `hourly`, `daily`, `weekly` or `monthly`. Without it, all periods are returned.

- `GET /usage`, `GET /usage/<period>`: tokens used by each user, all models together, e.g. `[{"H:2026122210:alice:in": 3}, {"H:2026122210:alice:out": 5}]`
- `GET /usage/models`, `GET /usage/<period>/models`: tokens used by each user and group, and their cost, by model:

```json
[{
  "period": "H",
  "time": "2026122210",
  "kind": "group",
  "name": "it",
  "model": "gemma2:2b-instruct-q6_K",
  "input_tokens": 3,
  "output_tokens": 5,
  "cost": 0.0000485,
  "currency": "EUR"
}]
```

The requests of a user count for each of their groups: don't add the usage of groups together.

### Audit

`GET /audit`, `GET /audit/export` and `GET /audit/verify` are described in [Audit](audit.md#api).

### MCP catalogue

`GET /mcp/catalogue` returns the [MCP servers](mcp.md#catalogue) that the user of the request can use, with their approved tools: `name`, `path`, `is_in_hub` (whether its tools are also at `/mcp`), `account` (`status` of the account, `null` if none is needed) and `tools` (`null` if they depend on the account). With `mcp_auth`, `url` is the public address of the gateway, and `login` has the `client_id`. It requires `admin_auth`, and answers 403 otherwise.

### MCP accounts

[Personal accounts](mcp.md#personal-accounts) on the MCP servers. No token is ever returned.

| Request | Body | |
|---------|------|---|
| `GET /mcp/accounts` | | Own accounts, linked or not |
| `POST /mcp/accounts` | `{"server": "mail"}` | Returns in `redirect` the page of the provider. Only in a session opened with the identity provider, which has to finish within 10 minutes |
| `DELETE /mcp/accounts` | `{"server": "mail"}` | `revoked` says whether the provider has confirmed |
| `GET /mcp/accounts/all` | | Accounts of all the users |
| `DELETE /mcp/accounts/all` | `{"server": "mail", "user": "alice"}` | Revokes the account of a user |
| `GET /mcp/accounts/callback/<server>` | | Return from the provider |
| `GET /mcp/clients/<server>` | | Description of the gateway for the authorization servers, without login |

`status` is `not_linked`, `linked`, `missing_scopes` (the server needs `missing_scopes` too) or `expired` (to be linked again).

### MCP definitions

Definitions given by the [MCP servers](mcp.md#approval).

| Request | Body |
|---------|------|
| `GET /mcp/definitions` | |
| `POST /mcp/definitions` | `{"definitions": [{"server": "tickets", "part": "tool", "name": "search", "fingerprint": "d863..."}]}` |
| `DELETE /mcp/definitions` | Same, `fingerprint` is not needed |

`GET` returns the `approved` and `pending` versions, each with its `fingerprint`, `definition`, `time` and, if an admin approved it, `by`. `part` is `tool`, or `instructions`, whose name is empty.

`POST` approves the pending versions. If one of them no longer has this fingerprint, nothing is approved and the answer is a 409. `DELETE` forgets the definitions: they have to be approved again.

Both require `admin_auth`, and answer 403 otherwise.
