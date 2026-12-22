# Configuration example 

The configuration file is a YAML file that contains all the settings for the gateway.

```yaml
--8<-- "conf.yml"
```

## Models that requests can name

`model_name` is the name of the model, as expected by the provider. A request that names another one is refused with a 403: the API key of the provider usually gives access to costlier models. To accept several models, list them in `allowed_models`:

```yaml
    model_name: "gpt-6-luna"
    allowed_models: "gpt-6-luna, gpt-6.1-terra"   # "*" accepts any model
```

- `allowed_models` replaces `model_name`: include it in the list.
- Requests that don't name a model are accepted: either the URL determines it (Gemini, llama.cpp, Azure deployments) or the provider refuses them.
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

`max_tokens` accepts `minute`, `hour`, `day`, `week` and `month`, `max_requests` accepts `second` and `minute`. Users who are not in a group are not limited by its quotas. Groups are managed in the web UI or with the [admin API](api-reference.md).

## Anthropic

With `parser: "anthropic"`:

- The API key is sent in the `Authorization: Bearer` header, which [replaces `x-api-key`](https://platform.claude.com/docs/en/api/overview). Use a key scoped to one workspace.
- `anthropic-version: 2026-10-21` is added to the requests that don't have this header.
- Input tokens are the sum of `input_tokens`, `cache_creation_input_tokens` and `cache_read_input_tokens`. Quotas therefore limit the volume of tokens, not the cost: tokens read from the cache are cheaper.
- The tokens of all `usage.iterations` are counted: compaction, advisor and refused attempts are missing from the main counts.
