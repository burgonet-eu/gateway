# Release checklist

The automatic tests use mock providers, identity providers and MCP servers. Before a tag, try the real ones, with **invented personal data only**.

## 1. Before the tag

- [ ] The CI has passed on `main`, including the job *chart*, which installs the gateway in a cluster
- [ ] The date in `CHANGELOG.md` is right
- [ ] `appVersion` in `charts/burgonet/Chart.yaml` is the version of the gateway

Start the gateway from the sources:

```bash
cp .env.example .env          # only if there is none yet, then fill it in
docker compose up -d --build
```

For these tests, set `content: full` in the `audit` section of `docker/conf.yml`, to see what the provider received, and restart the gateway. Create a token in the web UI, for each user to test.

### Real models

For OpenAI and for Anthropic at least:

- [ ] A chat completion through `/v1/chat/completions`, with and without `"stream": true`
- [ ] A function call, then the answer of the model to its result
- [ ] A message with an invented name and email address: the answer has the real values, and the audit only has placeholders such as `[NAME_1]`
- [ ] A message with the test card number `4242 4242 4242 4242`: refused with a 403
- [ ] The tokens and the cost in the usage page are those of the provider
- [ ] `/v1/embeddings` returns a vector (OpenAI)
- [ ] Codex, with [this configuration](docs/api-reference.md#responses-api): a question, then a change in a file, with a model of each provider
- [ ] A change in `models` is applied by `docker compose kill -s HUP gateway`, during a streamed response that ends normally

### Real identity provider

With `admin_auth.oidc`: see [docs/authentication.md](docs/authentication.md#openid-connect).

- [ ] An admin, an auditor and a user log in, and each one only sees the pages of their role
- [ ] An account without any role can't log in
- [ ] The name shown is the one of the tokens and of the usage
- [ ] The logout ends the session

### Real MCP server

With `mcp_servers`, and `mcp_auth` for the last three: see [docs/mcp.md](docs/mcp.md).

- [ ] The tools are hidden until an admin approves them, then listed at `/mcp/<name>` and `/mcp`
- [ ] An allowed tool can be called from a real client, such as Claude Code, and a tool without rights is refused
- [ ] The calls are in the audit, with the name of the user
- [ ] The client logs in with the identity provider, without a token of the gateway
- [ ] A token of the provider made for another application is refused
- [ ] If a server uses personal accounts (`oauth`): linking, a call, then unlinking

### Identity provider

- [ ] `api_auth`: an application calls a model with an access token of the provider, and a token made for another application is refused
- [ ] `groups_claim`: the quotas of a group apply to a user who has just logged in, and no longer do after they leave the group and log in again

### Private models

- [ ] With `private_models`, a message with an invented name is answered by the internal model, and the external provider received nothing

### Audit and network

- [ ] An export `json` to the SIEM, or `otlp_logs` to an OpenTelemetry collector: the records arrive, and those of an outage arrive after it
- [ ] An export `otlp_traces`: the request appears in the trace of an application that sends a `traceparent` header
- [ ] Behind a real proxy, with `HTTPS_PROXY` and `NO_PROXY`: a streamed response, and the detection of personal data

### Kubernetes

Follow [docs/kubernetes.md](docs/kubernetes.md) on a real cluster:

- [ ] The pod is ready, and a request is anonymized
- [ ] The tokens and the audit are still there after the pod of the gateway is deleted
- [ ] Through the ingress, a long streamed response arrives progressively

Then set `content: none` again, and delete the audit of these tests if nobody needs it.

## 2. Tag

- [ ] The package `gateway` accepts this repository: *Package settings*, *Manage Actions access*, role *Write*
- [ ] Tag `v0.10.0` on `main`, and wait for the *Release* workflow
- [ ] The GitHub release has the text of the changelog and the binaries for Linux x86, Linux ARM and macOS
- [ ] The package is public, for both processors: `docker logout ghcr.io`, then `docker buildx imagetools inspect ghcr.io/burgonet-eu/gateway:latest` shows `linux/amd64` and `linux/arm64`
- [ ] On an x86 machine and on an ARM one, such as a Mac with an Apple processor, without any local image, follow [docs/getting-started.md](docs/getting-started.md#docker) from the start, and send a request with personal data

The private extensions have their own list, in their `README.md`.
