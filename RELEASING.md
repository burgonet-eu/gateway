# Release checklist

The automatic tests use mock providers, identity providers and MCP servers. Before a tag, try the real ones, with **invented personal data only**.

The versions 0.8 and 0.9 are published together, with the tag `v0.9.0`.

## 1. Before the tags

- [ ] The CI has passed on the pull requests of piiserver and of the gateway, and both are merged
- [ ] The dates in the two `CHANGELOG.md` are right
- [ ] From 0.10, `appVersion` in `charts/burgonet/Chart.yaml` is the version of the gateway, and the tag of piiserver in its `values.yaml` is published

Start the gateway and piiserver from the sources, with the two repositories side by side:

```bash
docker build -t ghcr.io/burgonet-eu/piiserver ../piiserver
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

Then set `content: none` again, and delete the audit of these tests if nobody needs it.

## 2. piiserver first

`compose.yml` uses its published image.

- [ ] Tag `v0.6.0` on `main`, and wait for the CI, which publishes the images
- [ ] The package is public, for both processors: `docker logout ghcr.io`, then `docker buildx imagetools inspect ghcr.io/burgonet-eu/piiserver:latest` shows `linux/amd64` and `linux/arm64`
- [ ] On a machine with an NVIDIA GPU: `latest-gpu` starts and uses the GPU

The image `latest-gpu` is only published for x86 (`amd64`).

## 3. Gateway

- [ ] Tag `v0.9.0` on `main`, and wait for the *Release* workflow
- [ ] The GitHub release has the text of the changelog and the binaries for Linux x86, Linux ARM and macOS
- [ ] Make the package `gateway` public in its settings on GitHub: the first publication may be private
- [ ] On an x86 machine and on an ARM one, such as a Mac with an Apple processor, without any local image, follow [docs/getting-started.md](docs/getting-started.md#docker) from the start, and send a request
