---
title: "MCP gateway: rights, approval and audit of tools"
description: "Give AI assistants access to MCP servers through one gateway: login with your identity provider, rights per tool, approval of changes, and audit."
---

# MCP servers

The gateway gives access to remote servers of the [Model Context Protocol](https://modelcontextprotocol.io): AI assistants use their tools with the token, groups and audit of the gateway, and never see the credentials of the servers. Users can also link [their own accounts](#personal-accounts).

```yaml
mcp_servers:
  - name: tickets
    url: https://tickets.example.com/mcp
    api_key: $TICKETS_KEY
    tools:
      - allow: "search, get_*"
      - allow: "create_ticket"
        groups: "support, it"
```

The clients connect to `http://127.0.0.1:6191/mcp/tickets`, or to [`/mcp` for all the servers](#all-the-servers-at-one-address), with a token of the gateway or [the login of your company](#login-of-the-clients):

```json
{
  "mcpServers": {
    "tickets": {
      "type": "http",
      "url": "https://burgonet.example.com/mcp/tickets",
      "headers": {"Authorization": "Bearer YOUR_BURGONET_TOKEN"}
    }
  }
}
```

Then **an admin approves the tools** in the *MCP* page of the web UI: they are hidden until then. They appear there once a client has listed them. If a definition changes later, the page shows the difference with the approved version:

![MCP page, with a tool whose description has changed and the approved definitions](images/ui/mcp.webp)

## Settings

| Setting | Default | Description |
|---------|---------|-------------|
| `name` | required | The server is at `/mcp/<name>`. Letters, digits, `-`, `_` and `.` |
| `url` | required | Address of the server, over Streamable HTTP |
| `api_key` | none | Credentials shared by all the users. `$VARIABLE` is read from the environment |
| `api_key_header` | `Authorization` | Header that contains the key, sent as it is. By default: `Authorization: Bearer <key>` |
| `oauth` | none | [Personal accounts](#personal-accounts), instead of `api_key` |
| `disabled_groups` | none | Groups that have no access to the server, as for the models |
| `tools` | required | [Rights](#rights). `[]` gives no tool |
| `prompts`, `resources` | none | Same rules, by name and by URI. Closed if they are not set |
| `approval` | `manual` | `automatic` trusts the server: see [Approval](#approval) |
| `quotas` | none | [Quotas](#quotas) of calls |
| `arguments` | none | [Rules](#rules-on-the-arguments) on the arguments of the tools |
| `personal_data` | none | [Personal data](#personal-data) in the calls and results |
| `suspicious_content` | `flag` | `block` refuses [suspicious contents](#suspicious-contents) |
| `timeout_seconds` | `300` | How long the server can stay silent during a request |

Unknown settings are refused at startup. Web pages can only use the MCP servers if their origin is listed:

```yaml
mcp_allowed_origins: ["https://chat.example.com"]
```

Only remote servers are supported. Burgonet doesn't start local (stdio) servers, which would run the code of third parties next to your credentials, and doesn't support the former HTTP+SSE transport.

## All the servers at one address

`/mcp` gathers the tools of all the servers that a user can use, so that a client only needs one address:

```json
{
  "mcpServers": {
    "burgonet": {
      "type": "http",
      "url": "https://burgonet.example.com/mcp",
      "headers": {"Authorization": "Bearer YOUR_BURGONET_TOKEN"}
    }
  }
}
```

There is nothing to configure. `/mcp/<name>` still gives access to a server alone, and users find both in the [catalogue](#catalogue). A call has the same checks at both addresses, and shares the same quotas: rights, approval, rules on the arguments, personal data, suspicious contents, account of the user. The audit has the real name of the server and of the tool.

- **Names**: the tool `search` of `tickets` is `tickets__search`. The first part is the `name` of the configuration, never what the server says, and the titles shown by the clients start with it too. Icons are removed.
- **Names that are too close**: if two servers could be taken for one another, such as `a` and `a__b`, or `x.y` and `x_y`, neither is at `/mcp`. A warning is logged at startup, and they keep their own address. A tool is left out if its complete name has more than 128 characters, or others than letters, digits, `-`, `_` and `.`
- **Missing servers**: a server that is down, slower than 10 seconds or without linked account doesn't prevent the others from being listed. The tool `burgonet_servers`, which is always there, tells the user why its tools are missing, and where to link an account.
- **Versions of the protocol**: clients of all the [supported revisions](#versions-of-the-protocol) can use all the servers. The gateway is itself the client of each server, in the revision that it finds there.

**Only the tools are there.** What needs a dialogue between a server and the client, or that nobody could attribute to a server, is only at `/mcp/<name>`:

| | At `/mcp` |
|---|---|
| Prompts, resources, completions | Not found |
| Instructions of the servers | Left out. The gateway gives its own |
| Notifications | Only the progress of a call. The clients list the tools again after a minute, or when they want |
| Questions of a server (elicitation, sampling, roots) | The gateway tells the servers that it can't answer. A tool that asks anyway gives an error with the address of the server |

A server with sessions gets one for each user, shared by all their clients at `/mcp`.

The list of the tools of a server is kept for a minute, for each user if they have their own accounts or sessions. Only what the server has said is kept: the rights and the approvals are read again for each list and each call, and a list is forgotten when its account is linked or unlinked.

## Catalogue

The *Catalogue* page of the web UI shows to each user the servers and the approved tools that they can use, the accounts that they have to link, and how to configure a client. It shows nothing about the others. For a server with [personal accounts](#personal-accounts) and `approval: automatic`, the tools are not shown: they may be different for each account.

![Catalogue page, with the address of the gateway, the settings of the clients and the tools](images/ui/catalogue.webp)

## Login of the clients

Instead of copying a token of the gateway, users can log in with your identity provider, from their MCP client:

```yaml
mcp_auth:
  public_url: https://burgonet.example.com   # of the gateway, not of the web UI
  client_id: mcp-clients                     # shown in the catalogue
  scopes: [mcp]
  #audiences: [...]
```

`admin_auth.oidc` must be configured: the issuer, the names of the users (`username_claim`) and the accounts that have access (`roles`) are the same as for the web UI. The groups are those of the gateway, and of the provider with [`groups_claim`](authentication.md#groups-of-the-identity-provider). Tokens of the gateway still work.

| Setting | Default | Description |
|---------|---------|-------------|
| `public_url` | required | Address of the gateway for the clients, without a path. It must use https, except on a loopback address |
| `client_id` | none | Client registered for the users. Only shown in the catalogue |
| `scopes` | none | What the clients have to ask for, so that the provider gives a token for the gateway. They are not required in the tokens |
| `audiences` | none | Accepted in the tokens for all the MCP addresses, besides the exact URL of each one |

The gateway is a protected resource of OAuth 2.1, not an authorization server: it describes itself at `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-protected-resource/mcp/<name>` ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)), and only checks the tokens of your provider. **A reverse proxy must also send these paths to the gateway.**

An access token is accepted if it is a JWT signed with a key of the provider (RSA, ECDSA or EdDSA), with the exact issuer, not expired, and **with the gateway in its audience**: the URL used by the client, such as `https://burgonet.example.com/mcp`, or one of `audiences`. ID tokens are refused. So are tokens without the type `at+jwt`, a `scope` or `scp` claim, or `"typ": "Bearer"`: they could be ID tokens. Opaque tokens are not supported.

The claims `username_claim` and `roles_claim` must be in the **access** token, not only in the ID token. With `username_claim: email`, `email_verified` too.

- These tokens only give access to the MCP servers. For the models, see [`api_auth`](authentication.md#applications-of-the-users).
- They are never sent to a server.
- Somebody who is removed from the provider keeps their access until the token expires: keep them short, an hour at most.
- The same name is the same person, whether they use a token of the provider, a token of the gateway or the web UI: they share rights, quotas and linked accounts. Give your technical tokens names that nobody can have in the provider, such as `service:reports`.

### Register the client

Few providers let unknown clients register themselves in a company, and it is better so. Register one public client for the MCP clients (*authorization code* with PKCE, no secret), with the redirect URI that they use. For Claude Code with a fixed port, it is `http://localhost:8080/callback`:

```bash
claude mcp add --transport http --client-id mcp-clients --callback-port 8080 \
  burgonet https://burgonet.example.com/mcp
```

A client that can't be given a `client_id` needs a provider with dynamic registration, or a token of the gateway.

MCP clients ask for a token for the URL of the server with the `resource` parameter ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), that many providers ignore. The audience must then come from their configuration:

- **Keycloak**: create a client scope `mcp`, with an *Audience* mapper whose *Included Custom Audience* is `https://burgonet.example.com/mcp`, and add it to the client as optional. Set `scopes: [mcp]`. The groups mapper needs *Add to access token*. For servers used at their own address, use a fixed audience and put it in `audiences`. See [the guide of Keycloak](https://www.keycloak.org/securing-apps/mcp-authz-server).
- **Entra ID**: register an application for the gateway, other than the one of the web UI, with a scope, and `requestedAccessTokenVersion: 2` in its manifest. Its tokens always have [its application id as audience](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference): put it in `audiences`. Set `scopes` to the full name of the scope, such as `https://burgonet.example.com/mcp/mcp.access`, and the *Application ID URI* to the URL of the MCP address, because Entra ID can refuse a `resource` that is not the one of the scope. Declare the app roles in this application too.
- **Others**: check with a token that `aud`, `iss` and the claims above are right. The log of the gateway says why a token is refused.

## Rights

Nothing is allowed but what the rules say. A rule gives names, separated by commas, to `groups`, or to everybody if `groups` is absent. A `*` is only possible at the end of a name. `allow: "*"` gives everything, including what the server will add later.

What is not allowed is removed from the lists **and** refused when it is used. The answer is the same whether a tool doesn't exist, is not allowed or is not approved; the audit has the reason.

Resources are identified by their URI:

```yaml
    resources:
      - allow: "file:///handbook/*"
```

A URI that contains `..`, `\` or control characters, even escaped, is refused by such a rule: the server could understand it as another one. A template such as `file:///handbook/{page}` is allowed if everything before its first `{` is.

Resources and prompts are closed by default, because they are not approved one by one: open them for the servers that you trust.

## Personal accounts

With `api_key`, the server sees the same account for everybody. With `oauth`, each user links their own account, and the server applies its own rights to each of them:

```yaml
mcp_accounts:
  encryption_key: $MCP_ACCOUNTS_KEY   # openssl rand -base64 32

mcp_servers:
  - name: mail
    url: https://mail.example.com/mcp
    oauth:
      issuer: https://auth.example.com
      client_id: burgonet
      client_secret: $MAIL_CLIENT_SECRET
    tools:
      - allow: "search, read_*"
```

`admin_auth` must have `oidc` and `public_url`: the users log in to the web UI with your identity provider, then link and unlink their accounts in the *Accounts* page. A client whose user has no account gets an error with the address of this page.

![Accounts page of a user, with a linked account and another one to link](images/ui/accounts.webp)

!!! warning
    The user of the web session (`username_claim`) must have the same name as the user of the tokens and of the trusted headers. Two different people must never have the same name.

| Setting of `oauth` | Default | Description |
|---------|---------|-------------|
| `issuer` | given by the server | Authorization server, exactly as it names itself. Required with `client_id` |
| `client_id`, `client_secret` | none | Client registered at the authorization server. Without secret, it is a public client |
| `scopes` | asked by the server | Rights to ask for, and never others |

| Setting of `mcp_accounts` | Default | Description |
|---------|---------|-------------|
| `encryption_key` | required | 32 random bytes in base64 |
| `previous_keys` | none | See [below](#encryption-of-the-tokens) |
| `private_networks` | none | Private addresses that can be reached, such as `["10.1.2.0/24"]`. By default, only those of the internet |

### Client of the gateway

The authorization server must know the gateway. In this order:

1. **`client_id`**: register a client there, with the redirect URI `https://<public_url>/mcp/accounts/callback/<name of the server>`, the grants `authorization_code` and `refresh_token`, and PKCE.
2. **Without `client_id`** (`oauth: {}`): the gateway gives the address of its own description, `https://<public_url>/mcp/clients/<name>`, if the authorization server accepts it ([Client ID Metadata Documents](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)). It must be able to reach this address, which needs no login and has nothing secret.

The gateway doesn't register itself dynamically: the protocol has deprecated it, and each start could leave another client behind. If it is the only way, do it once, with the `registration_endpoint` of the authorization server, then copy the `client_id` that it returns:

```bash
curl https://auth.example.com/register -H "Content-Type: application/json" -d '{
  "client_name": "Burgonet Gateway",
  "redirect_uris": ["https://burgonet-admin.example.com/mcp/accounts/callback/mail"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none"}'
```

### Rights

Without `scopes`, the gateway asks for those that the server names when it refuses a request without account, or else for all those of its description, and for `offline_access` if the authorization server has it, to renew the tokens. If the server later needs more, the call is refused, and the *Accounts* page offers to link the account again with these rights too.

### Unlinking

The gateway deletes the tokens, then asks the provider to revoke them. The page says if the provider has not confirmed it: the user should then remove the access there. Admins and auditors see who has linked what, and admins can revoke, but nobody sees a token. A revoked user can link an account again: use `disabled_groups` to prevent it. Someone who leaves loses the access to the gateway, but their account stays linked until an admin revokes it.

The sessions of the user on this server are closed. Streams that are already open and calls in progress go on until their end, one hour at most.

After a change of `url`, `issuer` or `client_id`, the accounts have to be linked again: a token is never sent to another server.

### Encryption of the tokens

The tokens are encrypted in the database with AES-256-GCM, and bound to their user and server: a row copied to another user can't be read. They never appear in the log, the audit, the API or the errors.

To change the key, set the new one, move the former one to `previous_keys`, and restart: everything is encrypted again. Then remove `previous_keys`. If the key is lost, the users link their accounts again.

The key protects a copy of the database, not a gateway whose memory or environment can be read. Pages of the database that are no longer used, and your backups, can still contain former tokens, encrypted with the former key: if a key has leaked, revoke the accounts.

### Addresses

The addresses of the authorization server are given by the MCP server, who could use them to reach your network through the gateway. They must use HTTPS, and lead to a public address, checked when the connection is made. Redirections are not followed, answers are limited to 256 KB and 10 seconds. The `url` of the server follows the same rule at the time of the link. These requests don't use the proxy of the environment (`HTTPS_PROXY`).

HTTP is only possible on the machine itself, if `private_networks` allows it.

### Definitions seen by several users

Each user has their own list of tools, but **the approvals are those of the server**: there is one approved version and one pending version of each tool.

- With `approval: manual`, if a server gives a different definition to each user, only those who get exactly the approved one can use the tool. The others don't see it, and their version waits: approving it withdraws the previous one. What a user sees never approves anything for somebody else.
- With `approval: automatic`, each version is accepted, and each change is recorded. If the definitions contain the name of the user, this makes a record each time that another user lists the tools.

Admins therefore see the names and definitions of tools that a server only offers to some users.

## Approval

The definition of a tool is read by the models, which may follow what it says. A server, or somebody who controls it, can change it after you have accepted it, to steal data for example.

The gateway compares the whole definition of each tool (name, description, schemas, annotations and any other field) with the approved one:

- `approval: manual`: a new or changed tool is hidden and refused until an admin approves it. The page shows what has changed, and escapes the invisible characters.
- `approval: automatic`: it is accepted at once, with a warning in the log and a record in the audit.

The instructions of a server, given to the models at the start, are approved in the same way and removed until then. The former version of a tool stays approved: it is accepted if the server comes back to it. *Forget* ends an approval at once.

Definitions are also checked at the time of each call, whatever the client has listed. The gateway uses the last definition that it has seen, from any list that goes through it. If it is older than 60 seconds, or if the server has announced a change, the gateway asks the list to the server itself before the call. If it doesn't get it, the call is refused.

!!! warning
    - A server that changes a definition without announcing it can be called for 60 seconds with the previous approval, as long as nobody lists its tools.
    - A server can change what a tool *does* without changing its definition. No gateway can see it: only use servers that you trust, and give them the smallest credentials.
    - The results of the tools, their errors, the prompts and the resources are not approved: they can also contain instructions for the models: see [Suspicious contents](#suspicious-contents).

Admins approve, auditors can read, users have no access. `admin_auth` is required, because the approval is recorded with its author.

## Quotas

```yaml
    quotas:
      - max_calls: {second: 5, minute: 60}   # each user, all calls together
      - tools: "create_*"                    # each user, for each of these tools
        max_calls: {minute: 5}
      - group: interns                       # shared by the group
        max_calls: {minute: 100}
```

Calls of tools, prompts, resources and completions are counted. The counters are in memory, as the `max_requests` of the models. When a quota is exceeded, the client gets a JSON-RPC error whose code is 429.

## Rules on the arguments

```yaml
    arguments:
      - tools: "create_*"
        argument: project
        values: [web, mobile]
      - tools: transfer
        argument: [order, amount]   # amount, in the object order
        min: 0
        max: 500
      - tools: read_files
        argument: paths
        items: true                 # a list, each item follows the rule
        prefix: "/srv/docs/"
        optional: true
```

All the rules of a tool apply. A call that breaks one is refused before it reaches the server.

- `values`: exact values, with their type: `5` is not `"5"`.
- `prefix`: a text that starts with it. `..`, `\` and control characters are refused, even escaped. After `https://`, the prefix must have a `/` after the host.
- `min`, `max`: a number, not a text that contains one.
- The argument is required, unless `optional` is set: the server would then choose the value. An empty list is accepted with `items`.
- An argument whose name only differs by its case is refused, because the server could read that one.

The rules only see the argument that they name. They don't know what the tool does with another one, nor how it reads a text: a prefix can't replace the rights of the server on its files.

## Personal data

Calls and results can be analysed by the [detection of personal data](pii-protection.md), with the same types as for the models:

```yaml
    personal_data:
      arguments:
        default: block
        types: {CITY: allow}
      results:
        default: anonymize
        types: {CREDITCARDNUMBER: block}
```

`arguments` is what the users send, `results` what the server sends. Each one is optional, and its `default` must be chosen, because no action suits all the tools:

- **`block` is the safe choice for the arguments.** With `anonymize`, the server receives `[EMAIL_1]`: an e-mail can't be sent there, and a search finds nothing, or worse, the tool writes the placeholder somewhere. Use it for tools that only transform a text (translation, summary): the values are restored in the result.
- `allow` is right for the types that the tools need: a calendar needs names.
- For the results, `anonymize` protects the people named in the documents from the provider of the model. These values are **not** restored, because the client gives the result to its model as it is. The model can't use them in a next call either: the numbers start again in each message. A result that no longer follows the output schema of its tool can be refused by the client: large integers become texts.

| Setting | Default | Description |
|---------|---------|-------------|
| `attachments` | `block` | `allow` lets images, audio and files through without analysis |
| `timeout_seconds` | `60` | Time limit for the analysis |
| `url` | none | Address of [another service](pii-protection.md#another-service) for the detection |

Nothing goes through without a complete analysis. When a result is refused, **the tool has already done its work**: the error says so by naming the answer, not the request.

Errors, notifications, questions of the server and answers of the user to them are analysed too. A question or a notification that is refused is dropped, with a warning in the log. An answer of the user with personal data is refused unless its type is allowed. These are not analysed:

- the definitions of the tools, prompts and templates, and the instructions, written by the developers of the server;
- the names of tools and prompts, and the values defined by the protocol, such as `requestState`;
- numbers, except integers of 7 digits or more.

The audit follows the same rules as for the models: it has the placeholders, and nothing of the messages refused for their personal data. The URI of a resource is only recorded once it has been analysed.

## Suspicious contents

The gateway looks for hidden Unicode characters, and for some sentences known in attacks ("ignore previous instructions", "do not tell the user"), in the definitions, results, errors and questions of the servers. What it finds is written in the log and in the audit (`mcp_suspicious`), and shown next to the definition that waits for an approval.

With `suspicious_content: block`, such a result is refused too, and such a definition waits for an admin even with `approval: automatic`.

!!! warning
    **This detection is easy to avoid.** Other words, another language, an image or base64 are enough, and an honest document about these attacks is found suspicious. It catches crude attempts and mistakes, and doesn't make a server safe. What limits the damage are the rights of the tools, the rules on the arguments, and the confirmations asked by the client.

## Audit

At `/mcp`, `location` is `/mcp`, and the calls have the name of their server. A list has none.

Each message is [recorded](audit.md) with the `mcp_request` event: user, `server`, `method`, `target` (name of the tool or prompt, or URI of the resource), status, duration and refusal. Streams are recorded when they end. Accepted `ping` are not recorded.

Accounts that are linked and unlinked are recorded with `mcp_link` and `mcp_unlink`: `user` did it, on the account of `target`.

The arguments and results are only stored with `content: full`, and never written in the text log.

!!! note
    A refused tool has the status 200, as the errors of the servers: search by `refusal`.

## Versions of the protocol

| Revision | |
|---|---|
| `2026-07-28` | Without sessions |
| `2025-11-25`, `2025-06-18`, `2025-03-26` | With sessions |

At `/mcp/<name>`, the gateway doesn't convert between both families: **the client must speak a revision of the server**. [`/mcp`](#all-the-servers-at-one-address) does it, only for the tools. Converting would mean keeping sessions for clients that don't have them, and turning the questions of a server into another mechanism in the middle of a call. Recent clients speak both and find the right one through the gateway.

Not supported: batches of messages (removed from the protocol in 2025-06-18), tasks, resuming an interrupted stream with `Last-Event-ID`, and methods that are not known. A server that closes a stream before its answer, to make the client come back later, doesn't work: the client gets an error.

With sessions:

- The client gets a session of the gateway, bound to its user: the id of the server stays in the gateway. The session of somebody else is unknown.
- Servers can ask the client for an elicitation, a sampling or its roots. Only the user of the session can answer, once.
- Sessions are in memory. After a restart, or a day without request, the client gets a 404 and opens another one, as the protocol says.

Without sessions, a server that needs more information gives a state to the client. The gateway signs it, so that another user can't use it. This key is also lost after a restart.

With several gateways behind a load balancer, send each user to the same one, unless they [share their data](high-availability.md).

## Security

- The token, cookies and other headers of the user are never sent to the server.
- Messages are read, checked, then written again: the server never receives something that the gateway has not understood, such as a repeated field.
- Headers must match the body. Pages from other origins are refused.
- Redirections are not followed.
- A user can have 100 streams of notifications open at the same time.
- A message is limited to 16 MB, an exchange to one hour. The streams of notifications are then opened again by the clients, with the current rights of the user.
- Notifications about resources that a user can't read are removed from the streams.

With `api_key`, the credentials are shared: the server doesn't know which user calls it, and cannot apply its own rights to each of them. Give the gateway an account that only has what all the allowed users can see, or use personal accounts.
