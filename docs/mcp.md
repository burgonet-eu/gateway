# MCP servers

The gateway gives access to remote servers of the [Model Context Protocol](https://modelcontextprotocol.io): AI assistants use their tools with the token, groups and audit of the gateway, and never see the credentials of the servers.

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

The clients connect to `http://127.0.0.1:6191/mcp/tickets`, with a token of the gateway:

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

Then **an admin approves the tools** in the *MCP* page of the web UI: they are hidden until then. They appear there once a client has listed them.

## Settings

| Setting | Default | Description |
|---------|---------|-------------|
| `name` | required | The server is at `/mcp/<name>`. Letters, digits, `-`, `_` and `.` |
| `url` | required | Address of the server, over Streamable HTTP |
| `api_key` | none | Credentials shared by all the users. `$VARIABLE` is read from the environment |
| `api_key_header` | `Authorization` | Header that contains the key, sent as it is. By default: `Authorization: Bearer <key>` |
| `disabled_groups` | none | Groups that have no access to the server, as for the models |
| `tools` | required | [Rights](#rights). `[]` gives no tool |
| `prompts`, `resources` | none | Same rules, by name and by URI. Closed if they are not set |
| `approval` | `manual` | `automatic` trusts the server: see [Approval](#approval) |
| `quotas` | none | [Quotas](#quotas) of calls |
| `timeout_seconds` | `300` | How long the server can stay silent during a request |

Unknown settings are refused at startup. Web pages can only use the MCP servers if their origin is listed:

```yaml
mcp_allowed_origins: ["https://chat.example.com"]
```

Only remote servers are supported. Burgonet doesn't start local (stdio) servers, which would run the code of third parties next to your credentials, and doesn't support the former HTTP+SSE transport.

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
    - The results of the tools, their errors, the prompts and the resources are not approved: they can also contain instructions for the models.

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

## Audit

Each message is [recorded](audit.md) with the `mcp_request` event: user, `server`, `method`, `target` (name of the tool or prompt, or URI of the resource), status, duration and refusal. Streams are recorded when they end. Accepted `ping` are not recorded.

The arguments and results are only stored with `content: full`, and never written in the text log.

!!! note
    A refused tool has the status 200, as the errors of the servers: search by `refusal`.

## Versions of the protocol

| Revision | |
|---|---|
| `2026-07-28` | Without sessions |
| `2025-11-25`, `2025-06-18`, `2025-03-26` | With sessions |

The gateway doesn't convert between both families: **the client must speak a revision of the server**. Converting would mean keeping sessions for clients that don't have them, and turning the questions of a server into another mechanism in the middle of a call. Recent clients speak both and find the right one through the gateway.

Not supported: batches of messages (removed from the protocol in 2025-06-18), tasks, resuming an interrupted stream with `Last-Event-ID`, and methods that are not known. A server that closes a stream before its answer, to make the client come back later, doesn't work: the client gets an error.

With sessions:

- The client gets a session of the gateway, bound to its user: the id of the server stays in the gateway. The session of somebody else is unknown.
- Servers can ask the client for an elicitation, a sampling or its roots. Only the user of the session can answer, once.
- Sessions are in memory. After a restart, or a day without request, the client gets a 404 and opens another one, as the protocol says.

Without sessions, a server that needs more information gives a state to the client. The gateway signs it, so that another user can't use it. This key is also lost after a restart.

With several gateways behind a load balancer, send each user to the same one.

## Security

- The token, cookies and other headers of the user are never sent to the server.
- Messages are read, checked, then written again: the server never receives something that the gateway has not understood, such as a repeated field.
- Headers must match the body. Pages from other origins are refused.
- Redirections are not followed.
- A message is limited to 16 MB, an exchange to one hour. The streams of notifications are then opened again by the clients, with the current rights of the user.
- Notifications about resources that a user can't read are removed from the streams.

The credentials are shared: the server doesn't know which user calls it, and cannot apply its own rights to each of them. Give the gateway an account that only has what all the allowed users can see.
