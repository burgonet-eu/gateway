# API Reference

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

`GET` returns `[{"user": "alice", "groups": ["hr", "it"]}]`. `POST` replaces all the groups of the given users. `DELETE` removes the users from all their groups.

### Usage

`<period>` is `minutely`, `hourly`, `daily`, `weekly` or `monthly`. Without it, all periods are returned.

- `GET /usage`, `GET /usage/<period>`: tokens used by each user, all models together, e.g. `[{"H:2026122210:alice:in": 3}, {"H:2026122210:alice:out": 5}]`
- `GET /usage/models`, `GET /usage/<period>/models`: tokens used by each user and group, by model:

```json
[{
  "period": "H",
  "time": "2026122210",
  "kind": "group",
  "name": "it",
  "model": "gemma2:2b-instruct-q6_K",
  "input_tokens": 3,
  "output_tokens": 5
}]
```

The requests of a user count for each of their groups: don't add the usage of groups together.

### Audit

`GET /audit`, `GET /audit/export` and `GET /audit/verify` are described in [Audit](audit.md#api).
