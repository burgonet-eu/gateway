---
title: "SSO and OpenID Connect for an AI gateway"
description: "Authenticate the users and applications of the AI gateway with OpenID Connect: Entra ID, Keycloak, groups, roles, access tokens and trusted headers."
---

# Authentication

Two services authenticate their users separately:

- the **gateway** (port 6191) identifies the author of each AI request, from an access token of the gateway or of your [identity provider](#applications-of-the-users), or a [trusted header](#trusted-headers). MCP clients can also [log in with the identity provider](mcp.md#login-of-the-clients);
- the **admin service** (port 6189) manages these tokens and shows the usage. It is protected by `admin_auth`, described here.

Without `admin_auth`, the admin service has no authentication: it only starts if `admin_host` is a loopback address such as `127.0.0.1`, and logs a warning. The [audit](audit.md) can then not be read.

## Admin secret

The simplest protection, for small installations and scripts. The secret must have at least 32 characters:

```bash
export BURGONET_ADMIN_SECRET=$(openssl rand -hex 32)
```

```yaml
admin_auth:
  secret: "$BURGONET_ADMIN_SECRET"
```

It gives the admin role, on the login page or as a Bearer token:

```bash
curl -H "Authorization: Bearer $BURGONET_ADMIN_SECRET" http://127.0.0.1:6189/tokens
```

It can be used together with OpenID Connect, for the scripts and in case the identity provider is down.

![Login page, with the account of the organisation and the admin secret](images/ui/login.webp)

## OpenID Connect

Users log in with the account of their organisation. In the identity provider, declare a *web application* using the *authorization code* flow, with the redirect URI `<public_url>/auth/callback`.

```yaml
admin_auth:
  public_url: "https://burgonet-admin.example.com"
  session_minutes: 480
  oidc:
    issuer: "https://idp.example.com"
    client_id: "burgonet"
    client_secret: "$OIDC_CLIENT_SECRET"
    scopes: [profile, email]
    username_claim: preferred_username
    roles_claim: groups
    roles:
      admin: [burgonet-admins]
      auditor: [security-team]
      user: ["*"]
```

| Setting           | Default              | Description |
|-------------------|----------------------|-------------|
| `public_url`      | required with `oidc` | Address of the admin service in the browser of the users, without a path. Cookies are limited to https if it starts with `https://` |
| `session_minutes` | `480`                | Lifetime of a session |
| `issuer`          | required             | Exactly the `issuer` found in `<issuer>/.well-known/openid-configuration`, including the final `/` if there is one. It must use https, except on a loopback address |
| `client_id`       | required             | |
| `client_secret`   | none                 | Can be omitted for a public client: PKCE is always used |
| `scopes`          | `[profile, email]`   | Requested in addition to `openid` |
| `username_claim`  | `preferred_username` | Name of the user. **It must give the same names as your tokens and trusted headers**, because users only see the usage recorded under this name |
| `roles_claim`     | `groups`             | Claim of the ID token, a text or a list. A path such as `realm_access.roles` finds nested claims |
| `roles`           | required             | Values of this claim that give each role. The first match among admin, auditor and user is used |

Only the ID token is read, not the access token nor the userinfo endpoint. An account without any role can't log in. `user: ["*"]` accepts every account of the identity provider: don't use it with a provider open to the public.

The claims are read at login: when somebody loses a group, it takes effect at their next login, at most `session_minutes` later. Sessions are kept in memory, so restarting the gateway ends all of them.

### Keycloak

1. Create a client: type *OpenID Connect*, *Client authentication* enabled, *Standard flow* only, *Valid redirect URIs* `https://burgonet-admin.example.com/auth/callback`.
2. In *Client scopes* > `<client>-dedicated`, add a *Group Membership* mapper: *Token Claim Name* `groups`, *Full group path* disabled, *Add to ID token* enabled.

```yaml
admin_auth:
  public_url: "https://burgonet-admin.example.com"
  oidc:
    issuer: "https://keycloak.example.com/realms/my-realm"
    client_id: "burgonet"
    client_secret: "$OIDC_CLIENT_SECRET"
    roles:
      admin: [burgonet-admins]
      auditor: [security-team]
      user: ["*"]
```

### Entra ID

1. In *App registrations*, create a *single tenant* application with a *Web* redirect URI `https://burgonet-admin.example.com/auth/callback`, then a client secret.
2. In *App roles*, create the roles `Burgonet.Admin`, `Burgonet.Auditor` and `Burgonet.User`, and assign them to users or groups in *Enterprise applications*. App roles are preferable to the `groups` claim, which contains identifiers instead of names and is left out for the members of many groups.

```yaml
admin_auth:
  public_url: "https://burgonet-admin.example.com"
  oidc:
    issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0"
    client_id: "<application-id>"
    client_secret: "$OIDC_CLIENT_SECRET"
    roles_claim: roles
    roles:
      admin: [Burgonet.Admin]
      auditor: [Burgonet.Auditor]
      user: [Burgonet.User]
```

The issuers `common` and `organizations` are not supported: they would accept the accounts of other organisations.

### Google

Google gives neither groups nor `preferred_username`. Use the email address, which must be verified, and choose the *Internal* user type in the consent screen if you accept every account with `*`.

```yaml
  oidc:
    issuer: "https://accounts.google.com"
    client_id: "<id>.apps.googleusercontent.com"
    client_secret: "$OIDC_CLIENT_SECRET"
    username_claim: email
    roles_claim: email
    roles:
      admin: [alice@example.com]
      user: ["*"]
```

### Authentik

Create an *OAuth2/OpenID* provider with a signing key: tokens signed with the client secret (HS256) are refused. The issuer ends with a `/`, and the `profile` scope contains the groups.

```yaml
  oidc:
    issuer: "https://authentik.example.com/application/o/burgonet/"
    client_id: "<client-id>"
    client_secret: "$OIDC_CLIENT_SECRET"
    roles:
      admin: [burgonet-admins]
      user: ["*"]
```

## Groups of the identity provider

By default, the groups are only managed in the gateway. With `groups_claim`, those of your company are used too, by the quotas, `disabled_groups` and the rights of the MCP servers:

```yaml
admin_auth:
  oidc:
    # ...
    groups_claim: groups
    groups:                 # value of the claim: name in the gateway
      "5b0c7d0e-...": it
      "9f1e33a2-...": finance
```

- Without `groups`, all the values of the claim are used as they are. With it, the others are ignored.
- They are added to the groups given in the gateway. The *Groups* page shows both.
- They are known from the last token of the user, at the login in the web UI or in a request, and then apply **whatever the user authenticates with**: a token of the gateway doesn't give other rights. Somebody who leaves a group therefore keeps its rights until their next token.
- **A token without this claim is refused**, because being in no group can give more rights. Put it in the ID tokens and in the access tokens.
- Entra ID leaves out the list of the members of [many groups](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference): they are refused too. Use app roles, with `groups_claim: roles`, or only the groups assigned to the application.

- With an [extension](extensions.md#groups-of-the-users), `groups_lookup` asks the directory of the company for the groups that are not in a token, instead of refusing it. The [one for Azure](integrations.md#what-we-do-for-you) asks Microsoft Graph. They are asked again after 5 minutes. If the directory doesn't answer, the previous ones are used for an hour at most.

Removing `groups_claim` erases these groups at the next start.

## Applications of the users

The applications can call the models with an access token of your identity provider, instead of a token of the gateway:

```yaml
api_auth:
  audiences: ["api://burgonet"]
```

`admin_auth.oidc` must be configured: the issuer, the names of the users and the accounts that have access (`roles`) are the same as for the web UI. Tokens of the gateway still work.

```python
client = OpenAI(base_url="https://burgonet.example.com/v1", api_key=access_token)
```

A token is accepted if it is a JWT signed by the provider, not expired, and made for one of the `audiences`. ID tokens are refused, with the [same rules](mcp.md#login-of-the-clients) as for the MCP servers. The log and the audit say why a token is refused.

- `username_claim`, `roles_claim` and `groups_claim` must be in the **access** token.
- Register an application for the gateway, other than the one of the web UI, whose id is refused as an audience: every application that logs users in would get such tokens.
- Somebody who is removed from the provider keeps their access until the token expires: keep them short, an hour at most.
- The accounts of services have no name of user in general: give them a token of the gateway.

With **Entra ID**: in *App registrations*, create an application for the gateway, with a scope in *Expose an API* and `requestedAccessTokenVersion: 2` in its manifest. The audience of its tokens is its application id. Declare the app roles in this application too, and assign them.

## Roles

| Endpoint                                  | admin | auditor | user           |
|-------------------------------------------|-------|---------|----------------|
| Web pages                                 | ✅    | ✅      | ✅             |
| `GET /usage`, `/usage/<period>`, and their `/models` | ✅    | ✅      | own usage only |
| Other `GET /usage/...`                    | ✅    | ✅      | ❌             |
| `GET /tokens`                             | ✅    | ✅      | own tokens only |
| `POST /tokens`, `DELETE /tokens`          | ✅    | ❌      | own tokens only |
| `GET /groups`                             | ✅    | ✅      | ❌             |
| `GET /audit`, `/audit/export`, `/audit/verify` | ✅    | ✅      | ❌             |
| `/mcp/accounts`                           | own accounts only | own accounts only | own accounts only |
| `GET /mcp/catalogue`                      | own rights only | own rights only | own rights only |
| `GET /mcp/accounts/all`                   | ✅    | ✅      | ❌             |
| `DELETE /mcp/accounts/all`                | ✅    | ❌      | ❌             |
| `GET /mcp/definitions`                    | ✅    | ✅      | ❌             |
| `POST`, `DELETE /mcp/definitions`         | ✅    | ❌      | ❌             |
| `GET /mcp/clients/<server>`               | public | public | public |
| Everything else                           | ✅    | ❌      | ❌             |

## API of the login

| Endpoint             | Description |
|----------------------|-------------|
| `GET /auth/me`       | Current user, role and CSRF token, and available login methods |
| `GET /auth/login`    | Starts the OpenID Connect login. `return_to` is the page to show afterwards |
| `POST /auth/login`   | Opens a session with `{"secret": "..."}` |
| `POST /auth/logout`  | Closes the session of the gateway, not the one of the identity provider |

With a session cookie, requests other than GET must send the CSRF token in the `X-CSRF-Token` header. It is not needed with a Bearer token.

## Reverse proxy

The admin service speaks http: put it behind a reverse proxy in charge of https, and set `public_url`. Without `public_url`, the proxy must send `X-Forwarded-Proto: https` for the cookies to be limited to https.

## Trusted headers

An authenticating proxy (Tailscale, Cloudflare Access, oauth2-proxy...) can give the name of the user to the gateway in a header:

```yaml
trust_header_authentication:
  - X-Forwarded-Email
trusted_proxies:
  - 127.0.0.1
  - 10.0.0.0/8
```

These headers are ignored if the connection doesn't come from one of the `trusted_proxies`, given as addresses or networks. An empty list trusts nobody.

⚠️ If `trusted_proxies` is not set, any client that reaches the gateway can impersonate any user. A warning is logged at startup if `host` is not a loopback address.

⚠️ Only list the header that your proxy really sets, and make sure that it replaces the value sent by the client: a header it doesn't know is forwarded as is.
