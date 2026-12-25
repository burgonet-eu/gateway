# Changelog

## [0.11.0] - Unreleased

✨ New Features
- Extensions can replace the storage of the gateway: `storage` in the configuration. Several instances can then share the same data, and the Helm chart has `replicas`. A paid extension does it with PostgreSQL. See [docs/high-availability.md](docs/high-availability.md)
- Extensions can sign the exports of the audit, and ask a directory for the groups that are not in the tokens (`groups_lookup`). See [docs/extensions.md](docs/extensions.md)
- New style of the web pages and of the documentation, the one of the site. Its font, Open Sans, is included, and not loaded from another site. The pages can be used on a phone and with the keyboard
- The home page lists what each role can do, with the number of MCP definitions that wait for an approval
- A new token is generated in advance, and shown once with a button to copy it
- Usage: totals of the period, and the newest first
- Chat: an answer can be stopped, a conversation can be deleted, and the token is hidden

🐛 Fixes
- Chat: a refused message no longer leaves an empty conversation in the history
- The exports of the audit are divided when they are larger than 950 kB, that many systems refuse: with the bodies or many records, OpenTelemetry could be blocked by such a request
- `conf.yml` stops the gateway in 10 seconds instead of 5 minutes, and the example of the README uses an address that exists

## [0.10.0] - 2026-12-24

⚠️ Upgrade notes
- **From 0.1.4**, the last version with binaries: this one also contains the versions 0.2 to 0.9. Read their upgrade notes in the [changelog](https://github.com/burgonet-eu/gateway/blob/main/CHANGELOG.md) first
- **piiserver is no longer needed**: the gateway detects the personal data itself. Remove the `url` of `anonymization` and `personal_data` to use this detection, or keep it to go on with piiserver. The program alone needs `./download-pii.sh`, and about 1 GB of memory. See [docs/pii-protection.md](docs/pii-protection.md#installation)
- `compose.yml` no longer starts piiserver. If you have kept your own `docker/conf.yml`, remove its `url`, then run `docker compose up -d --remove-orphans`
- **New license**: the GNU AGPL, version 3 or later, replaces the Commons Clause. The gateway can be used in production for free. See [docs/about.md](docs/about.md)
- **`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` now apply to the models and MCP servers** in https. The gateway doesn't start if the proxy is not in `http://`

✨ New Features
- Detection of personal data by the gateway, included in the Docker image, with the same model and results as piiserver. The texts already analysed in a conversation don't take time again
- `private_models`: a request with personal data or forbidden words is answered by a model of your company, instead of being refused. See [docs/pii-protection.md](docs/pii-protection.md#keep-the-sensitive-requests-in-the-company)
- `api_auth`: the applications call the models with the access tokens of your identity provider, such as Entra ID or Keycloak. See [docs/authentication.md](docs/authentication.md#applications-of-the-users)
- `groups_claim`: the groups of your identity provider are used by the quotas and the rights. They are the same for all the tokens of a user. See [docs/authentication.md](docs/authentication.md#groups-of-the-identity-provider)
- `credentials` of a model: a key read in a file, which can change without a restart. See [docs/configuration.md](docs/configuration.md#credentials-of-the-providers)
- `audit.exports`: the records are sent continuously to a SIEM or an OpenTelemetry collector, without any loss during an outage. See [docs/audit.md](docs/audit.md#continuous-export)
- OpenTelemetry: traces of the requests, linked to those of the applications, and logs. See [docs/monitoring.md](docs/monitoring.md#opentelemetry)
- Helm chart for Kubernetes. See [docs/kubernetes.md](docs/kubernetes.md)
- The models can be reached through the proxy of the company. See [docs/configuration.md](docs/configuration.md#proxy-of-the-company)
- The gateway is also a Rust library, to which other programs can add types of `credentials`. See [docs/extensions.md](docs/extensions.md)

🐛 Fixes
- The example for Azure OpenAI in `conf.yml` uses the v1 API instead of an old address, which was not the one of the chat completions
- `compose.yml` asks for the 10 seconds needed to stop: Docker Desktop could stop the gateway after one second, and interrupt the requests in progress

## [0.9.0] - 2026-12-23

✨ New Features
- `POST /v1/responses` in the unified API: the clients of the Responses API of OpenAI, such as Codex, can use the models of all the providers, with streaming and function calls, and the same rights, quotas, protections and audit as chat completions. Nothing is stored by the gateway, and the tools hosted by OpenAI are refused. See [docs/api-reference.md](docs/api-reference.md#responses-api)

## [0.8.0] - 2026-12-23

⚠️ Upgrade notes
- **SIGHUP now reloads the configuration** instead of stopping the gateway. Use SIGTERM or SIGINT to stop it.
- A location whose `proxy_pass` ends with `/embeddings` can't have `fallback_models`: the vectors of different models can't be compared. The gateway refuses to start with one.
- Prompts given as token ids are refused with a 403 by the locations with `blacklist_words` or `pii_protection_url`, which could not check them.

✨ New Features
- Docker image, and [compose.yml](compose.yml) to start the gateway with the detection of personal data. See [docs/getting-started.md](docs/getting-started.md#docker)
- `POST /v1/embeddings` in the unified API, for the providers compatible with OpenAI, with the same rights, quotas, prices, protections and audit as the other requests. The vectors are not stored in the audit. See [docs/configuration.md](docs/configuration.md#embeddings)
- The models, quotas and trusted headers can be changed without a restart, and without interrupting the requests in progress. See [docs/configuration.md](docs/configuration.md#reload)

## [0.7.0] - 2026-12-22

⚠️ Upgrade notes
- The configurations of versions 0.5 and 0.6 work as they are. **If there are MCP servers, `/mcp` now gathers their tools**, unless it is one of your own locations: users get there what they already had at `/mcp/<name>`, nothing more.
- A user can have 100 streams of notifications open at the same time, the next ones are refused with a 429.

✨ New Features
- One address for all the MCP servers: `/mcp` gives the tools of all those that a user can use, with the rights, approvals, quotas, protections and audit of each server. Clients of any supported revision can use all of them. A server that is down doesn't hide the others, and the user is told what is missing. See [docs/mcp.md](docs/mcp.md#all-the-servers-at-one-address)
- `mcp_auth`: MCP clients log in with your identity provider, instead of a token of the gateway. The gateway is an OAuth 2.1 protected resource, and only accepts the tokens made for it. See [docs/mcp.md](docs/mcp.md#login-of-the-clients)
- *Catalogue* page: each user sees the MCP servers and tools that they can use, the accounts to link, and how to configure a client

🐛 Fixes
- A client that asks for an unknown version of the protocol is only told those that the MCP server really speaks, instead of all those of the gateway
- Clients of the revisions with sessions are no longer refused if they also send the `Mcp-Method` header

## [0.6.0] - 2026-12-22

⚠️ Upgrade notes
- The configurations of version 0.5 work as they are, but **suspicious contents of the MCP servers are now flagged** in the log and the audit.
- The errors of the MCP servers are checked as their results: with `suspicious_content: block` or `personal_data`, they can be replaced by an error of the gateway.
- New values are possible in `event` (`mcp_link`, `mcp_unlink`, `mcp_suspicious`) and `refusal` (`account`, `arguments`, `suspicious`) of the audit. Version 0.5 can't read these records.
- The database gets a new table, `mcp_accounts`. Version 0.5 ignores it.

✨ New Features
- Personal accounts on the MCP servers: with `oauth`, each user links their own account in the new *Accounts* page, instead of the shared `api_key`. OAuth 2.1 with PKCE, resource indicators and issuer checks, tokens encrypted in the database, renewed and revoked by the gateway. Admins see who has linked what and can revoke. See [docs/mcp.md](docs/mcp.md#personal-accounts)
- `personal_data`: personal data in the calls and results of the MCP servers is blocked, anonymized or allowed, by type
- `arguments`: allowed values, prefix and limits for the arguments of the tools
- `suspicious_content`: hidden characters and crude instructions for the models are flagged, or blocked. This detection is easy to avoid

## [0.5.0] - 2026-12-22

⚠️ Upgrade notes
- **Paths under `/mcp/` now belong to the MCP servers**, except those of your own locations, which take precedence. The others answer with a JSON-RPC error.
- The CSV export of the audit has three more columns at the end: `server`, `method` and `target`. New values are possible in `event` and `refusal`.
- The database gets a new table, `mcp_definitions`. Version 0.4 ignores it, but can't read the audit records of the MCP servers.

✨ New Features
- MCP gateway: `mcp_servers` gives access to remote servers of the Model Context Protocol over Streamable HTTP, with the tokens, groups, trusted proxies and audit of the gateway. Revisions 2026-07-28, 2025-11-25, 2025-06-18 and 2025-03-26. See [docs/mcp.md](docs/mcp.md)
- Rights per tool and group. What is not allowed is absent from the lists and refused. Resources and prompts are closed by default
- New or changed tools are hidden and refused until an admin approves them, in a page of the web UI that shows what has changed. A trusted server can be accepted automatically
- Quotas of calls for each user, group and tool
- The audit can be searched by MCP server and tool

## [0.4.0] - 2026-12-22

⚠️ Upgrade notes
- **Paths under `/v1/` now belong to the unified API**, except those of your own locations, which take precedence. Every model is available there under its `model_name`, with the checks of its location: nothing to configure. A model whose `allowed_models` doesn't contain `model_name` is left out.
- **Requests that are not a JSON object are refused with a 400**, even with `allowed_models: "*"`.
- `anthropic-version: 2023-06-01` is now added to the Anthropic requests that don't have this header, instead of `2026-10-21`, which refuses `temperature`, `top_p` and `top_k`. Send the header to choose another version.
- The thinking tokens of Gemini are now counted: its usage increases.
- Providers that stay silent for 10 minutes are given up with a 504. Change it with `timeout_seconds`.
- More headers of the clients are no longer sent to the providers: `Cookie`, `Proxy-Authorization`, `api-key`, `x-goog-api-key` and `Cf-Access-Jwt-Assertion`.
- **Requests are now recorded in `audit/`, next to the database, for 184 days**: keep this directory in a volume. Only the metadata are stored by default.
- **The complete exchanges are still written in the `audit` text log until you set `audit.content`** to `none` or `full`: a warning is logged. These lines are now written at the end of the requests, also for those that are refused, and contain what was exchanged with the provider. Adapt your parsers.
- Requests refused for the personal data they contain are no longer written in the `audit` text log.
- `/audit` and its page require `admin_auth`: the reader has to be identified.
- The chat page only offers the models of the unified API: the echo service and llama.cpp's `/completion` are no longer listed.
- The database gets a new table, `model_cost`. Version 0.3 ignores it.

✨ New Features
- Streaming, on all the locations: responses are forwarded while they are generated. Tokens are counted even if the provider or the client interrupts the stream; they are estimated when the provider has not given them
- Unified API, compatible with OpenAI: `POST /v1/chat/completions` and `GET /v1/models` give access to all the providers, whose requests, responses, streams and errors are converted
- `fallback_models`: other models to try when a provider is unreachable, too slow, or answers with a 429 or 5xx. The `X-Burgonet-Model` response header names the model that answered
- `prices` and `max_cost`: costs and budgets, for each user or shared by a group, in the `currency` of your choice. Costs are shown in `/usage/models` and in the web UI
- `timeout_seconds`: how long a provider can stay silent
- `anonymization`: personal data found by piiserver (0.3 or later) is replaced by placeholders before a request leaves, and restored in the response, streamed or not. Each type can be blocked, anonymized or allowed. This is pseudonymisation: the detection misses some data
- Audit: retention in days, search, CSV and JSON Lines export, integrity check, and a web page for admins and auditors. The bodies of anonymized requests are stored with their placeholders
- Chat page: answers are displayed while they are generated, and the model receives the whole conversation

🐛 Fixes
- The chat page no longer interprets the HTML of the saved conversations
- Fields of the requests keep their order when they are converted
- `blacklist_words` and `pii_protection_url` recognise the characters escaped in JSON: an `é` sent as `\u00e9`, as many Python clients do, used to hide a word
- A response whose usage is incomplete is estimated instead of being refused

🔧 Technical Changes
- The gateway relays the requests itself instead of using the proxy of Pingora, which can't send a request of more than 64 KB again to another provider

## [0.3.0] - 2026-12-22

⚠️ Upgrade notes
- **Requested models are now enforced**: a request naming a model other than `model_name` is refused with a 403. If your `model_name` is a label (`openai`, `azuregpt4`), replace it with the real name of the model, or list the models in `allowed_models` (`"*"` accepts any model, as before). Requests that don't name a model are still accepted, those that are not a JSON object are refused with a 400.
- **Quotas are now counted per model** (`model_name`) instead of all models together. The previous usage can't be attributed to a model: the quotas of the current periods start again from zero. `/usage` still returns the previous and new totals per user.
- **Tokens are hashed on first start.** The previous database, which contains them in plaintext, is kept as `<db_filepath>.plaintext-tokens.bak`: delete it, and any `.v2.bak`, once you have checked that the tokens work. After a downgrade to 0.2, tokens have to be created again or this backup restored. The migration replaces the database file: its directory must be writable, a file mounted alone in a container can't be migrated.
- `GET /tokens` no longer returns the tokens but `[{"id", "prefix", "user", "created_at", "expires_at"}]`. `POST` and `DELETE` still accept the previous format.
- **The gateway refuses to start if `admin_host` is not a loopback address and `admin_auth` is not configured.**
- Set `trusted_proxies` if you use `trust_header_authentication`: otherwise any client that reaches the gateway can impersonate a user

✨ New Features
- Login to the admin service with OpenID Connect (Keycloak, Entra ID, Google, Authentik) or an admin secret, also accepted as a Bearer token by the admin API
- Admin, auditor and user roles, given by a claim of the identity provider. Users manage their own tokens and see their own usage
- `trusted_proxies`: addresses allowed to send the trusted authentication headers
- Group management: `/groups` in the admin API, and a page in the web UI
- `allowed_models` restricts the models that requests can name, including in the `fallbacks` and `tools` of Anthropic and the `models` of OpenRouter
- Quotas shared by the members of a `group`
- Usage by model, for users and groups: `/usage/models`, `/usage/<period>/models` and the web UI
- Anthropic provider: `anthropic` parser
- Tokens can expire, and are deleted by id

🔒 Security
- Sessions with expiry and logout, protection against CSRF and clickjacking
- Cross-site requests to the admin service are refused, even without authentication

🐛 Fixes
- The `x-api-key` and `Origin` headers of the users are no longer sent to the providers
- User names can no longer inject HTML in the pages of the web UI

## [0.2.0] - 2026-12-22

⚠️ Upgrade notes
- The database is migrated on first start (redb file format v2 to v3). The previous file is kept as `<db_filepath>.v2.bak`; versions 0.1.x can't open the migrated file.
- `db_filepath` is now used. It was ignored before: if you set it, move your `database.redb` there to keep tokens and usage.
- `proxy_pass` URLs in `http://` without a port now use port 80 instead of 443.
- `log4rs.yml` now logs at `info` level. With `trace` or `debug`, Pingora logs the API keys of the providers: update your own copy.
- `RUST_LOG`, when set, takes precedence over `log4rs.yml`.

🐛 Fixes
- Requests are processed concurrently: each one used to lock the database until the provider had answered
- Tokens of concurrent requests of a user are all counted
- Errors of the providers are forwarded to the client with their body
- Responses that are not JSON, unresolvable hosts and invalid admin requests no longer cause a panic
- Large requests to the admin API and to the echo service are read entirely
- `/usage/weekly` returns the weekly usage
- Tokens, API keys and trusted authentication headers are no longer logged by the gateway or sent to the providers

🔧 Technical Changes
- Rust edition 2024, Pingora 0.9, redb 5, reqwest 0.13, and all other dependencies updated
- Unused and unmaintained dependencies removed
- End-to-end tests (`cargo test`), and a CI running them
- Linux ARM64 binaries

## [0.1.4] - 2025-01-25

✨ New Features
- Added Gemini AI provider support with token counting
- Added Getting Started guide with installation instructions
- Added audit logs documentation with example log entries

💄 UI Changes
- Updated logo across documentation and README
- Enhanced sequence diagram with emojis for better visualization
- Improved documentation navigation structure

🔧 Technical Changes
- Added support for API keys in proxy URLs
- Implemented configurable authorization header toggle
- Enhanced URL handling with proper query parameter support

📝 Documentation
- Updated main landing page with new features
- Added new sections in documentation:
  - Getting Started guide
  - Features overview
  - Audit logging details

🎨 Assets
- Added new logo variations

🔄 Updates & Modifications
- Reorganized documentation structure
- Updated configuration example with Gemini provider
- Added extra newlines in configuration file for better readability


## [0.1.3] - 2025-01-24


#### 🛠️ **Code Improvements & Bug Fixes**

- **Audit Log Rotation** 🔄
  - Updated the audit log configuration (`log4rs.yml`) to support rotating logs based on size (50MB limit) and date.
  - Added a fixed-window roller to maintain up to 5 archived log files.
  - Ensured logs are stored persistently with configurable retention periods.
- **Error Handling in Audit Logs** 🚨
  - Added error logging for responses with HTTP status codes >= 400 in `gateway.rs`.
  - Improved request logging by removing newline characters for cleaner audit logs.
- **Configuration File Handling** ⚙️
  - Fixed an issue in `main.rs` where the program would not exit properly when no configuration file was provided.
  - Removed redundant `env_logger::init()` call and added a proper error message.

---

#### 📚 **Documentation Updates**

- **Features Documentation** 📝
  - Added a new section in the documentation (`mkdocs.yml`) to detail the Features of the gateway, including audit logs and storage.
- **README.md Updates** 📖
  - Added descriptions for Audit Logs and Audit Storage features in the README.

---

#### 🚀 **New Features**

- **Audit Log Enhancements** 📋
  - Introduced detailed logging of API requests and responses in `gateway.rs`.
  - Added persistent storage for all gateway exchanges with configurable retention periods.

---

#### 🧹 **Code Cleanup**

- Removed redundant code and improved readability in `gateway.rs` and `main.rs`.


## [0.1.2] - 2025-01-23

### 🛠️ **Fixes**
- **JSON Handling**:
  - Fixed JSON escaping by replacing manual handling with `jq` for proper character handling. (`024c6f0`)
  - Sanitized `ACTIVITY_CONTENT` for JSON by escaping special characters. (`a6dc37d`)
- **CORS Improvements**:
  - Added CORS preflight request handling in the gateway. (`f1d1d94`)
  - Removed `no-cors` mode and enhanced CORS headers for proper response handling. (`c210d41`)
- **Code Cleanup**:
  - Simplified parser assignment and removed redundant code in `chat.html`. (`1949cd2`)
  - Simplified configuration handling and response filtering in the gateway. (`4d3dd85`)
- **Miscellaneous Fixes**:
  - Various fixes applied. (`f81fa3e`)

### ✨ **Features**
- **Automation**:
  - Added `activity4changelog.sh` script to automate changelog generation. (`11283a4`)
- **Chat Service Enhancements**:
  - Added chat service with conversation management endpoints. (`a2409c0`)
  - Delegated chat API handling to the admin module. (`1c74add`)
  - Added default host and port configurations for chat and echo services. (`bfb6610`, `815cf9b`)
- **UI/UX Improvements**:
  - Added a save button to the navbar for explicit conversation saving. (`fdc1b63`)
  - Displayed individual conversation items in the sidebar with previews. (`d5691c5`)
  - Made the navbar fixed and full-width with proper content spacing. (`ed9cc13`)
  - Added Enter key message sending with Shift+Enter for new lines. (`569ed9c`)
  - Added model selection dropdown to the chat interface. (`7d49b8b`)
- **API Enhancements**:
  - Updated model selection to handle new API response format. (`7bab77f`)
  - Added model-specific message parsers in `parsers.js`. (`3ae29f0`)
  - Added `Authorization` header with bearer token to API requests. (`3477fb4`)
  - Dynamically populated `model-select` from gateway endpoint. (`e3b5028`)
- **Configuration**:
  - Handled root path requests by returning configuration in JSON format. (`e80b498`)
  - Added early return for root and login paths with YAML config. (`e1fdf62`)

### 📚 **Documentation**
- Added chat interface documentation and navigation. (`11283a4`)

### 🔄 **Refactors**
- **Code Simplification**:
  - Used composition to delegate common functionality to `HttpAdminApp`. (`a2408a8`)
  - Simplified error messages in `chat.html`. (`113168e`)
  - Simplified request handling and moved root path logic to response filter. (`0eece05`)
- **UI Refactoring**:
  - Moved inline styles to external CSS and adjusted navbar layout. (`1456084`)
  - Replaced navbar links with server URL input in `chat.html`. (`41c5eba`)

### 🧹 **Chores**
- Updated `proxy_pass` URL in `conf.yml` to use port 6193. (`159f612`)
- Added service declaration route for the `/` URI to display all available models. (`d1830be`)

### 🎨 **Styling**
- **UI Adjustments**:
  - Adjusted `model-select` margin for left alignment. (`a997bbb`)
  - Aligned `model-select` to the left in `input-form` and adjusted spacing. (`a6fcbcd`)
  - Adjusted widths for `#model-select` and `#send-button` elements. (`ebdaf30`)
  - Adjusted form element widths and spacing in `input-form`. (`701f135`)
  - Adjusted navbar image margin and chat container alignment. (`29a7263`)
- **Color & Layout**:
  - Updated chat interface colors for better readability. (`b23df74`)
  - Commented out height calculation in CSS. (`689ee22`)

### ✨ **New Features & Enhancements**
- **OpenAI API Integration**:
  - Added support for OpenAI API integration.
  - Example endpoint: `/api.openai.com/v1/chat/completions`.
  - Parser added for OpenAI token usage tracking.
- **Gzip Encoding Support**:
  - Added gzip decoding for upstream responses.
  - Ensures efficient data transfer and processing.
- **Admin Service Configuration**:
  - Added admin host/port configuration to server config.
  - Improved flexibility for deployment environments.
- **CI/CD Pipeline**:
  - Set up GitHub Actions for continuous integration.
  - Added workflows for building, testing, and releasing Rust binaries.
  - Supports multiple platforms: Linux (x86_64, arm64) and macOS.

### 🛠️ **Bug Fixes & Improvements**
- **Token Validation**:
  - Improved token validation in the admin interface.
  - Tokens shorter than 32 characters are now rejected.
- **Response Header Handling**:
  - Fixed response header handling in the gateway.
  - Removed hardcoded headers and improved content encoding management.
- **PII Protection**:
  - Enhanced PII (Personally Identifiable Information) detection.
  - Added tests for long text inputs with PII.
- **Echo Service**:
  - Renamed request counter for clarity (`REQ_COUNTER` to `ECHO_REQ_COUNTER`).

### 🧪 **Tests & Quality Assurance**
- **Admin Interface Tests**:
  - Added comprehensive tests for token creation, deletion, and usage stats.
- **Local Tests**:
  - Added local tests for PII and long text handling.
- **Remote Tests**:
  - Expanded remote tests for Deepseek and OpenAI APIs.

### 📚 **Configuration & Documentation**
- **Config Updates**:
  - Updated `conf.yml` with new admin host/port settings.
- **Changelog Updates**:
  - Added details about new features, bug fixes, and tests.

### 🎉 **Miscellaneous**
- Renamed `changelog.md` to `CHANGELOG.md` for consistency.
- Added `flate2` crate for gzip support.

---


## [0.1.1] - 2025-01-23

### Added
- ✅ Support to OpenAI API
- 🔧 Manage upstream content encoding with gzip
- 🛠️ Continuous integration with GitHub Actions


## [0.1.0] - 2025-01-22

### Added
- 🛠️ Complete Rust migration for improved performance and safety
- 🚪 New admin service with web UI for configuration and monitoring
- 📊 Prometheus metrics integration for real-time monitoring
- 🔑 Token management system with quotas and rate limiting
- 🤖 Support for multiple LLM providers (OpenAI, Claude, DeepSeek, Ollama)
- 🔒 PII detection and content filtering capabilities

### Changed
- 📄 Complete documentation overhaul with new guides and API references
- 🔄 Refactored rate limiting system for better scalability
- 🛡️ Enhanced security with trusted header authentication

### Removed
- 🗑️ Legacy Python implementation
- 🚫 Deprecated configuration options

---

*This project follows [Semantic Versioning](https://semver.org/)*

