<p align="center">
  <img src="images/logo_draw_name_alpha.png" alt="Burgonet Gateway" style="width: 30%">
</p>


**AI enterprise gateway** implemented in Rust 🦀 that provides secure, governed access to LLMs (Large Language Models) for 
organizations. It acts as a single entry point for employees and projects to access both cloud-based and self-hosted AI models 
while enforcing security, compliance, and usage controls. The software helps organizations manage AI governance by 
providing centralized control over model access, usage tracking, and security policies.


## Features

- 🔑 **Token Management**: Generate and delete API tokens, stored hashed, with an optional expiry
- 🎯 **Quota Management**: Set token and request quotas per model, for each user or shared by a group
- 🧭 **Model Control**: Restrict the models that requests can name
- 🔀 **Unified API**: All the providers behind one OpenAI-compatible API, with streaming
- 🧰 **MCP Gateway**: Give access to remote MCP servers at one address, with the login of your company, a catalogue for the users, rights per tool and group, the approval of new or changed tools, personal accounts (OAuth), and the protection of personal data
- 🛟 **Fallback**: Other models answer when a provider is down or overloaded
- 💶 **Budgets**: Set the prices of the models, and limit what users and groups spend
- 📊 **Usage Monitoring**: Real-time usage tracking and analytics
- 🤖 **Provider Management**: Configure multiple LLM providers (OpenAI, Claude, DeepSeek, Ollama, etc.)
- ⏱️ **Rate Limiting**: Built-in rate limiting with configurable thresholds
- 📝 **Audit Logs**: Detailed logging of API requests and responses
- 🖥️ **Embedded Web UI**: Built-in admin interface for configuration and monitoring
- 🔒 **PII Protection**: Built-in Personally Identifiable Information detection and blocking
- 📈 **Prometheus Metrics**: Built-in Prometheus endpoint for monitoring and alerting
- 🔐 **Trusted Header Authentication**: Support for authentication via trusted HTTP headers
- 🚫 **Content Filtering**: Block requests containing blacklisted words (e.g. "confidential")
- 🚷 **Group Access Control**: Restrict access by user groups with disabled_groups configuration, managed in the web UI
- 📝 Audit Logs: Detailed logging of API requests and responses
- 💾 Audit Storage: Persistent storage of all gateway exchanges with configurable retention periods


Need another feature? Don't hesitate to [send an email](mailto:sebastien.campion@foss4.eu) or [create a GitHub ticket](https://github.com/burgonet-eu/gateway/issues)!



## Quick Links
- [Getting Started](#getting-started)
- [Use Cases](#use-cases)
- [Technical Architecture](#technical-architecture)
- [Configuration](#configuration)
- [API Reference](#api-reference)

--8<-- "docs/getting-started.md"

--8<-- "docs/use-cases.md"