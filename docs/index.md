---
title: "Open source, self-hosted AI gateway: documentation"
description: "Documentation of Burgonet, an open source AI gateway in Rust: one API for all LLM providers, with quotas, budgets, PII protection, MCP, SSO and audit."
---

<div class="hero">
  <div>
    <h1>Burgonet AI Gateway</h1>
    <p>One entry point for the AI models and tools of your organization, with the security, the quotas and the audit that they lack.</p>
    <a class="button primary" href="getting-started/">Get started</a>
    <a class="button" href="https://github.com/burgonet-eu/gateway">Source code</a>
  </div>
  <img src="images/helmet.webp" alt="" width="800" height="882">
</div>

**AI enterprise gateway** implemented in Rust 🦀 that provides secure, governed access to LLMs (Large Language Models) for 
organizations. It acts as a single entry point for employees and projects to access both cloud-based and self-hosted AI models 
while enforcing security, compliance, and usage controls. The software helps organizations manage AI governance by 
providing centralized control over model access, usage tracking, and security policies.


## Features

- 🔑 **Token Management**: Generate and delete API tokens, stored hashed, with an optional expiry
- 🎯 **Quota Management**: Set token and request quotas per model, for each user or shared by a group
- 🧭 **Model Control**: Restrict the models that requests can name
- 🔀 **Unified API**: All the providers behind one OpenAI-compatible API, with streaming, embeddings and the Responses API
- 🧰 **MCP Gateway**: Give access to remote MCP servers at one address, with the login of your company, a catalogue for the users, rights per tool and group, the approval of new or changed tools, personal accounts (OAuth), and the protection of personal data
- 🛟 **Fallback**: Other models answer when a provider is down or overloaded
- 💶 **Budgets**: Set the prices of the models, and limit what users and groups spend
- 📊 **Usage Monitoring**: Real-time usage tracking and analytics
- 🤖 **Provider Management**: Configure multiple LLM providers (OpenAI, Claude, DeepSeek, Ollama, etc.)
- ⏱️ **Rate Limiting**: Built-in rate limiting with configurable thresholds
- 🖥️ **Embedded Web UI**: Built-in admin interface for configuration and monitoring
- 🔒 **PII Protection**: Detect personal data on your servers, without any other service, then block the request, send it to a model on your servers instead of the cloud, or replace the data by placeholders and restore it in the response
- 👤 **Single Sign-On**: Admin, auditor and user roles from your identity provider (OpenID Connect)
- 📈 **Prometheus Metrics**: Built-in Prometheus endpoint for monitoring and alerting
- 🔐 **Trusted Header Authentication**: Support for authentication via trusted HTTP headers
- 🚫 **Content Filtering**: Block requests containing blacklisted words (e.g. "confidential")
- 🚷 **Group Access Control**: Restrict access by user groups with disabled_groups configuration, managed in the web UI
- 💬 **Chat Interface Web Application**: Integrated web interface for managing LLM interactions
- 📝 **Audit**: Search, export and verify the records of all the requests, kept for a configurable number of days, with or without their content

Need another feature? Don't hesitate to [send an email](mailto:sebastien.campion@foss4.eu) or [create a GitHub ticket](https://github.com/burgonet-eu/gateway/issues)!


## Extensions for companies

The gateway is open source and complete. For what belongs to a cloud or needs several servers, extensions are available for pilot projects, with a commercial license and support:

☁️ **Microsoft Azure**

- Models of Azure OpenAI without any key to store, with the managed identity of a virtual machine, App Service, Container Apps or AKS
- Audit in **Microsoft Sentinel**, with alerts
- Groups of **Entra ID** through Microsoft Graph, even for the users who are in hundreds of them
- Bicep templates of a deployment in a private network

☁️ **Amazon Web Services**

- Models of **Amazon Bedrock** without any key to store, with the role of a virtual machine (EC2), a container (ECS) or a pod (EKS)
- Audit in **CloudWatch Logs**, with signed requests

♻️ **[High availability](high-availability.md)**

- Several instances that share a **PostgreSQL** database: the service goes on during an update or the failure of an instance
- Quotas, sessions and audit common to all the instances
- Migration of the data of an existing gateway

**🧩 Yours**, on request: an internal service of secrets, a private model, a security tool.

**Do you have a project?** See [Cloud Integrations](integrations.md), or write to Sébastien Campion, [sebastien.campion@foss4.eu](mailto:sebastien.campion@foss4.eu).

## Quick Links

- [What is an AI gateway?](ai-gateway.md)
- [Getting Started](getting-started.md): with Docker or a binary
- [Configuration](configuration.md): models, quotas, budgets and fallback
- [PII Protection](pii-protection.md): block or anonymize the personal data
- [MCP Servers](mcp.md): rights, approval and accounts
- [Authentication](authentication.md): login with your identity provider
- [Kubernetes](kubernetes.md) and [High availability](high-availability.md)
- [Cloud Integrations](integrations.md): Azure, AWS, and your own servers
- [Use Cases](use-cases.md)
- [API Reference](api-reference.md)
- [Technical Architecture](technical.md)
