---
title: "What is an AI gateway? LLM, API and MCP gateways"
description: "What an AI gateway does, how it differs from an API gateway and an MCP gateway, what to look for when choosing one, and when you do not need it."
---

# What is an AI gateway?

An **AI gateway** is a server between the users or applications of an organization and the AI models that they call. All the requests go through it, which gives one place to decide who can use which model, to limit the costs, to protect the data and to keep a record.

It is also called an **LLM gateway** or LLM proxy when it only deals with language models.

## Why use one

Without a gateway, each project has its own keys, of its own providers. It is then difficult to answer simple questions:

- Who uses which model, and how much does it cost?
- Which data has been sent to a provider, and by whom?
- How do we remove the access of someone who leaves?
- What happens when a provider is down?

With a gateway, the keys of the providers stay on the server. Users and applications have their own access, that can be limited or removed at any time.

## AI gateway, API gateway, MCP gateway

| | What goes through it | What it understands |
|---|---|---|
| **API gateway** | Any HTTP API | Addresses, methods, number of requests |
| **AI gateway** | Requests to AI models | Models, tokens, prices, content of the prompts, streamed responses |
| **MCP gateway** | Calls of tools by AI assistants, with the [Model Context Protocol](https://modelcontextprotocol.io) | Servers, tools, arguments and results |

An API gateway counts requests, but two requests to a model can have very different costs, and the risk is in the text. This is why AI has its own gateways. They can be used together: the API gateway in front of your applications, the AI gateway between them and the models.

Burgonet is both an AI gateway and an [MCP gateway](mcp.md).

## What to look for

| Question | In Burgonet |
|---|---|
| Do the applications have to change? | An [API compatible with OpenAI](api-reference.md) for all the providers: change the address and the key |
| Can it run on your own servers? | Yes, with [Docker, a binary](getting-started.md) or [Kubernetes](kubernetes.md) |
| Does it work with local models? | Yes: Ollama, vLLM, llama.cpp, with the [same rules](integrations.md) as those of the cloud |
| Does it limit the costs? | [Quotas and budgets](configuration.md#quotas) per user, group and model |
| Does it protect personal data? | [Detection on your servers](pii-protection.md), to refuse, replace or keep the data in the company. It misses some, as any detection |
| Does it use the accounts of the company? | [OpenID Connect](authentication.md): Entra ID, Keycloak, Authentik, Google |
| Can you prove what happened? | An [audit](audit.md) that can be searched, exported and verified |
| What if a provider is down? | [Other models](configuration.md#fallback) answer |
| Which license? | [GNU AGPL](about.md), free in production |

## When you don't need one

For a single application with a single provider, the limits and reports of the provider are often enough. A gateway is one more service to run: it becomes useful with several teams, several providers, or data that must be controlled.

## Try it

[Getting started](getting-started.md) has the steps with Docker. The [use cases](use-cases.md) show the configuration of common needs.
