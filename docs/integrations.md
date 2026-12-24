# Cloud and Company Integrations

The gateway is one program, that runs in your cloud, on your own servers, or between both. The same users, groups, budgets, audit and protection of personal data then apply to all the models, wherever they are.

## What is included

The open source gateway relies on open standards, and needs nothing specific to a cloud:

| You have | What to use |
|---|---|
| Models of Azure OpenAI, with a key | A location with the [v1 API](configuration.md#azure-openai) |
| Models on your servers: vLLM, Ollama, llama.cpp | A location for each, also as a [fallback](configuration.md#fallback) of the cloud |
| Both, and data that must not leave | [Private models](pii-protection.md#keep-the-sensitive-requests-in-the-company) for the requests with personal data |
| Entra ID, Keycloak, Authentik, Google | [Login of the web UI](authentication.md#openid-connect), of the [applications](authentication.md#applications-of-the-users) and of the [MCP clients](mcp.md#login-of-the-clients), with the [groups](authentication.md#groups-of-the-identity-provider) of your company |
| Secrets that change: Kubernetes, Vault | A key [read in a file](configuration.md#credentials-of-the-providers) |
| Prometheus | [Metrics](monitoring.md) |

## What we do for you

What belongs to a cloud is in [extensions](extensions.md), maintained by the author and provided with a commercial license and support:

| Extension | |
|---|---|
| **Microsoft Azure**: models without any key, with the managed identity of a virtual machine, App Service, Container Apps or AKS. Audit in Microsoft Sentinel. Groups of Entra ID without the limit of the tokens. Bicep templates of a deployment in a private network | Available for pilot projects |
| **Amazon Web Services**: models of Bedrock without any key, with the role of a virtual machine (EC2), a container (ECS) or a pod (EKS). Audit in CloudWatch Logs | Available for pilot projects |
| **Yours**: an internal service of secrets, a private model, a security tool | On request |

Installation in your environment, connection to your identity provider, choice of the models and rules of protection are also possible as a service.

**Do you have a project?** Write to Sébastien Campion, [sebastien.campion@foss4.eu](mailto:sebastien.campion@foss4.eu), with your cloud, the models that you use and the number of users.
