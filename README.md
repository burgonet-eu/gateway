# Burgonet - AI Enterprise Gateway

<p align="center">
  <img src="docs/images/logo_draw_name.png"?raw=true" style="width: 200px; height: auto;" />
</p>

**AI enterprise gateway** implemented in Rust 🦀 that provides secure access to LLM and compliance controls for AI systems.
It will help organizations to manage their **AI governance** in a secure and compliant way.

The goal is to provide for employees, unit and project access to
cloud based LLM providers or self-hosted models via that single entrypoint, it can be seen as a reverse firewall.

<p align="center">
  <img src="docs/images/overview.svg" />
</p>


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


## Documentation 

The complete documentation is available at [https://burgonet-eu.github.io/gateway/](https://burgonet-eu.github.io/gateway/)

## Quickstart 

With Docker, and the detection of personal data:

    cp .env.example .env    # then fill it in
    docker compose up -d

See [Getting started](docs/getting-started.md#docker). Without Docker:

Download the binary in the [packages](https://github.com/burgonet-eu/gateway/releases/) and the configuration file [conf.yml](conf.yml) file, run it : 

    ./burgonet-gw -c conf.yml 

To access the administration web application, open the following URL in your browser : [http://127.0.0.1:6189/](http://127.0.0.1:6189/)

![Screenshot](docs/images/screenshot.png)

When you have created you token, you can test it via the convenience chat web app embedded, open the following URL in your browser: [http://127.0.0.1:6190/](http://127.0.0.1:6190/)
configure the the server url (default port is 6191) and your token: 

![Chat Web UI](docs/images/chat-interface.png)


## Configuration 

The configuration file `conf.yml` is used to define the models, the quotas, the providers, the tokens, the rate limits, 
the groups, the PII protection, the blacklisted words and the Prometheus metrics.

Here is an example of part of a configuration file:
```yaml
models:
  - location: "/echo/chat/completions"
    model_name: "echo"
    proxy_pass: "http://localhost:9999"
    api_key: "$DEEPSEEK_API_KEY"
    parser: "openai"
    disabled_groups: "mammals, birds"
    blacklist_words: "confidential, mycorp"
    anonymization:              # of the personal data
      types:
        CREDITCARDNUMBER: block
    quotas:
      - max_tokens:
          minute: 500
          hour: 6000
          day: 10000
          week: 40000
      - max_requests:
          second: 1
          minute: 15
      - group: "it"           # shared by the members of the group
        max_tokens:
          month: 10000000
```

Requests can only name the model `model_name`, unless others are listed in `allowed_models`.
See the [configuration](docs/configuration.md) and the [admin API](docs/api-reference.md).

Here is an example of a curl request to the gateway:

```bash
curl -X POST http://localhost:6191/echo \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "echo",
    "messages": [{"role": "user", "content": "Bonjour le monde"}]
  }'
```



The Docker image contains what is needed to detect personal data. With the program alone, download it (370 MB):

```bash
./download-pii.sh pii      # then set pii_detection.directory in conf.yml
```

See [PII protection](https://burgonet-eu.github.io/gateway/pii-protection/).

### Unified API

All the models are also available with the API of OpenAI, whatever their provider. Use the official SDKs, with a token of the gateway:

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:6191/v1", api_key="YOUR_API_KEY")
stream = client.chat.completions.create(
    model="claude-haiku-5-5",       # model_name in conf.yml
    messages=[{"role": "user", "content": "Bonjour le monde"}],
    stream=True,
)
for chunk in stream:
    print(chunk.choices[0].delta.content or "", end="")
```

Streaming is supported on this API and on the locations of the models.

## Cloud and company integrations

The gateway works with models in Azure, on your own servers or both, and with the accounts and groups of Entra ID, Keycloak or any OpenID Connect provider.

### Extensions for companies

These extensions are available for pilot projects, with a commercial license and support. They can be combined in a single program:

| Extension | What it adds |
|---|---|
| ☁️ **Microsoft Azure** | Models of Azure OpenAI without any key to store, with the managed identity of a virtual machine, App Service, Container Apps or AKS<br>Audit in **Microsoft Sentinel**, with alerts<br>Groups of **Entra ID** through Microsoft Graph, even for the users who are in hundreds of them<br>Bicep templates of a deployment in a private network |
| ☁️ **Amazon Web Services** | Models of **Amazon Bedrock** without any key to store, with the role of a virtual machine (EC2), a container (ECS) or a pod (EKS)<br>Audit in **CloudWatch Logs**, with signed requests |
| ♻️ **[High availability](docs/high-availability.md)** | Several instances that share a **PostgreSQL** database: the service goes on during an update or the failure of an instance<br>Quotas, sessions and audit common to all the instances<br>Migration of the data of an existing gateway |
| 🧩 **Yours** | On request: an internal service of secrets, a private model, a security tool |

See [docs/integrations.md](docs/integrations.md). Installation, connection to your identity provider and choice of the rules of protection are also possible as a service.

**Do you have a project?** Write to Sébastien Campion, [sebastien.campion@foss4.eu](mailto:sebastien.campion@foss4.eu).

## Development

```bash
cargo test                                      # unit and end-to-end tests
BURGONET_MODE=dev cargo run -- -c conf.yml      # with a test token: your_token_here
```

## License

Burgonet Gateway is free software, under the [GNU Affero General Public License](LICENSE), version 3 or later. You can use it in production, for free. If you modify it, you must offer the source code of your version to its users, including those who only use it through a network.

A commercial license, without these obligations, and [extensions](docs/extensions.md) for the clouds are available from the author. See [CONTRIBUTING.md](CONTRIBUTING.md) before you send a change.

## Author  

Sébastien Campion - sebastien.campion@foss4.eu


## Name origin 

The [burgonet (wikipedia)](https://en.wikipedia.org/wiki/Burgonet) is an ancient helmet, it's a protection for the brain.
Protect your knowledge 
