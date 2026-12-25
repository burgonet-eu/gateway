---
title: "Install a self-hosted AI gateway with Docker"
description: "Install Burgonet, an open source AI gateway, with Docker or a binary, then create a token and send a first request to an LLM through it."
---

# Getting Started 

This guide will walk you through the process of setting up and using the Burgonet Gateway.


## Docker

With [compose.yml](https://github.com/burgonet-eu/gateway/blob/main/compose.yml), the gateway starts with the detection of personal data, which is in its image. The payment card numbers are refused, and the other data is replaced before it reaches the provider.

```bash
git clone https://github.com/burgonet-eu/gateway && cd gateway
cp .env.example .env      # then fill it in
docker compose up -d
```

- Log in at [http://127.0.0.1:6189/](http://127.0.0.1:6189/) with `BURGONET_ADMIN_SECRET`, and create a token.
- The models are in `docker/conf.yml`. [Reload it](configuration.md#reload) after a change with `docker compose kill -s HUP gateway`. After a change of `.env`, use `docker compose up -d`.
- The tokens, usage and audit are in the volume `data`.
- The ports are only open to this machine. To open them to others, use a reverse proxy with https.
- Inside a container, `127.0.0.1` is the container itself. To use Ollama on the same machine with Docker Desktop: `http://host.docker.internal:11434/api/chat`.

For a cluster, see [Kubernetes](kubernetes.md).

## Installation

1. **Download:** Download the appropriate binary for your operating system from the [releases page](https://github.com/burgonet-eu/gateway/releases).
2. **Configuration:** Download the default configuration file [conf.yml](https://raw.githubusercontent.com/burgonet-eu/gateway/refs/heads/main/conf.yml)
3. **Run:** Execute the binary using the following command, replacing `<path/to/conf.yml>` with the actual path to your configuration file:


```bash
./burgonet-gw -c <path/to/conf.yml>
```


To detect personal data, run `download-pii.sh` too, which is in the same archive: see [PII protection](pii-protection.md#installation).

## Accessing the Web UI

Once the gateway is running, you can access the administration web UI at:
[http://127.0.0.1:6189/](http://127.0.0.1:6189/)

![Home page of the web UI, with the list of its pages](images/screenshot.png)

Create a token in the *Tokens* page, and copy it at once: only its hash is stored.

![Tokens page, with the token that has just been created and the list of the others](images/ui/tokens.webp)

When you have created your token, you can test it via the convenience chat web app embedded, open the following URL in your browser:


[http://127.0.0.1:6190/](http://127.0.0.1:6190/)
configure the the server url (default port is 6191) and your token: 

![Chat Web UI](images/chat-interface.png)

