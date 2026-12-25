---
title: "Self-hosted chat interface for LLMs"
description: "Web chat included in the Burgonet AI gateway, to use all the LLM models of your organization with its quotas, protections and audit."
---

# Chat Interface

The Burgonet Gateway provides a web-based chat interface for interacting with supported LLM models.

![Chat Interface](images/chat-interface.png)

## Features

- 🗨️ **Conversation History**: View and manage past conversations
- 🤖 **Model Selection**: Choose from the models that your token gives access to, whatever their provider
- 🔑 **Token Management**: Set and save API tokens
- 🌐 **Server Configuration**: Configure gateway URL
- ⏱️ **Real-time Responses**: Streamed responses for fast interaction

## Accessing the Chat Interface

The chat interface is available at:

```
http://<chat_host>:<chat_port>
```

Default values:
- Host: `127.0.0.1`
- Port: `6190`

## Interface Components

1. **Connection**, at the top right
    - Address of the gateway
    - Token, which is only kept in this browser
    - It opens by itself when the gateway refuses the token or can't be reached

2. **Conversations**
    - New conversation button
    - History, where each conversation can be deleted. It is only kept in this browser

3. **Messages**
    - Your messages, and the answers with the name of the model
    - The reason when the gateway refuses a message, which is then not kept

4. **Message field**
    - Choice of the model
    - Send button, which stops the answer while it is written

## Configuration

The chat interface can be configured in `conf.yml`:

```yaml
chat_host: 127.0.0.1  # Host to serve chat interface
chat_port: 6190       # Port for chat interface
```

## Keyboard Shortcuts

- **Enter**: Send message (without shift)
- **Shift+Enter**: New line in message input

## Troubleshooting

The page uses the [unified API](api-reference.md#unified-api) of the gateway. The models are loaded when the page opens and when the URL and the token are saved.

**Issue**: Chat interface not loading
- Verify chat service is running
- Check firewall settings for chat port
- Confirm the address of the gateway in *Connection*

**Issue**: Messages not sending
- Verify API token is valid
- Check model selection
- Confirm gateway is running and accessible
