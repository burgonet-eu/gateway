---
title: "PII detection and anonymization for LLM requests"
description: "Detect personal data in LLM requests on your own servers, then block it, replace it by placeholders restored in the response, or use a private model."
---

# PII protection

The gateway can check the requests for personal data (*personally identifiable information*, PII) before they leave for a provider. For each model, it can:

- **block** the requests that contain some;
- **keep them in the company**, with [`private_models`](#keep-the-sensitive-requests-in-the-company);
- **anonymize** them: personal data is replaced by placeholders, and the real values are restored in the response, streamed or not.

```
User      Write to marie.martin@example.org
Provider  Write to [EMAIL_1]                              → I have written to [EMAIL_1].
User                                                      ← I have written to marie.martin@example.org.
```

The gateway does the detection itself, with [a model](https://huggingface.co/bardsai/eu-pii-anonimization-multilang-v3) that runs on its processor: the requests are not sent anywhere to be analysed.

!!! warning "This is not a guarantee of anonymity"
    The detection is statistical: **some personal data will reach the provider**. For example, the model masks 34 of 40 full names in a small test, and doesn't recognise the date of birth in "Je suis né le 12 mars 1980". A person can also be recognised from the rest of the text.

    This reduces the exposure of personal data. Under the GDPR, it is at best a *pseudonymisation*: what is sent is still personal data, and the provider is still a processor that needs a contract and a legal basis.

## Installation

The Docker image contains everything, there is nothing to do.

With the program alone, download [ONNX Runtime](https://onnxruntime.ai), the library of Microsoft that runs the model, and the model, about 370 MB. The script is next to the program, for Linux (x86 and ARM) and macOS (Apple processors):

```bash
./download-pii.sh /usr/share/burgonet/pii
```

It checks that the files are the expected ones. Nothing is downloaded afterwards, and the usage statistics that ONNX Runtime sends to Microsoft by default are turned off by the gateway.

```yaml
# At the root of conf.yml
pii_detection:
  directory: /usr/share/burgonet/pii
  threads: 4
  cache_seconds: 3600
```

| Setting         | Default                    | Description |
|-----------------|----------------------------|-------------|
| `directory`     | `/usr/share/burgonet/pii`  | What the script has downloaded |
| `threads`       | half of the cores          | Cores used by an analysis. The other ones are left to the requests |
| `cache_seconds` | `3600`                     | How long the result of a text is kept after its last use, `0` to keep nothing |

These settings need a restart. The files are only read if a model has `anonymization`, or an MCP server `personal_data`: the gateway then doesn't start without them.

### Resources

- The model takes 0.7 GB of memory on Linux and 1.2 GB on macOS, once for all the requests.
- The whole conversation is checked at each request, but the gateway remembers the results of the texts already analysed: only the new messages take time. In memory only, and without the texts: a result is found from a fingerprint, made with a key that changes at each start.
- Expect several seconds for 20 new pages, and more if there are many requests: one is analysed at a time, 2,000 tokens after 2,000 tokens. Increase `timeout_seconds` for longer documents, and `threads` to go faster.

## Block

```yaml
    anonymization:
      default: block                  # any personal data
      types:
        CITY: allow
```

A request with personal data is refused with a 403. **What the detection misses is sent to the provider**, such as some names and dates of birth.

## Keep the sensitive requests in the company

Instead of being refused, a request can be answered by a model that runs on your servers:

```yaml
  - model_name: "gpt-6-luna"
    # ...
    anonymization:
      default: block                  # any personal data
      types:
        CITY: allow
    blacklist_words: "project-x"
    private_models: "gemma2:2b-instruct-q6_K"
```

The models of `private_models` are tried in turn when the content of a request can't be sent to the provider: personal data to block, an [attachment](#attachments), a word of `blacklist_words`, or an analysis that is not possible, for example because it takes too long. They are the `model_name` of other locations.

- **Only name models of your company there**: they receive the request as it is, with its personal data. The gateway can't check where they are.
- If none of them answers, the request fails. The `fallback_models` are not used, neither those of the first model nor those of the private ones: they may be elsewhere.
- All the checks of the private model apply: groups, quotas, blacklist, PII protection.
- The types to `anonymize` don't change the model: the request goes to the provider with placeholders. Use `block` for those that must stay.
- The `X-Burgonet-Model` response header names the model that answered. The audit says why it was used, without the content, even with `content: full`.
- The whole conversation is analysed each time: once it contains personal data, it stays on the private model.
- On a location, only the private models with the same format are tried. The unified API has no such limit.

The detection [misses some personal data](#pii-protection): it reduces what leaves, without any guarantee.

## Anonymize

```yaml
    anonymization:
      default: anonymize
      types:
        CREDITCARDNUMBER: block
        CITY: allow
      attachments: block
      instruction: true
      timeout_seconds: 120
```

| Setting           | Default     | Description |
|-------------------|-------------|-------------|
| `types`           | none        | What to do with each type: `block` refuses the request, `anonymize` replaces the value, `allow` sends it |
| `default`         | `anonymize` | Same, for the types that are not listed |
| `attachments`     | `block`     | `block` or `allow` the [contents that can't be analysed](#attachments) |
| `instruction`     | `true`      | [Tell the model](#instruction-to-the-model) to keep the placeholders |
| `timeout_seconds` | `120`       | Time limit for the analysis of a request |
| `url`             | none        | Address of [another service](#another-service) for the detection |

These types are searched: `ACCOUNTNUM`, `ADDRESS`, `CITY` (and countries), `CREDITCARDNUMBER`, `DATEOFBIRTH`, `EMAIL`, `IDCARDNUM`, `NAME`, `PASSWORD`, `TELEPHONENUM` and `USERNAME`. The model may give the wrong one. To block a type, consider blocking those that look like it.

These ones are only searched if they are in `types`, because ordinary texts are full of them, or because they don't identify a person by themselves: `BIOMETRICDATA`, `CRIMINALOFFENCEDATA`, `DATETIME`, `DEVICEIDENTIFIER`, `DOCUMENTREFERENCE`, `ETHNICORIGIN`, `FINANCIALAMOUNT`, `GEOLOCATION`, `HEALTHDATA`, `IDENTIFYINGLINK`, `IPADDRESS`, `ORGANIZATIONIDENTIFIER`, `ORGANIZATIONNAME`, `PERSONATTRIBUTE`, `PERSONROLEORTITLE`, `POLITICALOPINION`, `PROPERNAME`, `RELIGIONORBELIEF`, `SEXUALORIENTATION`, `TRADEUNIONMEMBERSHIP`, `URL` and `VEHICLEIDENTIFIER`. They have been tested less.

The gateway doesn't start if the configuration is wrong, including an unknown type.

### Refused requests

Nothing is sent to the provider without a complete analysis.

| Status | Reason |
|--------|--------|
| 403    | A type to `block` was found (the answer gives the type, not the value), or an attachment |
| 413    | A single text has more than 10 MB |
| 503    | The analysis is too slow, or failed. See the logs of the gateway |

The time it takes depends on the [resources](#resources).

### Placeholders

- A value has the same placeholder in the whole request. When the conversation goes on, the previous placeholders usually don't change, which preserves the prompt cache of the provider.
- A value found once is replaced wherever it appears in the request, since the model misses some occurrences. The case is ignored, but each spelling has its own placeholder, to be restored exactly. Words in lowercase are not replaced if they were found with a capital (`Rose` and `rose`), nor are numbers of less than 5 digits.
- Email addresses are also recognised by the gateway: the model often finds only a part of them.
- If the user writes `[EMAIL_1]`, it is left as is, and this number is not given to a value.
- The values are kept in memory during the request only, and the anonymization never logs them. The [audit](audit.md) stores what was exchanged with the provider, with the placeholders.

The placeholders are restored in the answer, the reasoning and the arguments of the tools, even if the model changed their case or escaped them for Markdown (`\[EMAIL\_1\]`). They stay visible in the thinking of Anthropic models: it is signed, and could not be sent back if it was modified.

### What is analysed

All the strings of a request, whatever the format (OpenAI, Anthropic, Gemini, Ollama, llama.cpp): messages, system prompt, calls and results of tools, descriptions and schemas of tools, metadata, unknown fields. JSON inside a string is decoded.

These are deliberately left as they are:

- the values defined by the API: names of models, roles, types, identifiers of messages, calls and files, formats;
- the names of tools and of their parameters;
- signed reasoning, which comes from the provider, encrypted contents and signatures;
- numbers, except integers of 7 digits or more in the data of tools: a phone number replaced there comes back as a string;
- the names of fields in the data of tools if they look like identifiers (`first_name`), unless the value was found elsewhere;
- the tokens of remote MCP servers, that the provider needs.

For the calls and results of the MCP servers, see [MCP servers](mcp.md#personal-data).

### Attachments

Images, audio, videos, PDF and other files, remote files, and prompts given as token ids can't be analysed. They are refused by default. With `attachments: allow`, **they are sent as they are**, whatever they contain. Their names and descriptions are analysed in both cases. A text that contains a file encoded in base64 is an attachment too.

### Instruction to the model

When something was replaced, this is added to the system prompt, because a model may otherwise rewrite the placeholders or ask for the real values:

> Personal data in this conversation has been replaced by placeholders of the form [TYPE_1]. Treat them as the actual values. Whenever you refer to one, copy it exactly, including the brackets and the number, and never make up new ones.

| Format | Position |
|--------|----------|
| OpenAI | End of the first message if its role is `system` or `developer`, otherwise in a new `system` message |
| Anthropic | End of `system` |
| Gemini | End of `systemInstruction` |
| Ollama | End of the system prompt of the request. Not added without one: it would replace the one of the model |
| llama.cpp, legacy completions | Not added: the prompt is raw |

### Limits

- The answer may suffer: the model can't tell the gender of `[NAME_1]`, the country of `[TELEPHONENUM_1]` or the domain of `[EMAIL_1]`, nor count the letters of a name.
- A placeholder that the model translates, cuts or rewrites (`EMAIL 1`) is not restored.
- Tools run by the provider (web search, code execution, remote MCP servers) receive placeholders.
- Values in a text are not found if they are encoded: base64, URL encoding (`jean%40example.org`), JSON escapes in a text which is not entirely JSON.

## Another service

The detection can be done by another service, for example to use a GPU or another model. [piiserver](https://github.com/burgonet-eu/piiserver), which did it before version 0.10 of the gateway, can still be used:

```yaml
    anonymization:
      url: "http://127.0.0.1:8001"
      types:
        CREDITCARDNUMBER: block
```

- `url` is the base URL of the service, without `/analyze`. Its answer is needed: if the service is down, the requests are refused.
- Its types are listed by `curl http://127.0.0.1:8001/labels`. If it doesn't answer when the gateway starts, they are checked by the first request. Restart the gateway after changing its model.
- The service receives the texts as they are: host it yourself, and use https if it is on another machine.

`pii_protection_url: "http://127.0.0.1:8001/check-pii-base64"` refuses the requests where piiserver finds personal data of any type, as `default: block` does.
