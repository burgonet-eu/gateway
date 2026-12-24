# PII protection

The gateway can check the requests for personal data (*personally identifiable information*, PII) before they leave for a provider. For each model, it can:

- **block** the requests that contain some, with `pii_protection_url` or the type `block`;
- **keep them in the company**, with [`private_models`](#keep-the-sensitive-requests-in-the-company);
- **anonymize** them, with `anonymization`: personal data is replaced by placeholders, and the real values are restored in the response, streamed or not.

```
User      Write to marie.martin@example.org
Provider  Write to [EMAIL_1]                              → I have written to [EMAIL_1].
User                                                      ← I have written to marie.martin@example.org.
```

The detection is done by [piiserver](https://github.com/burgonet-eu/piiserver), that you host: `anonymization` needs its version 0.3 or later. Prefer its version 0.5 or later: its default model finds much more personal data, and its licence allows commercial use, unlike the one of the previous versions.

!!! warning "This is not a guarantee of anonymity"
    The detection is statistical: **some personal data will reach the provider**. For example, the default model of piiserver 0.6 masks 34 of 40 full names in a small test, or 35 with its image for GPU, and doesn't recognise the date of birth in "Je suis né le 12 mars 1980". A person can also be recognised from the rest of the text.

    This reduces the exposure of personal data. Under the GDPR, it is at best a *pseudonymisation*: what is sent is still personal data, and the provider is still a processor that needs a contract and a legal basis.

## Block

```yaml
    pii_protection_url: "http://127.0.0.1:8001/check-pii-base64"
```

A request where piiserver finds PII, of any type, is refused with a 403. **What it misses is sent to the provider**, such as some names and dates of birth. Use its version 0.5 or later: the previous ones miss most names. It also refuses the requests that mention a city or a country, which are a type of PII: to let them through, use `PII_LABELS` in piiserver, or `anonymization` below.

## Keep the sensitive requests in the company

Instead of being refused, a request can be answered by a model that runs on your servers:

```yaml
  - model_name: "gpt-6-luna"
    # ...
    anonymization:
      url: "http://127.0.0.1:8001"
      default: block                  # any personal data
      types:
        CITY: allow
    blacklist_words: "project-x"
    private_models: "gemma2:2b-instruct-q6_K"
```

The models of `private_models` are tried in turn when the content of a request can't be sent to the provider: personal data to block, an [attachment](#attachments), a word of `blacklist_words`, or an analysis that is not possible because piiserver is down. They are the `model_name` of other locations.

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
      url: "http://127.0.0.1:8001"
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
| `url`             | required    | Base URL of piiserver, without `/analyze` |
| `types`           | none        | What to do with each type: `block` refuses the request, `anonymize` replaces the value, `allow` sends it |
| `default`         | `anonymize` | Same, for the types that are not listed |
| `attachments`     | `block`     | `block` or `allow` the [contents that can't be analysed](#attachments) |
| `instruction`     | `true`      | [Tell the model](#instruction-to-the-model) to keep the placeholders |
| `timeout_seconds` | `120`       | Time limit for the analysis of a request |

The types are listed by `curl http://127.0.0.1:8001/labels`. The default model of piiserver, since its version 0.5, knows `ACCOUNTNUM`, `ADDRESS`, `CITY` (and countries), `CREDITCARDNUMBER`, `DATEOFBIRTH`, `EMAIL`, `IDCARDNUM`, `NAME`, `PASSWORD`, `TELEPHONENUM` and `USERNAME`. More can be enabled with its `PII_LABELS` setting, such as `HEALTHDATA` or `IPADDRESS`. It may give the wrong one. To block a type, consider blocking those that look like it.

The gateway doesn't start if the configuration is wrong, including an unknown type. **When you update piiserver to 0.5**, replace at the same time the types that no longer exist: `GIVENNAME` and `SURNAME` by `NAME`, `STREET`, `BUILDINGNUM` and `ZIPCODE` by `ADDRESS`, `SOCIALNUM`, `TAXNUM` and `DRIVERLICENSENUM` by `IDCARDNUM`. If piiserver doesn't answer yet at this time, the types are checked by the first request. Restart the gateway after changing the model of piiserver.

### Refused requests

Nothing is sent to the provider without a complete analysis.

| Status | Reason |
|--------|--------|
| 403    | A type to `block` was found (the answer gives the type, not the value), or an attachment |
| 413    | A single text is too long for piiserver (`MAX_BODY_SIZE`) |
| 503    | piiserver is down, too slow, or its answer is invalid. See the logs of the gateway |

The whole conversation is checked at each request. From its version 0.6, piiserver remembers the results of the texts already analysed, without keeping the texts: only the new messages take time. Without a GPU, expect several seconds for 20 new pages, and more if piiserver is busy: it analyses one request at a time. Increase `timeout_seconds` for longer documents.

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
