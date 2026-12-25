---
title: "AI gateway use cases: access, data leakage, costs"
description: "Examples of configuration of an AI gateway: access by department, forbidden words, prevention of personal data leakage, and LLM cost control."
---

# Use Cases
Explore common scenarios and configurations:

- [Departmental Access Control](#departmental-access-control)
- [Restrict Keywords](#restrict-keywords)
- [Preventing the Leakage of Personal Data](#prevent-the-leakage-of-personal-data)
- [Cost Management with Quotas](#cost-management-with-quotas)

### Departmental Access Control
Let's consider an organization with three departments:

| Department | Access Level | Restrictions |
|------------|--------------|--------------|
| IT         | All models   | Quotas & rate limits |
| Finance    | Self-hosted only | No external models |
| HR         | All models   | Unlimited budget |

![overview](images/overview.svg)



- Alice works in the IT Department
- Bob works in the Finance Department
- Charlie works in the Human Resources Department

The organization's governance rules are configured as follows:

- The IT Department has access to all models, with quotas and rate limits
- The Finance Department does not have access to external models only self-hosted.
- The Human Resources Department has access to all models with unlimited budget

The users are added to the groups `it`, `finance` and `hr` in the [web UI](http://127.0.0.1:6189/groups.html).

![Groups page, with the groups of each user and the form to change them](images/ui/groups.webp)

On the external models, the IT Department shares a quota and the Finance Department is refused:

```yaml
    disabled_groups: "finance"
    quotas:
      - group: "it"
        max_tokens:
          month: 10000000
```


### Restrict keywords

Refuse the requests that contain some words, such as the name of a project or the label of your confidential documents:

```yaml
    blacklist_words: "confidential, project falcon"
```

The words are separated by commas. The case is ignored, and a part of a word is enough: `secret` also refuses `secretary`.

```bash
curl http://127.0.0.1:6191/v1/chat/completions \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -d '{"model": "claude-haiku-5-5", "messages": [{"role": "user", "content": "Summarise this Confidential report"}]}'
```

```json
{"error":{"message":"Blacklisted word found in request body","type":"permission_error","param":null,"code":"content_not_allowed"}}
```

The status is 403, and nothing is sent to the provider. The refusal is in the [audit](audit.md).


### Prevent the leakage of personal data

Replace the personal data before it reaches the provider, and refuse the most sensitive:

```yaml
    anonymization:
      types:
        CREDITCARDNUMBER: block
```

The provider receives placeholders such as `[EMAIL_1]`, and the user sees the real values in the response. A payment card number is refused with a 403:

```json
{"error":{"message":"Personal data found in the request: CREDITCARDNUMBER","type":"permission_error","param":null,"code":"pii_found"}}
```

The detection misses some personal data: see [PII protection](pii-protection.md) for its limits, and to refuse all the requests that contain some.

### Cost Management with Quotas

Administrators can effectively control costs by configuring **quotas** for model usage and user access.

**Key Features:**

- **Per-Model Quotas**: Set usage limits for individual models to manage resource allocation.
- **Group Quotas**: Share a budget between the members of a group.

This granular approach allows administrators to optimize costs while maintaining flexibility and control over system resources.



```yaml
models:
  - location: "/echo"
    model_name: "echo"
    proxy_pass: "http://localhost:9999"
    api_key: "$DEEPSEEK_API_KEY"
    parser: "ollama"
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
