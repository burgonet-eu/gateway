
# Use Cases
Explore common scenarios and configurations:

- [Departmental Access Control](#departmental-access-control)
- [Cost Management with Quotas](#cost-management)
- [Preventing Data Leakage](#data-leakage-prevention)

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
On the external models, the IT Department shares a quota and the Finance Department is refused:

```yaml
    disabled_groups: "finance"
    quotas:
      - group: "it"
        max_tokens:
          month: 10000000
```


### Restrict keywords

	⚠️ Implemented, to be documented 

![image-20250116135914752](img/screenshots/image-20250116135914752.png)


### Prevent leakage of personal idenfier & information leak


!!! note 
    ⚠️ Implemented, to be documented


```bash
curl http://127.0.0.1:8080/ollama/gemma2/2b/ -i  \
-H "Authorization: Bearer your-token-here" \
-d '{
  "model": "gemma2:2b-instruct-q6_K",                                                                                                                        "messages": [
    {
      "role": "user",
      "content": "Hi my name is Jean-Claude Dusse"
    }
  ] ,
  "stream": false
}'
HTTP/1.1 403 Forbidden
Server: openresty/1.21.4.1
Date: Thu, 16 Jan 2025 13:01:06 GMT
Content-Type: text/plain
Transfer-Encoding: chunked
Connection: keep-alive

Request contains sensitive personal information
```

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
    pii_protection_url: "http://127.0.0.1:8001/check-pii-base64"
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



