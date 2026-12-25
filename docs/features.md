---
title: "Logs and blocked requests"
description: "Examples of the text logs of the Burgonet AI gateway: audit of the requests, and what is written when a request is refused."
---

# Features

## Audit log


Each request is stored in the [audit](audit.md), with a retention period, and can be searched and exported.

If `audit.content` is not set, the complete exchanges are also written in the `audit` text log configured by `log4rs.yml`:

```txt
2025-01-28T15:05:14.962037+01:00 INFO audit - df7f3c96-a4f6-4382-8a8a-b36ff13978bb User "alice" accessed location /ollama/gemma2/2b/ (model gemma2:2b-instruct-q6_K, status 200, 31 + 120 tokens, 0 EUR, 508 ms)
2025-01-28T15:05:14.962418+01:00 INFO audit - df7f3c96-a4f6-4382-8a8a-b36ff13978bb Request ### {  "model": "gemma2:2b-instruct-q6_K",                                     >
2025-01-28T15:05:14.962724+01:00 INFO audit - df7f3c96-a4f6-4382-8a8a-b36ff13978bb Response ### 200 {"created_at":"2025-01-28T14:05:14.960232Z","done":true,"done_reason":"sto>
```
