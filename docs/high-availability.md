# High availability

The gateway keeps its data in files, that a single instance can use. During a restart or a failure, the requests are refused until it has started again.

An extension stores the data in PostgreSQL instead, and several instances then work together. **It is a paid service**, like those for [Azure and AWS](integrations.md), and can be combined with them: write to Sébastien Campion, [sebastien.campion@foss4.eu](mailto:sebastien.campion@foss4.eu).

## What the instances share

- Tokens, groups, usage and quotas, including the limits by second and minute
- Sessions of the web pages and of the MCP clients: the load balancer can send each request to any instance
- MCP definitions and their approvals, and the personal MCP accounts, renewed by a single instance at a time
- Audit: a search shows the records of all the instances, and a single one does each [export](audit.md#continuous-export)

Each instance writes its own hash chain in the audit, and `/audit/verify` checks all of them.

## What happens during a failure

| Failure | Effect |
|---|---|
| An instance stops at once | The others go on. The answers that it was sending are cut, and its last audit records, less than a second, can be lost |
| Update | None with the Helm chart: the new instances are ready before the old ones stop |
| PostgreSQL doesn't answer | The tokens already checked are accepted for 30 seconds, then the requests are refused until it answers again. The usage and the audit are kept in memory, then written |

PostgreSQL must be redundant too: use the service of your cloud, or a cluster with an automatic failover.

## Kubernetes

With the image of the extension, the [Helm chart](kubernetes.md) accepts several replicas:

```yaml
image:
  repository: registry.example.com/burgonet
replicas: 3
config:
  storage:
    type: postgresql
    url: "postgresql://burgonet@db.example.com/burgonet"
    password: "$DATABASE_PASSWORD"
```

They are placed on different nodes and zones if possible, and no volume is needed.
