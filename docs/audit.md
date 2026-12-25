---
title: "Audit log of LLM requests"
description: "Search, export and verify the records of all the LLM and MCP requests, set their retention, and send them to a SIEM."
---

# Audit

The gateway stores one record per request, which can be searched and exported by admins and auditors in the *Audit* page of the web UI, or with the [API](#api).

![Audit page, with the filters, the buttons to export and verify, and the records found](images/ui/audit.webp)

```yaml
audit:
  directory: /var/lib/burgonet/audit
  retention_days: 184
  content: none
  max_body_size: 65536
```

| Setting          | Default | Description |
|------------------|---------|-------------|
| `directory`      | `audit`, next to `db_filepath` | Contains one file per day |
| `retention_days` | `184`   | Records are deleted after this number of days, and at most two days later |
| `content`        | not set | `none` stores the metadata only, `full` also stores the bodies of the requests and responses. See below when it is not set |
| `max_body_size`  | `65536` | In bytes. Only the start and the end of larger bodies are stored, half of this size each |

## Metadata or content?

Prompts often contain personal data and confidential information. The metadata are enough to know who used what, when, and what was refused. Choose `full` only if you have a reason to read the exchanges, and tell the users.

**If `content` is not set**, the audit only stores the metadata, and the complete exchanges are still written in the `audit` text log configured by `log4rs.yml`, as in the previous versions. Nothing that you rely on disappears during an upgrade, but this log contains complete prompts, without any limit in days. A warning is logged at startup. Set `content` to `none` or `full` to stop writing the exchanges in this log, then delete the old `logs/audit*.log`.

Changing `content` doesn't change the records already stored.

## Fields

| Field | Description |
|-------|-------------|
| `id` | Order of the records. It is also the end of the request, in microseconds |
| `time` | End of the request, in UTC. Subtract `duration_ms` to get its start |
| `event` | `request`, or `audit_search`, `audit_export`, `audit_verify` when somebody reads the audit. For the [MCP servers](mcp.md): `mcp_request`, `mcp_definition` for a new or changed definition, `mcp_approval` and `mcp_removal`, `mcp_link` and `mcp_unlink` for the personal accounts, `mcp_suspicious` for a suspicious content |
| `request_id` | Id of the request in the logs |
| `user`, `groups` | Absent if the user is not known |
| `client` | Address of the client, or of the last proxy |
| `location` | Location of the model |
| `requested_model`, `model` | Model named by the request, and model used |
| `server`, `method`, `target` | For the MCP servers: name of the server, method of the protocol, and name of the tool or prompt, or URI of the resource. For `mcp_link` and `mcp_unlink`, `target` is the owner of the account |
| `status` | HTTP status sent to the client |
| `refusal` | Why the gateway refused the request: `authentication`, `location`, `group`, `rate_limit`, `token_limit`, `quota`, `model`, `invalid_body`, `blacklist`, `pii` or `check_unavailable`. For the MCP servers, also `origin`, `session`, `method`, `access` (not allowed, or doesn't exist), `approval`, `account` (not linked, or no longer valid), `arguments` and `suspicious`. `token_limit` is a quota of tokens, `quota` a quota of cost. Absent for the errors of the provider: use `status` |
| `detail` | Detail of the refusal or failure, or parameters of a search in the audit |
| `input_tokens`, `output_tokens`, `cost` | `cost` is in the `currency` of the configuration, absent if the model has no `prices` |
| `duration_ms` | |
| `request_bytes`, `response_bytes` | Size of the bodies, even if they are not stored |
| `anonymized` | The stored bodies are the anonymized ones |
| `bodies_lost` | The bodies were not stored because the gateway was overloaded |
| `request`, `response` | Bodies, with `content: full` |

The stored bodies are the ones exchanged with the provider: converted by the unified API, and without the original values if the request was [anonymized](pii-protection.md). When a request is refused, the stored body is the one of the client, except if it contains personal data, could not be checked, or was meant for a model that anonymizes its requests: it is then not stored.

## API

These endpoints of the admin service require the admin or auditor [role](authentication.md#roles). They answer 403 if `admin_auth` is not configured, because the reader has to be identified.

- `GET /audit`: `{"records": [...], "next": 1797934216000000}`, newest first
- `GET /audit/export`: all the selected records, as a file
- `GET /audit/verify`: checks the [integrity](#integrity)

| Parameter | Description |
|-----------|-------------|
| `from`, `to` | Day, or RFC 3339 time. The `to` day is included, a `to` time is excluded |
| `user`, `request_id` | Exact value |
| `model` | Exact name of the requested or used model |
| `server`, `target` | Exact name of the MCP server, and of its tool, prompt or resource |
| `status` | `403`, or `4xx` |
| `refusal` | A reason, or `any` |
| `event` | |
| `text` | Text found in the stored bodies, whatever the case |
| `id` | A single record |
| `bodies` | `true` to get the bodies |
| `limit` | Records per page, 100 by default and 1000 at most. Not for exports |
| `before` | Value of `next` in the previous page |
| `format` | Of the export: `jsonl` (default) or `csv` |

A page stops after one second of search or 4 MB. It can therefore have fewer records than `limit`, even none: continue until `next` is `null`.

```bash
curl -H "Authorization: Bearer $BURGONET_ADMIN_SECRET" -o refusals.csv \
  "http://127.0.0.1:6189/audit/export?format=csv&from=2026-12-01&to=2026-12-31&refusal=any"
```

If an export fails, the connection is closed before the end and curl reports an error: don't use a partial file. In CSV files, a `'` is added before the texts that a spreadsheet would run as a formula. Use JSON Lines to get exact values.

Each search, export and verification is recorded in the audit with its author and its parameters *before* anything is shown. If it can't be written, the answer is a 503.

## Continuous export

The records can also be sent to other systems, such as a SIEM or an OpenTelemetry collector, a second or so after they are written:

```yaml
audit:
  content: none
  exports:
    - name: siem
      url: https://siem.example.com/burgonet
      format: json
      headers:
        Authorization: "$SIEM_AUTHORIZATION"
    - name: traces
      url: http://otel-collector:4318/v1/traces
      format: otlp_traces
```

| Setting | Description |
|---------|-------------|
| `name` | Letters, digits, `-` and `_`. The export starts again from the current time if it changes |
| `url` | Address that receives `POST` requests |
| `format` | `json`: an array of records, with the [fields](#fields) of the audit. `otlp_logs` and `otlp_traces`: [OpenTelemetry](monitoring.md#opentelemetry), as JSON over HTTP |
| `headers` | A value that starts with `$` is read in an environment variable |
| `credentials` | A token that changes, as for the [models](configuration.md#credentials-of-the-providers), or a signature given by an [extension](extensions.md#signature-of-the-exports) |
| `bodies` | `true` to also send the bodies. Requires `content: full`, not possible for the traces |

An export starts with the records that follow its first activation. The older ones can be [downloaded](#api).

**Nothing is lost during an outage**: the records are read in the files of the audit, and sent again until the other system accepts them, even after a restart. Only those older than `retention_days` are given up. In return, a few records may be received twice: `id` tells them apart. If a batch is always refused, the following ones wait: alert on `audit_export_delay_seconds`, and read the reason in the log.

Each record has a `hash`. Kept in a system that the administrators of the gateway can't change, they reveal if the audit is [rewritten](#integrity) later.

**Microsoft Sentinel and AWS CloudWatch Logs** can receive the records directly, without any key to store, with the [extensions for Azure and AWS](integrations.md#what-we-do-for-you).

⚠️ The other system then contains the personal data of the audit: it needs its own retention and access rights.

## Storage

Each day (UTC) has its own [redb](https://www.redb.org) file, `2026-12-22.redb`. The files of the previous days are no longer modified, unless the clock goes back: they can be backed up while the gateway is running. Backups have their own retention: apply yours to them too.

The files are only readable by the account of the gateway, but they are not encrypted: use an encrypted disk if needed. The directory must be kept between restarts, for example in a volume, and used by a single gateway. For several ones, see [High availability](high-availability.md).

Expired files are deleted at startup and then every hour. The gateway relies on the clock of the machine: a clock set in the future would delete records too early.

Requests don't wait for the disk. Records are kept in a queue of 20,000 records and 64 MB of bodies, and written in groups every 50 ms or so:

- **The queue is full**: first the bodies are not stored, then the records are lost. Requests are still served.
- **The disk fails**, or is full: the gateway keeps trying every 2 seconds, while the queue fills up.
- **The gateway stops**: the queue is written, for 10 seconds at most. After a crash or a power cut, the last fraction of a second is missing. With SIGINT (Ctrl+C), the requests in progress are interrupted and not recorded; use SIGTERM.

Each case is logged as an error and counted in the [Prometheus metrics](monitoring.md): alert on `audit_records_lost`, `audit_bodies_lost` and `audit_write_errors`.

Every request is recorded, including the unauthenticated ones: limit them in your reverse proxy if the gateway is exposed to the Internet, and monitor the free space.

## Integrity

Each record contains a SHA-256 hash of its content and of the previous hash, across the files. `GET /audit/verify` finds a record that has been changed, added or deleted. The deletion of the oldest days is normal, so check that `first_day` matches your retention.

This doesn't stop somebody who can write in the files: they can compute all the hashes again, or delete the last records. To detect it, keep the `head` hash returned by the verification elsewhere. The hash at the end of each day is also written in the `audit` text log: send it to another machine, or use a [continuous export](#continuous-export).

## Personal data

The audit contains personal data even with `content: none`: names of the users, groups, addresses and activity. It is up to you to define its purpose and retention, to inform the users, to add it to your records of processing activities and, depending on the country, to consult the representatives of the employees.

- Choose the shortest retention that fits your purpose.
- Limit the auditor role to the persons who need it.
- Export the records of a person with the `user` parameter to answer an access request. Their name can also be in the bodies of other users.
- There is no function to delete the records of one person before the end of the retention.

### AI Act

[Article 26(6)](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-26) of the AI Act requires the deployers of *high-risk* AI systems to keep the logs automatically generated by these systems, to the extent that they are under their control, for a period appropriate to the intended purpose of the system and of at least six months, unless Union or national law provides otherwise, in particular on the protection of personal data.

According to the [European Commission](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai), the application of these obligations has been postponed to 2 December 2027 for the systems of Annex III, and to 2 August 2028 for those of Annex I.

Most uses of a gateway are not high-risk, but it depends on what you do with the models: it is up to you to determine it, and to check which logs are needed and for how long. The default retention covers six months, which doesn't make an installation compliant. The audit only knows what goes through the gateway, not the logs of the AI system itself.
