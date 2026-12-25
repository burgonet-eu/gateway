---
title: "LLM monitoring with Prometheus and OpenTelemetry"
description: "Monitor LLM usage with the Burgonet AI gateway: Prometheus metrics for tokens, costs and errors, OpenTelemetry traces and logs."
---

# Monitoring & Metrics

## Prometheus Integration

Burgonet Gateway provides built-in Prometheus metrics endpoint for monitoring and alerting. The metrics are exposed on the configured host and port (default: `127.0.0.1:6192`).

### Configuration

The Prometheus endpoint can be configured in `conf.yml`:

```yaml
prometheus_host: 127.0.0.1  # Host to expose metrics on
prometheus_port: 6192       # Port for metrics endpoint
```

### Available Metrics

The gateway exposes the following metrics:

- **req_counter** (counter): Total number of requests processed
- **input_tokens** (counter): Total number of input tokens processed
- **output_tokens** (counter): Total number of output tokens generated
- **audit_records_written** (counter): Records stored in the [audit](audit.md)
- **audit_records_lost** (counter): Records that could not be stored
- **audit_bodies_lost** (counter): Records stored without their bodies because the queue was full
- **audit_write_errors** (counter): Failed writes, tried again
- **audit_export_records**, **audit_export_errors** (counters) and **audit_export_delay_seconds** (gauge): for each [export of the audit](audit.md#continuous-export), records received, failures, and age of the oldest record that waits

### Example Prometheus Queries

1. Requests per minute:
```promql
rate(req_counter[1m])
```

2. Input tokens per hour:
```promql
rate(input_tokens[1h])
```

3. Output tokens per day:
```promql
rate(output_tokens[1d])
```

4. Token ratio (output/input):
```promql
output_tokens / input_tokens
```

### Alerting Examples

1. High request rate alert:
```yaml
- alert: HighRequestRate
  expr: rate(req_counter[5m]) > 1000
  for: 10m
  labels:
    severity: critical
  annotations:
    summary: "High request rate detected"
    description: "Request rate is above 1000 req/min for 10 minutes"
```

2. Token quota warning:
```yaml
- alert: TokenQuotaWarning  
  expr: input_tokens % 1000000 > 900000
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: "Token quota nearing limit"
    description: "Token usage is over 90% of quota"
```

3. Loss of audit records:
```yaml
- alert: AuditRecordsLost
  expr: increase(audit_records_lost[5m]) > 0 or increase(audit_write_errors[5m]) > 0
  labels:
    severity: critical
```

4. Export of the audit that doesn't work any more:
```yaml
- alert: AuditExportDelayed
  expr: audit_export_delay_seconds > 600
  labels:
    severity: warning
```

### Best Practices

- Monitor request rates and token usage trends
- Set alerts for quota thresholds
- Track token ratios to detect anomalies
- Correlate metrics with system resource usage

## OpenTelemetry

The gateway sends its requests to any OpenTelemetry collector, which can forward them to Grafana, Elastic, Datadog, Azure Monitor and others. It is an [export of the audit](audit.md#continuous-export), with the same guarantees:

```yaml
audit:
  exports:
    - name: traces
      url: http://otel-collector:4318/v1/traces
      format: otlp_traces
    - name: logs
      url: http://otel-collector:4318/v1/logs
      format: otlp_logs
```

- **Traces**: one span for each request to a model or an MCP server. If the application sends a `traceparent` header, the span is a part of its trace, and is not sent if the application doesn't sample it. Otherwise, the trace has the id of the request, without its hyphens.
- **Logs**: all the records of the audit, whose body is the complete record in JSON. The level is `WARN` for the refusals and the failures.
- **Metrics**: the collector can read those of Prometheus, above.

The attributes use the names of the conventions of OpenTelemetry when there is one, such as `gen_ai.request.model`, `gen_ai.usage.input_tokens` or `http.response.status_code`, and `burgonet.*` otherwise. `user.name` contains the name of the user: remove it in the collector if it is not wanted there. The prompts are never in the traces.

Only OTLP in JSON over HTTP is supported, which every collector accepts on the port 4318, not gRPC.
