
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

### Best Practices

- Monitor request rates and token usage trends
- Set alerts for quota thresholds
- Track token ratios to detect anomalies
- Correlate metrics with system resource usage

