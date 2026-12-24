{{- define "burgonet.name" -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" }}
{{- end }}

{{/* Call with a dict: root, component */}}
{{- define "burgonet.selector" -}}
app.kubernetes.io/name: burgonet
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "burgonet.labels" -}}
{{ include "burgonet.selector" . }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ .root.Chart.Name }}-{{ .root.Chart.Version }}
{{- end }}

{{/* What the user can't choose wins over the values. */}}
{{- define "burgonet.config" -}}
{{- $fixed := dict
  "host" "0.0.0.0" "port" 6191
  "admin_host" "0.0.0.0" "admin_port" 6189
  "chat_host" "0.0.0.0" "chat_port" 6190
  "prometheus_host" "0.0.0.0" "prometheus_port" 6192 }}
{{- if not .Values.config.storage }}
{{- $_ := set $fixed "db_filepath" "/data/burgonet.redb" }}
{{- end }}
{{- $defaults := dict "version" 1 "threads" 3
  "grace_period_seconds" 5 "graceful_shutdown_timeout_seconds" 20 }}
{{- toYaml (mergeOverwrite $defaults (deepCopy .Values.config) $fixed) }}
{{- end }}

{{- define "burgonet.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end }}

{{- define "burgonet.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end }}
