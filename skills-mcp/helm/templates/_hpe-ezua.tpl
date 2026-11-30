{{/*
HPE EZUA labels — one definition, for every object that carries them.

PCAI (HPE AI Essentials) identifies, schedules, monitors and meters an imported
framework by these two labels. Without them the application tile shows the
framework in an "Unknown" state.

Usage — in metadata.labels, and in spec.template.metadata.labels for workloads:

    labels:
      app: {{ .Values.deployment.appName }}
      {{- include "hpe-ezua.labels" . | nindent 4 }}

hpe-ezua/app uses .Chart.Name, NOT .Release.Name: that is the value this chart
has always shipped, and templates/kyverno.yaml stamps the same pair at admission
time. Keep the two in agreement.
*/}}
{{- define "hpe-ezua.labels" -}}
hpe-ezua/app: {{ .Chart.Name }}
hpe-ezua/type: vendor-service
{{- end }}
