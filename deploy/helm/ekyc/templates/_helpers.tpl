{{/*
Expand the name of the chart.
*/}}
{{- define "ekyc.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "ekyc.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "ekyc.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "ekyc.labels" -}}
helm.sh/chart: {{ include "ekyc.chart" . }}
app.kubernetes.io/part-of: {{ include "ekyc.name" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels for a component.
Usage: {{ include "ekyc.selectorLabels" (dict "root" . "component" "api") }}
*/}}
{{- define "ekyc.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ekyc.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
ServiceAccount name.
*/}}
{{- define "ekyc.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ekyc.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Secret name holding sensitive runtime env vars.
*/}}
{{- define "ekyc.secretName" -}}
{{- if .Values.existingSecret }}
{{- .Values.existingSecret }}
{{- else }}
{{- include "ekyc.fullname" . }}
{{- end }}
{{- end }}

{{/*
Backend image reference.
*/}}
{{- define "ekyc.backendImage" -}}
{{- printf "%s:%s" .Values.image.backend.repository (default .Chart.AppVersion .Values.image.backend.tag) }}
{{- end }}

{{/*
Hosted web image reference.
*/}}
{{- define "ekyc.hostedImage" -}}
{{- printf "%s:%s" .Values.image.hosted.repository (default .Chart.AppVersion .Values.image.hosted.tag) }}
{{- end }}

{{/*
Review console web image reference.
*/}}
{{- define "ekyc.reviewConsoleImage" -}}
{{- printf "%s:%s" .Values.image.reviewConsole.repository (default .Chart.AppVersion .Values.image.reviewConsole.tag) }}
{{- end }}

{{/*
Migration job image reference.
*/}}
{{- define "ekyc.migrationImage" -}}
{{- printf "%s:%s" .Values.image.migration.repository (default .Chart.AppVersion .Values.image.migration.tag) }}
{{- end }}
