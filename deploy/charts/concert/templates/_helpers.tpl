{{- define "concert.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "concert.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "concert.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "concert.labels" -}}
helm.sh/chart: {{ include "concert.chart" . }}
{{ include "concert.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: concert-suite
concert.io/edition: {{ .Values.edition | quote }}
{{- end -}}

{{- define "concert.selectorLabels" -}}
app.kubernetes.io/name: {{ include "concert.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: frontdoor
{{- end -}}

{{- define "concert.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "concert.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "concert.frontdoorImage" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- if and .Values.fips (not (hasSuffix "-fips" $tag)) -}}
{{- $tag = printf "%s-fips" $tag -}}
{{- end -}}
{{- printf "%s/%s/%s:%s" .Values.image.registry .Values.image.repositoryPrefix .Values.edition $tag -}}
{{- end -}}

{{- define "concert.kvImage" -}}
{{- $tag := default .Chart.AppVersion .Values.kv.image.tag -}}
{{- printf "%s:%s" .Values.kv.image.repository $tag -}}
{{- end -}}

{{- define "concert.cacheImage" -}}
{{- $tag := default .Chart.AppVersion .Values.cache.image.tag -}}
{{- printf "%s:%s" .Values.cache.image.repository $tag -}}
{{- end -}}
