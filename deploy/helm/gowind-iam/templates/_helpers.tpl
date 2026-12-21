{{/* go-wind-iam helpers */}}
{{- define "gowind-iam.name" -}}
{{- default "gowind-iam" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "gowind-iam.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s" (include "gowind-iam.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "gowind-iam.labels" -}}
app.kubernetes.io/name: {{ include "gowind-iam.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: {{ include "gowind-iam.fullname" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "gowind-iam.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "gowind-iam.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "gowind-iam.imageTag" -}}
{{- .Values.image.tag | default .Chart.AppVersion -}}
{{- end -}}

{{/* 数据源 DSN（postgres KV 形态，与 configs/data.yaml 同构）*/}}
{{- define "gowind-iam.databaseSource" -}}
host={{ .Values.database.host }} port={{ .Values.database.port }} user={{ .Values.database.username }} password={{ .Values.database.password }} dbname={{ .Values.database.name }} sslmode=disable
{{- end -}}

{{/* asynq Redis URI */}}
{{- define "gowind-iam.asynqURI" -}}
{{- $auth := "" -}}
{{- if .Values.redis.password -}}{{- $auth = printf ":%s@" .Values.redis.password -}}{{- end -}}
redis://{{ $auth }}{{ .Values.redis.addr }}/{{ .Values.redis.asynqDB }}
{{- end -}}
