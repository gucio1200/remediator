{{- define "remediator.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "remediator.fullname" -}}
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

{{- define "remediator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "remediator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "remediator.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "remediator.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "remediator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "remediator.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "remediator.image" -}}
{{- $reference := printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) }}
{{- if .Values.image.digest }}
{{- printf "%s@%s" $reference .Values.image.digest }}
{{- else }}
{{- $reference }}
{{- end }}
{{- end }}

{{- define "remediator.secretNames" -}}
{{- $names := list }}
{{- range .Values.secrets }}
{{- $names = append $names . }}
{{- end }}
{{- with .Values.policy }}
{{- with .repository }}
{{- with .credentialsSecret }}
{{- $names = append $names . }}
{{- end }}
{{- end }}
{{- range .analysts }}
{{- with .credentials }}
{{- $names = append $names .name }}
{{- end }}
{{- end }}
{{- range .notifications }}
{{- with .secret }}
{{- $names = append $names .name }}
{{- end }}
{{- end }}
{{- end }}
{{- $names | compact | uniq | sortAlpha | toJson }}
{{- end }}

{{- define "remediator.patchJobs" -}}
{{- $patching := dig "patching" (dict) (.Values.policy | default (dict)) }}
{{- if or .Values.patchJobs.enabled $patching }}true{{ end }}
{{- end }}

{{- define "remediator.patchTickets" -}}
{{- $patching := dig "patching" (dict) (.Values.policy | default (dict)) | default (dict) }}
{{- if or .Values.patchJobs.enabled $patching.packageWorkflow }}true{{ end }}
{{- end }}

{{- define "remediator.patchSecretNames" -}}
{{- $names := list }}
{{- range .Values.patchJobs.secrets }}
{{- $names = append $names . }}
{{- end }}
{{- with (dig "patching" (dict) (.Values.policy | default (dict))) }}
{{- with .registryAuth }}
{{- if eq (.type | default "None") "DockerConfigSecret" }}
{{- $names = append $names .secret }}
{{- end }}
{{- end }}
{{- with .signing }}
{{- $names = append $names .secret }}
{{- end }}
{{- end }}
{{- $names | compact | uniq | sortAlpha | toJson }}
{{- end }}

{{- define "remediator.trials" -}}
{{- $policy := dig "trial" "enabled" true (.Values.policy | default (dict)) }}
{{- if and .Values.trials.enabled (ne (toString $policy) "false") }}true{{ end }}
{{- end }}

{{- define "remediator.trialLooks" -}}
{{- if and (include "remediator.trials" .) .Values.trials.admissionPolicy.enabled .Values.trials.looks.enabled }}true{{ end }}
{{- end }}

{{- define "remediator.trialsIsolated" -}}
{{- if and (include "remediator.trials" .) .Values.trials.networkPolicy.enabled (.Capabilities.APIVersions.Has "cilium.io/v2/CiliumClusterwideNetworkPolicy") }}true{{ end }}
{{- end }}

{{- define "remediator.trialPolicies" -}}
{{- if and (include "remediator.trials" .) .Values.trials.networkPolicy.enabled (not (include "remediator.trialsIsolated" .)) }}true{{ end }}
{{- end }}

{{- define "remediator.trialCopies" -}}
{{- $enforced := and (include "remediator.trialPolicies" .) .Values.trials.networkPolicy.enforced }}
{{- if and .Values.trials.volumeCopies.enabled (or (include "remediator.trialsIsolated" .) $enforced) }}true{{ end }}
{{- end }}
