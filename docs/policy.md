# Policy

One `RemediationPolicy` per operator, in its namespace. The chart value `policyName` (default `default`) names it. `examples/policy-minimal.yaml` and `examples/policy-full.yaml` are ready to copy.

## General

| Field | Default | Meaning |
|-------|---------|---------|
| `dryRun` | `true` | Plan and check every fix, open no pull request. |
| `platform` | `Auto` | `Auto`, `Flux` or `ArgoCD`; `Auto` uses every platform it finds. |
| `scanner.type` | `Grype` | Image scanner; `Grype` is the only one so far. Another one plans every target again, because the reports of two scanners cannot be compared. |

## Repository

| Field | Default | Meaning |
|-------|---------|---------|
| `repository.provider` | `github` | Code host of the repository; `github` is the only one so far. |
| `repository.owner`, `repository.name` | required | The GitOps repository. |
| `repository.baseBranch` | `main` | Branch the pull requests target. |
| `repository.pathPrefix` | `""` | Only files under this path are read and changed. |
| `repository.branchPrefix` | `remediation/` | Prefix of the pull request branches. |
| `repository.credentialsSecret` | `""` | Secret with `token`, or `app-id`, `installation-id` and `private-key` of a GitHub App. Empty reads a public repository anonymously, which works only with `dryRun: true`. |

## Sources

| Field | Default | Meaning |
|-------|---------|---------|
| `sources.kubescape.enabled` | `true` | Read Kubescape results. |
| `sources.kubescape.vulnerabilities` | `true` | Image vulnerability findings. |
| `sources.kubescape.posture` | `true` | Failed posture controls. |
| `sources.kubescape.postureMinimumSeverity` | `Medium` | Lowest control severity that counts. |
| `sources.valuesAudit.enabled` | `true` | Audit the security settings of every Helm release, and look for own earlier changes that need a correction. |
| `sources.excludeNamespaces` | `[]` | Workloads in these namespaces are ignored. |
| `sources.seccompDefault` | `false` | Set it to `true` when your nodes run the kubelet with `seccompDefault`: every container then has a seccomp profile already, so nothing reports or sets one. |

## Actions

Each action is `Disabled`, `DryRun` (plan and check, open nothing) or `Propose`.

| Field | Default | Meaning |
|-------|---------|---------|
| `actions.imageBump`, `imagePatch`, `chartBump`, `valuesImageOverride`, `hardening`, `exception` | `Propose` | The mode of each action. |
| `actions.applyExceptions` | `false` | Apply exceptions in the cluster without a review. Until then an exception the analyst picks only shows in the status. |

- `dryRun: true` turns every `Propose` into `DryRun`.
- `imagePatch` stays off without `patching`.
- `exception` stays `DryRun` without `applyExceptions`.

## Analysts

| Field | Default | Meaning |
|-------|---------|---------|
| `analysts[].name`, `endpoint` | required | Analyst name and URL: `https://`, or plain `http://` only to a cluster Service (`*.svc`, `*.svc.cluster.local`). |
| `analysts[].type` | `OpenAI` | `OpenAI` (chat completions, e.g. LiteLLM). |
| `analysts[].model` | none | Model name for OpenAI-compatible endpoints. |
| `analysts[].credentials` | none | `name` and `key` of a Secret holding the API key. |
| `analysts[].timeoutSeconds` | `300` | Time limit of one analysis. |
| `routing.defaultAnalyst` | first analyst | Analyst for ordinary decisions. |
| `routing.deepAnalyst` | `defaultAnalyst` | Analyst for options that need judgment, such as major updates or pod changes. |

Without analysts the best-ranked option that needs no judgment is used.

## Limits

| Field | Default | Meaning |
|-------|---------|---------|
| `limits.maxOpenPullRequests` | `5` | Open pull requests at once. |
| `limits.evaluationIntervalHours` | `24` | Re-evaluation of settled targets. |
| `limits.scanTimeoutSeconds` | `900` | One image scan. |
| `limits.verificationMinutes` | `30` | Longest wait after a merge for the change to be applied, and from that moment again for its pods to become ready. |
| `limits.verificationSoakMinutes` | `10` | How long the live pods with the change are watched before a verdict. |
| `limits.verificationWatchDays` | `7` | How many days the logs are read for [later errors](check.md#later-errors) after a security setting passed its check; `0` turns this off. |
| `limits.exceptionMaxDays` | `30` | Longest exception expiry. |
| `limits.patchTimeoutMinutes` | `60` | One patch build. More than 60 does not help with `patching.packageWorkflow`, because the token of a build lasts an hour. |

## Trials

| Field | Default | Meaning |
|-------|---------|---------|
| `trial.enabled` | `true` | Try every change in the cluster before its pull request opens. With `false` the checks alone decide, no root is made read-only, and containers that run as root and write to persistent volumes keep `CHOWN`, `DAC_OVERRIDE` and `FOWNER`. |
| `trial.timeoutSeconds` | `300` | Longest wait for both trial pods to settle, without the time for copies, images and volumes. |
| `trial.readySeconds` | `30` | How long a pod must stay ready to count as healthy. A liveness probe that needs longer to fail makes it longer. |
| `trial.maxConcurrent` | `1` | Trials running at once; the others wait for a free slot. |
| `trial.copyLimitGi` | `10` | Largest claim a trial copies, in GiB, whatever its storage class; `0` copies none. |
| `trial.storageClassCopyLimitsGi` | `{}` | Exceptions from `trial.copyLimitGi` by storage class, for example `{block: 200}` for a class whose clones are copy-on-write and cost nothing, or `0` for one that must not be copied. |

## Patching

| Field | Default | Meaning |
|-------|---------|---------|
| `patching.type` | `CopaJob` | Patcher module. |
| `patching.registryPrefix` | required | Registry path the patched images are pushed to; the packages must be public, because scans pull without credentials. |
| `patching.platform` | `linux/amd64` | Platform patched from a multi-platform base. |
| `patching.registryAuth.type` | `None` | `DockerConfigSecret` logs in with the `kubernetes.io/dockerconfigjson` Secret `registryAuth.secret` in the patch namespace; `None` pulls and pushes anonymously. |
| `patching.signing.secret` | none | Secret in the patch namespace with `cosign.key` and, if the key has one, `cosign.password`; the Job signs the final digest. |
| `patching.signing.transparencyLog` | `false` | Also upload the signature to the public Rekor log. |
| `patching.packageRepository` | `""` | Sets the `org.opencontainers.image.source` label, for example `https://github.com/<owner>/patched`, so GHCR links each package to that repository. |
| `patching.packageWorkflow` | `""` | Workflow file of `packageRepository` that publishes the patched images, for example `publish-image.yaml`, so that no registry token is needed; see [a workflow that publishes](try.md#a-workflow-that-publishes). Empty means that the build pushes them itself. The GitHub App of `repository.credentialsSecret` needs write access to Actions and Contents there. |
| `patching.nodeSelector` | `{}` | Labels of the nodes that may run the builds. |
| `patching.maxConcurrent` | `1` | Builds running at once; the others wait. |
| `patching.buildkitConfig` | `""` | ConfigMap in the patch namespace whose `buildkitd.toml` configures BuildKit, for example registry mirrors or plain-HTTP registries. |
| `patching.resources.cpu`, `memory`, `storage` | `2`, `4Gi`, `20Gi` | Limits of the BuildKit container and the size of its state volume. With `packageWorkflow`, `storage` also limits the volume that holds the image until it is handed over. |
| `patching.ttlSecondsAfterFinished` | `86400` | How long finished Jobs stay for inspection. |

## Pull request texts

What a pull request tells, see [what the pull request says](try.md#what-the-pull-request-says).

| Field | Default | Meaning |
|-------|---------|---------|
| `pullRequests.packages` | `true` | Name the updated system packages of a patched image with their versions, in the title, the commit and the pull request. |
| `pullRequests.vulnerabilities` | `false` | Show the number of critical and high findings before and after the update and how many are new, and for a patched image the advisory ids it closes, in the pull request only. Everybody who can read the repository then sees what the running version is vulnerable to. |

## Notifications

| Field | Default | Meaning |
|-------|---------|---------|
| `notifications[]` | `[]` | `type: Discord` with `secret.name` and `secret.key` of the webhook URL. |

## When a change applies

Changes of `dryRun`, `actions` or `patching` apply within seconds, also to targets that already settled. A target in `DryRun` or `Disabled` whose action gets another mode acts again on its stored research and decision, without a new question to an analyst. If those are gone, it is researched again.

A proposal still on its way to a pull request becomes a dry run once its action is no longer `Propose`. Open pull requests are never touched by a policy change, so `pullRequests` counts for the texts written from then on.
