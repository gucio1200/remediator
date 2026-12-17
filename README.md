# remediator

A Kubernetes operator that turns Kubescape findings into reviewed GitOps pull requests.
It researches every fix (newer upstream build, Copa-patched image, values or pod change), lets an LLM pick among the researched options, opens the pull request and checks the rollout after you merge it.
Every step is a custom resource, so `kubectl get` shows what it does and why.

## Flow

```text
Finding -> Remediation -> Research -> Analysis -> Patch -> Proposal -> Trial -> Verification
```

| Step | What happens |
|------|--------------|
| Finding | A source module reports vulnerable images, failed posture controls or settings a Helm release leaves open, with the workloads that run them. |
| Remediation | One per image repository, workload or Helm release. It drives the steps below and keeps the phase history. |
| Research | Evidence (scans, locations in the repository) and ranked options from the action modules. |
| Analysis | Optional. An LLM analyst picks one researched option; without analysts the best-ranked option that needs no judgment is used. |
| Patch | Only for an image patch: a Kubernetes Job runs Copa against a rootless BuildKit, pushes and signs the patched image, and the operator scans it before and after. |
| Proposal | The gate re-applies the change on the latest base branch, checks it and, once a trial passed, opens the pull request with the `remediator` label (in dry run it only stores the diff). |
| Trial | The current pod and the changed pod run side by side in the workload's namespace, on copies of its data and cut off from the network, and the change goes ahead only when the changed pod runs at least as well. A change that breaks the workload falls back to a weaker candidate, or opens no pull request. |
| Verification | Records a baseline while the pull request is open. After the merge it checks that the new pods carry the change and stay healthy, and opens a revert pull request only for a failure the change caused. |

Child resources share the Remediation's name, so `kubectl get research,analysis,proposal <name>` shows one target end to end.

## Quick start

Needs the Kubescape operator (vulnerability and configuration scans; container profiles for runtime evidence and the network policy action) and Flux or Argo CD.

1. Install the chart. Helm creates the CRDs on the first install.

   ```sh
   helm install remediator oci://ghcr.io/gucio1200/charts/remediator \
     --namespace remediator --create-namespace \
     --set 'secrets={remediator-github}'
   ```

2. Give the operator access to the GitOps repository. A GitHub App is recommended: Contents and Pull requests read and write; Checks, Commit statuses and Metadata read; no Workflows permission, because the operator never writes `.github/`. Install it on the repository and store its credentials.

   ```sh
   kubectl -n remediator create secret generic remediator-github \
     --from-literal=app-id=<app id> \
     --from-literal=installation-id=<installation id> \
     --from-file=private-key=<app>.private-key.pem
   ```

   A token with the same permissions works too, stored under the key `token`. The same credentials read upstream release notes. Without `credentialsSecret` the operator reads a public repository anonymously, which works only in dry run.

3. Apply a policy. Download the minimal example, set `repository.owner` and `repository.name` to your GitOps repository and apply it. It starts in dry run: the operator researches and gates every fix and stores the diff, but opens no pull request until you set `dryRun: false`.

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/gucio1200/remediator/main/examples/policy-minimal.yaml
   kubectl -n remediator apply -f policy-minimal.yaml
   ```

`examples/policy-full.yaml` shows every module: LiteLLM and kagent analysts with routing, Copa patching, Discord notifications and limits. The operator pulls and scans images without registry credentials, so the packages under `patching.registryPrefix` (for example `ghcr.io/<owner>/patched/...`) must be public; scans of private ones fail. With the policy in Helm values (`--set-file` or a values file with `policy:`) the chart renders it and grants the Secrets it names, so `secrets` is only for a policy kept outside the chart.

## Reading the status

| Command | Shows |
|---------|-------|
| `kubectl get remediator -A` | Every remediator resource (they share the `remediator` category). |
| `kubectl get rpol` | The policy: ready, dry run, targets, open pull requests, waiting, failed and a message naming what is missing. |
| `kubectl get rem` | One line per target: phase, chosen action, pull request number and a plain-English message. `-o wide` adds risk and the next evaluation. |
| `kubectl describe rem <name>` | The event timeline and the last 20 phase changes in `status.history`. |
| `kubectl get proposal <name> -o yaml` | The gate results (`status.gate`), the diff (`status.diff`), the candidate in use (`status.candidate`), its trials (`status.trials`) and the pull request. |
| `kubectl get rtrial` | Trials: candidate, workload, verdict and the reason; `status.control` and `status.candidate` hold readiness, seconds to ready, restarts, exit codes and permission error counts per pod, `status.volumes` the data they ran on, `status.untested` what the trial could not cover and `status.startOnly` the containers of which it only saw the start. |
| `kubectl get fnd,rsch,anl,rpatch,rver` | Findings, research, analyses, patches and verifications. `-o wide` adds the messages of analyses, patches and verifications. |
| `kubectl get rver <name> -o yaml` | The baseline (`status.baseline`), the checks, when the change was applied and went live, and the evidence of the verdict. |

Metrics on `:8080/metrics` (OpenMetrics):

| Metric | Labels |
|--------|--------|
| `remediator_remediations` | `phase` |
| `remediator_open_pull_requests` | |
| `remediator_findings` | `source`, `kind`, `severity` |
| `remediator_transitions_total` | `phase`, `action` |
| `remediator_reconciles_total` | `controller`, `result` |
| `remediator_finding_changes_total` | `source`, `kind`, `change` |
| `remediator_research_requests_total` | `reason` |
| `remediator_research_duration_seconds` | `outcome` |
| `remediator_research_active` | |
| `remediator_scans_total` | `outcome` |
| `remediator_scan_duration_seconds` | |
| `remediator_analysis_requests_total` | `reason` |
| `remediator_analyst_requests_total` | `analyst`, `outcome` |
| `remediator_analyst_request_duration_seconds` | `analyst` |
| `remediator_decisions_total` | `action`, `risk`, `decided_by` |
| `remediator_proposal_transitions_total` | `phase`, `action` |
| `remediator_gate_checks_total` | `check`, `result` |
| `remediator_trials_total` | `result`, `candidate` |
| `remediator_verifications_total` | `result` |

Each step also logs one JSON line at `info` whose `event` field names it, with the `remediation` and its `target`: `finding.observed`, `finding.resolved`, `research.requested` (its `reason` is `new`, `retry`, `research-missing`, `re-evaluation`, `option-rejected`, `findings-changed`, `scan-changed`, `operator-updated`, `sources-changed` or `files-changed`), `research.started`, `research.scan`, `research.finished`, `analysis.requested`, `analysis.question` (the full prompt), `analysis.answer` (the decision, or the rejected answer), `remediation.decision`, `remediation.replayed` (a stored decision acting again after a policy change; `remediator_decisions_total` counts only new decisions), `remediation.phase`, `proposal.phase`, `trial.started`, `trial.finished` (the verdict, seconds, how each pod ended and permission error counts), `patch.phase`, `verification.phase`, `verification.check` (a check that starts passing or failing) and `verification.verdict` (`Passed`, `Failed` or `Inconclusive`, with the baseline time, the failed checks and the evidence). Logged text passes the same secret redaction as tool output, and proposals log changed files and keys without values. The dashboard reads these lines from Loki; its collapsed LLM usage row reads LiteLLM metrics for the key aliases in `key_alias`.

Metrics and `/healthz` have no authentication and listen on every pod address; `networkPolicy.enabled=true` limits who reaches them. `metrics.serviceMonitor.enabled=true` adds a ServiceMonitor; `dashboard.enabled=true` adds a Grafana dashboard ConfigMap labelled `grafana_dashboard: "1"` for the Grafana sidecar.

## Modules

Every capability sits behind a trait in `src/modules/<kind>/mod.rs`.

| Kind | Modules | Trait | Registered in |
|------|---------|-------|---------------|
| Sources | Kubescape, values audit | `Source` | `sources/mod.rs` `all()` |
| Platforms | Flux, Argo CD | `Platform` | `platforms/mod.rs` `all()`; `select()` picks by `platform` |
| Actions | image bump, image patch, values override, chart bump, hardening, network policy, exception, wait | `ActionModule` | `actions/mod.rs` `all()` |
| Network policy APIs | NetworkPolicy, CiliumNetworkPolicy | `PolicyApi` | `actions/network_policy/policies/mod.rs` `all()` |
| Analysts | OpenAI-compatible, kagent A2A | `Analyst` | `analysts/mod.rs` `build()` |
| Forges | GitHub | `Forge` | `forges/mod.rs` `build()` |
| Patchers | Copa Job | `Patcher` | `patchers/mod.rs` `select()` |
| Notifiers | Discord | `Notifier` | `notifiers/mod.rs` `notify()` |

A platform finds the files behind a workload (`locate()`) and reads a Helm release into one neutral form (`release()`): the chart, the values sources in the order they win, each with its file and the key its values sit under, the workloads of the release, and the place for a post-renderer patch or the reason there is none. Image locations, the values audit, the checks of a change and the command line work on that form, so they treat every chart and every platform alike: the values path of an image comes from the values and a render of the chart, never from the naming rules of one chart. A platform that cannot read all values of a release says why, and the release gets no hardening.

The network policy action builds the policy from the workload's Kubescape container profiles with a Rust port of the Kubescape storage generator, so it also works when the storage serves no `GeneratedNetworkPolicy` (`storage.disableVirtualCRDs`). It reads each profile by name in the workload's namespace and proposes nothing when a profile is larger than 5 MiB or the profiles record more than 1,000 neighbors, 10,000 ports or 10,000 addresses. It also proposes nothing when a policy of one of the network policy APIs already selects the pods; an API the cluster does not serve selects none. The port and its fixtures are under the Apache License 2.0; see `src/modules/actions/network_policy/NOTICE`.

Research takes its runtime evidence from the same profiles: it lists them by the workload label, which returns metadata only, and reads the newest profile of each container by name, at most 5 MiB. When a profile is larger or cannot be read, the research records no runtime facts and says why in its message.

Workloads are read by their structure, not by their kind: the pod template is `spec.jobTemplate.spec.template`, else `spec.template`, else the object itself when it is a `v1` Pod, and it must list containers. A change to the pod template of a custom resource is therefore tried and verified like one to a Deployment, and a custom resource with a `spec.containers` list of its own is no workload. A rollout is followed by the observed generation and the counts of updated, ready and available pods in the status; a custom resource whose status names no generation, or that has neither an update strategy nor a count of updated pods, is not verified. The chart lets the operator read the workload kinds of Kubernetes; for a custom kind bind a ClusterRole with `get` on it to the operator's service account. When a workload cannot be read or followed, the research message or the verification check says why.

The baseline of an image target is a Grype scan of the running digest. When the registry no longer serves that digest, as after upstream rebuilt the tag and deleted the old build, Grype reports `MANIFEST_UNKNOWN` or a 404 for the manifest; the baseline then comes from the Kubescape vulnerability manifest of that digest, read through the summary its finding names, at most 32 MiB, and the message says so. Other scan errors are retried. Newer tags and the rebuilt tag are still scanned as candidates, and a rebuild is pinned as `tag@digest`.

The values audit source reads every Flux HelmRelease and every Argo CD Application of this cluster that renders a chart, with the workloads they list in their status, and reports one finding per workload whose pod or containers miss a setting of the Pod Security restricted profile or common hardening: `seccompProfile.type: RuntimeDefault`, `runAsNonRoot`, a non-zero `runAsUser` and `runAsGroup`, `allowPrivilegeEscalation: false`, not privileged, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem`, no service account token, no host namespaces, host paths or host ports, and resource requests with a memory limit. The finding targets the release, so all workloads of a release share one Remediation, and the hardening action, which then leaves Helm-released workloads to it, researches them together:

- It pulls the chart, renders it with its `values.yaml` and the release values from the repository, merged the way the platform merges them, and runs the live post-renderers. A release whose chart cannot be pulled or rendered gets no option; the notes of its Research and one log line say why.
- An Argo CD Application takes part when it renders one chart from a chart repository with values from `valueFiles` in this repository or from the `valuesObject` of its own manifest. `parameters`, `fileParameters`, values kept as text and files elsewhere would win over a change or hide from it, so such an Application is refused with that reason, and so is a chart kept in Git, which has no package to render.
- It finds candidate keys in `values.yaml`, `values.schema.json` and the release values: security context maps (`securityContext`, `podSecurityContext`, `<component>.containerSecurityContext` and per-component maps below them), pod fields such as `automountServiceAccountToken` and `networkPolicy.enabled` switches. It renders each candidate with test values and keeps only keys that change the rendered security settings of the release's workloads and nothing else.
- It changes a setting only where the container profile is complete and shows the workload does not need what the setting takes away: no syscall RuntimeDefault blocks, no setuid helper, only default capabilities (the ones it uses are added back), writes only to volumes or `/tmp` (then with an emptyDir on `/tmp`), and no API server traffic or token reads before the token goes. A recorded peer counts as the API server when its address or range holds an address of the `kubernetes` Service or its endpoints, when it carries the name or labels of that Service, or when its port is 6443. A container that runs as a non-zero user without privilege escalation can never use a capability, so it loses all of them, including its `capabilities.add` entries, whatever the profile shows. Other workloads wait for their profile or go to an analyst with the reason.
- It prefers pod-level keys for `seccompProfile` and `runAsNonRoot`, keys outside YAML anchors and merge keys, and keys the release already sets. Every change is written to the repository copy, rendered again and kept only when the new render shows exactly the intended settings on the intended containers. A pod-level key takes `runAsGroup` only when the pod sets `runAsUser` or both come from the image, because a container runtime refuses a pod with a group and no user; the `schema` check of the gate refuses such a pod too.
- A setting no values key controls becomes one `spec.postRenderers` Kustomize patch per workload in the HelmRelease, unless the live HelmRelease has post-renderers its file does not have, or the setting belongs to a container of a custom resource, where such a patch would replace the whole container list. Argo CD runs no post-renderers, so there such a setting stays open and is named as a concern.
- The research offers the verified changes as one option without an analyst, and an analyst option that may also set the keys the renders proved, each limited to its scope: container or pod security context fields, pod fields or network policy switches.
- User and group ids come from evidence, never from the analyst: the rendered `runAsUser` (a container's own wins over the pod's) or, when the chart sets none, the numeric `USER` of the image config from the registry. `runAsGroup` is only ever that same id. An image `USER` of a numeric uid gives `runAsUser` and `runAsGroup` together; an image `USER` that already names a non-zero group, or a rendered `runAsGroup`, gives no id; a `USER` that is a name, root or missing, or an image config that cannot be read, gives no id either, and a note says why. Each security context key carries `runAsId`, the one id that fits every container it reaches, and a key whose containers disagree or have no id carries none.
- It corrects run-as ids it set itself. It reads the pull requests merged from the Remediation's own branch (`branchPrefix` plus the Remediation name; revert branches and forks do not count) and the diff of the release's values files in the commit the operator pushed, so it also knows pull requests merged before this check existed. That is the first commit of the pull request, written by the account that opened it; commits pushed to the branch later, and a pull request whose first commit is someone else's, set no keys of the operator. A `runAsUser`, `runAsGroup` or `fsGroup` key that such a pull request set and that still holds that value is checked against the evidence of a render without those keys; when the evidence gives a different id, the option sets it, and the pull request labels it as a correction of PR #N. Keys the owner set or changed later stay, and a key whose containers have no id or disagree stays with a note. When the merged pull requests cannot be read, nothing is corrected and a note says why.

To add a module:

1. Implement the kind's trait in a new file next to the existing modules, with unit tests.
2. Register it in that kind's `mod.rs`: add it to `all()`, or to the `match` in `build()`, `select()` or `notify()`.
3. If the policy selects it by `type`, `provider` or `platform`, add the variant in `src/api/policy.rs` and regenerate the CRDs: `cargo run -- crds > chart/crds/remediation.yaml`. CI fails when that file drifts from the code.

## Policy reference

One `RemediationPolicy` per operator, named by the `POLICY` setting (chart value `policyName`, default `default`), in the operator's namespace.

| Field | Default | Meaning |
|-------|---------|---------|
| `dryRun` | `true` | Gate and store diffs, open no pull requests. |
| `repository.provider` | `github` | Forge module. |
| `repository.owner`, `repository.name` | required | The GitOps repository. |
| `repository.baseBranch` | `main` | Branch the pull requests target. |
| `repository.pathPrefix` | `""` | Only files under this path are read and changed. |
| `repository.branchPrefix` | `remediation/` | Prefix of the pull request branches. |
| `repository.credentialsSecret` | `""` | Secret with `token`, or `app-id`, `installation-id` and `private-key` of a GitHub App. Empty reads a public repository anonymously, which works only with `dryRun: true`. |
| `platform` | `Auto` | `Auto`, `Flux` or `ArgoCD`; `Auto` uses every platform it detects. |
| `sources.kubescape.enabled` | `true` | Read Kubescape results. |
| `sources.kubescape.vulnerabilities` | `true` | Image vulnerability findings. |
| `sources.kubescape.posture` | `true` | Failed posture controls. |
| `sources.kubescape.postureMinimumSeverity` | `Medium` | Lowest control severity that counts. |
| `sources.valuesAudit.enabled` | `true` | Audit the security settings of every Helm release of the `platform`; workloads of these releases get no hardening of their own. |
| `sources.excludeNamespaces` | `[]` | Workloads in these namespaces are ignored. |
| `sources.seccompDefault` | `false` | The nodes run the kubelet with `seccompDefault`, so a container without a seccomp profile already gets RuntimeDefault; the values audit then neither reports nor sets seccomp profiles, and Kubescape controls that only set one are ignored. Proposals planned earlier lose their seccomp profile changes before their trial and pull request; one with nothing else left opens no pull request (Proposal `Unneeded`, Remediation `Clean`), and its open pull request is closed with a short comment. |
| `actions.imageBump`, `imagePatch`, `chartBump`, `valuesImageOverride`, `hardening`, `networkPolicy`, `exception` | `Propose` | `Disabled`, `DryRun` or `Propose`. `dryRun: true` turns every `Propose` into `DryRun`; `imagePatch` stays off without `patching`; `exception` stays `DryRun` without `applyExceptions`. |
| `actions.applyExceptions` | `false` | Opt-in to apply exceptions in the cluster without a review; until then an exception the analyst picks only shows in the Remediation status. |
| `patching.type` | `CopaJob` | Patcher module. |
| `patching.registryPrefix` | required | Registry path the patched images are pushed to; the packages must be public, because scans pull without credentials. |
| `patching.platform` | `linux/amd64` | Platform patched from a multi-platform base. |
| `patching.registryAuth.type` | `None` | `DockerConfigSecret` pushes with the `kubernetes.io/dockerconfigjson` Secret `registryAuth.secret` in the patch namespace; `None` pushes anonymously. |
| `patching.signing.secret` | none | Secret in the patch namespace with `cosign.key` and, if the key has one, `cosign.password`; the Job signs the final digest. |
| `patching.signing.transparencyLog` | `false` | Also upload the signature to the public Rekor log. |
| `patching.packageRepository` | `""` | Sets the `org.opencontainers.image.source` label, for example `https://github.com/<owner>/patched`, so GHCR links each package to that repository. |
| `patching.buildkitConfig` | `""` | ConfigMap in the patch namespace whose `buildkitd.toml` configures BuildKit, for example registry mirrors or plain-HTTP registries. |
| `patching.resources.cpu`, `memory`, `storage` | `2`, `4Gi`, `20Gi` | Limits of the BuildKit container and the size of its state volume. |
| `patching.ttlSecondsAfterFinished` | `86400` | How long finished Jobs stay for inspection. |
| `analysts[].name`, `endpoint` | required | Analyst name and URL: `https://`, or plain `http://` only to a cluster Service (`*.svc`, `*.svc.cluster.local`). |
| `analysts[].type` | `OpenAI` | `OpenAI` (chat completions, e.g. LiteLLM) or `Kagent` (A2A agent URL). |
| `analysts[].model` | none | Model name for OpenAI-compatible endpoints. |
| `analysts[].credentials` | none | `name` and `key` of a Secret holding the API key. |
| `analysts[].timeoutSeconds` | `300` | Time limit of one analysis. |
| `routing.defaultAnalyst` | first analyst | Analyst for ordinary decisions. |
| `routing.deepAnalyst` | `defaultAnalyst` | Analyst for options that need judgment, such as major updates or pod changes. |
| `limits.maxOpenPullRequests` | `5` | Open pull requests at once. |
| `limits.evaluationIntervalHours` | `24` | Re-evaluation of settled targets. |
| `limits.scanTimeoutSeconds` | `900` | One Grype scan. |
| `limits.verificationMinutes` | `30` | Longest wait after a merge for the change to be applied, and from that moment again for its pods to become ready. |
| `limits.verificationSoakMinutes` | `10` | How long the live pods with the change are watched before a verdict. The verification also fails when they still crash that long after the change was applied. |
| `limits.exceptionMaxDays` | `30` | Longest exception expiry. |
| `limits.patchTimeoutMinutes` | `60` | One patch build. |
| `trial.enabled` | `true` | Try every proposal in the cluster before its pull request opens; with `false` the gate alone decides, and containers that run as root and write to persistent volumes keep `CHOWN`, `DAC_OVERRIDE` and `FOWNER`. |
| `trial.timeoutSeconds` | `300` | Longest wait for both trial pods to settle, without the time their volumes take to be copied; a pod that is not ready by then counts as not ready. |
| `trial.readySeconds` | `30` | How long a pod must stay ready to count as healthy. |
| `trial.maxConcurrent` | `1` | Trials running at once; the others wait for a free slot. |
| `trial.copyLimitGi` | `10` | Largest claim a trial copies, in GiB, whatever its storage class; `0` copies none. |
| `trial.storageClassCopyLimitsGi` | `{}` | Exceptions from `trial.copyLimitGi` by storage class, for example `{block: 200}` for a class whose clones are copy-on-write and cost nothing, or `0` for one that must not be copied. |
| `notifications[]` | `[]` | `type: Discord` with `secret.name` and `secret.key` of the webhook URL. |

Changes of `dryRun`, `actions` or `patching` apply within seconds, also to targets that already settled. When the mode of its chosen action changes, a target in `DryRun`, or in `Waiting` because that action was disabled, acts again on its stored research and decision, without new research or analysis: with `Propose` it opens its pull request or applies its exception. If that research or analysis is gone, its message says the change applies at the next evaluation. A proposal still waiting to open its pull request becomes a dry run once its action is no longer `Propose`, and no pull request opens while the policy does not allow it; one that opened in the meantime is followed like any other. Open pull requests are never touched.

### Trials

With `trial.enabled` and `dryRun: false`, every proposal except a revert is tried in the cluster before its pull request opens: image bumps, patches, overrides and hardening alike.

1. The operator renders the pod templates of the workloads the change touches twice, from the base branch and with the change, the way the gate does: the Helm chart with the release values and post-renderers, or `kustomize build`. A change that touches no pod template needs no trial; one that touches more than ten workloads is not tried and opens no pull request.
2. Each pair becomes a `Trial` in the operator's namespace. The trial controller creates `<trial>-control` with the current template and `<trial>-candidate` with the changed one in the workload's namespace. They keep containers, images, commands, environment, resources, node selector, node affinity and tolerations, and ConfigMap, Secret, projected and downward API volumes. They lose what ties them to the real workload: its labels (they carry only `remediation.gucio1200.github.io/trial` and `trial-role`), service account tokens, also projected ones, service links, host ports, priority, pod affinity and spread constraints. They run with `restartPolicy: Never` and a deadline of `timeoutSeconds` plus two minutes, with copies or a check of the network policy an hour more, and are deleted once the verdict is in, when the Trial goes away and at operator start.
3. Both pods start on the workload's own files, because a change that takes rights away often breaks only there, for example when root loses `DAC_OVERRIDE` and the files belong to another user. Each pod gets its own clone of every persistent volume claim a container writes to: a generic ephemeral volume with the claim as data source and the same storage class, access modes and size. The pod owns its clones and Kubernetes deletes them with it, including the data; the claim itself is never mounted. Any CSI driver can make the clones: the provisioner the claim names must be a registered `CSIDriver`, because others ignore the data source and deliver an empty volume without an error, and its storage class must still belong to that driver and delete the volumes of deleted claims. Inline NFS volumes are mounted read-only. Claims that cannot be copied (a provisioner that is no CSI driver, a storage class with `reclaimPolicy: Retain` or with an unclaimed volume, which the cluster would give to the copy and delete with it, a claim that is not bound or is above `trial.copyLimitGi` or the limit of its storage class in `trial.storageClassCopyLimitsGi`), other volume types and claims the pod only reads become emptyDirs of at most 1 GiB. `status.volumes` says for each NFS volume and each volume a container writes to whether it was a `Copy`, `ReadOnly` or `Empty`, the last two with the reason. Copying may take up to an hour and does not count against `timeoutSeconds`; until then `status.reason` names the claims. When the driver refuses a copy, both pods start again with an empty volume in its place and the driver's answer as the reason. A driver that says it cannot clone is remembered for its storage class until the operator restarts, so later trials do not wait. Only a volume that the CSI provisioner made for the copy counts as one: when the cluster picks a volume that existed before, or another provisioner makes it, the pods start again the same way.
4. A container without a readiness or startup probe counts as ready as soon as its process runs, long before a slow application has started. When a Service selects the workload, the trial therefore adds a TCP readiness probe on the Service's target port to both pods: on the container that declares the port, or on the only container of the pod, and with several ports on the first TCP one. A container with its own readiness or startup probe keeps it and gets no other. The probe comes from the kubelet, so it works without any network. `status.control.ports` and `status.candidate.ports` list the checked ports and whether they opened.
5. A pod counts as healthy once it stayed ready for `readySeconds`. `Passed`: the candidate ends like the current version (ready, or completed), restarts no more often and logs no permission error (`permission denied`, `operation not permitted`, `read-only file system`, `readonly database`, failing capabilities and the like) that the current version does not log. `Failed`: the current version is healthy and the candidate is not. `Inconclusive`: the current version does not run in a trial pod either (for example without its network or when it must write to NFS), it restarted there by itself and the candidate did worse, the candidate is not scheduled, or the pod cannot be tried safely: host namespaces, host paths, privileged containers, capabilities a container does not have by default, devices, extended resources such as GPUs or resource claims. A port the trial added a probe for is different, because many applications open it only with their database or network: when the current version keeps running until `timeoutSeconds` without a restart and only that port stays closed, the trial judges the start alone. The candidate must then keep running as well, with no more restarts and no new permission error, and the pull request body says that the trial only covered the start. `Untested`: the candidate passed, but a container that runs as root and writes to a persistent volume would lose `CHOWN`, `DAC_OVERRIDE` or `FOWNER` and no copy of its data was tried.
6. Hardening offers a ladder of candidates and the proposal takes the strictest that passes: `strict` (the researched change, typically `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]` and `seccompProfile.type: RuntimeDefault`), `keep-startup-caps` (the same, but containers that drop ALL keep `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID`, which images that start as root and then switch user need) and `minimal` (only RuntimeDefault seccomp and dropping `NET_RAW`). Other actions have one candidate. When no candidate passes, no pull request opens and the Remediation says why. Hardening proposes nothing for workloads that cannot be tried.
7. `Inconclusive` opens no pull request, because a trial that proves nothing is no test: the Remediation waits with the reason and tries again at the next evaluation. An `Untested` candidate makes way for the next one; when none is left, the change waits the same way and is not rejected. With trials off the same rule decides from the pod templates alone.
8. A candidate that passed may still change `runAsUser`, `runAsGroup`, `fsGroup`, the capabilities or `readOnlyRootFilesystem` of a container that writes to a volume the trial did not copy. The pull request body then names the container, the volumes and the settings in a line that starts with `Not tested:`.
9. An open pull request is tried too when its candidate has no trial yet, or only one from an operator that did not record what it covered, for example after an operator upgrade. When its candidate fails, the next candidate replaces it on the same branch; when none passes, the operator closes the pull request with a neutral comment. A new change for an open pull request that fails its trial leaves the pull request with its earlier change, like a change the gate blocks.

Trial status keeps counts and at most three redacted excerpts of new permission errors; log text never reaches a pull request. The chart adds two guards. A ValidatingAdmissionPolicy that applies only to the operator's service account rejects pods without the trial labels, with a restart policy other than `Never`, without a deadline of at most two hours, with a service account token, host namespaces, a node name, ephemeral containers or resource claims, volumes other than ConfigMap, Secret, projected, downward API, emptyDir and image (with volume copies also read-only NFS and ephemeral volumes that clone a claim), privileged containers, capabilities a container does not have by default, host ports, devices or extended resources. The second guard cuts trial pods off the network: they reach nothing, not even DNS, and cannot write to the databases or APIs the real workload uses. On Cilium clusters a CiliumClusterwideNetworkPolicy puts every pod with the trial label in default deny both ways and allows only ingress from the node for probes. On other clusters the operator creates a NetworkPolicy that denies all traffic for the pods of one trial, in their namespace and before them, and removes it once they are gone; a trial without it does not start, and one whose policy disappears is stopped.

An app that runs twice on the same data must not reach its users, devices or peers, so trial pods get copies of claims and NFS only where they are cut off. A NetworkPolicy is accepted even when no network plugin enforces it, so on clusters without Cilium set `trials.networkPolicy.enforced: true` once you know that yours does. Some plugins apply a policy only a moment after a pod has started and leave the connections opened until then alone. With `enforced: true` every trial pod therefore starts with an init container from the operator's image, which lets the app start only after the operator's metrics port could not be reached for five seconds. When it still can be after a minute, the pods start again without data and without this check, and so do all later trials until the operator restarts; when the check cannot run, for example because the node cannot pull the image, only that trial goes without data. Two gaps remain there: NetworkPolicies only add up, so a trial gets no data when another policy of the namespace lets its pods through, and the node a pod runs on can always reach it and be reached.

### Verification

1. When the pull request opens, a `Verification` records a baseline every five minutes until the merge (`status.baseline`): failing Flux or Argo CD owners, the running pods, unfinished rollouts, pods that are not ready, crash or restarted in the last hour, the shapes of permission errors in the current pods' logs and the phrases they were searched for (counts and at most three redacted excerpts, never whole logs), the custom resources the workloads look after that are ready or were not ready within the last hour, and the admission webhooks whose Service selects the workload's pods. Later baselines read only the log lines since the last one and keep the shapes found before. It also renders the pod templates with the change, the way trials do, and keeps the fields the change sets, at most 40, to tell new pods from old ones, and a short hash of every field of the running pod templates, never its value, to notice other changes. Before a refresh is stored the operator asks the forge whether the pull request is still open; when it was merged already, or the forge does not answer, the earlier baseline stays. A pull request that ends without a merge takes its pending `Verification` with it.
2. After the merge the change counts as applied once the pod templates carry those fields or the expected images, or, for a change outside the pod templates, once its Flux or Argo CD owner applied it; a Flux Kustomization counts once it applied the revision of its source artifact, whatever later commits that artifact names. When the pull request carried another change than the baseline expected, the expected fields are dropped and the new pods are told by their changed template. It is live once every pod of the changed workloads carries it and is ready. Until then only `limits.verificationMinutes` from the moment it was applied decides: slow image pulls, volumes and starts, failed probes and crashes while a database restarts are no failure. Two things fail the change earlier, once `limits.verificationSoakMinutes` have passed since it was applied: a container that crashes again, and one that still cannot be created (`CreateContainerConfigError`, `InvalidImageName`) three minutes later.
3. Live pods soak for `limits.verificationSoakMinutes`. One rule covers all trouble: it fails the change only when it is still there three minutes after the soak, or three minutes after it began when that is later. Trouble is a container that is not ready, a container that crashes, a custom resource the workload looks after that is no longer ready (every object on its own, so objects that take turns do not add up), a webhook without a caBundle or ready endpoints, and `failed calling webhook` events from the third call that failed since the rollout while the webhook had ready endpoints. Calls that failed over three minutes count as still there, because silence does not show that a webhook works again. Trouble that ended before is only listed with the verdict, like other Warning events, but when a container of the changed workload restarted for another reason than its node, the verdict is `Inconclusive`. At the end all pods must be ready, otherwise the operator waits until the deadline, and the logs of the changed workloads may hold no permission error that their old pods did not log. A line counts as known when it differs only in numbers, ids or the name of its pod, or when the baseline did not search for its phrase yet. When only a part of the old logs is known, a new line counts once the same container logs it again three minutes later. For a CronJob the first Job created after the change must succeed; when no run is due before the deadline, the verification passes with a note. After a restart of the operator the soak, the deadline and the counts of restarts and failed webhook calls begin anew, so a power cut does not count against the change.
4. `Failed` needs a healthy baseline taken before the change, a change that was applied and reached the workload, and after that trouble as above, a failed Job, an owner error that names the change, pods that still crash after the soak time, or pods that do not become ready before the deadline, also when the owner has rolled the change back meanwhile. The operator then opens a revert pull request and rejects the option. The verdict is `Inconclusive` when the change was never applied, when its pods wait for a node or for an image the change does not set, or sit on a node that is down, when a pod is not ready at the end for another reason, or when nothing could be checked, because no changed workload is known or they run no pods. The same holds for trouble with another possible cause: the baseline was taken after the merge or was not healthy, the workload is not the changed one, the trouble began before the change was applied, another change reached the same pod template, the pods were rolled out less than a soak time before the baseline, the custom resource was not ready in the hour before the change either or somebody else changed it since the baseline, or the old logs do not show whether a permission error is new. A custom resource counts against the change only when it stopped being ready within four minutes after the change went live, the time a restarted controller needs to go through its objects (at any time for a kind whose status records the time of each check), the new pods reported no object of its kind ready on their own since, and no object it names, or that stopped being ready within a minute of it, has another possible cause; so a fault elsewhere that begins in those first minutes, before the new pods reported any object ready, still fails the change. Then the Remediation settles in `Unverified`, a notification names the reason and the evidence, and nothing is reverted or rejected. `status.evidence` lists the baseline, when the change was applied and went live, and what was noted.
5. The operator checks an open revert pull request every minute. Closing it keeps the change: the Remediation settles in `Unverified` and the option is no longer rejected. A rejection left by an older verification that failed only because a Flux Kustomization never reported the merged commit, although it had applied its source artifact, is forgotten once, as soon as its owners are Ready on their newest artifact and the workloads are healthy, so the option can be proposed again.

A workload looks after the custom resources whose status its service account may write. While the pull request is open, the operator takes every kind with a status that is not built into Kubernetes from API discovery and asks the API server with SubjectAccessReviews whether the account may update or patch that status, in the workload's namespace and in all of them. It asks once a day and keeps the answer in `status.baseline.survey`, so after the merge nothing is reviewed and a change that takes the account, its token or its rights away is still checked against what the workload looked after before. A baseline recorded by an earlier version of the operator has no survey; then custom resources are not checked and `status.evidence` says so. The condition `Ready` counts, or `Available` for a kind without it, for at most 1000 objects that were ready before the merge. An account that may write every status tells nothing, so nothing is checked for it, and objects whose status another workload of the namespace with the same right writes belong to that workload. Kinds the operator may not or cannot list are named once in `status.evidence` and do not change the verdict; `customResources` in the chart opens them.

### Patch Jobs

Each Patch generation gets one Job in the patch namespace (chart value `patchJobs.namespace`, default `remediator-patch`). BuildKit runs rootless in a native sidecar (an init container with `restartPolicy: Always`): its startup probe holds the patch container until the daemon answers, and the kubelet stops it once Copa is done, so the Job completes. The patch container runs the operator image with `remediator patch-image`:

1. `crane` resolves the `patching.platform` image of the pinned base and checks its config.
2. `copa patch --push` updates the OS packages and pushes `<registryPrefix>/<registry>/<repository>:<tag>-patched`, for example `ghcr.io/example/patched/docker.io/library/python:3.15-alpine-patched`. A base with no updates pushes nothing and ends as `NothingToPatch`.
3. With `packageRepository`, `crane mutate` sets the source label and retags the result.
4. With `signing`, `cosign sign --key` signs the final digest, offline unless `transparencyLog` is set.

The container writes the digest, or the error with the tool output, to its termination message, and the operator records it in the Patch status before it scans the base and the patched image with Grype. A missing vulnerability database keeps the Patch in `Scanning`, however long it takes; other scan errors are retried until `limits.patchTimeoutMinutes` passes. A failed Job reports the tool error, or the BuildKit log when BuildKit never started; BuildKit restarting three times or an image that cannot be pulled for ten minutes stops the Job early.

The operator hands every value to the Job as a separate argument, never through a shell. A Patch fails before any Job exists when its base is not `host[:port]/path@sha256:<digest>`, its target is not `host[:port]/path:tag`, the platform is not `os/arch[/variant]` or `packageRepository` is not an https URL; the patch container checks them again. Both checks use the image reference grammar of the whole operator: a DNS name or a bracketed IPv6 address as the host, a port from 1 to 65535, OCI path components, at most 255 characters before the tag or digest, and the reference written in full, as the operator prints it.

The Job runs with `backoffLimit: 0`, `activeDeadlineSeconds` from `limits.patchTimeoutMinutes`, `ttlSecondsAfterFinished`, no service account token and resource limits. The patch container drops every capability on a read-only root filesystem. BuildKit runs as user 1000 with the seccomp and AppArmor profiles `Unconfined`, which the `privileged` Pod Security level allows, so the chart labels only the patch namespace that way; the operator's namespace stays `restricted`. Rootless BuildKit also needs unprivileged user namespaces on the nodes: `user.max_user_namespaces` above 0, which Talos sets to 0 by default.

Registry credentials are a docker config Secret, the format `docker login` writes and `kubectl create secret docker-registry` creates, used by Copa, BuildKit, crane and cosign. GHCR accepts a personal access token (classic) with `write:packages`; it documents no GitHub App installation tokens for packages, so the operator does not mint them.

```sh
kubectl -n remediator-patch create secret docker-registry ghcr-push \
  --docker-server=ghcr.io --docker-username=<user> --docker-password=<classic token>
cosign generate-key-pair k8s://remediator-patch/cosign-key
cosign verify --key k8s://remediator-patch/cosign-key --insecure-ignore-tlog \
  ghcr.io/example/patched/docker.io/library/python@sha256:<digest>
```

Operator settings are environment variables; the chart sets `POLICY`, `BUILD` (the operator image, which marks the build that wrote each pull request), `CONTROLLERS`, `METRICS_PORT`, `PATCH_NAMESPACE`, `PATCH_RUNNER_IMAGE` (the operator image), `PATCH_BUILDKIT_IMAGE`, `TRIAL_VOLUME_COPIES` (`true` runs trials on clones of the claims and on read-only NFS), `TRIAL_NETWORK_POLICY` (`true` creates a NetworkPolicy for every trial) and `TRIAL_PEER_ADDRESS` (the address of the operator's pod, which trial pods check that they cannot reach), and `extraEnv` sets the rest: `POLICY` (`default`), `CONTROLLERS` (comma-separated subset of `sources,policy,remediation,research,analysis,patch,proposal,trial,verification`; empty runs all), `RESYNC_SECONDS` (`900`, at least `60`), `METRICS_PORT` (`8080`), `GRYPE_PATH` (`grype`), `HELM_PATH` (`helm`), `KUSTOMIZE_PATH` (`kustomize`), `WORK_DIR` (`/tmp/remediator`).

## Safety

- Dry run by default: nothing reaches the repository until `dryRun: false`.
- Gate checks: every proposal is re-applied on the latest base branch and each check lands in `status.gate`; a failed check blocks the pull request and rejects the option, except when nothing but hostnames of the cluster stands in the way (see public repositories): then the Remediation waits and its next evaluation checks the change again. A new change for a target whose pull request is still open updates that pull request; if the new change fails a check or the policy holds it back, the pull request keeps its previous change, the operator keeps following it and the message says why. Its status then sets `earlierChange`. Once the repository has that earlier change, for example because a person made it by hand, the operator closes the pull request with a neutral comment, which rejects nothing. When such a pull request is merged, also while the new change is still tried, waits for a slot or is about to go out, its rollout is verified like any other; a failure opens a revert but rejects no option, and new research follows the verdict. When a person closes it, the operator rejects the earlier change it showed, not the new one, and new research starts at once.
- Closed pull requests stay closed: when a person closes a pull request without merging it, the operator rejects what that pull request changed, and the option of the Remediation when the pull request contains it. It reads both from the closed pull request, never from a plan it has made since. Right before the operator updates or closes a pull request, it reads its state again: one that was merged meanwhile is verified, and one that a person closed counts as closed by that person. `status.rejections` of the Remediation keeps the file, document and YAML path of every setting the pull request changed with the values it added, or the ones it removed when it added none; a single value and a list with that value are the same, and the order of a list does not count. When a proposal of any Remediation would put every setting of a closed pull request in place, alone or with others, no pull request opens or changes: the proposal ends as `Repeated` and the Remediation waits with `No pull request:` and the number of the closed one. The check runs before a trial starts. A weaker candidate that would do so after a stricter one failed its trial or could not be tested is skipped. A change that leaves out some of those settings or gives them other values may still be proposed. A pull request that the operator or another bot closed rejects nothing. A Remediation whose options were rejected before the operator recorded changes looks up the closed pull requests of its branch once, records their changes and lifts the rejection of an option when the pull request its history names for it does not contain that option. Deleting the Remediation forgets its rejections; the next sync of the findings creates it again.
- Pull requests open only for a current plan: right before one opens or is updated, the operator compares the plan with the findings, the `sources` of the policy, its own build and the files beside the target (`status.filesHash` of the Research). When one of them changed, nothing opens (Proposal `Outdated`) and the target is researched again first; a plan that comes back unchanged opens its pull request without a second trial, and one that does not come back ends as Proposal `Unneeded`. A change the repository already has also ends as `Unneeded`, with the Remediation `Clean` and no rejection.
- Open pull requests stay current: when the findings of a target with an open pull request change, another operator build wrote it (`status.build` against `BUILD`), or the `sources` of the policy changed since it was planned (`status.sources`), the operator researches the target again and puts the result into the same pull request; a result with the same files adds no commit. When nothing is left to propose, it closes the pull request with a neutral comment and settles the target without rejecting the option; when the new research fails or cannot find the target in the repository, no finding names the target any more, or the pull request was merged or closed meanwhile, it keeps following the pull request as it is. While the new option is chosen and its image is built, `status.proposedDecision` keeps the option of the open pull request, so a merge or a closing in that time counts for what the pull request contains. A new plan the policy allows only as a dry run never takes over an open pull request: the pull request stays while the option it was opened for is still offered, and is closed otherwise. The operator never overwrites the work of others: once someone else committed to the branch, the pull request stays as it is; merging the base branch into it or rebasing it on GitHub does not count.
- Public repositories: pull request titles and bodies say only what changes, built from image and chart names, versions, workload names, setting keys and release-note links. Image bumps, patches, overrides and hardening check each field against a grammar, and hardening shows settings and values as inline code, so they cannot mention people or add links. A sanitizer that strips invisible characters and normalizes Unicode then screens titles, bodies, branch names and added lines for advisory ids, severity words and counts, IP addresses and internal hostnames, which stay in the in-cluster status. A hostname is internal when it ends like the usual private names (`.local`, `.lan`, `.internal`, `.svc` and the like) or when it is, or lies below, a name the cluster itself has: `<service>.<namespace>` of every Service and the hosts of Ingresses and HTTPRoutes, where a wildcard host stands for its domain, but not for a bare top-level domain, read every five minutes. Nothing is proposed before these names were read once, and the messages of the Remediation and its Analysis name the right that is missing; a failed refresh keeps the last ones. A name of the cluster that a changed file already contains is no news to the readers of that repository and passes. So do the names a change is about: the image it starts from, the one it moves to, also in a registry the cluster serves, API groups (`apiVersion`) and the prefixes of label and annotation keys. The operator takes them from the option and from the structure of the YAML, never from text, so the same name in a summary, a label value or an annotation value is refused.
- Valid manifests only: after the render check the gate renders what the change touches, the Helm chart with the release values and post-renderers or `kustomize build`, before and after the change, and its `schema` check refuses fields and types that Kubernetes would reject in a workload, the pod template of a custom resource, Service, ServiceAccount, ConfigMap, PersistentVolumeClaim, NetworkPolicy, Ingress, PodDisruptionBudget, RBAC object or HorizontalPodAutoscaler, such as `allowPrivilegeEscalation` in a pod security context; problems the base branch already has do not count. An open pull request that is tried again, for example after an operator upgrade, is closed when its change fails this check. The values audit refuses such a render as well, and the trial controller parses pod templates strictly: a candidate pod that adds unknown fields fails its trial instead of losing them.
- Analyst changes only tighten: a change an option offers comes back with its offered value, and other hardening changes must sit under a key the chart renders proved for that scope (or, in a manifest, be a security setting of its pod spec, with container-only fields such as `allowPrivilegeEscalation`, `privileged`, `readOnlyRootFilesystem` and `capabilities` only under one of its `containers`) and match an allow-list per setting, such as `privileged: false`, `allowPrivilegeEscalation: false`, `runAsUser`, `runAsGroup` and `fsGroup` only as the `runAsId` of their key, `capabilities.drop` with `ALL` or `seccompProfile.type: RuntimeDefault`; `privileged: false` is dropped where nothing runs privileged, and mappings and other keys are refused.
- Nothing merges by itself: the operator opens pull requests and a person merges them; a rollout failure the change caused gets a revert pull request, which also waits for review, and a failure it cannot pin on the change gets a notification and no revert.
- Exceptions stay in the cluster: the exception action applies a Kubescape `ClusterSecurityException` labelled `remediation.gucio1200.github.io/remediation=<name>`, with an expiry of at most `limits.exceptionMaxDays`, and never commits it. The chart grants that only with `exceptions.enabled=true`, and the operator applies one only with `actions.applyExceptions: true`. An exception also needs Kubescape relevancy data with no relevant critical or high findings, and a complete runtime profile in which no serious OS package is loaded; packages outside the OS always count as loaded.
- Least privilege: read-only access to workloads, network objects, GitOps objects and Kubescape results, and for verification to events, pod logs, EndpointSlices, webhook configurations and the custom resources that installed operators publish for viewers (`customResources.viewerRoles`); it may ask the API server what a service account may do; writes only to its own resources and events in its namespace; Secrets only by name. The only pods it creates are trial pods, which the admission policy above holds to the trial shape. With volume copies it also reads PersistentVolumeClaims by name; it never creates or deletes one itself. Trial pods can mount the ConfigMaps and Secrets of the workload's namespace and clones of its claims, so whoever holds the operator's token can read them; `trials.volumeCopies.enabled: false` takes the clones away.
- Viewer rights have a price: they grow with every operator you install, cover whatever its published role names, and a custom resource can hold a credential in plain text. The operator lists only kinds that are not built into Kubernetes and keeps only their names, conditions and last writer; `customResources.viewerRoles: false` takes the rights away.
- Tried before proposed: a change that keeps the workload from starting, makes it restart or adds permission errors in a trial on copies of its data opens no pull request, and what a trial could not cover is named in the pull request.
- Rights for trials: with volume copies the operator also reads StorageClasses and CSIDrivers by name and lists PersistentVolumes. On clusters without Cilium it also creates and deletes NetworkPolicies, which a second admission policy holds to the policies of trials that deny all traffic.
- Registry credentials only in patch Jobs: the operator scans images, including patched ones, anonymously, so patched images must live in public packages; push credentials and the signing key stay in Secrets of the patch namespace, mounted only into the patch container.
- Patch Jobs are isolated: in the patch namespace the operator may create and delete Jobs, read their pods and logs, and read only the Secrets the policy names.
- Bounded outbound calls: analysts, Helm repositories and registries need https (plain http only to a cluster Service for analysts and Helm repositories), registry token services and redirects must be https, name no user and lead to the registry's own host or only to public addresses (to private ones within its domain only when the registry itself has no public address; behind an HTTPS proxy, which resolves names itself, only literal addresses can be checked), and registry, analyst and Helm index responses and tool output have size limits.
- Contained renders: `kustomize build` runs with `LoadRestrictionsRootOnly`, so a kustomization reads files only inside its own directory, and tool errors are redacted before they reach a status.

## Chart

| Value | Default | Meaning |
|-------|---------|---------|
| `image.repository`, `image.tag`, `image.digest` | `ghcr.io/gucio1200/remediator`, appVersion, none | Image; published charts pin the digest. |
| `policyName` | `default` | Policy the operator reads. |
| `policy` | `{}` | Policy spec rendered as a RemediationPolicy. |
| `secrets` | `[]` | Extra Secret names the operator may read. |
| `controllers` | `[]` | Subset of controllers to run; empty runs all. |
| `logLevel` | `info` | `RUST_LOG` filter. |
| `exceptions.enabled` | `false` | Allow ClusterSecurityException writes. |
| `customResources.viewerRoles` | `true` | Read the custom resources that operators publish for viewers: a ClusterRole that aggregates the roles labelled `rbac.authorization.k8s.io/aggregate-to-view: "true"`, without the ones built into Kubernetes. Kubernetes lets only a cluster admin create such a role; `false` leaves it out. |
| `customResources.apiGroups` | `[]` | More API groups whose custom resources may be read (`get`, `list`), for the kinds a verification names as not checked. The core group and wildcards are refused. |
| `trials.enabled` | `true` | Grant creating and deleting trial pods and reading their logs; `false`, or `trial.enabled: false` in `policy`, drops those rights and the two guards and turns trials off in the rendered policy. |
| `trials.admissionPolicy.enabled` | `true` | ValidatingAdmissionPolicy that holds the operator's pods to the trial shape and its NetworkPolicies to those that cut off a trial. |
| `trials.networkPolicy.enabled` | `true` | Cut trial pods off the network: with one CiliumClusterwideNetworkPolicy when the cluster serves the Cilium API, otherwise with a NetworkPolicy per trial, which the operator may then create and delete. |
| `trials.networkPolicy.enforced` | `false` | States that the network plugin enforces NetworkPolicies; every trial pod then checks it before its app starts. Without it trials copy no data on clusters that do not serve the Cilium API. |
| `trials.volumeCopies.enabled` | `true` | Run trial pods on clones of the claims they write to and on read-only NFS, and grant reading PersistentVolumeClaims, PersistentVolumes, StorageClasses and CSIDrivers; only where trial pods are cut off the network, see `trials.networkPolicy`. |
| `patchJobs.enabled` | `false` | Render the patch namespace RBAC even when `policy.patching` is not in the values. |
| `patchJobs.namespace` | `remediator-patch` | Namespace of the patch Jobs and their Secrets. |
| `patchJobs.createNamespace` | `true` | Create that namespace with the `privileged` Pod Security level. |
| `patchJobs.secrets` | `[]` | Extra Secret names in the patch namespace the operator may read, for a policy kept outside the chart. |
| `patchJobs.buildkitImage` | `moby/buildkit` rootless, pinned | BuildKit image of the patch Jobs; Renovate updates it. |
| `resources` | 100m and 1Gi requested, 6Gi limit | A Grype scan peaked at 2.6 GiB for a 2 GiB compressed image and at 5.1 GiB for a 7 GiB one. The operator runs two scans at once, and running out of memory restarts the whole container. |
| `storage.tmpSizeLimit` | `16Gi` | emptyDir for the unpacked layers of the images being scanned, two at a time: 5.9 GiB for a 2 GiB compressed image, 18.6 GiB for a 7 GiB one. Going over evicts the pod. |
| `storage.cacheSizeLimit` | `16Gi` | emptyDir for the Grype database (3.5 GiB). An update keeps the old copy until the new one is in place, and two scans updating at once peaked at 10.6 GiB. |
| `metrics.serviceMonitor.enabled` | `false` | ServiceMonitor for the Prometheus Operator. |
| `dashboard.enabled` | `false` | Grafana dashboard ConfigMap. |
| `networkPolicy.enabled` | `false` | NetworkPolicy: ingress only to the metrics port, egress only to DNS, port 443 and the API server. |
| `networkPolicy.metricsFrom` | `[]` | Peers allowed to scrape metrics; empty allows every source. With `trials.networkPolicy.enforced` trial pods are added, because their check needs the port. |
| `networkPolicy.apiServerPort` | `6443` | Port the API server endpoints listen on. |
| `networkPolicy.extraEgress` | `[]` | More egress rules, for example to an in-cluster analyst on plain http. |

Helm does not upgrade CRDs; after an upgrade apply the ones of the new chart version, or let Flux do it with `install.crds` and `upgrade.crds` set to `CreateReplace`.

```sh
helm show crds oci://ghcr.io/gucio1200/charts/remediator --version <version> | kubectl apply --server-side -f -
```

## Build and release

```sh
docker build -t remediator .
docker run --rm remediator crds
docker run --rm -v "<gitops checkout>:/repo:ro" remediator plan --image ghcr.io/example/app:1.0.0@sha256:<digest> --repo /repo
docker run --rm -v "<gitops checkout>:/repo:ro" remediator audit --repo /repo --release <namespace>/<release>
```

`audit` prints what the values audit finds and proposes for each release, named like its HelmRelease or Application; `--cluster` reads the live release and the container profiles with the current kubeconfig, otherwise it assumes no runtime evidence; `--seccomp-default` does what `sources.seccompDefault` does; `--github OWNER/NAME` reads the pull requests merged from each release's remediation branch (`--branch-prefix`, default `remediation/`) to show the run-as ids they set and their corrections, with the token in `GITHUB_TOKEN` when it is set and anonymously otherwise. It also names the repository of the checkout, which an Application needs when a source of it points back to that repository.

`.github/workflows/ci.yaml` runs `cargo test` and the CRD drift check on pull requests. Pushes to `main` publish `ghcr.io/<owner>/remediator:<short sha>` and `:main`, signed keyless with cosign, and the chart to `oci://ghcr.io/<owner>/charts/remediator` with the image digest pinned. Each build publishes the chart as `Chart.yaml`'s major and minor plus the workflow run number, so every version is new and Renovate can follow it.

```sh
cosign verify ghcr.io/gucio1200/remediator:main \
  --certificate-identity https://github.com/gucio1200/remediator/.github/workflows/ci.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
