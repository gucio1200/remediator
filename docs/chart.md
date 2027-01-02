# Chart

`oci://ghcr.io/gucio1200/charts/remediator`. With the policy in the values (`policy:`), the chart renders it and grants the Secrets it names; `secrets` is only for a policy kept outside the chart.

## Values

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
| `trials.enabled` | `true` | Grant creating and deleting trial pods and reading their logs; `false`, or `trial.enabled: false` in `policy`, drops those rights and the guards and turns trials off in the rendered policy. |
| `trials.admissionPolicy.enabled` | `true` | ValidatingAdmissionPolicy that holds the operator's pods to the trial shape and its NetworkPolicies to those that cut off a trial. |
| `trials.looks.enabled` | `true` | Open the pages of the app in its trial pods and list the files it writes, with a helper container in the pod. Without it no root is made read-only. Grants adding such containers, which a ValidatingAdmissionPolicy limits to trial pods and the operator's own image; it needs `trials.admissionPolicy.enabled`. |
| `trials.networkPolicy.enabled` | `true` | Cut trial pods off the network: with one CiliumClusterwideNetworkPolicy when the cluster serves the Cilium API, otherwise with a NetworkPolicy per trial, which the operator may then list, create and delete. |
| `trials.networkPolicy.enforced` | `false` | States that the network plugin enforces NetworkPolicies; every trial pod then checks it before its app starts. Without it trials copy no data on clusters that do not serve the Cilium API. |
| `trials.volumeCopies.enabled` | `true` | Run trial pods on clones of the claims they write to and on read-only NFS, and grant reading PersistentVolumeClaims, PersistentVolumes, StorageClasses and CSIDrivers; only where trial pods are cut off the network, see `trials.networkPolicy`. |
| `patchJobs.enabled` | `false` | Render the patch namespace RBAC even when `policy.patching` is not in the values, with the right to create Secrets there that `patching.packageWorkflow` needs. |
| `patchJobs.namespace` | `remediator-patch` | Namespace of the patch Jobs and their Secrets. |
| `patchJobs.createNamespace` | `true` | Create that namespace with the `privileged` Pod Security level. |
| `patchJobs.secrets` | `[]` | Extra Secret names in the patch namespace the operator may read, for a policy kept outside the chart. |
| `patchJobs.buildkitImage` | `moby/buildkit` rootless, pinned | BuildKit image of the patch Jobs; Renovate updates it. |
| `resources` | 100m and 1Gi requested, 6Gi limit | A Grype scan peaked at 2.6 GiB for a 2 GiB compressed image and at 5.1 GiB for a 7 GiB one. The operator runs two scans at once, and running out of memory restarts the whole container. |
| `storage.tmpSizeLimit` | `16Gi` | emptyDir for the unpacked layers of the images being scanned, two at a time: 5.9 GiB for a 2 GiB compressed image, 18.6 GiB for a 7 GiB one. Going over evicts the pod. |
| `storage.cacheSizeLimit` | `16Gi` | emptyDir for the Grype database (3.5 GiB). An update keeps the old copy until the new one is in place, and two scans updating at once peaked at 10.6 GiB. |
| `metrics.serviceMonitor.enabled` | `false` | ServiceMonitor for the Prometheus Operator. |
| `metrics.prometheusRule.enabled` | `false` | PrometheusRule with the [alerts](status.md#alerts). They need the ServiceMonitor. |
| `metrics.prometheusRule.reportHours` | `36` | Age of the scanner's reports that raises an alert; set it above the time between two scheduled scans. |
| `metrics.prometheusRule.phaseHours` | `24` | Time a target may spend in one step before an alert. |
| `metrics.prometheusRule.pullRequestHours` | `72` | Time a pull request may stay open before an alert. |
| `dashboard.enabled` | `false` | ConfigMap with both Grafana dashboards, for the Grafana sidecar. |
| `networkPolicy.enabled` | `false` | NetworkPolicy: ingress only to the metrics port, egress only to DNS, port 443, the API server and, with `networkPolicy.pages`, pods. |
| `networkPolicy.metricsFrom` | `[]` | Peers allowed to scrape metrics; empty allows every source. With `trials.networkPolicy.enforced` trial pods are added, because their check needs the port. |
| `networkPolicy.apiServerPort` | `6443` | Port the API server endpoints listen on. |
| `networkPolicy.pages` | `true` | Allow TCP to the pods of every namespace, so that a check can [open the web pages](check.md#web-pages) of a changed workload. Without it no page is compared. |
| `networkPolicy.extraEgress` | `[]` | More egress rules, for example to an in-cluster analyst on plain http. |

The usual values work too: `image.pullPolicy`, `imagePullSecrets`, `nameOverride`, `fullnameOverride`, `serviceAccount.*`, `podAnnotations`, `podLabels`, `priorityClassName`, `nodeSelector`, `tolerations`, `affinity`, `metrics.port`, `metrics.serviceMonitor.interval`, `metrics.serviceMonitor.labels`, `metrics.prometheusRule.labels` and `dashboard.annotations`.

## Upgrades

Helm does not upgrade CRDs. Apply the ones of the new version yourself, or let Flux do it with `install.crds` and `upgrade.crds` set to `CreateReplace`.

```sh
helm show crds oci://ghcr.io/gucio1200/charts/remediator --version <version> | kubectl apply --server-side -f -
```

The operator converts what the version before stored when it starts, before any step runs. Pull requests, rejections and settled answers stay. Do not skip `0.1.154`: it still looks up what older closed pull requests changed, and the versions after it do not.

### Seven phases and no `Finding` objects

- `status.phase` of a Remediation has seven values, and `status.reason` says why. Queries on the old values, such as `Proposed`, `Verified` or `Unmanaged`, need the new names from [status.md](status.md#phases-and-reasons). The metrics `remediator_remediations` and `remediator_transitions_total` have the label `reason` too.
- Findings live in `spec.findings` of the Remediation. Helm and Flux leave the old kind in the cluster; remove it once the new version runs:

  ```sh
  kubectl delete crd findings.remediation.gucio1200.github.io
  ```

- You can go back to the version before, together with its CRDs. It keeps pull requests and rejections, checks every target again whose state it cannot read, and starts the history anew.

### `policy.patching.packageWorkflow`

The workflow used to create an empty package, and the Job pushed the image with `registryAuth`. Now the workflow [publishes the image](try.md#a-workflow-that-publishes), and the Job needs no login:

- To publish through the workflow, add the new one to `packageRepository` under another file name and let the GitHub App write the Contents there. Then name that file in `packageWorkflow` and remove `registryAuth` and `signing`.
- To keep the push of the Job, remove `packageWorkflow`. The package then has to exist and to be public before the first pull request.

### `policy.actions.networkPolicy`

The operator no longer proposes network policies for your apps, and the setting is gone. Remove it from your values.

## Operator settings

The chart sets these environment variables; `extraEnv` adds or overrides them.

| Variable | Default | Meaning |
|----------|---------|---------|
| `POLICY` | `default` | Name of the policy. |
| `CONTROLLERS` | all | Comma-separated subset of `sources`, `policy`, `remediation`, `research`, `analysis`, `patch`, `proposal`, `trial`, `verification`. |
| `RESYNC_SECONDS` | `900` | Pause between two scans of the sources, at least `60`. |
| `BUILD` | set by the chart | The operator image; it marks which build wrote a pull request. |
| `METRICS_PORT` | `8080` | Port of `/metrics` and `/healthz`. |
| `PATCH_NAMESPACE`, `PATCH_RUNNER_IMAGE`, `PATCH_BUILDKIT_IMAGE` | set by the chart | Namespace and images of the patch Jobs. |
| `TRIAL_VOLUME_COPIES` | set by the chart | `true` runs trials on clones of the claims and on read-only NFS. |
| `TRIAL_LOOKS` | set by the chart | `true` opens the pages of the app in its trial pods and lists the files it writes. |
| `TRIAL_NETWORK_POLICY` | set by the chart | `true` creates a NetworkPolicy for every trial. |
| `TRIAL_PEER_ADDRESS` | set by the chart | Address of the operator, which trial pods check that they cannot reach. |
| `GRYPE_PATH`, `HELM_PATH`, `KUSTOMIZE_PATH` | `grype`, `helm`, `kustomize` | Programs. |
| `WORK_DIR` | `/tmp/remediator` | Directory for temporary files. |
