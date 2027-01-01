# Find

Sources report problems, and everything about one target ends up in one `Remediation`.

## Targets

A target is one of three things:

- an image repository, for vulnerable packages;
- a workload, for failed posture controls;
- a Helm release, for security settings its values leave open.

`spec.findings` of the Remediation lists what was found: the source, the kind, the image, the workloads, the vulnerabilities by severity and the failed controls. A finding that three scans in a row no longer report leaves the list; that of an image leaves at once when the source reports another image for all of its containers. When a source gives no answer, its findings stay as they are.

`sources.excludeNamespaces` of the policy leaves workloads out. The pods of its own trials and the Jobs that build its patched images never count, although a scanner reports them like any other workload.

A target without findings keeps its state for a day, in case it comes back. Then it is `Done`, `Clean`, and after seven days its Remediation is removed.

## Sources

### Kubescape

Reads the vulnerability and configuration scans the Kubescape operator stores in the cluster: vulnerable images, and failed posture controls from `postureMinimumSeverity` up.

### Values audit

Reads every Flux HelmRelease, and every Argo CD Application of this cluster that renders a chart, with the workloads they list in their status. It reports the workloads that miss a setting of the Pod Security restricted profile or common hardening:

- `seccompProfile.type: RuntimeDefault`
- `runAsNonRoot`, a non-zero `runAsUser` and `runAsGroup`
- `allowPrivilegeEscalation: false`, not privileged, `capabilities.drop: [ALL]`
- `readOnlyRootFilesystem`
- no service account token, no host namespaces, host paths or host ports
- resource requests and a memory limit

The release is the target, so all workloads of a release share one Remediation. Workloads of an audited release get no hardening of their own.

An Argo CD Application takes part when it renders one chart from a chart repository with values from `valueFiles` in this repository or from the `valuesObject` of its own manifest. `parameters`, `fileParameters`, values kept as text and files elsewhere would win over a change or hide from it, so such an Application is refused with that reason. So is a chart kept in Git, which has no package to render.

### Own changes

Looks back at the pull requests of the operator that were merged. A Helm release is reported when one of them made a root filesystem read-only and a container of the release still has a read-only root without a writable `/tmp`. The [correction](decide.md) then concerns only the containers that pull request changed, so your own settings stay. This source runs with the values audit while the action `hardening` is not `Disabled`.

## Workloads

Workloads are read by their structure, not by their kind. The pod template is `spec.jobTemplate.spec.template`, else `spec.template`, else the object itself when it is a `v1` Pod, and it must list containers. A change to the pod template of a custom resource is therefore tried and checked like one to a Deployment.

The chart lets the operator read the workload kinds of Kubernetes. For a custom kind, bind a ClusterRole with `get` on it to the operator's service account.
