# Try

A change goes through three gates before you see it: checks against the repository, a trial in the cluster, and the limit of open pull requests.

## Checks

The change is applied again to the latest base branch, and every check lands in `status.gate` of the Proposal:

| Check | It passes when |
|-------|----------------|
| `paths` | Every changed file is below `repository.pathPrefix` and none belongs to the code host itself, such as its pipelines. |
| `replacements`, `values` | Every planned edit still matches the file. |
| `yaml`, `not-empty` | The changed files parse, and something changes. |
| `public-text`, `public-files` | Title, body, branch and added lines are safe to publish, see [safety.md](safety.md#public-repositories). |
| `secrets` | No secret-like text is added. |
| `render` | `kustomize build` still works for every directory that holds a changed file. |
| `schema` | The rendered workloads have no field or type that Kubernetes would refuse. Problems the base branch already has do not count. |

A failed check rejects the option and the next one gets its turn. The exception is a hostname of your cluster in a public repository: then the target waits and is checked again at its next evaluation.

## Trials

With `trial.enabled` and `dryRun: false`, every proposal except a revert runs in the cluster before its pull request opens.

1. **Two pods.** The pod template is rendered from the base branch and with the change. `<trial>-control` runs the current version and `<trial>-candidate` the changed one, in the namespace of the workload. A change that touches no pod template needs no trial; one that touches more than ten workloads is not tried and opens no pull request.
2. **Cut off.** Both pods lose what ties them to the real workload: its labels, service account tokens, service links, host ports, priority and spread rules. They reach no network, not even DNS, so they cannot write to the databases or APIs of the real workload.
3. **On copies of the data.** A change that takes rights away often breaks only on real files. Every claim a container writes to is cloned by its CSI driver, and the clone goes with the pod. The claim itself is never mounted.
4. **Verdict.** The changed pod has to run at least as well as the current one.

| Verdict | When | Then |
|---------|------|------|
| `Passed` | The candidate ends like the current version, restarts no more often and logs no new permission error. | The pull request opens. |
| `Failed` | The current version is healthy and the candidate is not. | The next weaker candidate is tried. |
| `Inconclusive` | The current version does not run in a trial pod either, or the pod cannot be tried safely. | No pull request; the target waits. |
| `Untested` | The candidate passed, but a container that runs as root would lose a right it may need for data the trial could not copy. | The next weaker candidate is tried. |

### Candidates

Hardening has a ladder of candidates, and the strictest one that passes goes into the pull request:

- `strict`: the change as planned, typically no privilege escalation, no capabilities and the RuntimeDefault seccomp profile;
- `keep-startup-caps`: the same, but containers that drop everything keep `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID`, which images need that start as root and then switch user;
- `minimal`: only the seccomp profile and dropping `NET_RAW`.

Other actions have one candidate. When none passes, no pull request opens and the message says why.

### What the pods keep and lose

They keep containers, images, commands, environment, resources, node selector, node affinity, tolerations, and ConfigMap, Secret, projected and downward API volumes. They run with `restartPolicy: Never` and a deadline of `timeoutSeconds` plus 17 minutes, or an hour more with copies, at most two hours. They are deleted once the verdict is in, when the Trial goes away and when the operator starts.

A pod cannot be tried safely with host namespaces, host paths, privileged containers, capabilities a container does not have by default, devices, or extended resources such as GPUs.

### Volumes

- A clone has the storage class, access modes and size of its claim. The provisioner must be a registered `CSIDriver`, because others ignore the data source and deliver an empty volume without an error, and the storage class must delete the volumes of deleted claims.
- NFS volumes are mounted read-only.
- Claims that cannot be copied, claims above `trial.copyLimitGi` or the limit of their storage class, other volume types and claims the pod only reads become an emptyDir of at most 1 GiB.
- `status.volumes` says for each volume whether it was a `Copy`, `ReadOnly` or `Empty`, the last two with the reason.
- When the driver refuses a copy, both pods start again with an empty volume in its place. A driver that says it cannot clone is remembered for its storage class until the operator restarts.
- A candidate that passed may still change the user, the capabilities or `readOnlyRootFilesystem` of a container that writes to a volume that was not copied. The pull request body then names it in a line that starts with `Not tested:`.

### Time

Copying may take up to an hour and does not count against `timeoutSeconds`. Neither does the time a pod waits for an image or a volume while nothing has failed: the time of a pod starts when its last container starts. A pod that still waits near its deadline ends the trial `Inconclusive`, because a slow registry or node says nothing about the change. A pod fails on its own start errors: a container that cannot be created, a crash, a refusal by the node, or a pull error of an image the candidate changed.

### Readiness

A container without a probe counts as ready as soon as its process runs, long before a slow application has started. When a Service selects the workload, the trial therefore adds a TCP readiness probe on the target port to both pods. The kubelet runs it, so it works without any network.

Many applications open their port only with their database or network. When the current version keeps running until `timeoutSeconds` and only that port stays closed, the trial judges the start alone, and the pull request body says so.

### Networks without Cilium

On Cilium one cluster-wide policy cuts off every pod with the trial label. On other clusters the operator creates a NetworkPolicy per trial before its pods and removes it after them.

A NetworkPolicy is accepted even when no network plugin enforces it. Trials therefore get copies of data on such a cluster only after you set `trials.networkPolicy.enforced: true` in the chart. Every trial pod then starts with an init container that lets the application start only after the metrics port of the operator could not be reached for five seconds. When it still can be after a minute, the pods start again without data. Two gaps remain: a trial gets no data when another policy of the namespace lets its pods through, and the node a pod runs on can always reach it.

## Pull requests

- **Limit.** At most `limits.maxOpenPullRequests` are open at once; the others wait for a free place.
- **Only for a current plan.** Right before one opens, the plan is compared with the findings, the policy, the build of the operator and the files beside the target. When one of them changed, the target is researched again first. A plan that comes back unchanged opens without a second trial.
- **Kept current.** When the findings of a target change in a way that matters, or another build of the operator wrote the pull request, the target is researched again and the result goes into the same pull request. The same files add no commit. When nothing is left to propose, the pull request is closed with a neutral comment.
- **A new change that fails** its checks or its trial leaves the pull request with its earlier change, and the message says why.
- **Your commits stay.** Once someone else committed to the branch, the pull request stays as it is. Merging the base branch into it or rebasing it does not count.
- **Closed means no.** When a person closes a pull request, the operator remembers what it changed, setting by setting, in `status.rejections`, and proposes the same change in no other pull request either. A change that leaves some of it out may still be proposed. A pull request that the operator or another bot closed rejects nothing. Deleting the Remediation forgets its rejections.

## Patched images

For `ImagePatch` a Kubernetes Job builds the same version with newer OS packages. Each build gets one Job in the patch namespace (chart value `patchJobs.namespace`):

1. `crane` resolves the image for `patching.platform` and checks its config.
2. `copa patch --push` updates the packages and pushes `<registryPrefix>/<registry>/<repository>:<tag>-patched`. An image with no updates pushes nothing and ends as `NothingToPatch`.
3. With `packageRepository`, `crane mutate` sets the source label.
4. With `signing`, `cosign sign --key` signs the final digest, offline unless `transparencyLog` is set.

The operator then scans the image before and after. A failed Job reports the error of the tool; BuildKit restarting three times or an image that cannot be pulled for ten minutes stops it early.

BuildKit runs rootless as user 1000 in a sidecar with the seccomp and AppArmor profiles `Unconfined`, which the `privileged` Pod Security level allows, so the chart labels only the patch namespace that way. The nodes need unprivileged user namespaces: `user.max_user_namespaces` above 0, which Talos sets to 0 by default.

Every value reaches the Job as a separate argument, never through a shell, and both the operator and the Job check it first.

Registry credentials are a docker config Secret in the patch namespace. GHCR accepts a personal access token (classic) with `write:packages`.

```sh
kubectl -n remediator-patch create secret docker-registry ghcr-push \
  --docker-server=ghcr.io --docker-username=<user> --docker-password=<classic token>
cosign generate-key-pair k8s://remediator-patch/cosign-key
cosign verify --key k8s://remediator-patch/cosign-key --insecure-ignore-tlog \
  ghcr.io/example/patched/docker.io/library/python@sha256:<digest>
```
