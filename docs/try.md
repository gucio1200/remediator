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

1. **Two pods.** The pod template is rendered from the base branch and with the change. `<trial>-control` runs the current version and `<trial>-candidate` the changed one, in the namespace of the workload. A change that touches no pod template needs no trial. An image that no pod template in the repository names, as in a custom resource of another operator, cannot be tried either, and the pull request body says so in a line that starts with `Not tested:`. A change that touches more than ten workloads is not tried and opens no pull request, and neither does a hardened pod that no render of the repository shows.
2. **Cut off.** Both pods lose what ties them to the real workload: its labels, service account tokens, service links, host ports, `preStop` hooks, priority and spread rules. They reach no network, not even DNS, so they cannot write to the databases or APIs of the real workload.
3. **On copies of the data.** A change that takes rights away often breaks only on real files. Every claim a container writes to is cloned by its CSI driver, and the clone goes with the pod. The claim itself is never mounted.
4. **Opened like a user would.** In both pods the operator opens the pages of the app: those of its probes, Services, Ingresses and HTTPRoutes. See [Pages and written files](#pages-and-written-files).
5. **Checked like in production.** Both pods keep the startup, readiness and liveness probes of the app, and they have to pass them. See [Health checks](#health-checks).
6. **Verdict.** The changed pod has to run at least as well as the current one.

| Verdict | When | Then |
|---------|------|------|
| `Passed` | The candidate ends like the current version, restarts no more often, logs no new permission error and answers its pages as before. | The pull request opens. |
| `Failed` | The current version is healthy and the candidate is not, for example because its own health check stops it, a page that worked fails, or the app writes to a root that becomes read-only. | The same candidate is tried again when an empty volume can help, otherwise the next weaker one. |
| `Inconclusive` | The current version does not run in a trial pod either, a health check that only ran out of time stopped the candidate, or the pod cannot be tried safely. A patched image or a new empty volume can still pass, see [Apps that stop without their network](#apps-that-stop-without-their-network). | No pull request; the target waits. |
| `Untested` | The candidate passed, but a container that runs as root would lose a right it may need for data the trial could not copy, or a look into its pod or its image did not work or did not get through all files. | The next weaker candidate is tried. |

### Candidates

Hardening has a ladder of candidates, and the strictest one that passes goes into the pull request:

- `strict`: the change as planned, typically a read-only root, no privilege escalation, no capabilities and the RuntimeDefault seccomp profile;
- `keep-writable-root`: the same without the read-only root;
- `keep-startup-caps`: as before, but containers that drop everything keep `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID`, which images need that start as root and then switch user;
- `minimal`: only the seccomp profile and dropping `NET_RAW`.

Other actions have one candidate. When none passes, no pull request opens and the message says why.

### Pages and written files

A pod that is ready may still fail on its first request. So the operator adds a short-lived helper container with its own image to each trial pod, and the helper works from inside the pod, because the pod has no network:

- It opens every page it knows of the app in both pods. An app may answer on its port long before it has finished starting. So the helper asks again every 20 seconds until the answers no longer change and a page with a public route answers with a success, for up to two minutes, and then takes the worse of the last two answers. A page that answers worse in the candidate than in the current version, such as with an error instead of a success, fails the trial.
- When hardening makes a root filesystem read-only, it also lists the files the current version wrote outside its volumes since it started, after the pages were opened. This needs no scanner in the cluster.

What the app writes decides about the read-only root. Without this look no root becomes read-only:

- **A directory of its own** gets an empty volume. Every container whose root becomes read-only starts with one on `/tmp`. When a trial shows more directories, the same candidate runs again with volumes there, up to three runs in all. A Helm release gets them through the values of its chart: as `persistence` entries, or in its lists of volumes and volume mounts. Each way is rendered and kept only when it adds exactly these volumes; when none fits, one post-renderer patch adds them. A plain manifest gets them beside the setting. The pull request body names the paths.
- **A file its image brings** rules the read-only root out, because an empty volume would hide the other files beside it. Before the app of the candidate starts, two init containers ask its image: the first brings the program of the operator, the second runs it in the image of the app. When the image keeps files where the change puts an empty volume, the trial fails. Only `/tmp` is not asked about. An app that writes `/etc/hostname` or `/etc/resolv.conf` keeps its writable root too, because Kubernetes mounts both read-only together with the root.
- **A path in its runtime profile** that no volume covers is followed to where the write lands, through links. A volume of the image or a device needs nothing, and a directory without files of the image gets an empty volume too. Any other such path rules the read-only root out. A profile never replaces the look into the pod.
- **No page that answers well** proves nothing about later writes. The app has to be ready in both pods and to answer a page with a success. A page that only a probe asks for is no such proof, nor is a redirect to another host or an error, and a page that answers with a server error or not at all spoils it. Such a container also needs a complete profile that lists files. Jobs and init containers that finish need neither a page nor a profile.

Containers of a pod that shares its process namespace are not looked into, and one whose program changes its user without starting another one cannot be read; both keep a writable root. An update that brings a read-only root of its own is not judged by its files, only by its pages.

### What the pods keep and lose

They keep containers, images, commands, environment, resources, node selector, node affinity, tolerations, and ConfigMap, Secret, projected and downward API volumes. The CPU they reserve is cut to `100m` per container, because two full copies of a big application often find no node beside the running one. They still use all CPU that is free. They run with `restartPolicy: Never` and a deadline of `timeoutSeconds` plus 22 minutes, or an hour more with copies, at most two hours. They are deleted once the verdict is in, when the Trial goes away and when the operator starts.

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

### Health checks

The kubelet runs the probes of the app in both trial pods as it does in the real one, and it needs no network for that. A pod is healthy when:

- it stayed ready for `trial.readySeconds` without a break, which its startup and readiness probes decide;
- every liveness probe had the time it needs to stop its container, so a change that breaks one is found in the trial and not after the merge. `trial.timeoutSeconds` stays the limit;
- it still runs. An app that should keep running is not healthy when it ends, even with exit code 0, because many servers end like that when a liveness probe stops them. Only Jobs and CronJobs may finish.

A candidate that ends is compared with a current version that has run longer, so a crash after a minute is not missed.

`status.control.probes` and `status.candidate.probes` of the Trial list the probes that had time to fail. When a probe stopped a container or kept it from becoming ready, they hold its last message, and the reason of the trial names it, such as `the liveness probe of app failed: HTTP probe failed with statuscode: 500`. When nothing speaks against the candidate except a probe that stopped or restarted a container because the answer took too long, the trial ends `Inconclusive`, because a busy node can cause that too.

### Readiness

A container without a probe counts as ready as soon as its process runs, long before a slow application has started. When a Service selects the workload, the trial therefore adds a TCP readiness probe on the target port to both pods.

Many applications open their port only with their database or network. When the current version keeps running until `timeoutSeconds` and only that port stays closed, the trial judges the start alone, and the pull request body says so.

### Apps that stop without their network

Some applications stop or never become ready without their database or API, in both pods. The trial can then only tell whether the candidate gets as far as the current version. That is enough for `ImagePatch`, which keeps the version of the app, and for a change that only gives containers with a read-only root an empty volume. Such a trial passes when:

- every container becomes ready, stays unready, stops with the same exit code or is stopped by its health check in both pods. No probe fails only in the candidate, and one that fails in both gives the same message. Two answers that took too long count as the same;
- the image of every changed container ran in the candidate;
- no changed container logs a line that the current version did not, numbers and ids aside, and each one that neither became ready nor finished gets to the same last line. A container that should keep running has not finished, even with exit code 0.

The pull request body names the containers that were tried only up to the start. What they do with their network shows after the merge, when the operator [checks the change](check.md) and opens a revert pull request if it broke something.

A changed container that stops with another error code fails the trial, unless one of the two was killed, and so does a new permission error. Any other difference leaves it `Inconclusive` and is named in the reason, such as the first log line that differs. For any other change these trials are always `Inconclusive`.

### Networks without Cilium

On Cilium one cluster-wide policy cuts off every pod with the trial label. On other clusters the operator creates a NetworkPolicy per trial before its pods and removes it after them.

A NetworkPolicy is accepted even when no network plugin enforces it. Trials therefore get copies of data on such a cluster only after you set `trials.networkPolicy.enforced: true` in the chart. Every trial pod then starts with an init container that lets the application start only after the metrics port of the operator could not be reached for five seconds. When it still can be after a minute, the pods start again without data. Two gaps remain: a trial gets no data when another policy of the namespace lets its pods through, and the node a pod runs on can always reach it.

## Pull requests

- **Limit.** At most `limits.maxOpenPullRequests` are open at once; the others wait for a free place.
- **Only for a current plan.** Right before one opens, the plan is compared with the findings, the policy, the build of the operator and the files beside the target. When one of them changed, the target is researched again first. A plan that comes back unchanged opens without a second trial.
- **Kept current.** When the findings of a target change in a way that matters, or another build of the operator wrote the pull request, the target is researched again and the result goes into the same pull request. The same files add no commit. When nothing is left to propose, the pull request is closed with a neutral comment.
- **Conflicts.** When another merge changed the same lines, the change is made again on the latest base branch, checked and tried, and the branch gets a new commit on top of it. A conflict in a revert, or in a pull request the policy no longer allows, is only named in the message.
- **A new change that fails** its checks or its trial leaves the pull request with its earlier change, and the message says why.
- **Your commits stay.** Once someone else committed to the branch, the pull request stays as it is. Merging the base branch into it or rebasing it does not count.
- **Closed means no.** When a person closes a pull request, the operator remembers what it changed, setting by setting, in `status.rejections`, and proposes the same change in no other pull request either. A change that leaves some of it out may still be proposed. When a closed pull request holds only a part of a new change, such as the read-only root, the weaker candidates are tried that have nothing in common with it. A pull request that the operator or another bot closed rejects nothing. Deleting the Remediation forgets its rejections.

## Patched images

For `ImagePatch` the operator builds the same version again with newer OS packages. A patched image that runs already is built again when its own packages have new fixes.

### What a build waits for

A build starts only when its result can go on, and `status.waitingFor` of the Patch says what is missing:

| `waitingFor` | Meaning |
|--------------|---------|
| `Build` | `patching.maxConcurrent` other builds run, or another build waits for a setting that all of them need. |
| `PullRequest` | Every place of `limits.maxOpenPullRequests` is taken by open pull requests, by changes on their way to one and by other builds. |
| `Retry` | The build or its publication failed, or the workflow published nothing within an hour. It is tried again after 1 and after 6 more hours, then the Patch is `Failed`. |
| `Settings` | A person has to act: a Secret or a setting is missing or wrong, the registry refuses the upload, the workflow may not be started, nobody can read what it published, or the Job does not start. The Remediation shows it as its problem, and the operator tries again by itself within 30 minutes. |

A waiting build is dropped when its target has no findings any more, gets other findings, or when the policy no longer allows it or names another registry. While it waits for `Build` or `PullRequest`, its target is evaluated again like any other one.

### The build

Each build gets one Job in the patch namespace (chart value `patchJobs.namespace`):

1. The operator reads the image index and takes the image for `patching.platform`. When that setting names no variant, it is the image that every processor of the architecture can run, not a faster one such as `amd64/v3`.
2. `copa patch --push` updates the packages. An image without updates ends as `NothingToPatch`, one without a package manager or of a system that Copa does not know as `Unsupported`; neither is published.
3. With `packageRepository`, `crane mutate` sets the source label.
4. The result is published as `<registryPrefix>/<registry>/<repository>:<tag>-patched`, either by the Job with [credentials](#credentials) or by a [workflow](#a-workflow-that-publishes).

The operator then scans the new image and the one it replaces. Fewer serious findings make it a candidate for a [trial](#trials) and a pull request, also when a newer package brings a new finding; the message counts both. A finished build is used again as long as its image has every fix.

A failed Job reports the error of the tool; its log, kept for `patching.ttlSecondsAfterFinished`, has the rest. BuildKit restarting three times stops it early, and so does a pod that has not started after ten minutes, because no node takes it or an image cannot be pulled.

A build that failed or did not help is not repeated until the image has other fixes. An `Unsupported` image or a failed trial rules out the version.

### What the pull request says

The operator compares the package lists of both images. Packages built from the same source share a row, and the reason in the last column comes from the two scans, not from a model:

- **needed**: the old version had a critical or high finding that the update removes;
- **updated along**: the tool updates every outdated package of the system at once.

```markdown
Issue:
- The image was built on 2026-11-02, Alpine 3.24 has newer builds of 4 of its 20 system packages

Solution:
- Same web 1.4.0, only system packages replaced

| Package | Before | After | Why |
|---|---|---|---|
| openssl | 3.5.4-r0 | 3.5.5-r1 | needed |
| musl | 1.2.5-r21 | 1.2.5-r23 | updated along |
```

The title names up to three needed packages and the commit message lists the same versions as text. With more than ten rows, those updated along are folded.

`pullRequests.vulnerabilities` adds the advisory ids to the needed rows and the number of critical and high findings before and after, but never to the commit message. An update to a newer version gets the same count with the number of new findings. With `pullRequests.packages: false` the text only names both images. Both settings are part of the [policy](policy.md#pull-request-texts). An image whose scan lists no packages keeps the short text too.

### Nodes

BuildKit runs rootless as user 1000 in a sidecar with the seccomp and AppArmor profiles `Unconfined`, which the `privileged` Pod Security level allows, so the chart labels only the patch namespace that way. The nodes need unprivileged user namespaces: `user.max_user_namespaces` above 0, which Talos sets to 0 by default. `patching.nodeSelector` keeps the builds on the nodes that have them.

The log of BuildKit names the way it stores layers. `overlayfs` is the normal one. With `native` every layer is a full copy of the image, so a build takes much longer and can run out of `patching.resources.storage`.

Every value reaches the Job as a separate argument, never through a shell, and both the operator and the Job check it first.

### Credentials

Without `patching.packageWorkflow` the Job pushes the image itself. `registryAuth` names a docker config Secret in the patch namespace, and the registry has to accept the start of an upload before the build begins. With `signing`, `cosign sign --key` signs the final digest, offline unless `transparencyLog` is set.

```sh
kubectl -n remediator-patch create secret docker-registry patched-push \
  --docker-server=registry.example.com --docker-username=<user> --docker-password=<token>
cosign generate-key-pair k8s://remediator-patch/cosign-key
cosign verify --key k8s://remediator-patch/cosign-key --insecure-ignore-tlog \
  registry.example.com/patched/docker.io/library/python@sha256:<digest>
```

Scans and nodes pull without credentials, so the packages must be public.

### A workflow that publishes

GHCR refuses every push of a GitHub App. It takes a personal access token (classic) with `write:packages`, and what such a token creates is private until someone changes that by hand. It also takes the workflows of a repository, and what a workflow of a public repository creates is public at once. So with `patching.packageWorkflow` the build stays in the cluster and that workflow of `packageRepository` publishes the result, without any registry token:

1. The Job gets a ticket: the address of one file in the release `handover` of `packageRepository`, and a token that lasts an hour and can only write the contents of that repository. It is a Secret that disappears with the Job.
2. Copa pushes into a registry inside the pod, and the Job uploads the manifest, the config and the layers that the original image does not have.
3. The operator starts the workflow, which puts these layers on the original image, checks the digest and pushes.
4. The phase stays `Publishing` until the image can be read without a login. After an hour the build counts as failed.

The next build removes the files that are older than a day. The Job needs no login, and `signing` does not work this way.

What it needs:

- `registryPrefix` is `ghcr.io/<owner>/<repository>` of `packageRepository`, in lower case.
- The GitHub App of `repository.credentialsSecret` may write Actions and Contents there. One installation has to cover both repositories, so they belong to the same account. A plain token cannot be limited to one repository and is refused.
- `packageRepository` is public and only for the images, because the token of a build can write everything in it.
- Its releases may change after they are published, which is the default.
- The original images can be pulled from the internet, because the runner of the workflow pulls them again. The new layers of one image have to stay under 2 GiB.
- A workflow like this one is on its default branch:

```yaml
on:
  workflow_dispatch:
    inputs:
      image: {required: true, type: string}
      digest: {required: true, type: string}
      base: {required: true, type: string}
      file: {required: true, type: string}
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - shell: bash
        env:
          IMAGE: ${{ inputs.image }}
          DIGEST: ${{ inputs.digest }}
          BASE: ${{ inputs.base }}
          FILE: ${{ inputs.file }}
          GH_TOKEN: ${{ github.token }}
        run: |
          prefix="ghcr.io/${GITHUB_REPOSITORY,,}/"
          if [[ "$IMAGE" != "$prefix"* || "$BASE" != *@sha256:* ]]; then
            echo "::error::The image has to start with $prefix and the base needs a digest"
            exit 1
          fi
          skopeo copy --retry-times 3 "docker://$BASE" dir:image
          gh release download handover --repo "$GITHUB_REPOSITORY" --pattern "$FILE" --output - | tar --extract --directory image
          sha256sum --check <<< "${DIGEST#sha256:}  image/manifest.json"
          skopeo login ghcr.io --username "$GITHUB_ACTOR" --password-stdin <<< "$GH_TOKEN"
          skopeo copy --retry-times 3 --preserve-digests dir:image "docker://$IMAGE"
```

### Back to the publisher's image

A patched image only bridges the time until its publisher has the same fixes. At every evaluation (`limits.evaluationIntervalHours`) the operator scans what the publisher offers now: the current build of the same tag and up to five newer versions. When one of them has no serious finding that the patched image does not have, or is [clearly better](decide.md#options), the operator proposes to go back to it. That needs `actions.imageBump` and also happens when the patched image has no serious findings left. Until then `status.message` says that the patched build stays. The release notes the analyst reads and the pull request links are the publisher's too.

A tag that is no version, such as `latest` or a commit hash, has no newer versions. There the operator only notices a new build under the same tag.

A patched image is an image name of its own, so tools like Renovate no longer see the versions of the original. Give them a rule that looks up the original name and writes it back with the new version. The operator then patches that version when it needs it.
