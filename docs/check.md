# Check

A `Verification` compares the workload before and after the merge. It fails a change only for trouble the change caused, and it never reverts on doubt.

## Before the merge

While the pull request is open, a baseline is recorded every five minutes in `status.baseline`:

- failing Flux or Argo CD owners, unfinished rollouts, and pods that are not ready, crash or restarted in the last hour;
- the shapes of permission errors in the logs of the current pods, as counts with at most three redacted excerpts;
- the answers of the [web pages](#web-pages) of one ready pod;
- the custom resources the workload looks after and the admission webhooks it serves;
- the fields the change sets, at most 40, to tell new pods from old ones, and a short hash of every field of the pod templates to notice other changes.

Before a refresh is stored the operator asks the code host whether the pull request is still open. When it was merged already, or there is no answer, the earlier baseline stays. A pull request that ends without a merge takes its Verification with it.

When the Remediation does not hand over the merge within five minutes, the Verification takes the merge commit from the Proposal, as long as the merge is younger than `limits.verificationMinutes`. An older merge, or one without a known commit, ends `Inconclusive`.

## After the merge

1. **Applied.** The pod templates carry the fields or the expected images. For a change outside the pod templates, its Flux or Argo CD owner has applied it; a Flux Kustomization counts once it applied the revision of its source artifact.
2. **Live.** Every pod of the changed workloads carries the change and is ready. Until then only `limits.verificationMinutes` decides: slow image pulls, volumes and starts, failed probes and crashes while a database restarts are no failure. Two things fail the change earlier, once `limits.verificationSoakMinutes` have passed: a container that crashes again, and one that still cannot be created three minutes later.
3. **Soak.** The live pods are watched for `limits.verificationSoakMinutes`. Trouble fails the change only when it is still there three minutes after the soak, or three minutes after it began when that is later. Trouble is:
   - a container that is not ready or crashes;
   - a web page that answered before the change and now gives a server error or no answer;
   - a custom resource the workload looks after that is no longer ready;
   - a webhook without a caBundle or ready endpoints;
   - calls to the webhook that failed at least three times while it had ready endpoints.

At the end all pods must be ready, and the logs may hold no permission error that the old pods did not log. A line counts as known when it differs only in numbers, ids or the name of its pod. For a CronJob the first Job created after the change must succeed; when none is due before the deadline, the check passes with a note.

After a restart of the operator the soak, the deadline and the counts begin anew, so a power cut does not count against the change.

## Verdicts

| Verdict | When | Then |
|---------|------|------|
| `Passed` | The change is live and healthy. | `Done`, reason `Verified`. |
| `Failed` | The baseline before the change was healthy, the change reached the workload, and trouble as above, a failed Job, an owner error that names the change, or pods that do not become ready before the deadline came after that. | A revert pull request opens and the option is rejected. |
| `Inconclusive` | The change was never applied, nothing could be checked, or the trouble has another possible cause. | `Waiting`, reason `Unverified`, with a notification. Nothing is reverted or rejected. |

Another possible cause is, for example: a baseline that was not healthy or was taken after the merge, a node that is down, an image the change does not set, trouble that began before the change was applied, or another change to the same pod template.

`status.evidence` lists the baseline, when the change was applied and went live, and everything that was noted, also trouble that ended by itself.

The operator checks an open revert pull request every minute. Merging it settles the target in `Reverted`. Closing it keeps the change: the target settles in `Unverified` and the option is no longer rejected.

## Custom resources

A workload looks after the custom resources whose status its service account may write. The operator finds these kinds through API discovery and asks the API server about the rights of the account, once a day while the pull request is open. The answer is kept in `status.baseline.survey`, so a change that takes the account or its rights away is still checked against what the workload looked after before.

The condition `Ready` counts, or `Available` for a kind without it, for at most 1000 objects that were ready before the merge. A custom resource counts against the change only when it stopped being ready within four minutes after the change went live, the new pods reported no object of its kind ready since, and nothing else explains it.

An account that may write every status tells nothing, so nothing is checked for it. Kinds the operator may not list are named once in `status.evidence`; the chart value `customResources` opens them.

## Web pages

An app can be ready with its port open and still answer every request with an error. The operator therefore opens its pages itself, with a `GET` to the address of one ready pod: every five minutes while the pull request is open, and every minute once the change is live, then on a pod that carries it.

Only pages that are known to speak HTTP are opened, at most 12 of a container: the paths an HTTPRoute, an Ingress or an `httpGet` probe names, and `/` on the ports behind a route or an Ingress. A port that only a Service names gets no request, because a database or a message broker may listen there.

A page counts against the change only when it answered below 500 before and now answers with 500 or more, or not at all. Another answer, such as 404 instead of 200, does not count, and neither does a page the changed workload no longer offers. The message names the path, the port and both answers, never the hostname.

When a NetworkPolicy keeps the operator away from the pods, no page answers before or after the change, and nothing is compared. The operator's own policy lets it through with the chart value `networkPolicy.pages`.

## What can be followed

A rollout is followed by the observed generation and the counts of updated, ready and available pods in the status. A custom resource whose status names no generation, or that has neither an update strategy nor a count of updated pods, is not checked, and the message says so.
