# Decide

`Research` collects the evidence and every possible fix. `Analysis` lets an LLM pick one where that needs judgment.

## Research

A platform module (Flux or Argo CD) finds the files behind a workload and reads a Helm release into one neutral form: the chart, the values sources in the order they win, the workloads, and the place for a post-renderer patch or the reason there is none. Every later step works on that form, so charts and platforms are all treated alike. The values path of an image comes from the values and a render of the chart, never from the naming rules of one chart.

**Runtime evidence** comes from the container profiles of the workload, at most 5 MiB each. When a profile is larger or cannot be read, the research records no runtime facts and says why.

**The baseline of an image** is a scan of the running digest. When the registry no longer serves that digest, because upstream rebuilt the tag and deleted the old build, the baseline comes from the scan the source stored, at most 32 MiB. It counts only in the format of the selected scanner, so two scanners are never compared. Newer tags and the rebuilt tag are scanned as candidates, and a rebuild is pinned as `tag@digest`.

## Options

| Action | What it changes | Needs an analyst |
|--------|-----------------|------------------|
| `ImageBump` | The image tag and digest in the repository. | No. |
| `ValuesImageOverride` | The image in the values of a Helm release, ahead of its chart. It starts from the image the release sets now, so an override is not proposed twice. | For a major update. |
| `ChartBump` | The chart version of a release. | For a major update. |
| `ImagePatch` | Builds the same version with newer OS packages, see [try.md](try.md#patched-images). | No. |
| `Hardening` | Security settings of pods and containers. | For settings the evidence does not prove. |
| `Exception` | Accepts the risk in the cluster for a limited time. | Always. |
| `Wait` | Nothing. | No. |

A newer image or chart version is an option when it is clearly better than what runs now: it closes at least twice as many serious findings as it brings, none of the new ones is known to be exploited, and it has no more critical ones in all. A finding known to be exploited counts here whatever its severity. Most releases bring something new along, so waiting for one without any new finding could take for ever. The notes of the option say what it closes and brings. When a newer version closes something but is not clearly better, `status.message` names it, for example `Waiting for a better version: 3.2.0 closes 4 serious findings and brings 6 new ones`.

Options carry a rank. Without an analyst, or when the analyst gives no answer, the best-ranked option that needs no judgment is used.

## Hardening

- The operator pulls the chart, renders it with the values of the release, merged the way the platform merges them, and runs the live post-renderers. A release whose chart cannot be pulled or rendered gets no option, and the Research says why.
- It looks for candidate keys in `values.yaml`, `values.schema.json` and the values of the release: maps such as `securityContext`, `podSecurityContext` and `<component>.containerSecurityContext`, and pod fields such as `automountServiceAccountToken`. It renders each one with test values and keeps only keys that change the security settings of this release and nothing else.
- It changes a setting only where a complete container profile shows that the workload does not need what the setting takes away:
  - no syscall that RuntimeDefault blocks, and no setuid helper;
  - only default capabilities; the ones it uses are added back;
  - no API server traffic and no token reads before the token goes.
- A read-only root needs no profile when a route, an Ingress or an HTTP probe names a page of the container. The [trial](try.md#pages-and-written-files) opens it, sees where the app writes and adds empty volumes there. Without such a page a complete profile also has to show writes only to volumes or `/tmp`. With trials or their looks into the pods off, a root is never made read-only.
- A profile that lists no file at all proves nothing about writes and token reads.
- A container that runs as a non-zero user without privilege escalation can never use a capability, so it loses all of them, whatever the profile shows. Other workloads wait for their profile or go to an analyst with the reason.
- It prefers pod-level keys for `seccompProfile` and `runAsNonRoot`, keys outside YAML anchors, and keys the release already sets. Every change is written to a copy of the repository, rendered again and kept only when exactly the intended settings change on the intended containers.
- A setting no values key controls becomes one `spec.postRenderers` patch per workload in the HelmRelease. That is left out when the live HelmRelease has post-renderers its file does not have, or when the container belongs to a custom resource. Argo CD runs no post-renderers, so there such a setting stays open and is named as a concern.
- The verified changes are one option without an analyst. A second option lets the analyst set more of the keys the renders proved, each limited to its scope, but never `readOnlyRootFilesystem`.

### User and group ids

Ids come from evidence, never from the analyst: the rendered `runAsUser`, or the numeric `USER` of the image when the chart sets none. `runAsGroup` is only ever that same id. An image `USER` that is a name, root, missing, or already names a non-zero group gives no id, and a note says why. A pod takes `runAsGroup` only when it sets `runAsUser` or both come from the image, because a container runtime refuses a pod with a group and no user.

The operator corrects ids it set itself. It reads the pull requests merged from the branch of the Remediation and takes only the keys of the commit it wrote. When such a key still holds that value and the evidence now gives another id, the option sets the new one and names the pull request it corrects. Keys you set or changed later stay.

It also corrects a read-only root filesystem it set itself without a place for temporary files. When the release still holds that value and the container has no writable `/tmp`, the option mounts an empty volume there, through the values of the chart or else with a post-renderer patch, and names the pull request it corrects. A read-only root you set yourself stays as it is.

A correction is an option of its own, apart from every other setting, and the operator takes it without asking an analyst. Only when the trial of a correction gave no result does an analyst weigh all options in the next round.

## Analysts

An analyst gets the options with their evidence and returns one of them with a reason. It can only tighten: an offered change comes back with its offered value, and other hardening must match an allow-list per setting, see [safety.md](safety.md#analysts-only-tighten).

`routing.deepAnalyst` gets the options that need judgment, such as major updates or pod changes; `routing.defaultAnalyst` gets the rest. An answer is kept as long as the evidence stays the same, so a daily check that finds nothing new asks nothing.
