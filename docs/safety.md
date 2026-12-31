# Safety

## The short version

- Dry run is the default: nothing reaches the repository until `dryRun: false`.
- Nothing merges by itself, not even a revert.
- A change is checked and tried before you see it, and what a trial could not cover is named in the pull request.
- A closed pull request stays closed: the same change is not proposed again.
- The operator reads the cluster, and writes only its own objects, trial pods and, if you allow it, exceptions.

## Rights

- **Reads** workloads, network objects, GitOps objects and Kubescape results, and for checking a rollout also events, pod logs, EndpointSlices, webhook configurations and the custom resources that installed operators publish for viewers. It may ask the API server what a service account may do.
- **Opens** the web pages of a workload before and after the merge of its change: a `GET` to one of its pods, only where a route, an Ingress or an HTTP probe says that a web page is there.
- **Writes** its own objects and events in its namespace.
- **Secrets** only by name, and only those the policy or the chart value `secrets` names.
- **Trial pods** are the only pods it creates, and the only ones it may add a helper container to, see [below](#guards-around-trials). With volume copies it also reads PersistentVolumeClaims, StorageClasses and CSIDrivers by name and lists PersistentVolumes; it never creates or deletes a claim itself. On clusters without Cilium it lists, creates and deletes NetworkPolicies.
- **Patch namespace:** it creates and deletes Jobs and reads their pods and logs. With `patching.packageWorkflow` it also creates a Secret per Job, with a token that lasts an hour and can only write the contents of `packageRepository`. That token, push credentials and the signing key are mounted only into the patch container, not into BuildKit, which runs the package manager of the image.
- **Exceptions** only with `exceptions.enabled=true` in the chart.

Two prices to know:

- Trial pods can mount the ConfigMaps and Secrets of the workload's namespace and clones of its claims, so whoever holds the operator's token can read them. `trials.volumeCopies.enabled: false` takes the clones away.
- Viewer rights grow with every operator you install, and a custom resource can hold a credential in plain text. The operator keeps only names, conditions and the last writer. `customResources.viewerRoles: false` takes these rights away.

## Guards around trials

- A ValidatingAdmissionPolicy that applies only to the operator's service account refuses every pod that is not shaped like a trial: other labels or restart policy, no deadline of at most two hours, a service account token, host namespaces, a node name, privileged containers, extra capabilities, host ports, devices, or volumes other than the allowed kinds.
- A second one holds its NetworkPolicies to those that deny all traffic of a trial.
- A third one lets it add helper containers only to pods with the trial label, only with its own image and command, and without volumes, variables, privileges or a capability that a container does not have by default. `trials.looks.enabled: false` takes this right away; then no page is opened in a trial, and no root is made read-only.
- Trial pods reach no network, see [try.md](try.md#trials).
- The program of the operator also runs once in the image of the app, as an init container of a candidate with a new empty volume. It has the user and the rights of the app, no privilege escalation, a read-only root and no volume but the one that brings the program.
- The status keeps counts, at most three redacted excerpts of permission errors, the host names and paths of the pages that were opened, and the names of files the app wrote. Log text never reaches a pull request.

## Analysts only tighten

- An offered change comes back with its offered value.
- Other hardening changes must sit under a key the chart renders proved for that scope or, in a manifest, be a security setting of its pod spec.
- They must match an allow-list per setting, such as `privileged: false`, `allowPrivilegeEscalation: false`, `capabilities.drop` with `ALL` or `seccompProfile.type: RuntimeDefault`.
- `runAsUser`, `runAsGroup` and `fsGroup` only take the id the evidence gave.
- Mappings and all other keys are refused.

## Public repositories

Titles and bodies say only what changes, built from image and chart names, versions, workload names, setting keys and links to release notes. Every field is checked against a grammar, so it cannot mention people or add links.

A screen then looks at titles, bodies, branch names and added lines for:

- advisory ids, severity words and counts;
- IP addresses and internal hostnames;
- invisible characters and look-alikes.

The one exception is yours to make: with `pullRequests.vulnerabilities` the pull request of a patched image shows the advisory ids it closes and its two counts. They come from the scans, are checked against a grammar of their own and never go into the commit message.

A hostname is internal when it ends like the usual private names (`.local`, `.lan`, `.internal`, `.svc` and the like), or when the cluster itself has it: `<service>.<namespace>` of every Service and the hosts of Ingresses and HTTPRoutes, read every five minutes. Nothing is proposed before these names were read once.

A name that a changed file already contains is no news and passes. So do the names a change is about: the image it starts from and moves to, API groups and the prefixes of label and annotation keys. The operator takes them from the structure of the YAML, never from text.

## Exceptions

The exception action applies a Kubescape `ClusterSecurityException` in the cluster, with an expiry of at most `limits.exceptionMaxDays`, and never commits it. It needs both `exceptions.enabled=true` in the chart and `actions.applyExceptions: true` in the policy. It also needs relevancy data with no relevant critical or high findings and a complete runtime profile in which no serious OS package is loaded. Packages outside the OS always count as loaded.

## Calls to the outside

- Analysts, Helm repositories and registries need https; plain http works only to a cluster Service, for analysts and Helm repositories.
- Token services and redirects of a registry must be https, name no user, and lead to its own host or to public addresses.
- A build uploads its layers only to the address that the code host named, and follows no redirect.
- Registry, analyst and Helm answers and tool output have size limits.
- Images are pulled and scanned without credentials, so patched images must be public.
- `kustomize build` reads files only inside its own directory.
- Tool errors are redacted before they reach a status or a log.
