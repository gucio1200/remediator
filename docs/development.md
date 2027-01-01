# Development

## Code layout

One folder per step, in the order of the flow. A folder may use only the ones above it, and `tests/boundary.rs` fails when that changes.

| Folder | What is in it |
|--------|---------------|
| `src/api` | The object types. |
| `src/tools` | Helpers without Kubernetes: files, YAML edits, renders, HTTP, redaction. |
| `src/base` | The cluster client, metrics and helpers every controller shares. |
| `src/modules` | One adapter per outside tool, behind a trait. |
| `src/context.rs` | What every step gets: cluster, policy, modules, repository. |
| `src/find` | Runs the sources and keeps the findings of every target. |
| `src/decide` | `Research`, `Analysis` and one file or folder per action. |
| `src/try` | `Patch`, `Proposal` and `Trial`. |
| `src/check` | `Verification`. |
| `src/flow` | Moves a Remediation from step to step; one file per phase. |
| `src/upgrade.rs` | Converts what an older version stored, once at start. |
| `src/commands` | `plan`, `audit` and `patch-image`. |
| `src/runner.rs`, `src/main.rs` | Start the controllers. |

## Outside tools

Every outside tool sits behind a trait in `src/modules/<directory>/mod.rs`. The rest of the operator asks the trait and never names a tool; `tests/boundary.rs` fails when it does.

| Directory | It answers | Tools today | Trait | Registered in | Chosen by |
|-----------|------------|-------------|-------|---------------|-----------|
| `sources` | What is wrong, and where? | Kubescape, values audit, own changes | `Source` | `all()` | `sources.*.enabled` |
| `scanners` | Which vulnerabilities does an image have? | Grype | `Scanner` | `build()` | `scanner.type` |
| `profilers` | What does a running container use? | Kubescape | `Profiler` | `all()` | the first that knows the workload |
| `platforms` | Which files deploy a workload, and did a merge arrive? | Flux, Argo CD | `Platform` | `all()` | `platform` |
| `forges` | How is the repository read, how does a pull request open, and who publishes a patched image? | GitHub | `Forge` | `build()`, `reading()`, `protected()` | `repository.provider` |
| `release_notes` | What is new in a version? | GitHub | `ReleaseNotes` | `all()` | the host in the source label of the image |
| `analysts` | Which option fits best? | OpenAI-compatible | `Analyst` | `build()` | `analysts[].type` |
| `patchers` | How does an image get OS updates without a new version? | Copa Job | `Patcher` | `select()` | `patching.type` |
| `exceptions` | Where is an accepted risk kept? | Kubescape | `ExceptionStore` | `all()` | the source of the finding |
| `notifiers` | Who hears about it? | Discord | `Notifier` | `build()` | `notifications[].type` |

Actions, the changes that fix a problem, sit behind `ActionModule` in `src/decide/actions`. Helm, Kustomize and OCI registries are no modules: charts, overlays and images are the formats every one of these tools works with.

### Adding a tool

1. Write one file or directory named after the tool next to the existing ones and implement the trait there. Its addresses, formats, object kinds, error texts and environment variables stay inside. Methods with a default can wait.
2. Register it in the `mod.rs` of its directory. Where the policy chooses, add its name to the enum in `src/api/policy.rs`, after which the compiler asks for the missing `match` arms, and regenerate the CRDs: `cargo run -- crds > chart/crds/remediation.yaml`. CI fails when that file drifts from the code.
3. Give it what it needs to run: its program in the `Dockerfile`, copied from an image pinned by tag and digest or downloaded with a `# renovate:` line, its cache below `/cache` in `chart/templates/deployment.yaml`, read rules for its objects in `chart/templates/clusterrole.yaml`, and the shape of its tokens in `src/tools/process.rs` and `src/tools/sanitize.rs`, so that none reaches a log or a pull request.
4. Test it on recorded answers: `recorded()` and `reply()` in `src/tools/endpoint.rs` stand in for a server, and `keeps_the_contract()` checks severities, fixes, missing images, limits and redaction the same way for every scanner. Then try it on real images and releases: `plan` and `audit` take the scanner and the code host from the policy in `--policy`.
5. Add its other names, such as its object kinds, to `tests/boundary.rs`, and the tool to the table above.

A new setting is optional, and a module that cannot honor it refuses it, so a token never goes to a server nobody named. In `sources` it also stays out of the JSON while it is unset (`skip_serializing_if`); otherwise the upgrade plans every target again.

What the types do not say:

- **Scanner**: `Program` in `src/modules/scanners/program.rs` runs the tool with a limit on time and output, redacts its errors and removes its files. Two scans run at the same time, so the tool must not lock its cache. The `kind` of a finding is the type of the package; `apk`, `deb`, `rpm`, `alpm` and `portage` count as packages of the operating system. A scan may also list the installed packages as a CycloneDX document, which `src/tools/bom.rs` reads; without that list the pull request of a patched image names no packages.
- **Code host**: a `Refused` error ends a proposal. After any other error the operator calls again, so `propose()` and `revert()` go on where the last call stopped. `protected()` names the files and directories the host itself reads, such as its pipelines; no change may touch them. `conflicting` is true only once the host is sure of a conflict, not while it still works that out, and `propose()` then writes a new commit even when the files stay the same. Texts call a pull request `PR #7`; a host that writes it differently rewrites that before it publishes. The token goes into the `Authorization` header: a redirect may lead to another host, and only that header is dropped on the way.

Two examples:

- **Trivy** as a scanner: `scanners/trivy.rs` runs `trivy image --format json` and turns the answer into the neutral report. Outside that file it takes the name `Trivy` in `ScannerType`, one arm in `build()`, the program in the `Dockerfile` and a cache directory.
- **GitLab** as a code host: `forges/gitlab.rs` opens merge requests for `propose()`. Outside that file it takes the name in `RepositoryProvider`, one arm in each of the three functions, the shape of its tokens, and an optional field for the server address in `repository`, which `same_repository()` then compares too; `owner` already takes a nested group. Publishing patched images with a pipeline (`ticket()`, `run_workflow()`, `workflow_run()`) can wait: until then these methods refuse and the policy pushes with `registryAuth`. The release notes of projects on GitLab are a second module, `release_notes/gitlab.rs`.

## Trying it without a cluster

```sh
docker build -t remediator .
docker run --rm remediator crds
docker run --rm -v "<gitops checkout>:/repo:ro" remediator plan --image ghcr.io/example/app:1.0.0@sha256:<digest> --repo /repo
docker run --rm -v "<gitops checkout>:/repo:ro" remediator audit --repo /repo --release <namespace>/<release>
```

`plan` shows the options for one image. `audit` prints what the values audit finds and proposes for each release, named like its HelmRelease or Application.

| Option | Meaning |
|--------|---------|
| `--prefix` | Directory of the manifests in the checkout, `k8s/` by default. |
| `--policy FILE` | Works like the operator with that `RemediationPolicy`: its scanner, repository, code host, registry for patched images and `sources.seccompDefault`. The other options win over it. |
| `--cluster` | `audit` reads the live release and the container profiles with the current kubeconfig. Without it there is no runtime evidence. |
| `--seccomp-default` | Does what `sources.seccompDefault` does. |
| `--repository OWNER/NAME` | Names the repository of the checkout and reads the pull requests merged from each release's branch, to show corrections of user and group ids and of read-only root filesystems without a writable `/tmp`. The token comes from the environment (`GITHUB_TOKEN`) when it is set. |
| `--branch-prefix` | Prefix of those branches, `remediation/` by default. |
| `--base-branch` | Branch the checkout stands for, `main` by default. A release that follows another branch, a tag or a commit is refused with that reason. |

## Tests and releases

`.github/workflows/ci.yaml` runs `cargo test` and the CRD drift check on pull requests. Pushes to `main` publish `ghcr.io/<owner>/remediator:<short sha>` and `:main`, signed keyless with cosign, and the chart to `oci://ghcr.io/<owner>/charts/remediator` with the image digest pinned. The chart version is the major and minor of `Chart.yaml` plus the number of the workflow run, so every version is new and Renovate can follow it.

```sh
cosign verify ghcr.io/gucio1200/remediator:main \
  --certificate-identity https://github.com/gucio1200/remediator/.github/workflows/ci.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
