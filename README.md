# remediator

A Kubernetes operator that finds security problems in your cluster and proposes a tested fix for each one as a GitOps pull request.
Nothing merges by itself: you merge or close, and the operator checks the rollout after a merge.

## How it works

```text
   Find     ->      Decide      ->       Try        ->      Check
  problem          best fix         pull request           rollout
```

| Step | What happens | Where you see it |
|------|--------------|------------------|
| **Find** | Scanners and audits report vulnerable images and loose security settings. Everything found in one image, workload or Helm release becomes one `Remediation`. | `kubectl get rem` |
| **Decide** | The operator collects the possible fixes with their evidence (`Research`). Where a fix needs judgment, an LLM picks one of them (`Analysis`). | `kubectl get rsch,anl` |
| **Try** | The change is checked against the repository (`Proposal`) and runs next to the current version in the cluster (`Trial`). Only a change that does as well there opens a pull request. | `kubectl get prop,rtrial` |
| **Check** | After your merge the operator watches the rollout (`Verification`). When the change broke something, it opens a revert pull request. | `kubectl get rver` |

Every object of one target has the same name, so `kubectl get rem,rsch,anl,prop,rver <name>` shows one target from end to end.

## Where a target is

`kubectl get rem` prints one line per target with its phase and the reason for it:

| Phase | Meaning | What you do |
|-------|---------|-------------|
| `Deciding` | The operator collects fixes or asks the LLM. | Nothing. |
| `Trying` | The change is checked and tried in the cluster. | Nothing. |
| `PullRequest` | A pull request is open. | Merge it or close it. |
| `Checking` | It is merged and the rollout is watched. | Nothing; merge the revert if one opens. |
| `Done` | Nothing serious is left, or the fix is proven. | Nothing. |
| `Waiting` | Nothing can go out now, for example because no fix is released yet (`NoFix`) or the policy only plans (`DryRun`). | Read the reason. |
| `Failed` | A step went wrong or a merged change was taken back. | Read the message if it stays. |

[docs/status.md](docs/status.md) explains every reason.

## Quick start

You need the Kubescape operator and Flux or Argo CD.

1. Install the chart.

   ```sh
   helm install remediator oci://ghcr.io/gucio1200/charts/remediator \
     --namespace remediator --create-namespace \
     --set 'secrets={remediator-github}'
   ```

2. Create a GitHub App with read and write access to Contents and Pull requests and read access to Checks, Commit statuses and Metadata. Install it on your GitOps repository and store its credentials. A token with the same rights works too, under the key `token`.

   ```sh
   kubectl -n remediator create secret generic remediator-github \
     --from-literal=app-id=<app id> \
     --from-literal=installation-id=<installation id> \
     --from-file=private-key=<app>.private-key.pem
   ```

3. Download the smallest policy, set `repository.owner` and `repository.name`, and apply it.

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/gucio1200/remediator/main/examples/policy-minimal.yaml
   kubectl -n remediator apply -f policy-minimal.yaml
   ```

It starts in dry run: every fix is planned and checked, and no pull request opens until you set `dryRun: false`. `examples/policy-full.yaml` shows all settings.

## More

| Page | It answers |
|------|------------|
| [docs/status.md](docs/status.md) | What do the phases, reasons, metrics, log lines and dashboards say? |
| [docs/policy.md](docs/policy.md) | Which settings does the policy have? |
| [docs/find.md](docs/find.md), [docs/decide.md](docs/decide.md), [docs/try.md](docs/try.md), [docs/check.md](docs/check.md) | How does each step work in detail? |
| [docs/safety.md](docs/safety.md) | What may the operator do, and what holds it back? |
| [docs/chart.md](docs/chart.md) | Which values does the chart have, and how do I upgrade? |
| [docs/development.md](docs/development.md) | How is the code laid out, and how do I add a tool? |
