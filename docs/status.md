# Reading the status

## Commands

| Command | Shows |
|---------|-------|
| `kubectl get rem` | One line per target: phase, reason, chosen action and pull request. `-o wide` adds the critical and high vulnerabilities, the risk, the next evaluation, a problem that holds the target up and the message. |
| `kubectl describe rem <name>` | The findings, the events and the last 20 results in `status.history`. |
| `kubectl get rpol` | The policy: ready, dry run, targets, open pull requests, waiting, failed and a message naming what is missing. |
| `kubectl get rsch <name> -o yaml` | The evidence, the places in the repository and the options with their rank. |
| `kubectl get anl <name> -o yaml` | The option the LLM chose and why. |
| `kubectl get prop <name> -o yaml` | The checks (`status.gate`), the diff (`status.diff`), the candidate in use (`status.candidate`), its trials (`status.trials`) and the pull request. |
| `kubectl get rtrial` | Trials: candidate, workload, verdict and reason. `status.control` and `status.candidate` hold readiness, seconds to ready, restarts, exit codes and permission errors of each pod, `status.volumes` the data they ran on, `status.untested` what the trial could not cover and `status.startOnly` the containers of which it only saw the start. |
| `kubectl get rver <name> -o yaml` | The state before the merge (`status.baseline`), the checks, when the change was applied and went live, the evidence of the verdict, and `status.watch` while the logs are read for [later errors](check.md#later-errors). |
| `kubectl get rpatch` | Image patches. |
| `kubectl get remediator -A` | Every object of the operator. |

## Phases and reasons

The phase says where a target is, the reason says why. Both are fields of the status, so scripts and dashboards never have to read the message.

| Phase | Reason | Meaning |
|-------|--------|---------|
| `Deciding` | `Starting` | The target is new or starts again after a step was lost or an option was rejected. |
| | `Researching` | Evidence and options are collected. |
| | `Analyzing` | The LLM weighs the options. |
| `Trying` | `Patching` | A patched image is built, published or waits for its turn; the [Patch](try.md#patched-images) says for what. |
| | `Testing` | The change is checked and tried in the cluster. |
| `PullRequest` | `Open` | The pull request waits for its checks or for you. |
| `Checking` | `Verifying` | The rollout after the merge is watched. |
| | `Reverting` | The change broke something and a revert pull request is on its way or waits for you. |
| `Done` | `Clean` | No serious finding is left, nobody has reported the target for a day, or the repository already has the change. |
| | `Verified` | The merged change is live and healthy. |
| | `Excepted` | The risk is accepted with an exception in the cluster. |
| `Waiting` | `NoFix` | No fix is released yet, or no newer version is clearly better. |
| | `Deferred` | The LLM advises to wait; the message says why. |
| | `NoAnalyst` | Every option needs an analyst and the policy names none. |
| | `Disabled` | The policy switches this kind of change off. |
| | `DryRun` | The policy only plans this kind of change. |
| | `NotInRepository` | The target is not deployed from this repository. |
| | `Blocked` | The change would show an internal hostname in a public repository. |
| | `TrialFailed` | The changed workload did worse in its trial. |
| | `Inconclusive` | The trial proved nothing. |
| | `Repeated` | A person closed a pull request with the same change before. |
| | `Withdrawn` | The pull request was closed, but not by a person. |
| | `Rejected` | A person closed the pull request. |
| | `Unverified` | The change is merged, but its rollout could not be judged. |
| `Failed` | `ResearchFailed`, `AnalysisFailed`, `ProposalFailed` | The step failed; it is tried again after six hours. |
| | `Reverted` | The change was taken back. |
| | `RevertFailed` | The revert was not opened, so take the change back by hand. The target is checked again after six hours. |

A settled target (`Done`, `Waiting` or `Failed`) is evaluated again at `status.nextEvaluation`, and at once when its findings change in a way that matters: a new serious vulnerability, version or workload. `status.problem` is set while something outside the target holds it up, for example a policy that is not ready. `spec.suspend: true` stops a target where it is.

## Metrics

On `:8080/metrics`, in the OpenMetrics format:

| Metric | Labels |
|--------|--------|
| `remediator_remediations` | `phase`, `reason` |
| `remediator_oldest_target_timestamp_seconds` | `phase`, `reason`, `remediation` |
| `remediator_open_pull_requests` | |
| `remediator_policy_ready` | |
| `remediator_findings` | `source`, `kind`, `severity` |
| `remediator_report_timestamp_seconds` | `source`, `kind` |
| `remediator_transitions_total` | `phase`, `reason`, `action` |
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
| `remediator_patches_total` | `result` |
| `remediator_proposal_transitions_total` | `phase`, `action` |
| `remediator_gate_checks_total` | `check`, `result` |
| `remediator_trials_total` | `result`, `candidate` |
| `remediator_verifications_total` | `result` |

A counter appears with its first event, so `increase()` alone misses that event. Add the series that are new in the window, as the dashboards do.

`remediator_report_timestamp_seconds` is the time the middle report of a scanner was written: half of its reports are older. It is 0 when the scanner holds no report at all. `remediator_oldest_target_timestamp_seconds` names, for every reason a target has to leave again, the one that has been in its phase the longest, and since when; `status.since` of every Remediation holds the same time.

Metrics and `/healthz` have no authentication and listen on every pod address; the chart value `networkPolicy.enabled` limits who reaches them.

## Alerts

`metrics.prometheusRule.enabled=true` in the chart adds a PrometheusRule for the Prometheus Operator. It covers what the operator cannot tell by itself, because it is down, waits or keeps failing:

| Alert | Severity | Fires when |
|-------|----------|------------|
| `RemediatorDown` | critical | The operator has given no metrics for 15 minutes. |
| `RemediatorPolicyNotReady` | warning | The policy is missing or unusable, for example because of a missing Secret. |
| `RemediatorReportsStale` | warning | Half of the reports of a scanner are older than `reportHours` (36), so its scheduled scan no longer runs. |
| `RemediatorControllerFails` | warning | A source or a step of the operator had only errors for three hours. |
| `RemediatorScansFail` | warning | More image scans failed than worked in six hours. |
| `RemediatorBuildsFail` | warning | At least four builds of patched images failed in a day and none worked. One image alone is tried three times. |
| `RemediatorAnalystFails` | warning | An LLM answered nothing for twelve hours. |
| `RemediatorTargetsFail` | warning | Targets are still in `ResearchFailed`, `AnalysisFailed` or `ProposalFailed` after their retry. |
| `RemediatorTargetStuck` | warning | A target has been in `Deciding`, `Trying` or `Checking` for more than `phaseHours` (24), so no pull request comes. |
| `RemediatorPullRequestWaits` | warning | A pull request has been open for more than `pullRequestHours` (72). |
| `RemediatorRevertWaits` | critical | A change broke something and its revert is still not merged after an hour. |
| `RemediatorRevertFailed` | critical | A change broke something and no revert could be opened. |

Every alert carries the namespace of the operator, so one route on that label sends them all to one place.

## Log lines

Every step logs one JSON line at `info`. Its field `event` names it, and `remediation` and `target` say whose it is. Logged text passes the same secret redaction as tool output, and proposals log changed files and keys without values.

| Step | Events |
|------|--------|
| Find | `finding.observed`, `finding.resolved` |
| Decide | `research.requested`, `research.started`, `research.scan`, `research.finished`, `analysis.requested`, `analysis.question` (the full prompt), `analysis.answer` (the decision, or the refused answer), `remediation.decision`, `remediation.replayed` (a stored decision acts again after a policy change) |
| Try | `patch.phase`, `proposal.phase`, `trial.started`, `trial.finished` |
| Check | `verification.phase`, `verification.check` (a check that starts passing or failing), `verification.verdict` |
| All | `remediation.phase`: `phase`, the reasons in `from` and `to`, and `news: true` when the result is new, not the daily routine |

The `reason` of `research.requested` is `new`, `retry`, `research-missing`, `re-evaluation`, `option-rejected`, `findings-changed`, `operator-updated`, `sources-changed`, `files-changed` or `policy-changed`.

## Dashboards

`dashboard.enabled=true` adds two Grafana dashboards in one ConfigMap labelled `grafana_dashboard: "1"`:

- **Remediator** has eleven panels: what waits for you, what failed, where every target is, why targets wait, the pull requests of each day, the latest news, and the patched images with their updated packages and the findings before and after.
- **Remediator debug** shows every step: triggers, questions and answers, proposals, trials, checks, LLM usage and health.

They read the metrics from Prometheus and the log lines from Loki. The panels on LLM usage and budget read the metrics of LiteLLM for the key aliases in `key_alias` and stay empty with another gateway.
