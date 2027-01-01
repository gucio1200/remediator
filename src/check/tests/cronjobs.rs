use super::*;

const DISK: &str = "CronJob monitoring/report";
const JOB: &str = "report-29434985";

fn cron_baseline() -> Baseline {
    Baseline { jobs: vec![format!("{DISK}: Job report-29434980")], fields: Vec::new(), pods: Vec::new(), ..baseline() }
}

fn cron(job: JobFacts) -> WorkloadFacts {
    WorkloadFacts { label: DISK.into(), touches: true, job: Some(job), ..WorkloadFacts::default() }
}

#[test]
fn cronjobs_pass_once_the_first_job_after_the_change_succeeds() {
    let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
    assert_eq!(first.phase, VerificationPhase::Running);
    assert_eq!(message(&first), format!("waiting for the Jobs of {DISK} to be checked"));
    let due = judge(&first, applied(vec![cron(JobFacts::Waiting(Some(minutes(5))))]), &spec(), minutes(3));
    assert_eq!(message(&due), format!("waiting for the first Job of {DISK} after the change, due at 2026-12-13T22:55:00Z"));
    let running = judge(&due, applied(vec![cron(JobFacts::Running(JOB.into()))]), &spec(), minutes(6));
    assert_eq!(message(&running), format!("waiting for Job {JOB} of {DISK} to finish"));
    let passed = judge(&running, soaked(applied(vec![cron(JobFacts::Finished(JOB.into(), JobState::Succeeded))]), quiet(1)), &spec(), minutes(7));
    assert_eq!(passed.phase, VerificationPhase::Passed);
    assert_eq!(message(&passed), "the change is live and the first Job after it succeeded");
    assert!(passed.evidence.iter().any(|line| *line == format!("{DISK}: Job {JOB} succeeded after the change")), "{:?}", passed.evidence);
}

#[test]
fn cronjobs_fail_when_the_first_job_after_the_change_fails() {
    let failed_job = || {
        let mut workload = cron(JobFacts::Finished(JOB.into(), JobState::Failed("BackoffLimitExceeded: Job has reached the specified backoff limit".into())));
        workload.events = vec![format!("BackOff on Pod {JOB}-x7k2p (x5): Back-off restarting failed container smartctl in pod {JOB}-x7k2p")];
        applied(vec![workload])
    };
    let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
    let failed = judge(&first, failed_job(), &spec(), minutes(7));
    assert_eq!(failed.phase, VerificationPhase::Failed);
    assert_eq!(
        message(&failed),
        format!(
            "after the change: {DISK} job: Job {JOB} failed: BackoffLimitExceeded: Job has reached the specified backoff limit; BackOff on Pod {JOB}-x7k2p (x5): Back-off restarting failed container smartctl in pod {JOB}-x7k2p"
        )
    );
    assert!(!failed.evidence.iter().any(|line| line.contains("succeeded")), "{:?}", failed.evidence);
    let flaky = Baseline { problems: vec![format!("{DISK}: Job report-29434980 failed: BackoffLimitExceeded: Job has reached the specified backoff limit")], ..cron_baseline() };
    let first = judge(&started(flaky), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
    let inconclusive = judge(&first, soaked(failed_job(), quiet(1)), &spec(), minutes(7));
    assert_eq!(inconclusive.phase, VerificationPhase::Inconclusive);
    assert!(message(&inconclusive).contains(&format!(", but {DISK} was not known to be healthy before the change (Job report-29434980 failed: ")), "{}", message(&inconclusive));
}

#[test]
fn cronjobs_without_a_run_before_the_deadline_pass_with_a_note() {
    let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
    let passed = judge(&first, soaked(applied(vec![cron(JobFacts::Waiting(None))]), quiet(0)), &spec(), minutes(3));
    assert_eq!(passed.phase, VerificationPhase::Passed);
    assert_eq!(message(&passed), "the change is live, no Job runs before the deadline to check");
    assert!(passed.evidence.iter().any(|line| *line == format!("{DISK} has no run before 2026-12-13T23:22:00Z, the next Job is not checked")), "{:?}", passed.evidence);
    let suspended = judge(&first, soaked(applied(vec![cron(JobFacts::Suspended)]), quiet(0)), &spec(), minutes(3));
    assert_eq!(suspended.phase, VerificationPhase::Passed);
    let overdue = judge(&first, applied(vec![cron(JobFacts::Waiting(Some(minutes(5))))]), &spec(), minutes(32));
    assert_eq!(overdue.phase, VerificationPhase::Inconclusive);
    assert_eq!(message(&overdue), format!("not finished by the deadline: waiting for the first Job of {DISK} after the change, due at 2026-12-13T22:55:00Z"));
}

#[test]
fn cronjobs_that_delete_their_finished_jobs_pass_with_a_note() {
    let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
    let passed = judge(&first, soaked(applied(vec![cron(JobFacts::Deleted(minutes(5)))]), quiet(0)), &spec(), minutes(6));
    assert_eq!((passed.phase, message(&passed)), (VerificationPhase::Passed, "the change is live and the first Job after it succeeded"));
    let note = format!("{DISK}: the Job of 2026-12-13T22:55:00Z succeeded after the change and is already deleted, its logs are not checked");
    assert!(passed.evidence.contains(&note), "{:?}", passed.evidence);
}

async fn without_jobs(status: Value, operator: DateTime<Utc>) -> Option<JobFacts> {
    let template = json!({"spec": {"restartPolicy": "OnFailure", "containers": [{"name": "smartctl", "image": "ghcr.io/example/smartctl:7.5"}]}});
    let schedule = json!({"schedule": "25 23 * * *", "jobTemplate": {"spec": {"template": template}}});
    let cronjob = json!({"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "report", "namespace": "monitoring"}, "spec": schedule, "status": status});
    let jobs = json!({"apiVersion": "batch/v1", "kind": "JobList", "metadata": {"resourceVersion": "1"}, "items": []});
    let path = "/apis/batch/v1/namespaces/monitoring";
    let (mut ctx, _policy, _root) = stage(vec![(format!("{path}/cronjobs/report"), cronjob), (format!("{path}/jobs"), jobs)], None).await;
    ctx.started = operator;
    let workload = WorkloadRef { api_version: "batch/v1".into(), kind: "CronJob".into(), namespace: "monitoring".into(), name: "report".into(), container: None };
    let status = VerificationStatus { applied_at: Some(stamp(minutes(1))), ..started(cron_baseline()) };
    inspect(&ctx, &workload, &spec(), &status, &[], &mut Events::default(), minutes(12)).await.0.job
}

#[tokio::test]
async fn a_schedule_that_is_due_before_the_new_deadline_is_awaited() {
    assert_eq!(without_jobs(json!({}), DateTime::default()).await, Some(JobFacts::Waiting(None)));
    assert_eq!(without_jobs(json!({}), minutes(10)).await, Some(JobFacts::Waiting(Some(minutes(35)))));
}

#[tokio::test]
async fn a_deleted_job_counts_when_its_cronjob_reports_a_success_after_the_change() {
    for (run, success, expected) in [(5, 6, JobFacts::Deleted(minutes(5))), (5, 4, JobFacts::Waiting(None)), (0, 6, JobFacts::Waiting(None))] {
        let status = json!({"lastScheduleTime": stamp(minutes(run)), "lastSuccessfulTime": stamp(minutes(success))});
        assert_eq!(without_jobs(status, DateTime::default()).await, Some(expected), "scheduled at {run}, succeeded at {success}");
    }
}
