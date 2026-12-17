use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::provenance::Owned;
use super::{DEFAULT_CAPABILITIES, Node, SYSTEM_PATHS, parse_documents, setuid_tool, under};
use crate::api::{AllowedKey, ChartRef, KeyScope, ValueChange};
use crate::modules::platforms::release::{clip, dotted, pointer, read_by};
use crate::modules::platforms::{Deployed, Patching, Place, Release};
use crate::tools::image::ImageRef;
use crate::tools::posture::{self, Check, ContainerEvidence, Gap, Posture, RUNTIME_DEFAULT, Workload};
use crate::tools::registry::Registry;
use crate::tools::render::{self, LocalChart};
use crate::tools::repo::Files;
use crate::tools::workload::{self, Builtin};
use crate::tools::{schema, trial, work, yamledit};

pub const CORRECTION: &str = "correction of PR #";
const MAX_PROBES: usize = 60;
const MAX_DEPTH: usize = 12;
const MAX_VISITS: usize = 20_000;
const PATCH_LIMIT: usize = 500;
const TMP: &str = "/tmp";
const TMP_VOLUME: &str = "tmp";
const EMPTY_DIR: &str = "emptyDir";
const KUBELET_FILES: [&str; 4] = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/dev/termination-log"];
const POD_FIELDS: [&str; 5] = ["automountServiceAccountToken", "automount", "hostNetwork", "hostPID", "hostIPC"];
const SIGNED_FIELDS: [&str; 5] = ["securityContext", "automountServiceAccountToken", "hostNetwork", "hostPID", "hostIPC"];
const LISTS: [&str; 2] = ["initContainers", "containers"];
const STRAY_LIMIT: usize = 3;
const PROBE_LEAVES: [&str; 5] = ["seccompProfile.type", "runAsNonRoot", "allowPrivilegeEscalation", "readOnlyRootFilesystem", "capabilities.drop"];
const POD_LEAVES: [&str; 2] = ["seccompProfile.type", "runAsNonRoot"];
const ADD_LEAF: &str = "capabilities.add";
const MARKER: (&str, &str) = ("seLinuxOptions.type", "remediator_probe_t");
const MAX_ID: u32 = 2_147_483_647;
const USER_LIMIT: usize = 32;
const ERROR_LIMIT: usize = 200;
const LATEST: &str = "latest";
const APPEND: &str = "[+]";
const ID_FIELDS: [&str; 3] = ["runAsUser", "runAsGroup", "fsGroup"];
const FS_GROUP: &str = "fsGroup";
const CONTEXT_FIELDS: [&str; 19] = [
    "allowPrivilegeEscalation",
    "appArmorProfile",
    "capabilities",
    "enabled",
    "fsGroup",
    "fsGroupChangePolicy",
    "privileged",
    "procMount",
    "readOnlyRootFilesystem",
    "runAsGroup",
    "runAsNonRoot",
    "runAsUser",
    "seLinuxChangePolicy",
    "seLinuxOptions",
    "seccompProfile",
    "supplementalGroups",
    "supplementalGroupsPolicy",
    "sysctls",
    "windowsOptions",
];
const CONTAINER_CHECKS: [Check; 6] = [Check::Seccomp, Check::RunAsNonRoot, Check::PrivilegeEscalation, Check::Capabilities, Check::AddedCapabilities, Check::ReadOnlyRoot];
const FIXABLE: [Check; 7] = [
    Check::Seccomp,
    Check::RunAsNonRoot,
    Check::PrivilegeEscalation,
    Check::Capabilities,
    Check::AddedCapabilities,
    Check::ReadOnlyRoot,
    Check::ServiceAccountToken,
];
const BLOCKED_SYSCALLS: [&str; 62] = [
    "_sysctl",
    "acct",
    "add_key",
    "bpf",
    "clock_adjtime",
    "clock_settime",
    "create_module",
    "delete_module",
    "finit_module",
    "fsconfig",
    "fsmount",
    "fsopen",
    "fspick",
    "get_kernel_syms",
    "get_mempolicy",
    "init_module",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "ioperm",
    "iopl",
    "kcmp",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "lookup_dcookie",
    "mbind",
    "mount",
    "mount_setattr",
    "move_mount",
    "move_pages",
    "name_to_handle_at",
    "nfsservctl",
    "open_by_handle_at",
    "open_tree",
    "perf_event_open",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "query_module",
    "quotactl",
    "quotactl_fd",
    "reboot",
    "request_key",
    "set_mempolicy",
    "setns",
    "settimeofday",
    "stime",
    "swapoff",
    "swapon",
    "syslog",
    "sysfs",
    "umount",
    "umount2",
    "unshare",
    "uselib",
    "userfaultfd",
    "ustat",
    "vhangup",
    "vm86",
    "vm86old",
];

pub type RuntimeEvidence = BTreeMap<String, BTreeMap<String, ContainerEvidence>>;
pub type Slot = (String, Option<String>);
type Leftovers = BTreeMap<String, BTreeMap<Option<String>, BTreeSet<Check>>>;

#[async_trait]
pub trait Chart: Send + Sync {
    async fn render(&self, values: &Value) -> Result<String>;
    async fn post_render(&self, manifests: String, renderers: &[Value]) -> Result<String>;
    fn defaults(&self) -> &Value;
    fn schema(&self) -> Option<&Value>;
}

pub struct HelmChart {
    local: LocalChart,
    release: String,
    namespace: String,
    defaults: Value,
    schema: Option<Value>,
    skip_schema: bool,
}

impl HelmChart {
    pub async fn pull(chart: &ChartRef, release: &str, namespace: &str) -> Result<HelmChart> {
        let local = render::helm_pull(chart).await?;
        let read = work::heavy(move || {
            let defaults = local.file("values.yaml").and_then(|text| serde_saphyr::from_str::<Value>(&text).ok()).filter(Value::is_object).unwrap_or_else(|| json!({}));
            let schema = local.file("values.schema.json").and_then(|text| serde_json::from_str::<Value>(&text).ok()).filter(Value::is_object);
            (local, defaults, schema)
        });
        let (local, defaults, schema) = read.await.context("read the chart values")?;
        Ok(HelmChart { local, release: release.to_string(), namespace: namespace.to_string(), defaults, schema, skip_schema: false })
    }

    pub fn skipping_schema(self, skip_schema: bool) -> HelmChart {
        HelmChart { skip_schema, ..self }
    }
}

#[async_trait]
impl Chart for HelmChart {
    async fn render(&self, values: &Value) -> Result<String> {
        let text = serde_json::to_string(values).context("writing the values for helm")?;
        self.local.template(&text, &self.release, &self.namespace, self.skip_schema).await
    }

    async fn post_render(&self, manifests: String, renderers: &[Value]) -> Result<String> {
        render::post_render(&manifests, renderers).await
    }

    fn defaults(&self) -> &Value {
        &self.defaults
    }

    fn schema(&self) -> Option<&Value> {
        self.schema.as_ref()
    }
}

#[async_trait]
pub trait Images: Send + Sync {
    async fn user(&self, image: &str) -> Result<String>;
}

pub struct RegistryImages {
    registry: Registry,
}

impl RegistryImages {
    pub fn new() -> RegistryImages {
        RegistryImages { registry: Registry::new() }
    }
}

#[async_trait]
impl Images for RegistryImages {
    async fn user(&self, image: &str) -> Result<String> {
        let mut reference = ImageRef::parse(image).with_context(|| format!("{} is not an image reference", clip(image, ERROR_LIMIT)))?;
        if reference.tag.is_none() && reference.digest.is_none() {
            reference.tag = Some(LATEST.into());
        }
        self.registry.user(&reference).await
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ids {
    User(u32),
    Group(u32),
    Nothing(String),
}

impl Ids {
    fn id(&self) -> Option<u32> {
        match self {
            Ids::User(id) | Ids::Group(id) => Some(*id),
            Ids::Nothing(_) => None,
        }
    }

    fn note(&self, who: &str) -> String {
        match self {
            Ids::User(id) => format!("{who}: runAsUser and runAsGroup may only be {id}, the numeric USER of its image; set both together"),
            Ids::Group(id) => format!("{who}: runAsGroup may only be {id}, its runAsUser; set it next to that runAsUser"),
            Ids::Nothing(reason) => format!("{who}: no runAsUser, runAsGroup or fsGroup is proposed because {reason}"),
        }
    }
}

pub struct Subject<'a> {
    pub files: &'a Files,
    pub deployed: &'a Deployed,
    pub evidence: &'a RuntimeEvidence,
    pub scope: Option<&'a str>,
    pub seccomp_default: bool,
    pub trial: bool,
    pub images: &'a dyn Images,
    pub owned: &'a [Owned],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub workload: String,
    pub gap: Gap,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fixed {
    pub workload: String,
    pub container: Option<String>,
    pub check: Check,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Correction {
    pub pull: u64,
    pub file: String,
    pub key: String,
    pub from: String,
    pub to: u32,
}

pub fn corrected_pull(change: &ValueChange) -> Option<u64> {
    change.reason.strip_prefix(CORRECTION)?.parse().ok()
}

#[derive(Debug, Default)]
pub struct Audit {
    pub workloads: Vec<String>,
    pub gaps: Vec<Found>,
    pub fixed: Vec<Fixed>,
    pub changes: Vec<ValueChange>,
    pub corrections: Vec<Correction>,
    pub concerns: Vec<String>,
    pub notes: Vec<String>,
    pub allowed: Vec<AllowedKey>,
    pub waiting: bool,
}

impl Audit {
    pub fn checks(&self) -> BTreeSet<Check> {
        self.fixed.iter().map(|fixed| fixed.check).collect()
    }

    fn concern(&mut self, concern: String) {
        if !concern.is_empty() && !self.concerns.contains(&concern) {
            self.concerns.push(concern);
        }
    }
}

struct Rendered {
    workloads: Vec<Workload>,
    accounts: BTreeMap<String, bool>,
    policies: usize,
    invalid: Vec<String>,
}

impl Rendered {
    fn parse(manifests: &str) -> Rendered {
        let documents = posture::documents(manifests);
        let policies = documents.iter().filter(|document| document.get("kind").and_then(Value::as_str).is_some_and(|kind| kind.ends_with("NetworkPolicy"))).count();
        Rendered { workloads: posture::workloads(&documents), accounts: posture::service_accounts(&documents), policies, invalid: schema::problems_in(&documents) }
    }

    fn workload(&self, key: &str) -> Option<&Workload> {
        self.workloads.iter().find(|workload| workload.key() == key)
    }

    fn holds(&self, fixed: &Fixed, plan: &Plan) -> bool {
        let Some(workload) = self.workload(&fixed.workload) else {
            return false;
        };
        match &fixed.container {
            None => !workload.automount(&self.accounts),
            Some(name) => workload.posture(name).is_some_and(|posture| {
                let slot = (fixed.workload.clone(), fixed.container.clone());
                posture.compliant(fixed.check) && (fixed.check != Check::ReadOnlyRoot || !plan.tmp.contains(&slot) || covers_tmp(&posture))
            }),
        }
    }
}

struct Renderer<'a> {
    chart: &'a dyn Chart,
    renderers: Vec<Value>,
    probes: usize,
}

impl Renderer<'_> {
    async fn rendered(&self, values: &Value, added: &[Value]) -> Result<Rendered> {
        let manifests = self.chart.render(values).await?;
        let renderers: Vec<Value> = self.renderers.iter().chain(added).cloned().collect();
        let manifests = if renderers.is_empty() { manifests } else { self.chart.post_render(manifests, &renderers).await? };
        work::heavy(move || Rendered::parse(&manifests)).await.context("read the rendered manifests")
    }

    async fn probe(&mut self, values: &Value) -> Option<Result<Rendered>> {
        if self.probes >= MAX_PROBES {
            return None;
        }
        self.probes += 1;
        Some(self.rendered(values, &[]).await)
    }
}

#[derive(Default)]
struct Plan {
    safe: BTreeMap<Check, BTreeSet<Slot>>,
    add_back: BTreeMap<Slot, BTreeSet<String>>,
    tmp: BTreeSet<Slot>,
    concerns: BTreeMap<Slot, Vec<String>>,
    waiting: BTreeSet<Slot>,
}

impl Plan {
    fn accepts(&self, check: Check, slot: &Slot) -> bool {
        self.safe.get(&check).is_some_and(|slots| slots.contains(slot))
    }
}

enum Extra {
    Nothing,
    AddBack(BTreeSet<String>),
    Tmp,
}

struct Refusal {
    reason: String,
    waiting: bool,
}

impl Refusal {
    fn because(reason: String) -> Refusal {
        Refusal { reason, waiting: false }
    }

    fn wait(reason: String) -> Refusal {
        Refusal { reason, waiting: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Release,
    Default,
    Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Context,
    PodField,
    Switch,
}

#[derive(Clone, Debug)]
struct Candidate {
    path: Vec<String>,
    origin: Origin,
    shape: Shape,
    toggled: bool,
}

#[derive(Clone, Debug, Default)]
struct Effect {
    pod: bool,
    container: bool,
    field: bool,
    extra: bool,
    policies: bool,
    workloads: BTreeSet<String>,
    contexts: BTreeSet<Slot>,
    changed: BTreeMap<Check, BTreeSet<Slot>>,
    tmp_mounts: BTreeSet<Slot>,
}

impl Effect {
    fn absorb(&mut self, other: Effect) {
        self.pod |= other.pod;
        self.container |= other.container;
        self.field |= other.field;
        self.extra |= other.extra;
        self.policies |= other.policies;
        self.workloads.extend(other.workloads);
        self.contexts.extend(other.contexts);
        self.tmp_mounts.extend(other.tmp_mounts);
        for (check, slots) in other.changed {
            self.changed.entry(check).or_default().extend(slots);
        }
    }

    fn changed(&self, check: Check) -> BTreeSet<Slot> {
        self.changed.get(&check).cloned().unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Spot {
    file: String,
    document: Option<String>,
    key: String,
}

impl Spot {
    fn at(place: &Place, files: &Files, path: &[String]) -> Spot {
        Spot { file: place.file.clone(), document: place.selector(files), key: place.key(path) }
    }
}

struct Probed {
    candidate: Candidate,
    effect: Option<Effect>,
    shared: bool,
    spot: Result<Spot, String>,
}

#[derive(Clone, Debug, Default)]
struct Bundle {
    changes: Vec<ValueChange>,
    fixed: Vec<Fixed>,
}

impl Bundle {
    fn push(&mut self, change: ValueChange) {
        let known = self.changes.iter().any(|known| known.file == change.file && known.document == change.document && known.key == change.key && !known.key.ends_with(APPEND));
        if !known {
            self.changes.push(change);
        }
    }

    fn merged(&self, other: &Bundle) -> Bundle {
        let mut merged = self.clone();
        for change in &other.changes {
            merged.push(change.clone());
        }
        for fixed in &other.fixed {
            if !merged.fixed.contains(fixed) {
                merged.fixed.push(fixed.clone());
            }
        }
        merged
    }
}

pub async fn audit(chart: &dyn Chart, subject: &Subject<'_>) -> Result<Audit> {
    let release = &subject.deployed.release;
    let values = release.merged();
    let mut renderer = Renderer { chart, renderers: subject.deployed.live_renderers.clone(), probes: 0 };
    let baseline = renderer.rendered(&values, &[]).await.context("the chart could not be rendered with the release values")?;
    let in_scope = |workload: &str| subject.scope.is_none_or(|scope| scope == workload);
    let mut audit = Audit::default();
    for workload in baseline.workloads.iter().filter(|workload| in_scope(&workload.key())) {
        audit.workloads.push(workload.key());
        let gaps = workload.gaps(&baseline.accounts).into_iter().filter(|gap| !(subject.seccomp_default && gap.check == Check::Seccomp));
        audit.gaps.extend(gaps.map(|gap| Found { workload: workload.key(), gap }));
    }
    if audit.workloads.is_empty() {
        if let Some(scope) = subject.scope {
            audit.notes.push(format!("The chart renders no {scope}"));
        }
        return Ok(audit);
    }
    let mut plan = decide(&baseline, subject.evidence, subject.seccomp_default, subject.trial);
    let ids = derive_ids(&baseline, subject.images).await;
    for workload in baseline.workloads.iter().filter(|workload| in_scope(&workload.key())) {
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let slot = (workload.key(), Some(container.name.clone()));
            if let Some(found) = ids.get(&slot).filter(|_| !posture.compliant(Check::RootGroup)) {
                audit.notes.push(found.note(&format!("{} in {}", container.name, workload.key())));
            }
        }
    }
    let corrected = corrections(&renderer, subject, &mut audit).await;
    let mut merged = chart.defaults().clone();
    merge(&mut merged, &values);
    let candidates = discover(chart.defaults(), &values, chart.schema());
    let mut probes = Vec::new();
    let mut unprobed = 0;
    for candidate in candidates.into_iter().filter(|candidate| worth(candidate, &baseline, &merged)) {
        let found = place(subject.deployed, &candidate.path);
        let spot = found.clone().map(|place| Spot::at(place, subject.files, &candidate.path));
        let shared = found.as_ref().ok().zip(spot.as_ref().ok()).is_some_and(|(place, spot)| shared(subject.files, place, &spot.key));
        match probe(&mut renderer, &values, &baseline, &candidate).await {
            Some(effect) => probes.push(Probed { candidate, effect, shared, spot }),
            None => unprobed += 1,
        }
    }
    if unprobed > 0 {
        audit.notes.push(format!("{unprobed} more values keys were not tried because the render budget of {MAX_PROBES} was spent"));
    }
    intended(&mut plan, &probes, &merged);
    let mut targets: BTreeMap<Check, BTreeSet<Slot>> = BTreeMap::new();
    for found in audit.gaps.iter().filter(|found| FIXABLE.contains(&found.gap.check)) {
        let slot = (found.workload.clone(), found.gap.container.clone());
        if plan.accepts(found.gap.check, &slot) {
            targets.entry(found.gap.check).or_default().insert(slot);
        }
    }
    let concerns: Vec<String> = plan.concerns.iter().filter(|(slot, _)| in_scope(&slot.0)).flat_map(|(_, concerns)| concerns.clone()).collect();
    for concern in concerns {
        audit.concern(concern);
    }
    audit.waiting = plan.waiting.iter().any(|slot| in_scope(&slot.0));
    audit.allowed = allowed_keys(subject, &probes, &baseline, &ids);
    let context = Context { subject, plan: &plan, probes: &probes, baseline: &baseline, merged: &merged, corrected: &corrected.leaves };
    let mut accepted = Bundle::default();
    let mut current: Option<Rendered> = None;
    let mut leftovers = Leftovers::new();
    for check in FIXABLE {
        let Some(slots) = targets.get(&check) else {
            continue;
        };
        let (steps, mut uncovered, blocked) = context.steps(check, slots);
        for step in steps {
            let trial = accepted.merged(&step);
            match verify(&renderer, &context, &trial).await {
                Ok(after) => {
                    accepted = trial;
                    current = Some(after);
                }
                Err(violations) => {
                    for violation in violations {
                        audit.concern(violation);
                    }
                    uncovered.extend(step.fixed.iter().filter(|fixed| fixed.check == check).map(|fixed| (fixed.workload.clone(), fixed.container.clone())));
                }
            }
        }
        for (workload, container) in uncovered {
            let fixed = Fixed { workload: workload.clone(), container: container.clone(), check };
            if current.as_ref().is_some_and(|after| after.holds(&fixed, &plan)) {
                accepted.fixed.push(fixed);
                continue;
            }
            let reasons = blocked.get(&(workload.clone(), container.clone())).filter(|_| matches!(subject.deployed.patching, Patching::Refused(_)));
            if let Some(reasons) = reasons {
                for reason in reasons {
                    audit.concern(reason.clone());
                }
                continue;
            }
            leftovers.entry(workload).or_default().entry(container).or_default().insert(check);
        }
    }
    let (patches, uncovered) = context.patches(leftovers);
    for concern in uncovered {
        audit.concern(concern);
    }
    if !patches.changes.is_empty() {
        let trial = accepted.merged(&patches);
        match verify(&renderer, &context, &trial).await {
            Ok(_) => accepted = trial,
            Err(violations) => {
                for violation in violations {
                    audit.concern(violation);
                }
            }
        }
    }
    if !corrected.bundle.changes.is_empty() {
        let trial = accepted.merged(&corrected.bundle);
        match verify(&renderer, &context, &trial).await {
            Ok(_) => {
                accepted = trial;
                audit.corrections = corrected.found;
            }
            Err(violations) => {
                for violation in violations {
                    audit.concern(violation);
                }
            }
        }
    }
    accepted.fixed.sort();
    accepted.fixed.dedup();
    audit.changes = accepted.changes;
    audit.fixed = accepted.fixed;
    Ok(audit)
}

#[derive(Default)]
struct Corrected {
    bundle: Bundle,
    leaves: BTreeMap<(String, String), String>,
    found: Vec<Correction>,
}

async fn corrections(renderer: &Renderer<'_>, subject: &Subject<'_>, audit: &mut Audit) -> Corrected {
    let mut corrected = Corrected::default();
    let release = &subject.deployed.release;
    let own: Vec<&Owned> = subject.owned.iter().filter(|owned| id_field(owned).is_some() && current(release, owned) == Some(&owned.value)).collect();
    if own.is_empty() {
        return corrected;
    }
    let bare = match renderer.rendered(&restored(release, &own, None), &[]).await {
        Ok(bare) => bare,
        Err(error) => {
            audit.notes.push(format!("No run-as id an earlier pull request set is corrected because the chart could not be rendered without them: {}", clip(&format!("{error:#}"), ERROR_LIMIT)));
            return corrected;
        }
    };
    let ids = derive_ids(&bare, subject.images).await;
    for (index, owned) in own.iter().enumerate() {
        let field = id_field(owned).unwrap_or_default();
        let written = source_place(release, &owned.file);
        let spot = Spot::at(written, subject.files, &owned.path);
        let from = scalar(&owned.value);
        let shown = dotted(&owned.path);
        let kept = |reason: String| format!("{shown} keeps {from}, which PR #{} set, because {reason}", owned.pull);
        let readers = subject.deployed.readers_of(written);
        if !readers.is_empty() {
            audit.notes.push(kept(format!("{} {}, too", read_by(&readers), written.file)));
            continue;
        }
        let alone = match renderer.rendered(&restored(release, &own, Some(index)), &[]).await {
            Ok(alone) => alone,
            Err(error) => {
                audit.notes.push(kept(format!("the chart could not be rendered with it alone: {}", clip(&format!("{error:#}"), ERROR_LIMIT))));
                continue;
            }
        };
        let Some(Reach { slots, leaves }) = id_slots(&bare, &alone, field) else {
            audit.notes.push(kept(format!("it changes more than {field}")));
            continue;
        };
        if slots.iter().any(|slot| subject.scope.is_some_and(|scope| scope != slot.0)) {
            continue;
        }
        if slots.is_empty() {
            audit.notes.push(kept("no container takes its value".into()));
            continue;
        }
        let Some(id) = common_id(&ids, &slots) else {
            audit.notes.push(kept(missing_id(&ids, &slots)));
            continue;
        };
        let value = id.to_string();
        if from == value {
            continue;
        }
        corrected.leaves.extend(leaves.into_iter().map(|leaf| (leaf, value.clone())));
        corrected.bundle.push(ValueChange { file: spot.file.clone(), document: spot.document.clone(), key: spot.key.clone(), value, reason: format!("{CORRECTION}{}", owned.pull) });
        corrected.found.push(Correction { pull: owned.pull, file: spot.file, key: spot.key, from, to: id });
    }
    corrected
}

fn id_field(owned: &Owned) -> Option<&'static str> {
    let field = ID_FIELDS.into_iter().find(|field| owned.path.last().is_some_and(|last| last == field))?;
    numeric(&scalar(&owned.value)).map(|_| field)
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn current<'r>(release: &'r Release, owned: &Owned) -> Option<&'r Value> {
    release.sources.iter().rev().find(|source| source.place.file == owned.file)?.values.pointer(&pointer(&owned.path))
}

fn restored(release: &Release, own: &[&Owned], keep: Option<usize>) -> Value {
    let mut merged = Value::Object(Map::new());
    for source in &release.sources {
        let mut values = source.values.clone();
        for (_, owned) in own.iter().enumerate().filter(|(index, owned)| keep != Some(*index) && owned.file == source.place.file) {
            match &owned.before {
                Some(before) => set_at(&mut values, &owned.path, before.clone()),
                None => remove_at(&mut values, &owned.path),
            }
        }
        merge(&mut merged, &values);
    }
    merged
}

fn remove_at(values: &mut Value, path: &[String]) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    if let Some(Value::Object(map)) = parents.iter().try_fold(values, |node, step| node.get_mut(step.as_str())) {
        map.remove(last);
    }
}

fn source_place<'r>(release: &'r Release, file: &str) -> &'r Place {
    release.sources.iter().rev().map(|source| &source.place).find(|place| place.file == file).unwrap_or(&release.overrides)
}

fn id_value(field: &str, posture: &Posture) -> Option<i64> {
    if field == "runAsUser" { posture.run_as_user } else { posture.run_as_group }
}

struct Reach {
    slots: BTreeSet<Slot>,
    leaves: BTreeSet<(String, String)>,
}

fn id_slots(bare: &Rendered, alone: &Rendered, field: &str) -> Option<Reach> {
    let before: BTreeSet<String> = bare.workloads.iter().map(Workload::key).collect();
    let after: BTreeSet<String> = alone.workloads.iter().map(Workload::key).collect();
    if before != after {
        return None;
    }
    let pod_leaf = format!("pod.securityContext.{field}");
    let container_leaf = |leaf: &str| leaf.strip_prefix("container.").and_then(|rest| rest.strip_suffix(&format!(".securityContext.{field}"))).is_some_and(|name| !name.contains('.'));
    let mut slots = BTreeSet::new();
    let mut leaves = BTreeSet::new();
    for old in &bare.workloads {
        let key = old.key();
        let new = alone.workload(&key)?;
        let old_leaves = old.signature(&bare.accounts);
        let new_leaves = new.signature(&alone.accounts);
        if !stray(old, new, &old_leaves, &new_leaves).is_empty() {
            return None;
        }
        let names: BTreeSet<&String> = old_leaves.keys().chain(new_leaves.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| old_leaves.get(*leaf) != new_leaves.get(*leaf)) {
            if *leaf != pod_leaf && !container_leaf(leaf) {
                return None;
            }
            leaves.insert((key.clone(), leaf.clone()));
        }
        for container in old.containers() {
            let reached = if field == FS_GROUP {
                old_leaves.get(&pod_leaf) != new_leaves.get(&pod_leaf)
            } else {
                id_value(field, &posture::posture(&old.pod, container.spec)) != id_value(field, &new.posture(&container.name)?)
            };
            if reached {
                slots.insert((key.clone(), Some(container.name.clone())));
            }
        }
    }
    Some(Reach { slots, leaves })
}

fn missing_id(ids: &BTreeMap<Slot, Ids>, slots: &BTreeSet<Slot>) -> String {
    for slot in slots {
        if let Some(Ids::Nothing(reason)) = ids.get(slot) {
            let who = slot.1.as_deref().map_or_else(|| slot.0.clone(), |name| format!("{name} in {}", slot.0));
            return format!("the evidence gives no id for {who}: {reason}");
        }
    }
    "the containers it reaches have different ids".into()
}

fn decide(rendered: &Rendered, evidence: &RuntimeEvidence, seccomp_default: bool, tried: bool) -> Plan {
    let mut plan = Plan::default();
    for workload in &rendered.workloads {
        let key = workload.key();
        if tried && let Some(reason) = trial::pod_spec(&workload.pod).ok().and_then(|spec| trial::untrialable(&spec)) {
            plan.concerns.entry((key.clone(), None)).or_default().push(format!("{key} cannot be tried in the cluster: {reason}"));
            continue;
        }
        let profiles = evidence.get(&key);
        let mut seen = Vec::new();
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let slot = (key.clone(), Some(container.name.clone()));
            let found = profiles.and_then(|profiles| profiles.get(&container.name));
            seen.push((container.name.clone(), found));
            for check in CONTAINER_CHECKS.into_iter().filter(|check| !posture.compliant(*check) && !(seccomp_default && *check == Check::Seccomp)) {
                match verdict(check, &format!("{} in {key}", container.name), &posture, found) {
                    Ok(extra) => {
                        plan.safe.entry(check).or_default().insert(slot.clone());
                        match extra {
                            Extra::AddBack(capabilities) if !capabilities.is_empty() => {
                                plan.add_back.insert(slot.clone(), capabilities);
                            }
                            Extra::Tmp => {
                                plan.tmp.insert(slot.clone());
                            }
                            _ => {}
                        }
                    }
                    Err(refusal) => {
                        if refusal.waiting {
                            plan.waiting.insert(slot.clone());
                        }
                        plan.concerns.entry(slot.clone()).or_default().push(refusal.reason);
                    }
                }
            }
        }
        if workload.automount(&rendered.accounts) {
            let slot = (key.clone(), None);
            match token_verdict(workload, &seen) {
                Ok(()) => {
                    plan.safe.entry(Check::ServiceAccountToken).or_default().insert(slot);
                }
                Err(refusal) => {
                    if refusal.waiting {
                        plan.waiting.insert(slot.clone());
                    }
                    plan.concerns.entry(slot).or_default().push(refusal.reason);
                }
            }
        }
    }
    plan
}

fn complete<'e>(who: &str, evidence: Option<&'e ContainerEvidence>) -> Result<&'e ContainerEvidence, Refusal> {
    match evidence {
        None => Err(Refusal::wait(format!("no runtime profile of {who} exists yet"))),
        Some(found) if !found.complete => Err(Refusal::wait(format!("the runtime profile of {who} is not complete yet"))),
        Some(found) => Ok(found),
    }
}

fn verdict(check: Check, who: &str, posture: &Posture, evidence: Option<&ContainerEvidence>) -> Result<Extra, Refusal> {
    match check {
        Check::Seccomp => {
            if let Some(kind) = &posture.seccomp {
                return Err(Refusal::because(format!("{who} uses the seccomp profile {kind}")));
            }
            let found = complete(who, evidence)?;
            if found.syscalls.is_empty() {
                return Err(Refusal::wait(format!("the runtime profile of {who} lists no syscalls")));
            }
            let blocked: Vec<&str> = found.syscalls.iter().map(String::as_str).filter(|call| BLOCKED_SYSCALLS.contains(call)).collect();
            if !blocked.is_empty() {
                return Err(Refusal::because(format!("{who} calls {}, which RuntimeDefault blocks", blocked.join(", "))));
            }
            Ok(Extra::Nothing)
        }
        Check::RunAsNonRoot => {
            if posture.run_as_non_root == Some(false) {
                return Err(Refusal::because(format!("{who} sets runAsNonRoot to false")));
            }
            match posture.run_as_user {
                Some(user) if user > 0 => Ok(Extra::Nothing),
                Some(_) => Err(Refusal::because(format!("{who} runs as user 0"))),
                None => Err(Refusal::because(format!("{who} sets no runAsUser, so the image decides whether it runs as root"))),
            }
        }
        Check::PrivilegeEscalation => {
            if posture.allow_privilege_escalation == Some(true) {
                return Err(Refusal::because(format!("{who} sets allowPrivilegeEscalation to true")));
            }
            if posture.privileged {
                return Err(Refusal::because(format!("{who} runs privileged")));
            }
            if posture.added.iter().any(|capability| capability == "SYS_ADMIN") {
                return Err(Refusal::because(format!("{who} adds SYS_ADMIN")));
            }
            let found = complete(who, evidence)?;
            if let Some(tool) = setuid_tool(&found.execs) {
                return Err(Refusal::because(format!("{who} runs {tool}, which needs to gain privileges")));
            }
            let non_root = posture.run_as_user.is_some_and(|user| user > 0) || posture.run_as_non_root == Some(true);
            if non_root && !found.capabilities.is_empty() {
                let used: Vec<&str> = found.capabilities.iter().map(String::as_str).collect();
                return Err(Refusal::because(format!("{who} uses the capabilities {} without running as root", used.join(", "))));
            }
            Ok(Extra::Nothing)
        }
        Check::Capabilities => {
            if posture.privileged {
                return Err(Refusal::because(format!("{who} runs privileged")));
            }
            let found = complete(who, evidence)?;
            if inert(posture) {
                return Ok(Extra::Nothing);
            }
            let foreign: Vec<&str> =
                found.capabilities.iter().map(String::as_str).filter(|capability| !DEFAULT_CAPABILITIES.contains(capability) && !posture.added.iter().any(|added| added == capability)).collect();
            if !foreign.is_empty() {
                return Err(Refusal::because(format!("{who} uses {}, which is neither a default nor an added capability", foreign.join(", "))));
            }
            let add_back: BTreeSet<String> = found
                .capabilities
                .iter()
                .filter(|capability| DEFAULT_CAPABILITIES.contains(&capability.as_str()) && !posture.added.contains(capability))
                .cloned()
                .collect();
            Ok(Extra::AddBack(add_back))
        }
        Check::AddedCapabilities if inert(posture) => Ok(Extra::Nothing),
        Check::AddedCapabilities => Err(Refusal::because(format!("{who} adds {} and may gain them because it does not run as a non-root user without privilege escalation", posture.added.join(", ")))),
        Check::ReadOnlyRoot => {
            if posture.read_only_root == Some(false) {
                return Err(Refusal::because(format!("{who} sets readOnlyRootFilesystem to false")));
            }
            let found = complete(who, evidence)?;
            let unmounted: Vec<&String> = found.writes.iter().filter(|path| !on_volume(path, &posture.mounts)).collect();
            if let Some(path) = unmounted.iter().find(|path| !under(path, TMP)) {
                return Err(Refusal::because(format!("{who} writes to {path}, which is not on a volume")));
            }
            Ok(if unmounted.is_empty() { Extra::Nothing } else { Extra::Tmp })
        }
        other => Err(Refusal::because(format!("{} needs an analyst", other.title()))),
    }
}

fn token_verdict(workload: &Workload, containers: &[(String, Option<&ContainerEvidence>)]) -> Result<(), Refusal> {
    let key = workload.key();
    for (name, evidence) in containers {
        let found = complete(&format!("{name} in {key}"), *evidence)?;
        if found.token {
            return Err(Refusal::because(format!("{name} in {key} reads its service account token")));
        }
        match found.calls_api {
            Some(false) => {}
            Some(true) => return Err(Refusal::because(format!("{name} in {key} talks to the Kubernetes API"))),
            None => return Err(Refusal::because("the Kubernetes API addresses could not be read".into())),
        }
    }
    Ok(())
}

fn intended(plan: &mut Plan, probes: &[Probed], merged: &Value) {
    for probed in probes.iter().filter(|probed| probed.candidate.shape == Shape::PodField && probed.candidate.origin == Origin::Release) {
        let field = probed.candidate.path.last().map(String::as_str).unwrap_or_default();
        let enabled = merged.pointer(&pointer(&probed.candidate.path)).and_then(Value::as_bool) == Some(true);
        let Some(effect) = probed.effect.as_ref().filter(|_| enabled && matches!(field, "automountServiceAccountToken" | "automount")) else {
            continue;
        };
        for slot in effect.changed(Check::ServiceAccountToken) {
            if plan.safe.get_mut(&Check::ServiceAccountToken).is_some_and(|slots| slots.remove(&slot)) {
                plan.concerns.entry(slot.clone()).or_default().push(format!("the values of the release set {} to true for {}", dotted(&probed.candidate.path), slot.0));
            }
        }
    }
}

async fn derive_ids(rendered: &Rendered, images: &dyn Images) -> BTreeMap<Slot, Ids> {
    let mut users: BTreeMap<String, Result<String, String>> = BTreeMap::new();
    let mut found = BTreeMap::new();
    for workload in &rendered.workloads {
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let ids = match spec_ids(&posture) {
                Some(ids) => ids,
                None => {
                    let image = container.spec.get("image").and_then(Value::as_str).unwrap_or_default().to_string();
                    if !users.contains_key(&image) {
                        let user = images.user(&image).await.map_err(|error| clip(&format!("{error:#}"), ERROR_LIMIT));
                        users.insert(image.clone(), user);
                    }
                    match &users[&image] {
                        Ok(user) => image_ids(user),
                        Err(error) => Ids::Nothing(format!("its image config could not be read: {error}")),
                    }
                }
            };
            found.insert((workload.key(), Some(container.name.clone())), ids);
        }
    }
    found
}

fn spec_ids(posture: &Posture) -> Option<Ids> {
    if let Some(group) = posture.run_as_group {
        return Some(Ids::Nothing(format!("it already sets runAsGroup {group}")));
    }
    let user = posture.run_as_user?;
    Some(match u32::try_from(user).ok().filter(|id| (1..=MAX_ID).contains(id)) {
        Some(id) => Ids::Group(id),
        None => Ids::Nothing(format!("it runs as user {user}")),
    })
}

fn image_ids(user: &str) -> Ids {
    let user = user.trim();
    if user.is_empty() {
        return Ids::Nothing("its image sets no USER, so it runs as root".into());
    }
    let shown = if user.chars().count() <= USER_LIMIT && user.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | ':')) {
        format!("USER {user}")
    } else {
        "a USER".to_string()
    };
    let (name, group) = user.split_once(':').map_or((user, None), |(name, group)| (name, Some(group)));
    let (Some(uid), Some(gid)) = (numeric(name), group.map_or(Some(0), numeric)) else {
        return Ids::Nothing(format!("its image sets {shown}, which is not a numeric user and group"));
    };
    if !(1..=MAX_ID).contains(&uid) {
        return Ids::Nothing(format!("its image sets {shown}, which is not a non-root user id"));
    }
    if gid > 0 {
        return Ids::Nothing(format!("its image sets {shown}, which already names a non-zero group"));
    }
    Ids::User(uid)
}

fn numeric(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())).then(|| text.parse().ok()).flatten()
}

fn common_id(ids: &BTreeMap<Slot, Ids>, slots: &BTreeSet<Slot>) -> Option<u32> {
    let mut found: Option<u32> = None;
    for slot in slots {
        let id = ids.get(slot)?.id()?;
        if found.is_some_and(|known| known != id) {
            return None;
        }
        found = Some(id);
    }
    found
}

fn leaf_container(leaf: &str) -> Option<&str> {
    leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".securityContext.")).map(|(name, _)| name)
}

fn inert(posture: &Posture) -> bool {
    posture.run_as_user.is_some_and(|user| user > 0) && posture.allow_privilege_escalation == Some(false) && !posture.privileged
}

fn on_volume(path: &str, mounts: &[String]) -> bool {
    SYSTEM_PATHS.iter().any(|directory| under(path, directory)) || KUBELET_FILES.contains(&path) || mounts.iter().any(|mount| under(path, mount))
}

fn covers_tmp(posture: &Posture) -> bool {
    posture.mounts.iter().any(|mount| under(TMP, mount))
}

fn plain(step: &str) -> bool {
    !step.is_empty() && step.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

fn context_name(key: &str) -> bool {
    key.to_ascii_lowercase().ends_with("securitycontext")
}

fn switch_name(key: &str) -> bool {
    key.to_ascii_lowercase().contains("networkpolic")
}

fn worth(candidate: &Candidate, baseline: &Rendered, merged: &Value) -> bool {
    if !candidate.path.iter().all(|step| plain(step)) {
        return false;
    }
    let field = candidate.path.last().map(String::as_str).unwrap_or_default();
    match candidate.shape {
        Shape::Context => true,
        Shape::PodField if matches!(field, "hostNetwork" | "hostPID" | "hostIPC") => {
            baseline.workloads.iter().any(|workload| workload.pod.get(field).and_then(Value::as_bool) == Some(true))
        }
        Shape::PodField => baseline.workloads.iter().any(|workload| workload.automount(&baseline.accounts)),
        Shape::Switch => merged.pointer(&format!("{}/enabled", pointer(&candidate.path))).and_then(Value::as_bool) != Some(true),
    }
}

fn discover(defaults: &Value, values: &Value, schema: Option<&Value>) -> Vec<Candidate> {
    let mut merged = defaults.clone();
    merge(&mut merged, values);
    let mut found: BTreeMap<Vec<String>, Candidate> = BTreeMap::new();
    walk_values(&merged, &mut Vec::new(), values, &mut found);
    if let Some(schema) = schema {
        SchemaWalk { root: schema, visits: 0, found: &mut found }.walk(schema, &mut Vec::new(), Some(&merged), 0);
    }
    let mut candidates: Vec<Candidate> = found.into_values().collect();
    candidates.sort_by(|left, right| (left.origin, left.path.len(), &left.path).cmp(&(right.origin, right.path.len(), &right.path)));
    candidates
}

fn walk_values(node: &Value, path: &mut Vec<String>, values: &Value, found: &mut BTreeMap<Vec<String>, Candidate>) {
    let Some(map) = node.as_object() else {
        return;
    };
    for (key, child) in map {
        path.push(key.clone());
        let origin = if values.pointer(&pointer(path)).is_some() { Origin::Release } else { Origin::Default };
        if context_name(key) && (child.is_object() || child.is_null()) {
            let toggled = child.get("enabled").and_then(Value::as_bool) == Some(false);
            found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::Context, toggled });
            for (component, inner) in child.as_object().into_iter().flatten().filter(|(name, inner)| !CONTEXT_FIELDS.contains(&name.as_str()) && inner.is_object()) {
                path.push(component.clone());
                let origin = if values.pointer(&pointer(path)).is_some() { Origin::Release } else { Origin::Default };
                let toggled = inner.get("enabled").and_then(Value::as_bool) == Some(false);
                found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::Context, toggled });
                path.pop();
            }
        } else if POD_FIELDS.contains(&key.as_str()) && (child.is_boolean() || child.is_null()) {
            found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::PodField, toggled: false });
        } else if switch_name(key) && child.get("enabled").is_some_and(Value::is_boolean) {
            found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::Switch, toggled: false });
        } else if child.is_object() && path.len() < MAX_DEPTH {
            walk_values(child, path, values, found);
        }
        path.pop();
    }
}

fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    let mut current = node;
    for _ in 0..8 {
        let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
            break;
        };
        let Some(target) = reference.strip_prefix('#').and_then(|pointer| root.pointer(pointer)) else {
            break;
        };
        current = target;
    }
    current
}

struct SchemaWalk<'a, 'f> {
    root: &'a Value,
    visits: usize,
    found: &'f mut BTreeMap<Vec<String>, Candidate>,
}

impl<'a> SchemaWalk<'a, '_> {
    fn walk(&mut self, node: &'a Value, path: &mut Vec<String>, values: Option<&Value>, depth: usize) {
        self.visits += 1;
        if depth > MAX_DEPTH * 2 || self.visits > MAX_VISITS || path.len() > MAX_DEPTH {
            return;
        }
        let node = resolve(self.root, node);
        for combinator in ["allOf", "anyOf", "oneOf"] {
            for sub in node.get(combinator).and_then(Value::as_array).into_iter().flatten() {
                self.walk(sub, path, values, depth + 1);
            }
        }
        let properties = node.get("properties").and_then(Value::as_object);
        for (name, sub) in properties.into_iter().flatten() {
            self.property(name, sub, path, values, depth);
        }
        let existing: Vec<&String> = values.and_then(Value::as_object).map(|map| map.keys().filter(|key| properties.is_none_or(|known| !known.contains_key(*key))).collect()).unwrap_or_default();
        let mut open: Vec<&'a Value> = node.get("additionalProperties").filter(|sub| sub.is_object()).into_iter().collect();
        open.extend(node.get("patternProperties").and_then(Value::as_object).into_iter().flat_map(|patterns| patterns.values()));
        for sub in open {
            for key in &existing {
                self.property(key, sub, path, values, depth);
            }
        }
    }

    fn property(&mut self, name: &str, sub: &'a Value, path: &mut Vec<String>, values: Option<&Value>, depth: usize) {
        path.push(name.to_string());
        let resolved = resolve(self.root, sub);
        let boolean = resolved.get("type").is_some_and(|kind| kind == "boolean" || kind.as_array().is_some_and(|kinds| kinds.iter().any(|kind| kind == "boolean")));
        if !self.found.contains_key(path.as_slice()) {
            let shape = if context_name(name) {
                Some(Shape::Context)
            } else if POD_FIELDS.contains(&name) && boolean {
                Some(Shape::PodField)
            } else if switch_name(name) && resolved.pointer("/properties/enabled").is_some() {
                Some(Shape::Switch)
            } else {
                None
            };
            match shape {
                Some(shape) => {
                    self.found.insert(path.clone(), Candidate { path: path.clone(), origin: Origin::Schema, shape, toggled: false });
                    if shape == Shape::Context {
                        self.components(resolved, path);
                    }
                }
                None => self.walk(sub, path, values.and_then(|values| values.get(name)), depth + 1),
            }
        }
        path.pop();
    }
}

impl SchemaWalk<'_, '_> {
    fn components(&mut self, context: &Value, path: &mut Vec<String>) {
        for (component, sub) in context.get("properties").and_then(Value::as_object).into_iter().flatten() {
            let resolved = resolve(self.root, sub);
            let object = resolved.get("type").is_some_and(|kind| kind == "object" || kind.as_array().is_some_and(|kinds| kinds.iter().any(|kind| kind == "object")))
                || resolved.get("properties").is_some();
            if CONTEXT_FIELDS.contains(&component.as_str()) || !object {
                continue;
            }
            path.push(component.clone());
            if !self.found.contains_key(path.as_slice()) {
                self.found.insert(path.clone(), Candidate { path: path.clone(), origin: Origin::Schema, shape: Shape::Context, toggled: false });
            }
            path.pop();
        }
    }
}

fn merge(base: &mut Value, overlay: &Value) {
    if let (Value::Object(target), Value::Object(source)) = (&mut *base, overlay) {
        for (key, value) in source {
            merge(target.entry(key.clone()).or_insert(Value::Null), value);
        }
        return;
    }
    *base = overlay.clone();
}

fn set_at(values: &mut Value, path: &[String], leaf: Value) {
    let Some((first, rest)) = path.split_first() else {
        *values = leaf;
        return;
    };
    if !values.is_object() {
        *values = Value::Object(Map::new());
    }
    if let Value::Object(map) = values {
        set_at(map.entry(first.clone()).or_insert(Value::Null), rest, leaf);
    }
}

fn with_fields(values: &Value, path: &[String], fields: &[(&str, Value)], toggled: bool) -> Value {
    let mut probed = values.clone();
    let mut fields: Vec<(String, Value)> = fields.iter().map(|(leaf, value)| ((*leaf).to_string(), value.clone())).collect();
    if toggled {
        fields.push(("enabled".into(), Value::Bool(true)));
    }
    for (leaf, value) in fields {
        let full: Vec<String> = path.iter().cloned().chain(leaf.split('.').map(str::to_string)).collect();
        set_at(&mut probed, &full, value);
    }
    probed
}

fn pod_probe() -> Vec<(&'static str, Value)> {
    vec![("seccompProfile.type", json!(RUNTIME_DEFAULT)), ("runAsNonRoot", json!(true))]
}

fn container_probe() -> Vec<(&'static str, Value)> {
    vec![("allowPrivilegeEscalation", json!(false)), ("readOnlyRootFilesystem", json!(true)), ("capabilities.drop", json!(["ALL"])), ("capabilities.add", json!([]))]
}

async fn probe(renderer: &mut Renderer<'_>, values: &Value, baseline: &Rendered, candidate: &Candidate) -> Option<Option<Effect>> {
    match candidate.shape {
        Shape::Context => {
            let all: Vec<(&str, Value)> = pod_probe().into_iter().chain(container_probe()).collect();
            let mut combined = match renderer.probe(&with_fields(values, &candidate.path, &all, candidate.toggled)).await? {
                Ok(rendered) => Some(effect(baseline, &rendered)),
                Err(_) => {
                    let mut combined: Option<Effect> = None;
                    for fields in [pod_probe(), container_probe()] {
                        if let Some(Ok(rendered)) = renderer.probe(&with_fields(values, &candidate.path, &fields, candidate.toggled)).await {
                            combined.get_or_insert_with(Effect::default).absorb(effect(baseline, &rendered));
                        }
                    }
                    combined
                }
            };
            if combined.as_ref().is_none_or(|effect| effect.workloads.is_empty()) {
                let marker = [(MARKER.0, json!(MARKER.1))];
                if let Some(Ok(rendered)) = renderer.probe(&with_fields(values, &candidate.path, &marker, candidate.toggled)).await {
                    combined.get_or_insert_with(Effect::default).absorb(effect(baseline, &rendered));
                }
            }
            Some(combined)
        }
        Shape::PodField => {
            let mut probed = values.clone();
            set_at(&mut probed, &candidate.path, Value::Bool(false));
            Some(renderer.probe(&probed).await?.ok().map(|rendered| effect(baseline, &rendered)))
        }
        Shape::Switch => {
            let probed = with_fields(values, &candidate.path, &[("enabled", Value::Bool(true))], false);
            Some(renderer.probe(&probed).await?.ok().map(|rendered| effect(baseline, &rendered)))
        }
    }
}

fn check_value(check: Check, posture: &Posture) -> String {
    match check {
        Check::Seccomp => format!("{:?}", posture.seccomp),
        Check::RunAsNonRoot => format!("{:?}", posture.run_as_non_root),
        Check::PrivilegeEscalation => format!("{:?}", posture.allow_privilege_escalation),
        Check::Capabilities => {
            let dropped: BTreeSet<&String> = posture.dropped.iter().collect();
            format!("{dropped:?}")
        }
        Check::AddedCapabilities => {
            let added: BTreeSet<&String> = posture.added.iter().collect();
            format!("{added:?}")
        }
        Check::ReadOnlyRoot => format!("{:?}", posture.read_only_root),
        _ => String::new(),
    }
}

enum Leaf {
    Pod,
    Container,
    Field,
    Other,
}

fn leaf_kind(leaf: &str) -> Leaf {
    let probed = |field: &str| PROBE_LEAVES.contains(&field) || field == MARKER.0 || field == ADD_LEAF;
    if let Some(field) = leaf.strip_prefix("pod.securityContext.") {
        return if probed(field) { Leaf::Pod } else { Leaf::Other };
    }
    if let Some((_, field)) = leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".securityContext.")) {
        return if probed(field) { Leaf::Container } else { Leaf::Other };
    }
    if leaf.strip_prefix("pod.").is_some_and(|field| POD_FIELDS.contains(&field)) {
        return Leaf::Field;
    }
    Leaf::Other
}

fn benign(leaf: &str, old: Option<&String>, new: Option<&String>, after: &BTreeMap<String, String>) -> bool {
    let (None, Some(new)) = (old, new) else {
        return false;
    };
    if leaf.starts_with("pod.volumes.") {
        return new == EMPTY_DIR;
    }
    leaf.contains(".mounts.") && after.get(&format!("pod.volumes.{new}")).is_some_and(|source| source == EMPTY_DIR)
}

fn fingerprint(pod: &Value) -> BTreeMap<String, String> {
    let mut trimmed = pod.clone();
    if let Some(map) = trimmed.as_object_mut() {
        for field in SIGNED_FIELDS {
            map.remove(field);
        }
        for list in LISTS {
            for container in map.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
                if let Some(container) = container.as_object_mut() {
                    container.remove("securityContext");
                }
            }
        }
    }
    let mut leaves = BTreeMap::new();
    keyed("pod", &trimmed, &mut leaves);
    leaves
}

fn keyed(prefix: &str, value: &Value, leaves: &mut BTreeMap<String, String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                keyed(&format!("{prefix}.{key}"), child, leaves);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let id = item.get("mountPath").or_else(|| item.get("name")).and_then(Value::as_str).map_or_else(|| index.to_string(), str::to_string);
                keyed(&format!("{prefix}[{id}]"), item, leaves);
            }
        }
        Value::Null => {}
        other => {
            leaves.insert(prefix.to_string(), other.to_string());
        }
    }
}

fn addition(leaf: &str) -> Option<String> {
    if let Some(rest) = leaf.strip_prefix("pod.volumes[") {
        return Some(format!("pod.volumes.{}", &rest[..rest.find(']')?]));
    }
    LISTS.iter().find_map(|list| {
        let rest = leaf.strip_prefix(&format!("pod.{list}["))?;
        let close = rest.find(']')?;
        let mount = rest[close + 1..].strip_prefix(".volumeMounts[")?;
        Some(format!("container.{}.mounts.{}", &rest[..close], &mount[..mount.find(']')?]))
    })
}

fn stray(old: &Workload, new: &Workload, old_leaves: &BTreeMap<String, String>, new_leaves: &BTreeMap<String, String>) -> Vec<String> {
    let before = fingerprint(&old.pod);
    let after = fingerprint(&new.pod);
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    names
        .into_iter()
        .filter(|leaf| before.get(*leaf) != after.get(*leaf))
        .filter(|leaf| before.contains_key(*leaf) || !addition(leaf).is_some_and(|signed| benign(&signed, old_leaves.get(&signed), new_leaves.get(&signed), new_leaves)))
        .cloned()
        .collect()
}

fn expected(leaf: &str) -> bool {
    if let Some(field) = leaf.strip_prefix("pod.securityContext.") {
        return POD_LEAVES.contains(&field);
    }
    if let Some((_, field)) = leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".securityContext.")) {
        return PROBE_LEAVES.contains(&field) || field == ADD_LEAF;
    }
    leaf == "pod.automountServiceAccountToken"
}

fn effect(baseline: &Rendered, probed: &Rendered) -> Effect {
    let mut effect = Effect::default();
    let before: BTreeSet<String> = baseline.workloads.iter().map(Workload::key).collect();
    let after: BTreeSet<String> = probed.workloads.iter().map(Workload::key).collect();
    effect.extra = before != after;
    effect.policies = probed.policies > baseline.policies;
    for old in &baseline.workloads {
        let key = old.key();
        let Some(new) = probed.workload(&key) else {
            continue;
        };
        let old_leaves = old.signature(&baseline.accounts);
        let new_leaves = new.signature(&probed.accounts);
        if !stray(old, new, &old_leaves, &new_leaves).is_empty() {
            effect.workloads.insert(key.clone());
            effect.extra = true;
        }
        let names: BTreeSet<&String> = old_leaves.keys().chain(new_leaves.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| old_leaves.get(*leaf) != new_leaves.get(*leaf)) {
            effect.workloads.insert(key.clone());
            match leaf_kind(leaf) {
                Leaf::Pod => {
                    effect.pod = true;
                    effect.contexts.extend(old.containers().into_iter().map(|container| (key.clone(), Some(container.name))));
                }
                Leaf::Container => {
                    effect.container = true;
                    effect.contexts.extend(leaf_container(leaf).map(|name| (key.clone(), Some(name.to_string()))));
                }
                Leaf::Field => effect.field = true,
                Leaf::Other if benign(leaf, old_leaves.get(leaf), new_leaves.get(leaf), &new_leaves) => {}
                Leaf::Other => effect.extra = true,
            }
        }
        for container in old.containers() {
            let Some(after) = new.posture(&container.name) else {
                effect.extra = true;
                continue;
            };
            let before = posture::posture(&old.pod, container.spec);
            let slot = (key.clone(), Some(container.name.clone()));
            for check in CONTAINER_CHECKS {
                if check_value(check, &before) != check_value(check, &after) {
                    effect.changed.entry(check).or_default().insert(slot.clone());
                }
            }
            if !covers_tmp(&before) && covers_tmp(&after) {
                effect.tmp_mounts.insert(slot);
            }
        }
        if old.automount(&baseline.accounts) != new.automount(&probed.accounts) {
            effect.changed.entry(Check::ServiceAccountToken).or_default().insert((key.clone(), None));
        }
    }
    effect
}

fn place<'r>(deployed: &'r Deployed, path: &[String]) -> Result<&'r Place, String> {
    let release = &deployed.release;
    let wanted = (1..=path.len()).rev().find_map(|depth| release.defining(&pointer(&path[..depth]))).unwrap_or_else(|| release.fallback());
    let readers = deployed.readers_of(wanted);
    if readers.is_empty() {
        return Ok(wanted);
    }
    let after = release.sources.iter().rposition(|source| &source.place == wanted).map_or(release.sources.len(), |index| index + 1);
    let later = release.sources[after..].iter().rev().map(|source| &source.place).find(|place| deployed.readers_of(place).is_empty());
    let own = release.own.as_ref().filter(|place| deployed.readers_of(place).is_empty());
    later.or(own).ok_or_else(|| format!("{} can only be set in {}, which {}, too", dotted(path), wanted.file, read_by(&readers)))
}

fn spot(subject: &Subject<'_>, path: &[String]) -> Result<Spot, String> {
    place(subject.deployed, path).map(|place| Spot::at(place, subject.files, path))
}

fn named(document: &Node, object: &str) -> bool {
    let text = |key: &str| document.at(key).and_then(Node::text).unwrap_or_default();
    format!("{}/{}", text("kind"), text("metadata.name")) == object
}

fn shared(files: &Files, place: &Place, key: &str) -> bool {
    let Some(documents) = files.get(&place.file).and_then(|text| parse_documents(text).ok()) else {
        return false;
    };
    let document = match &place.object {
        Some(object) => documents.iter().find(|document| named(document, object)),
        None => documents.first(),
    };
    document.is_some_and(|document| document.shared_along(key))
}

fn allowed_keys(subject: &Subject<'_>, probes: &[Probed], baseline: &Rendered, ids: &BTreeMap<Slot, Ids>) -> Vec<AllowedKey> {
    let touches = |effect: &Effect| subject.scope.is_none_or(|scope| effect.workloads.contains(scope));
    let mut scoped = Vec::new();
    for probed in probes.iter().filter(|probed| probed.spot.is_ok()) {
        let Some(effect) = probed.effect.as_ref().filter(|effect| touches(effect) || effect.policies) else {
            continue;
        };
        let scope = match probed.candidate.shape {
            Shape::Context if effect.extra && !probed.candidate.toggled => None,
            Shape::Context if effect.pod && effect.container => Some(KeyScope::CommonSecurityContext),
            Shape::Context if effect.pod => Some(KeyScope::PodSecurityContext),
            Shape::Context if effect.container => Some(KeyScope::ContainerSecurityContext),
            Shape::PodField if effect.field && !effect.extra => Some(KeyScope::PodField),
            Shape::Switch if effect.policies => Some(KeyScope::NetworkPolicy),
            _ => None,
        };
        if let Some(scope) = scope {
            scoped.push((probed, effect, scope));
        }
    }
    let facet = |scope: KeyScope, wanted: KeyScope| scope == wanted || (scope == KeyScope::CommonSecurityContext && matches!(wanted, KeyScope::PodSecurityContext | KeyScope::ContainerSecurityContext));
    let pod_user = |slot: &Slot| {
        matches!(ids.get(slot), Some(Ids::User(_))) || baseline.workload(&slot.0).is_some_and(|workload| workload.pod.pointer("/securityContext/runAsUser").is_some_and(Value::is_number))
    };
    let mut allowed = BTreeSet::new();
    for (probed, effect, scope) in &scoped {
        let Ok(spot) = &probed.spot else {
            continue;
        };
        let wanted = match scope {
            KeyScope::CommonSecurityContext => vec![KeyScope::PodSecurityContext, KeyScope::ContainerSecurityContext],
            other => vec![*other],
        };
        let replaced = probed.shared
            && wanted.iter().all(|want| scoped.iter().any(|(other, others, theirs)| !other.shared && facet(*theirs, *want) && effect.workloads.is_subset(&others.workloads)));
        if !replaced {
            let contexts = matches!(scope, KeyScope::PodSecurityContext | KeyScope::ContainerSecurityContext | KeyScope::CommonSecurityContext);
            let run_as_id = common_id(ids, &effect.contexts).filter(|_| contexts && (!effect.pod || effect.contexts.iter().all(pod_user)));
            allowed.insert(AllowedKey { file: spot.file.clone(), document: spot.document.clone(), key: spot.key.clone(), scope: *scope, run_as_id });
        }
    }
    allowed.into_iter().collect()
}

struct Context<'a> {
    subject: &'a Subject<'a>,
    plan: &'a Plan,
    probes: &'a [Probed],
    baseline: &'a Rendered,
    merged: &'a Value,
    corrected: &'a BTreeMap<(String, String), String>,
}

impl Context<'_> {
    fn in_scope(&self, slot: &Slot) -> bool {
        self.subject.scope.is_none_or(|scope| scope == slot.0)
    }

    fn usable(&self, probed: &Probed, check: Check, uncovered: &BTreeSet<Slot>) -> Option<BTreeSet<Slot>> {
        let effect = probed.effect.as_ref()?;
        let shape = if check == Check::ServiceAccountToken { Shape::PodField } else { Shape::Context };
        if effect.extra || probed.candidate.toggled || probed.candidate.shape != shape {
            return None;
        }
        if shape == Shape::Context && !check.pod_capable() && effect.pod {
            return None;
        }
        let changed = effect.changed(check);
        if changed.is_empty() || !changed.iter().all(|slot| self.plan.accepts(check, slot) && self.in_scope(slot)) {
            return None;
        }
        let needs_tmp = changed.iter().any(|slot| self.plan.tmp.contains(slot) && !effect.tmp_mounts.contains(slot));
        if check == Check::ReadOnlyRoot && needs_tmp {
            return None;
        }
        changed.iter().any(|slot| uncovered.contains(slot)).then_some(changed)
    }

    fn steps(&self, check: Check, targets: &BTreeSet<Slot>) -> (Vec<Bundle>, BTreeSet<Slot>, BTreeMap<Slot, Vec<String>>) {
        let mut uncovered: BTreeSet<Slot> = targets.iter().filter(|slot| self.in_scope(slot)).cloned().collect();
        let mut steps = Vec::new();
        let mut blocked: BTreeMap<Slot, Vec<String>> = BTreeMap::new();
        loop {
            let mut usable: Vec<(&Probed, BTreeSet<Slot>)> = self.probes.iter().filter_map(|probed| self.usable(probed, check, &uncovered).map(|changed| (probed, changed))).collect();
            usable.sort_by_key(|(probed, changed)| {
                let pod_level = probed.effect.as_ref().is_some_and(|effect| effect.pod && !effect.container);
                let covered = changed.intersection(&uncovered).count();
                (check.pod_capable() && !pod_level, probed.shared, probed.candidate.origin, Reverse(covered), probed.candidate.path.len(), probed.candidate.path.clone())
            });
            let mut chosen = None;
            for (probed, changed) in usable {
                let mut step = Bundle::default();
                match self.key_changes(&mut step, probed, check, &changed) {
                    Ok(()) => {
                        chosen = Some((step, changed));
                        break;
                    }
                    Err(reason) => {
                        for slot in &changed {
                            let reasons = blocked.entry(slot.clone()).or_default();
                            if !reasons.contains(&reason) {
                                reasons.push(reason.clone());
                            }
                        }
                    }
                }
            }
            let Some((mut step, changed)) = chosen else {
                break;
            };
            for slot in &changed {
                uncovered.remove(slot);
                step.fixed.push(Fixed { workload: slot.0.clone(), container: slot.1.clone(), check });
            }
            steps.push(step);
        }
        blocked.retain(|slot, _| uncovered.contains(slot));
        (steps, uncovered, blocked)
    }

    fn change(&self, spot: Spot, value: String, check: Check) -> ValueChange {
        ValueChange { file: spot.file, document: spot.document, key: spot.key, value, reason: format!("{} in the values audit", check.title()) }
    }

    fn key_changes(&self, step: &mut Bundle, probed: &Probed, check: Check, changed: &BTreeSet<Slot>) -> Result<(), String> {
        let path = &probed.candidate.path;
        let at = |leaf: &[&str]| -> Result<Spot, String> {
            let full: Vec<String> = path.iter().cloned().chain(leaf.iter().map(|part| part.to_string())).collect();
            spot(self.subject, &full)
        };
        match check {
            Check::Seccomp => step.push(self.change(at(&["seccompProfile", "type"])?, RUNTIME_DEFAULT.into(), check)),
            Check::RunAsNonRoot => step.push(self.change(at(&["runAsNonRoot"])?, "true".into(), check)),
            Check::PrivilegeEscalation => step.push(self.change(at(&["allowPrivilegeEscalation"])?, "false".into(), check)),
            Check::ReadOnlyRoot => step.push(self.change(at(&["readOnlyRootFilesystem"])?, "true".into(), check)),
            Check::Capabilities => {
                step.push(self.change(at(&["capabilities", "drop"])?, "[ALL]".into(), check));
                let needed: BTreeSet<String> = changed.iter().filter_map(|slot| self.plan.add_back.get(slot)).flatten().cloned().collect();
                if !needed.is_empty() {
                    let existing: Vec<String> = self
                        .merged
                        .pointer(&format!("{}/capabilities/add", pointer(path)))
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(posture::normalize_capability)
                        .collect();
                    let mut all = existing.clone();
                    all.extend(needed.into_iter().filter(|capability| !existing.contains(capability)));
                    step.push(self.change(at(&["capabilities", "add"])?, format!("[{}]", all.join(", ")), check));
                }
            }
            Check::AddedCapabilities => step.push(self.change(at(&["capabilities", "add"])?, "[]".into(), check)),
            Check::ServiceAccountToken => step.push(self.change(spot(self.subject, path)?, "false".into(), check)),
            _ => {}
        }
        Ok(())
    }

    fn patches(&self, leftovers: Leftovers) -> (Bundle, Vec<String>) {
        let mut bundle = Bundle::default();
        let mut uncovered = Vec::new();
        for (key, containers) in leftovers {
            let describe = |container: &Option<String>, checks: &BTreeSet<Check>| -> String {
                let names: Vec<&str> = checks.iter().map(|check| check.field().unwrap_or_default()).collect();
                match container {
                    Some(name) => format!("no values key of the chart sets {} for {name} in {key}", names.join(", ")),
                    None => format!("no values key of the chart sets {} for {key}", names.join(", ")),
                }
            };
            let place = match &self.subject.deployed.patching {
                Patching::Allowed(place) => place,
                Patching::Refused(reason) => {
                    uncovered.extend(containers.iter().map(|(container, checks)| format!("{} and {reason}", describe(container, checks))));
                    continue;
                }
            };
            let Some(workload) = self.baseline.workload(&key) else {
                continue;
            };
            match self.workload_patches(workload, &containers) {
                Ok(values) => {
                    for value in values {
                        bundle.changes.push(ValueChange {
                            file: place.file.clone(),
                            document: place.selector(self.subject.files),
                            key: place.root.clone(),
                            value,
                            reason: format!("{key} has no values key for these settings"),
                        });
                    }
                    for (container, checks) in &containers {
                        bundle.fixed.extend(checks.iter().map(|check| Fixed { workload: key.clone(), container: container.clone(), check: *check }));
                    }
                }
                Err(reason) => uncovered.extend(containers.iter().map(|(container, checks)| format!("{} and {reason}", describe(container, checks)))),
            }
        }
        (bundle, uncovered)
    }

    fn workload_patches(&self, workload: &Workload, containers: &BTreeMap<Option<String>, BTreeSet<Check>>) -> Result<Vec<String>, String> {
        let key = workload.key();
        let mut pieces: Vec<Map<String, Value>> = Vec::new();
        for (container, checks) in containers {
            let mut pod = Map::new();
            match container {
                None => {
                    if checks.contains(&Check::ServiceAccountToken) {
                        pod.insert("automountServiceAccountToken".into(), Value::Bool(false));
                    }
                }
                Some(name) => {
                    if Builtin::of(&workload.api_version, &workload.kind).is_none() {
                        return Err(format!("a post-renderer patch would replace all containers of the custom resource {key}"));
                    }
                    let found = workload.containers().into_iter().find(|found| &found.name == name).ok_or_else(|| format!("{name} is not in the rendered {key}"))?;
                    let slot = (key.clone(), Some(name.clone()));
                    let posture = posture::posture(&workload.pod, found.spec);
                    let mut context = Map::new();
                    let mut entry = Map::new();
                    entry.insert("name".into(), Value::String(name.clone()));
                    for check in checks {
                        match check {
                            Check::Seccomp => {
                                context.insert("seccompProfile".into(), json!({"type": RUNTIME_DEFAULT}));
                            }
                            Check::RunAsNonRoot => {
                                context.insert("runAsNonRoot".into(), Value::Bool(true));
                            }
                            Check::PrivilegeEscalation => {
                                context.insert("allowPrivilegeEscalation".into(), Value::Bool(false));
                            }
                            Check::ReadOnlyRoot => {
                                context.insert("readOnlyRootFilesystem".into(), Value::Bool(true));
                                if self.plan.tmp.contains(&slot) && !covers_tmp(&posture) {
                                    let volumes = workload.pod.get("volumes").and_then(Value::as_array).cloned().unwrap_or_default();
                                    if volumes.iter().any(|volume| volume.get("name").and_then(Value::as_str) == Some(TMP_VOLUME)) {
                                        return Err(format!("{key} already has a volume named {TMP_VOLUME}"));
                                    }
                                    entry.insert("volumeMounts".into(), json!([{"name": TMP_VOLUME, "mountPath": TMP}]));
                                    pod.insert("volumes".into(), json!([{"name": TMP_VOLUME, EMPTY_DIR: {}}]));
                                }
                            }
                            Check::Capabilities => {
                                let mut capabilities = Map::new();
                                capabilities.insert("drop".into(), json!(["ALL"]));
                                let mut add = if checks.contains(&Check::AddedCapabilities) { Vec::new() } else { posture.added.clone() };
                                add.extend(self.plan.add_back.get(&slot).into_iter().flatten().filter(|capability| !posture.added.contains(capability)).cloned());
                                if !add.is_empty() {
                                    capabilities.insert("add".into(), json!(add));
                                }
                                context.insert("capabilities".into(), Value::Object(capabilities));
                            }
                            Check::AddedCapabilities => {
                                if let Some(capabilities) = context.entry("capabilities").or_insert_with(|| json!({})).as_object_mut() {
                                    capabilities.insert("add".into(), json!([]));
                                }
                            }
                            _ => {}
                        }
                    }
                    entry.insert("securityContext".into(), Value::Object(context));
                    pod.insert(found.list.into(), Value::Array(vec![Value::Object(entry)]));
                }
            }
            pieces.push(pod);
        }
        let mut combined = Map::new();
        for piece in &pieces {
            merge_pod(&mut combined, piece);
        }
        if let Some(value) = patch_value(workload, combined) {
            return Ok(vec![value]);
        }
        pieces.into_iter().map(|pod| patch_value(workload, pod).ok_or_else(|| format!("the post-renderer patch for {key} is longer than {PATCH_LIMIT} characters"))).collect()
    }
}

fn patch_value(workload: &Workload, pod: Map<String, Value>) -> Option<String> {
    let mut spec = Value::Object(pod);
    for step in workload.path.iter().rev() {
        let mut wrapper = Map::new();
        wrapper.insert((*step).to_string(), spec);
        spec = Value::Object(wrapper);
    }
    let mut patch = Map::new();
    patch.insert("apiVersion".into(), Value::String(workload.api_version.clone()));
    patch.insert("kind".into(), Value::String(workload.kind.clone()));
    patch.insert("metadata".into(), json!({"name": workload.name}));
    if let Value::Object(body) = spec {
        patch.extend(body);
    }
    let text = serde_json::to_string(&Value::Object(patch)).ok()?;
    let target = serde_json::to_string(&json!({"kind": workload.kind, "name": workload.name})).ok()?;
    let value = format!("{{kustomize: {{patches: [{{target: {target}, patch: '{text}'}}]}}}}");
    (value.chars().count() <= PATCH_LIMIT && !text.contains('\'')).then_some(value)
}

fn merge_pod(pod: &mut Map<String, Value>, piece: &Map<String, Value>) {
    for (key, value) in piece {
        match (pod.get_mut(key), value) {
            (Some(Value::Array(items)), Value::Array(more)) => {
                for item in more {
                    if !items.contains(item) {
                        items.push(item.clone());
                    }
                }
            }
            _ => {
                pod.insert(key.clone(), value.clone());
            }
        }
    }
}

async fn verify(renderer: &Renderer<'_>, context: &Context<'_>, bundle: &Bundle) -> Result<Rendered, Vec<String>> {
    let subject = context.subject;
    let plan = context.plan;
    let mut files = subject.files.clone();
    for change in &bundle.changes {
        let Some(content) = files.get(&change.file) else {
            return Err(vec![format!("{} is not in the repository", change.file)]);
        };
        match yamledit::set(content, change.document.as_deref(), &change.key, &change.value) {
            Ok(updated) => {
                files.insert(change.file.clone(), updated);
            }
            Err(error) => return Err(vec![format!("{} cannot be written in {}: {error:#}", change.key, change.file)]),
        }
    }
    let Some(changed) = subject.deployed.read(&files) else {
        return Err(vec!["the changed values could not be read".into()]);
    };
    let added: Vec<Value> = bundle.changes.iter().filter(|change| is_patch(change)).filter_map(|change| serde_saphyr::from_str::<Value>(&change.value).ok()).collect();
    let after = match renderer.rendered(&changed.merged(), &added).await {
        Ok(after) => after,
        Err(error) => return Err(vec![format!("the chart could not be rendered with the proposed values: {error:#}")]),
    };
    let mut violations = Vec::new();
    for problem in after.invalid.iter().filter(|problem| !context.baseline.invalid.contains(problem)) {
        violations.push(format!("the proposed change renders a manifest that Kubernetes rejects: {problem}"));
    }
    for fixed in &bundle.fixed {
        if !after.holds(fixed, plan) {
            let target = fixed.container.as_ref().map_or_else(|| fixed.workload.clone(), |name| format!("{name} in {}", fixed.workload));
            violations.push(format!("the proposed change did not set {} for {target}", fixed.check.field().unwrap_or_default()));
        }
    }
    let before: BTreeSet<String> = context.baseline.workloads.iter().map(Workload::key).collect();
    for workload in after.workloads.iter().filter(|workload| !before.contains(&workload.key())) {
        violations.push(format!("the proposed change adds {}", workload.key()));
    }
    for old in &context.baseline.workloads {
        let key = old.key();
        let Some(new) = after.workload(&key) else {
            violations.push(format!("the proposed change removes {key}"));
            continue;
        };
        for container in old.containers() {
            let Some(changed) = new.posture(&container.name) else {
                violations.push(format!("the proposed change removes {} from {key}", container.name));
                continue;
            };
            let previous = posture::posture(&old.pod, container.spec);
            let slot = (key.clone(), Some(container.name.clone()));
            for check in CONTAINER_CHECKS {
                let moved = check_value(check, &previous) != check_value(check, &changed);
                let kept = check == Check::AddedCapabilities && previous.added.iter().all(|capability| changed.added.contains(capability));
                if moved && !kept && !(plan.accepts(check, &slot) && changed.compliant(check)) {
                    violations.push(format!("the proposed change also changes {} of {} in {key}", check.field().unwrap_or_default(), container.name));
                }
            }
            let allowed: BTreeSet<&String> = previous.added.iter().chain(plan.add_back.get(&slot).into_iter().flatten()).collect();
            if changed.added.iter().any(|capability| !allowed.contains(capability)) {
                violations.push(format!("the proposed change adds capabilities to {} in {key}", container.name));
            }
            let mut paths = changed.mounts.clone();
            paths.sort();
            if paths.windows(2).any(|pair| pair[0] == pair[1]) {
                violations.push(format!("the proposed change mounts the same path twice in {} of {key}", container.name));
            }
        }
        let token = old.automount(&context.baseline.accounts) != new.automount(&after.accounts);
        if token && !(plan.accepts(Check::ServiceAccountToken, &(key.clone(), None)) && !new.automount(&after.accounts)) {
            violations.push(format!("the proposed change also changes the service account token of {key}"));
        }
        let old_leaves = old.signature(&context.baseline.accounts);
        let new_leaves = new.signature(&after.accounts);
        for leaf in stray(old, new, &old_leaves, &new_leaves).into_iter().take(STRAY_LIMIT) {
            violations.push(format!("the proposed change also changes {leaf} of {key}"));
        }
        let names: BTreeSet<&String> = old_leaves.keys().chain(new_leaves.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| old_leaves.get(*leaf) != new_leaves.get(*leaf)) {
            let corrected = context.corrected.get(&(key.clone(), leaf.clone())).is_some_and(|id| new_leaves.get(leaf) == Some(id));
            if !expected(leaf) && !benign(leaf, old_leaves.get(leaf), new_leaves.get(leaf), &new_leaves) && !corrected {
                violations.push(format!("the proposed change also changes {leaf} of {key}"));
            }
        }
    }
    if violations.is_empty() { Ok(after) } else { Err(violations) }
}

pub fn rewrite_patch(value: &str, edit: impl FnOnce(&mut Map<String, Value>) -> bool) -> Option<String> {
    let renderer: Value = serde_saphyr::from_str(value).ok()?;
    let patch = renderer.pointer("/kustomize/patches/0")?;
    let target = patch.get("target")?;
    let mut body: Value = serde_json::from_str(patch.get("patch")?.as_str()?).ok()?;
    let pod = workload::pod_path(&body)?.iter().try_fold(&mut body, |node, step| node.get_mut(*step))?.as_object_mut()?;
    if !edit(pod) {
        return None;
    }
    let text = serde_json::to_string(&body).ok()?;
    let target = serde_json::to_string(target).ok()?;
    let value = format!("{{kustomize: {{patches: [{{target: {target}, patch: '{text}'}}]}}}}");
    (value.chars().count() <= PATCH_LIMIT && !text.contains('\'')).then_some(value)
}

pub fn is_patch(change: &ValueChange) -> bool {
    describe_patch(&change.value).is_some()
}

pub fn describe_patch(value: &str) -> Option<(String, String, Vec<String>)> {
    let renderer: Value = serde_saphyr::from_str(value).ok()?;
    let patch = renderer.pointer("/kustomize/patches/0")?;
    let kind = patch.pointer("/target/kind")?.as_str()?.to_string();
    let name = patch.pointer("/target/name")?.as_str()?.to_string();
    let body: Value = serde_json::from_str(patch.get("patch")?.as_str()?).ok()?;
    let pod = workload::pod_path(&body)?.iter().try_fold(&body, |node, step| node.get(step))?;
    let mut settings = Vec::new();
    if pod.get("automountServiceAccountToken").and_then(Value::as_bool) == Some(false) {
        settings.push("automountServiceAccountToken to false".to_string());
    }
    for list in ["initContainers", "containers"] {
        for entry in pod.get(list).and_then(Value::as_array).into_iter().flatten() {
            let container = entry.get("name").and_then(Value::as_str).unwrap_or_default();
            let mut leaves = BTreeMap::new();
            flatten_leaves("", entry.get("securityContext"), &mut leaves);
            for (leaf, setting) in leaves {
                settings.push(format!("{leaf} to {setting} for {container}"));
            }
            if entry.get("volumeMounts").is_some() {
                settings.push(format!("an emptyDir on {TMP} for {container}"));
            }
        }
    }
    Some((kind, name, settings))
}

fn flatten_leaves(prefix: &str, value: Option<&Value>, leaves: &mut BTreeMap<String, String>) {
    match value {
        Some(Value::Object(map)) => {
            for (key, child) in map {
                let path = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
                flatten_leaves(&path, Some(child), leaves);
            }
        }
        Some(Value::Array(items)) => {
            let names: Vec<String> = items.iter().map(|item| item.as_str().map_or_else(|| item.to_string(), str::to_string)).collect();
            leaves.insert(prefix.to_string(), format!("[{}]", names.join(", ")));
        }
        Some(Value::String(text)) => {
            leaves.insert(prefix.to_string(), text.clone());
        }
        Some(other) if !other.is_null() => {
            leaves.insert(prefix.to_string(), other.to_string());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ObjectRef, RemediationOption};
    use crate::modules::analysts::prompt::tests as prompt;
    use crate::modules::forges::{Merged, MergedFile};
    use crate::modules::platforms::flux;

    type Template = dyn Fn(&Value) -> Result<Vec<Value>> + Send + Sync;

    const RELEASE_FILE: &str = "apps/example/helmrelease.yaml";
    const KEDA: [(&str, &str); 3] = [("operator", "keda-operator"), ("metricServer", "keda-operator-metrics-apiserver"), ("webhooks", "keda-admission-webhooks")];

    struct Fake {
        defaults: Value,
        template: Box<Template>,
    }

    fn joined(documents: &[Value]) -> String {
        documents.iter().map(Value::to_string).collect::<Vec<_>>().join("\n---\n")
    }

    #[async_trait]
    impl Chart for Fake {
        async fn render(&self, values: &Value) -> Result<String> {
            let mut merged = self.defaults.clone();
            merge(&mut merged, values);
            Ok(joined(&(self.template)(&merged)?))
        }

        async fn post_render(&self, manifests: String, renderers: &[Value]) -> Result<String> {
            let mut documents = posture::documents(&manifests);
            for patch in renderers.iter().filter_map(|renderer| renderer.pointer("/kustomize/patches").and_then(Value::as_array)).flatten() {
                let kind = patch.pointer("/target/kind").and_then(Value::as_str).context("the patch names no kind")?;
                let name = patch.pointer("/target/name").and_then(Value::as_str).context("the patch names no workload")?;
                let body: Value = serde_json::from_str(patch.get("patch").and_then(Value::as_str).context("the patch has no body")?)?;
                for document in documents.iter_mut().filter(|document| document["kind"] == kind && document["metadata"]["name"] == name) {
                    strategic(document, &body);
                }
            }
            Ok(joined(&documents))
        }

        fn defaults(&self) -> &Value {
            &self.defaults
        }

        fn schema(&self) -> Option<&Value> {
            None
        }
    }

    fn strategic(base: &mut Value, patch: &Value) {
        let (Some(target), Some(source)) = (base.as_object_mut(), patch.as_object()) else {
            *base = patch.clone();
            return;
        };
        for (key, value) in source {
            let field = match key.as_str() {
                "containers" | "initContainers" | "volumes" => Some("name"),
                "volumeMounts" => Some("mountPath"),
                _ => None,
            };
            match (target.get_mut(key), value, field) {
                (Some(Value::Array(items)), Value::Array(more), Some(field)) => {
                    for entry in more {
                        match items.iter_mut().find(|item| item.get(field) == entry.get(field)) {
                            Some(item) => strategic(item, entry),
                            None => items.push(entry.clone()),
                        }
                    }
                }
                (Some(existing), Value::Object(_), _) if existing.is_object() => strategic(existing, value),
                _ => {
                    target.insert(key.clone(), value.clone());
                }
            }
        }
    }

    fn workload(kind: &str, name: &str, pod: Value) -> Value {
        json!({"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name}, "spec": {"template": {"spec": pod}}})
    }

    fn resources() -> Value {
        json!({"requests": {"cpu": "10m", "memory": "64Mi"}, "limits": {"memory": "128Mi"}})
    }

    fn picked(values: &Value, root: &str, component: &str) -> Value {
        let own = &values[root][component];
        if own.as_object().is_some_and(|map| !map.is_empty()) { own.clone() } else { values[root].clone() }
    }

    fn profile() -> ContainerEvidence {
        let syscalls = ["read", "write", "openat", "epoll_wait"].into_iter().map(String::from).collect();
        ContainerEvidence { complete: true, syscalls, calls_api: Some(false), ..ContainerEvidence::default() }
    }

    fn evidence(entries: Vec<(&str, &str, ContainerEvidence)>) -> RuntimeEvidence {
        let mut found = RuntimeEvidence::new();
        for (workload, container, profile) in entries {
            found.entry(workload.to_string()).or_default().insert(container.to_string(), profile);
        }
        found
    }

    fn release_file(name: &str, values: &str) -> Files {
        let content = format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: {name}\nspec:\n  interval: 30m\n  values:\n{values}");
        Files::from([(RELEASE_FILE.to_string(), content)])
    }

    async fn run(chart: &Fake, files: &Files, name: &str, evidence: &RuntimeEvidence, patching: Patching) -> Audit {
        audited(chart, files, name, evidence, patching, false).await
    }

    #[derive(Default)]
    struct Users {
        known: BTreeMap<String, String>,
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl Users {
        fn of(entries: &[(&str, &str)]) -> Users {
            Users { known: entries.iter().map(|(image, user)| (image.to_string(), user.to_string())).collect(), ..Users::default() }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().expect("the lookups are recorded").clone()
        }
    }

    #[async_trait]
    impl Images for Users {
        async fn user(&self, image: &str) -> Result<String> {
            self.asked.lock().expect("the lookups are recorded").push(image.to_string());
            self.known.get(image).cloned().ok_or_else(|| anyhow::anyhow!("{image} is not in this test registry"))
        }
    }

    async fn audited(chart: &Fake, files: &Files, name: &str, evidence: &RuntimeEvidence, patching: Patching, seccomp_default: bool) -> Audit {
        examined(chart, files, name, evidence, patching, seccomp_default, &Users::default()).await
    }

    async fn examined(chart: &Fake, files: &Files, name: &str, evidence: &RuntimeEvidence, patching: Patching, seccomp_default: bool, images: &dyn Images) -> Audit {
        set_up(chart, files, name, Setup { evidence, patching, seccomp_default, images, owned: &[] }).await
    }

    struct Setup<'s> {
        evidence: &'s RuntimeEvidence,
        patching: Patching,
        seccomp_default: bool,
        images: &'s dyn Images,
        owned: &'s [Owned],
    }

    fn live(name: &str) -> Value {
        json!({"metadata": {"name": name, "namespace": "apps"}})
    }

    async fn set_up(chart: &Fake, files: &Files, name: &str, setup: Setup<'_>) -> Audit {
        let mut deployed = flux::deployed(files, None, live(name)).expect("the release resolves");
        deployed.patching = setup.patching.clone();
        examine(chart, files, &deployed, setup).await
    }

    async fn examine(chart: &Fake, files: &Files, deployed: &Deployed, setup: Setup<'_>) -> Audit {
        let subject = Subject {
            files,
            deployed,
            evidence: setup.evidence,
            scope: None,
            seccomp_default: setup.seccomp_default,
            trial: true,
            images: setup.images,
            owned: setup.owned,
        };
        audit(chart, &subject).await.expect("the audit runs")
    }

    fn changes(found: &Audit) -> BTreeSet<(String, String)> {
        found.changes.iter().map(|change| (change.key.clone(), change.value.clone())).collect()
    }

    fn allowed(found: &Audit) -> Vec<(String, KeyScope)> {
        found.allowed.iter().map(|allowed| (allowed.key.clone(), allowed.scope)).collect()
    }

    fn analyst(name: &str, found: &Audit) -> RemediationOption {
        super::super::audit_options(name, found).into_iter().find(|option| option.requires_analyst).expect("an analyst option")
    }

    fn proposed(key: &str, value: &str) -> ValueChange {
        ValueChange { file: RELEASE_FILE.into(), document: None, key: key.into(), value: value.into(), reason: "analyst".into() }
    }

    fn keda() -> Fake {
        let hardened = json!({"capabilities": {"drop": ["ALL"]}, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": "RuntimeDefault"}});
        let defaults = json!({
            "securityContext": {"operator": hardened, "metricServer": hardened, "webhooks": hardened},
            "podSecurityContext": {"operator": {"runAsNonRoot": true}, "metricServer": {"runAsNonRoot": true}, "webhooks": {"runAsNonRoot": true}},
            "serviceAccount": {"automountServiceAccountToken": true},
        });
        let template = |values: &Value| -> Result<Vec<Value>> {
            Ok(KEDA
                .iter()
                .map(|(component, name)| {
                    let pod = json!({
                        "automountServiceAccountToken": values["serviceAccount"]["automountServiceAccountToken"],
                        "securityContext": picked(values, "podSecurityContext", component),
                        "containers": [{"name": name, "image": "keda", "securityContext": picked(values, "securityContext", component), "resources": resources()}],
                    });
                    workload("Deployment", name, pod)
                })
                .collect())
        };
        Fake { defaults, template: Box::new(template) }
    }

    fn loki() -> Fake {
        let pod = |id: u32| json!({"runAsUser": id, "runAsGroup": id, "runAsNonRoot": true, "fsGroup": id});
        let container = json!({"readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}, "allowPrivilegeEscalation": false});
        let defaults = json!({
            "loki": {"podSecurityContext": pod(10001), "containerSecurityContext": container},
            "gateway": {"podSecurityContext": pod(101), "containerSecurityContext": container},
            "serviceAccount": {"automountServiceAccountToken": true},
        });
        let template = |values: &Value| -> Result<Vec<Value>> {
            let spec = |component: &str, name: &str| {
                json!({
                    "automountServiceAccountToken": values["serviceAccount"]["automountServiceAccountToken"],
                    "securityContext": values[component]["podSecurityContext"],
                    "containers": [{"name": name, "image": "loki", "securityContext": values[component]["containerSecurityContext"], "resources": resources()}],
                })
            };
            Ok(vec![
                workload("Deployment", "loki-read", spec("loki", "loki")),
                workload("StatefulSet", "loki-backend", spec("loki", "loki")),
                workload("Deployment", "loki-gateway", spec("gateway", "nginx")),
            ])
        };
        Fake { defaults, template: Box::new(template) }
    }

    fn promtail() -> Fake {
        let defaults = json!({
            "podSecurityContext": {"runAsUser": 0, "runAsGroup": 0},
            "containerSecurityContext": {"readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}, "allowPrivilegeEscalation": false},
        });
        let template = |values: &Value| -> Result<Vec<Value>> {
            let pod = json!({
                "securityContext": values["podSecurityContext"],
                "containers": [{"name": "promtail", "image": "promtail", "securityContext": values["containerSecurityContext"], "resources": resources()}],
            });
            Ok(vec![workload("DaemonSet", "promtail", pod)])
        };
        Fake { defaults, template: Box::new(template) }
    }

    fn app_template() -> Fake {
        let defaults = json!({"defaultPodOptions": {"securityContext": {}}, "controllers": {}});
        let template = |values: &Value| -> Result<Vec<Value>> {
            let mut documents = Vec::new();
            for (controller, spec) in values["controllers"].as_object().into_iter().flatten() {
                let mut context = values["defaultPodOptions"]["securityContext"].clone();
                if spec["pod"]["securityContext"].is_object() {
                    merge(&mut context, &spec["pod"]["securityContext"]);
                }
                if let Some(field) = ["allowPrivilegeEscalation", "readOnlyRootFilesystem", "capabilities"].into_iter().find(|field| context.get(field).is_some()) {
                    anyhow::bail!("the schema rejects {field} in a pod security context");
                }
                let containers: Vec<Value> = spec["containers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(name, container)| {
                        let image = format!("{}:{}", container["image"]["repository"].as_str().unwrap_or_default(), container["image"]["tag"].as_str().unwrap_or_default());
                        json!({"name": name, "image": image, "securityContext": container["securityContext"], "resources": resources()})
                    })
                    .collect();
                documents.push(workload("Deployment", &format!("tqm-{controller}"), json!({"securityContext": context, "containers": containers})));
            }
            Ok(documents)
        };
        Fake { defaults, template: Box::new(template) }
    }

    fn single(context: Value) -> Fake {
        let defaults = json!({"securityContext": context});
        let template = |values: &Value| -> Result<Vec<Value>> {
            let container = json!({"name": "app", "image": "example:1", "securityContext": values["securityContext"], "resources": resources()});
            Ok(vec![workload("Deployment", "single", json!({"automountServiceAccountToken": false, "containers": [container]}))])
        };
        Fake { defaults, template: Box::new(template) }
    }

    struct Part {
        kind: &'static str,
        name: &'static str,
        pod: &'static str,
        containers: Vec<(&'static str, &'static str, &'static str, &'static str)>,
    }

    fn at<'v>(values: &'v Value, path: &str) -> &'v Value {
        path.split('.').fold(values, |node, step| &node[step])
    }

    fn charted(defaults: Value, parts: Vec<Part>) -> Fake {
        let template = move |values: &Value| -> Result<Vec<Value>> {
            Ok(parts
                .iter()
                .map(|part| {
                    let mut pod = json!({"automountServiceAccountToken": false, "securityContext": at(values, part.pod)});
                    for (list, name, image, context) in &part.containers {
                        let container = json!({"name": name, "image": image, "securityContext": at(values, context), "resources": resources()});
                        match pod[*list].as_array_mut() {
                            Some(items) => items.push(container),
                            None => pod[*list] = json!([container]),
                        }
                    }
                    workload(part.kind, part.name, pod)
                })
                .collect())
        };
        Fake { defaults, template: Box::new(template) }
    }

    fn cert_manager() -> Fake {
        let pod = json!({"runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
        let container = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true});
        let mut defaults = json!({"securityContext": pod, "containerSecurityContext": container});
        for component in ["webhook", "cainjector", "startupapicheck"] {
            defaults[component] = json!({"securityContext": pod, "containerSecurityContext": container});
        }
        let part = |kind: &'static str, name: &'static str, root: &'static str, container: &'static str, image: &'static str| {
            let (pod, context) = match root {
                "" => ("securityContext", "containerSecurityContext"),
                "webhook" => ("webhook.securityContext", "webhook.containerSecurityContext"),
                "cainjector" => ("cainjector.securityContext", "cainjector.containerSecurityContext"),
                _ => ("startupapicheck.securityContext", "startupapicheck.containerSecurityContext"),
            };
            Part { kind, name, pod, containers: vec![("containers", container, image, context)] }
        };
        charted(
            defaults,
            vec![
                part("Deployment", "cert-manager", "", "cert-manager-controller", "quay.io/jetstack/cert-manager-controller:v1.21.3"),
                part("Deployment", "cert-manager-webhook", "webhook", "cert-manager-webhook", "quay.io/jetstack/cert-manager-webhook:v1.21.3"),
                part("Deployment", "cert-manager-cainjector", "cainjector", "cert-manager-cainjector", "quay.io/jetstack/cert-manager-cainjector:v1.21.3"),
                part("Job", "cert-manager-startupapicheck", "startupapicheck", "cert-manager-startupapicheck", "quay.io/jetstack/cert-manager-startupapicheck:v1.21.3"),
            ],
        )
    }

    const SNMP_IMAGE: &str = "quay.io/prometheus/snmp-exporter:v0.29.0";
    const SNMP_HARDENING: [(&str, &str); 8] = [
        ("allowPrivilegeEscalation", "false"),
        ("privileged", "false"),
        ("capabilities.drop", "[ALL]"),
        ("readOnlyRootFilesystem", "true"),
        ("runAsNonRoot", "true"),
        ("runAsUser", "1000"),
        ("runAsGroup", "1000"),
        ("seccompProfile.type", "RuntimeDefault"),
    ];
    const CONTAINER_ONLY: [&str; 4] = ["allowPrivilegeEscalation", "privileged", "capabilities", "readOnlyRootFilesystem"];

    fn snmp_exporter() -> Fake {
        let defaults = json!({"securityContext": {}, "containerSecurityContext": {"runAsNonRoot": true, "runAsUser": 1000, "readOnlyRootFilesystem": true}});
        let filled = |value: &Value| value.as_object().is_some_and(|map| !map.is_empty());
        let template = move |values: &Value| -> Result<Vec<Value>> {
            let mut container = json!({"name": "snmp-exporter", "image": SNMP_IMAGE, "resources": resources()});
            if filled(&values["containerSecurityContext"]) {
                container["securityContext"] = values["containerSecurityContext"].clone();
            }
            let mut pod = json!({"automountServiceAccountToken": false, "containers": [container]});
            if filled(&values["securityContext"]) {
                pod["securityContext"] = values["securityContext"].clone();
            }
            let labels = json!({"app.kubernetes.io/name": "prometheus-snmp-exporter"});
            Ok(vec![json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "snmp-exporter"}, "spec": {"selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels}, "spec": pod}}})])
        };
        Fake { defaults, template: Box::new(template) }
    }

    #[tokio::test]
    async fn container_only_fields_of_snmp_exporter_go_to_its_container_security_context() {
        let runtime = evidence(vec![("Deployment/snmp-exporter", "snmp-exporter", profile())]);
        let files = release_file("snmp-exporter", "    replicas: 1\n");
        let users = Users::of(&[(SNMP_IMAGE, "65534")]);
        let found = examined(&snmp_exporter(), &files, "snmp-exporter", &runtime, Patching::Refused("patches are off".into()), false, &users).await;
        let keys = allowed(&found);
        assert!(keys.contains(&("spec.values.securityContext".to_string(), KeyScope::PodSecurityContext)), "{keys:?}");
        assert!(keys.contains(&("spec.values.containerSecurityContext".to_string(), KeyScope::ContainerSecurityContext)), "{keys:?}");
        let set = changes(&found);
        for (key, value) in [("spec.values.containerSecurityContext.allowPrivilegeEscalation", "false"), ("spec.values.containerSecurityContext.capabilities.drop", "[ALL]")] {
            assert!(set.contains(&(key.to_string(), value.to_string())), "{key}: {set:?}");
        }
        for (key, _) in &set {
            let field = key.strip_prefix("spec.values.securityContext.").unwrap_or_default();
            assert!(!CONTAINER_ONLY.iter().any(|only| field.starts_with(only)), "{key} is a pod key: {set:?}");
        }
        assert!(found.concerns.iter().all(|concern| !concern.contains("Kubernetes rejects")), "{:?}", found.concerns);
        let option = RemediationOption { requires_analyst: true, allowed_keys: found.allowed.clone(), ..RemediationOption::default() };
        for (field, value) in SNMP_HARDENING {
            let pod = proposed(&format!("spec.values.securityContext.{field}"), value);
            let container = proposed(&format!("spec.values.containerSecurityContext.{field}"), value);
            let only = CONTAINER_ONLY.iter().any(|only| field.starts_with(only));
            if only {
                let error = prompt::check_change(&pod, &option).expect_err(field);
                assert!(error.to_string().contains("is not a security context setting"), "{field}: {error}");
            }
            if !field.starts_with("runAs") || field == "runAsNonRoot" {
                prompt::check_change(&container, &option).unwrap_or_else(|error| panic!("{field}: {error:#}"));
            }
        }
        let mut misplaced = json!({"replicas": 1, "securityContext": {}});
        for (field, value) in SNMP_HARDENING {
            let path: Vec<String> = field.split('.').map(String::from).collect();
            set_at(&mut misplaced["securityContext"], &path, serde_saphyr::from_str::<Value>(value).expect("a YAML value"));
        }
        let manifests = snmp_exporter().render(&misplaced).await.expect("the chart renders");
        assert_eq!(
            schema::problems(&manifests),
            vec!["Deployment/snmp-exporter: /spec/template/spec/securityContext has unknown fields allowPrivilegeEscalation, capabilities, privileged, readOnlyRootFilesystem".to_string()]
        );
        let defaults = snmp_exporter().render(&json!({"replicas": 1})).await.expect("the chart renders");
        assert!(schema::problems(&defaults).is_empty());
        let template = |manifests: &str| posture::documents(manifests)[0].pointer("/spec/template/spec").cloned().expect("a pod template");
        let pod = template(&manifests);
        assert!(trial::pod_spec(&pod).is_ok());
        assert_eq!(
            trial::added_problems(&template(&defaults), &pod).as_deref(),
            Some("the pod template is not a valid pod spec: /securityContext has unknown fields allowPrivilegeEscalation, capabilities, privileged, readOnlyRootFilesystem")
        );
    }

    fn plain(switching: bool) -> Fake {
        let defaults = json!({"image": {"repository": "example", "tag": "1"}, "securityContext": {}});
        let template = move |values: &Value| -> Result<Vec<Value>> {
            let mut image = format!("{}:{}", values["image"]["repository"].as_str().unwrap_or_default(), values["image"]["tag"].as_str().unwrap_or_default());
            let mut container = json!({"name": "app", "image": "", "resources": resources()});
            if switching {
                container["securityContext"] = values["securityContext"].clone();
                if values["securityContext"]["readOnlyRootFilesystem"] == true {
                    image.push_str("-rootless");
                }
            }
            container["image"] = Value::String(image);
            Ok(vec![workload("Deployment", "plain", json!({"containers": [container]}))])
        };
        Fake { defaults, template: Box::new(template) }
    }

    #[tokio::test]
    async fn per_component_security_context_maps_become_allowed_keys() {
        let entries = KEDA.iter().map(|(_, name)| (format!("Deployment/{name}"), *name)).collect::<Vec<_>>();
        let runtime = evidence(entries.iter().map(|(workload, name)| (workload.as_str(), *name, ContainerEvidence { token: true, ..profile() })).collect());
        let found = run(&keda(), &release_file("keda", "    enableServiceLinks: false\n"), "keda", &runtime, Patching::Refused("no patches in this test".into())).await;
        assert!(found.changes.is_empty(), "{:?}", found.changes);
        let keys = allowed(&found);
        for (component, _) in KEDA {
            assert!(keys.contains(&(format!("spec.values.securityContext.{component}"), KeyScope::ContainerSecurityContext)), "{keys:?}");
            assert!(keys.contains(&(format!("spec.values.podSecurityContext.{component}"), KeyScope::PodSecurityContext)), "{keys:?}");
        }
        assert!(!keys.iter().any(|(key, _)| key == "spec.values.securityContext" || key == "spec.values.podSecurityContext"), "{keys:?}");
        assert!(found.concerns.iter().any(|concern| concern.contains("keda-operator in Deployment/keda-operator reads its service account token")), "{:?}", found.concerns);
        let option = analyst("keda", &found);
        for key in ["spec.values.securityContext.operator.runAsGroup", "spec.values.securityContext.metricServer.runAsGroup", "spec.values.podSecurityContext.webhooks.runAsGroup"] {
            let error = prompt::check_change(&proposed(key, "1000"), &option).unwrap_err();
            assert!(error.to_string().contains("the evidence gives none for this key"), "{key}: {error}");
        }
        let users = Users::of(&[("keda", "1000")]);
        let found = examined(&keda(), &release_file("keda", "    enableServiceLinks: false\n"), "keda", &runtime, Patching::Refused("no patches in this test".into()), false, &users).await;
        let option = analyst("keda", &found);
        for key in ["spec.values.securityContext.operator.runAsGroup", "spec.values.securityContext.metricServer.runAsGroup", "spec.values.podSecurityContext.webhooks.runAsGroup"] {
            prompt::check_change(&proposed(key, "1000"), &option).unwrap_or_else(|error| panic!("{key}: {error:#}"));
        }
        assert_eq!(users.asked(), vec!["keda".to_string()]);
        let error = prompt::check_change(&proposed("spec.values.securityContext.webhooks.privileged", "true"), &option).unwrap_err();
        assert!(error.to_string().contains("accepts only"), "{error}");
        let error = prompt::check_change(&proposed("spec.values.securityContext.operator.runAsGroup", "0"), &option).unwrap_err();
        assert!(error.to_string().contains("accepts only"), "{error}");
        let error = prompt::check_change(&proposed("spec.values.image.keda.tag", "latest"), &option).unwrap_err();
        assert!(error.to_string().contains("is not a security context"), "{error}");
    }

    fn ids_of(found: &Audit) -> Vec<(String, Option<u32>)> {
        found.allowed.iter().map(|allowed| (allowed.key.clone(), allowed.run_as_id)).collect()
    }

    #[tokio::test]
    async fn cert_manager_ids_come_from_its_image_user() {
        let users = Users::of(&[
            ("quay.io/jetstack/cert-manager-controller:v1.21.3", "65532"),
            ("quay.io/jetstack/cert-manager-webhook:v1.21.3", "65532"),
            ("quay.io/jetstack/cert-manager-cainjector:v1.21.3", "65532"),
            ("quay.io/jetstack/cert-manager-startupapicheck:v1.21.3", "65532"),
        ]);
        let files = release_file("cert-manager", "    installCRDs: true\n    replicaCount: 1\n");
        let found = examined(&cert_manager(), &files, "cert-manager", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
        let keys = ids_of(&found);
        for key in ["securityContext", "containerSecurityContext", "webhook.containerSecurityContext", "cainjector.containerSecurityContext", "startupapicheck.containerSecurityContext"] {
            assert!(keys.contains(&(format!("spec.values.{key}"), Some(65532))), "{key}: {keys:?}");
        }
        assert!(keys.iter().all(|(_, id)| *id == Some(65532)), "{keys:?}");
        assert!(
            found.notes.contains(&"cert-manager-controller in Deployment/cert-manager: runAsUser and runAsGroup may only be 65532, the numeric USER of its image; set both together".to_string()),
            "{:?}",
            found.notes
        );
        let option = analyst("cert-manager", &found);
        for key in ["spec.values.containerSecurityContext.runAsGroup", "spec.values.webhook.containerSecurityContext.runAsGroup", "spec.values.cainjector.containerSecurityContext.runAsGroup", "spec.values.startupapicheck.containerSecurityContext.runAsGroup"] {
            let error = prompt::check_change(&proposed(key, "1000"), &option).unwrap_err();
            assert_eq!(error.to_string(), format!("{key} accepts only 65532, the id the evidence gives for this key, not 1000"));
            prompt::check_change(&proposed(key, "65532"), &option).unwrap_or_else(|error| panic!("{key}: {error:#}"));
        }
        prompt::check_change(&proposed("spec.values.securityContext.runAsUser", "65532"), &option).expect("runAsUser comes with the group");
        prompt::check_change(&proposed("spec.values.securityContext.fsGroup", "65532"), &option).expect("fsGroup takes the same id");
        let mut asked = users.asked();
        asked.sort();
        assert_eq!(asked.len(), 4, "{asked:?}");
    }

    #[tokio::test]
    async fn a_rendered_run_as_user_decides_the_group_of_toolhive_operator() {
        let defaults = json!({"operator": {
            "podSecurityContext": {"runAsNonRoot": true},
            "containerSecurityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000, "seccompProfile": {"type": RUNTIME_DEFAULT}},
        }});
        let chart = charted(
            defaults,
            vec![Part {
                kind: "Deployment",
                name: "toolhive-operator",
                pod: "operator.podSecurityContext",
                containers: vec![("containers", "manager", "ghcr.io/stacklok/toolhive/operator:v0.80.0", "operator.containerSecurityContext")],
            }],
        );
        let users = Users::of(&[("ghcr.io/stacklok/toolhive/operator:v0.80.0", "65532")]);
        let files = release_file("toolhive-operator", "    operator:\n      replicaCount: 1\n");
        let found = examined(&chart, &files, "toolhive-operator", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
        assert_eq!(ids_of(&found), vec![("spec.values.operator.containerSecurityContext".to_string(), Some(1000)), ("spec.values.operator.podSecurityContext".to_string(), None)]);
        assert!(found.notes.contains(&"manager in Deployment/toolhive-operator: runAsGroup may only be 1000, its runAsUser; set it next to that runAsUser".to_string()), "{:?}", found.notes);
        assert!(users.asked().is_empty(), "{:?}", users.asked());
        let option = analyst("toolhive-operator", &found);
        let error = prompt::check_change(&proposed("spec.values.operator.containerSecurityContext.runAsGroup", "65532"), &option).unwrap_err();
        assert_eq!(error.to_string(), "spec.values.operator.containerSecurityContext.runAsGroup accepts only 1000, the id the evidence gives for this key, not 65532");
        prompt::check_change(&proposed("spec.values.operator.containerSecurityContext.runAsGroup", "1000"), &option).expect("the group of the rendered user");
    }

    #[tokio::test]
    async fn a_pod_group_is_offered_only_next_to_a_pod_user() {
        let container = json!({"readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000});
        for (pod, id) in [(json!({"runAsNonRoot": true}), None), (json!({"runAsNonRoot": true, "runAsUser": 1000}), Some(1000))] {
            let chart = charted(
                json!({"securityContext": pod, "containerSecurityContext": container}),
                vec![Part { kind: "Deployment", name: "snmp-exporter", pod: "securityContext", containers: vec![("containers", "snmp-exporter", "example:1", "containerSecurityContext")] }],
            );
            let files = release_file("snmp-exporter", "    replicas: 1\n");
            let found = examined(&chart, &files, "snmp-exporter", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &Users::default()).await;
            assert_eq!(ids_of(&found), vec![("spec.values.containerSecurityContext".to_string(), Some(1000)), ("spec.values.securityContext".to_string(), id)]);
            let option = analyst("snmp-exporter", &found);
            assert_eq!(prompt::check_change(&proposed("spec.values.securityContext.runAsGroup", "1000"), &option).is_ok(), id.is_some());
            prompt::check_change(&proposed("spec.values.containerSecurityContext.runAsGroup", "1000"), &option).expect("the group next to its user");
        }
    }

    #[tokio::test]
    async fn groups_that_match_the_image_user_stay_allowed() {
        let litellm = charted(
            json!({
                "podSecurityContext": {"runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}},
                "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true},
            }),
            vec![Part {
                kind: "Deployment",
                name: "litellm-operator",
                pod: "podSecurityContext",
                containers: vec![("containers", "manager", "ghcr.io/home-operations/litellm-operator@sha256:64772ce7edef35bc843ea4c00140eaf37fa524b15a988a3a5320dacf77aa59be", "securityContext")],
            }],
        );
        let users = Users::of(&[("ghcr.io/home-operations/litellm-operator@sha256:64772ce7edef35bc843ea4c00140eaf37fa524b15a988a3a5320dacf77aa59be", "65532")]);
        let found = examined(&litellm, &release_file("litellm-operator", "    webhook:\n      enabled: true\n"), "litellm-operator", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
        assert_eq!(ids_of(&found), vec![("spec.values.podSecurityContext".to_string(), Some(65532)), ("spec.values.securityContext".to_string(), Some(65532))]);
        let option = analyst("litellm-operator", &found);
        prompt::check_change(&proposed("spec.values.securityContext.runAsGroup", "65532"), &option).expect("the group the process already has");

        let hardened = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
        let trust = charted(
            json!({"podSecurityContext": {}, "defaultPackage": {"securityContext": hardened}, "app": {"securityContext": hardened}}),
            vec![Part {
                kind: "Deployment",
                name: "trust-manager",
                pod: "podSecurityContext",
                containers: vec![
                    ("initContainers", "cert-manager-package-debian", "quay.io/jetstack/trust-pkg-debian-trixie:20250419-deb13u1.1", "defaultPackage.securityContext"),
                    ("containers", "trust-manager", "quay.io/jetstack/trust-manager:v0.26.0", "app.securityContext"),
                ],
            }],
        );
        let users = Users::of(&[("quay.io/jetstack/trust-pkg-debian-trixie:20250419-deb13u1.1", "65532"), ("quay.io/jetstack/trust-manager:v0.26.0", "65532")]);
        let found = examined(&trust, &release_file("trust-manager", "    replicaCount: 1\n"), "trust-manager", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
        assert_eq!(
            ids_of(&found),
            vec![
                ("spec.values.app.securityContext".to_string(), Some(65532)),
                ("spec.values.defaultPackage.securityContext".to_string(), Some(65532)),
                ("spec.values.podSecurityContext".to_string(), Some(65532)),
            ]
        );
        let option = analyst("trust-manager", &found);
        prompt::check_change(&proposed("spec.values.app.securityContext.runAsGroup", "65532"), &option).expect("the group the process already has");
        assert!(prompt::check_change(&proposed("spec.values.app.securityContext.runAsGroup", "1000"), &option).is_err());
    }

    #[tokio::test]
    async fn named_or_missing_image_users_propose_no_ids() {
        let users = Users::of(&[("example:1", "nonroot")]);
        let found = examined(&single(json!({"allowPrivilegeEscalation": false})), &release_file("named", "    replicas: 1\n"), "named", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
        assert_eq!(ids_of(&found), vec![("spec.values.securityContext".to_string(), None)]);
        assert_eq!(found.notes, vec!["app in Deployment/single: no runAsUser, runAsGroup or fsGroup is proposed because its image sets USER nonroot, which is not a numeric user and group".to_string()]);
        let option = analyst("named", &found);
        let error = prompt::check_change(&proposed("spec.values.securityContext.runAsUser", "65532"), &option).unwrap_err();
        assert!(error.to_string().contains("the evidence gives none for this key"), "{error}");

        let found = examined(&single(json!({"allowPrivilegeEscalation": false})), &release_file("unknown", "    replicas: 1\n"), "unknown", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &Users::default()).await;
        assert_eq!(ids_of(&found), vec![("spec.values.securityContext".to_string(), None)]);
        assert_eq!(found.notes, vec!["app in Deployment/single: no runAsUser, runAsGroup or fsGroup is proposed because its image config could not be read: example:1 is not in this test registry".to_string()]);
    }

    const CERT_MANAGER_VALUES: &str = "    installCRDs: true\n    webhook:\n      containerSecurityContext:\n        runAsGroup: 1000\n    cainjector:\n      containerSecurityContext:\n        runAsGroup: 1000\n    containerSecurityContext:\n      runAsGroup: 1000\n    startupapicheck:\n      containerSecurityContext:\n        runAsGroup: 1000\n";
    const CERT_MANAGER_KEYS: [&str; 4] = ["webhook.containerSecurityContext.runAsGroup", "cainjector.containerSecurityContext.runAsGroup", "containerSecurityContext.runAsGroup", "startupapicheck.containerSecurityContext.runAsGroup"];

    fn cert_manager_users(user: &str) -> Users {
        let images: Vec<String> = ["controller", "webhook", "cainjector", "startupapicheck"].iter().map(|part| format!("quay.io/jetstack/cert-manager-{part}:v1.21.3")).collect();
        Users::of(&images.iter().map(|image| (image.as_str(), user)).collect::<Vec<_>>())
    }

    fn owned_by(pull: u64, keys: &[&str], value: Value) -> Vec<Owned> {
        keys.iter().map(|key| Owned { pull, file: RELEASE_FILE.into(), path: key.split('.').map(String::from).collect(), value: value.clone(), before: None }).collect()
    }

    async fn corrected(chart: &Fake, files: &Files, name: &str, images: &dyn Images, owned: &[Owned]) -> Audit {
        set_up(chart, files, name, Setup { evidence: &RuntimeEvidence::new(), patching: Patching::Refused("patches are off".into()), seccomp_default: false, images, owned }).await
    }

    #[tokio::test]
    async fn own_run_as_groups_are_corrected_to_the_id_of_the_image_user() {
        let files = release_file("cert-manager", CERT_MANAGER_VALUES);
        let owned = owned_by(5077, &CERT_MANAGER_KEYS, json!(1000));
        let found = corrected(&cert_manager(), &files, "cert-manager", &cert_manager_users("65532"), &owned).await;
        let expected: Vec<Correction> = CERT_MANAGER_KEYS
            .iter()
            .map(|key| Correction { pull: 5077, file: RELEASE_FILE.into(), key: format!("spec.values.{key}"), from: "1000".into(), to: 65532 })
            .collect();
        assert_eq!(found.corrections.len(), 4, "{:?} {:?} {:?}", found.corrections, found.notes, found.concerns);
        for correction in &expected {
            assert!(found.corrections.contains(correction), "{correction:?}: {:?}", found.corrections);
        }
        assert!(found.concerns.is_empty(), "{:?}", found.concerns);
        let labels: BTreeSet<(String, String, String)> = found.changes.iter().map(|change| (change.key.clone(), change.value.clone(), change.reason.clone())).collect();
        let wanted: BTreeSet<(String, String, String)> = CERT_MANAGER_KEYS.iter().map(|key| (format!("spec.values.{key}"), "65532".to_string(), "correction of PR #5077".to_string())).collect();
        assert_eq!(labels, wanted);
        let option = super::super::audit_options("cert-manager", &found).into_iter().find(|option| !option.requires_analyst).expect("a deterministic option");
        assert_eq!(option.id, "harden:corrected-ids");
        assert!(option.notes.contains(&"Sets webhook.containerSecurityContext.runAsGroup from 1000 to 65532, the id its evidence gives, as a correction of PR #5077".to_string()), "{:?}", option.notes);
        let (title, body) = super::super::preview("cert-manager", &option, &Default::default()).expect("the correction renders");
        assert_eq!(title, "Correct the run-as ids of cert-manager");
        assert!(body.starts_with("Issue:\n- PR #5077 set run-as ids for cert-manager that differ from the ids its evidence gives\n\nSolution:\n- Set `"), "{body}");
        assert!(body.ends_with("to `65532` as a correction of PR #5077"), "{body}");
        for key in CERT_MANAGER_KEYS {
            assert!(body.contains(&format!("`{key}`")), "{key}: {body}");
        }
        let mut written = files.clone();
        for change in &found.changes {
            let content = yamledit::set(&written[&change.file], change.document.as_deref(), &change.key, &change.value).expect("the correction is written");
            written.insert(change.file.clone(), content);
        }
        assert_eq!(written[RELEASE_FILE].matches("runAsGroup: 65532").count(), 4, "{}", written[RELEASE_FILE]);
        assert!(!written[RELEASE_FILE].contains("1000"), "{}", written[RELEASE_FILE]);
    }

    #[tokio::test]
    async fn a_rendered_run_as_user_corrects_the_own_group_of_toolhive_operator() {
        let defaults = json!({"operator": {
            "podSecurityContext": {"runAsNonRoot": true},
            "containerSecurityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000, "seccompProfile": {"type": RUNTIME_DEFAULT}},
        }});
        let chart = charted(
            defaults,
            vec![Part {
                kind: "Deployment",
                name: "toolhive-operator",
                pod: "operator.podSecurityContext",
                containers: vec![("containers", "manager", "ghcr.io/stacklok/toolhive/operator:v0.80.0", "operator.containerSecurityContext")],
            }],
        );
        let before = "    operator:\n      replicaCount: 1\n";
        let after = "    operator:\n      replicaCount: 1\n      containerSecurityContext:\n        runAsGroup: 65532\n        allowPrivilegeEscalation: false\n        capabilities:\n          drop:\n            - ALL\n        seccompProfile:\n          type: RuntimeDefault\n";
        let files = release_file("toolhive-operator", after);
        let release = flux::deployed(&files, None, live("toolhive-operator")).expect("the release resolves").release;
        let merged = Merged { number: 5076, merged_at: "2026-12-15T00:34:16+00:00".into(), files: vec![MergedFile { path: RELEASE_FILE.into(), before: Some(release_file("toolhive-operator", before)[RELEASE_FILE].clone()), after: Some(files[RELEASE_FILE].clone()) }] };
        let owned = super::super::provenance::owned(&release, &[merged]);
        assert_eq!(owned.len(), 4, "{owned:?}");
        let users = Users::of(&[("ghcr.io/stacklok/toolhive/operator:v0.80.0", "65532")]);
        let found = corrected(&chart, &files, "toolhive-operator", &users, &owned).await;
        assert_eq!(found.corrections, vec![Correction { pull: 5076, file: RELEASE_FILE.into(), key: "spec.values.operator.containerSecurityContext.runAsGroup".into(), from: "65532".into(), to: 1000 }]);
        assert_eq!(changes(&found), [("spec.values.operator.containerSecurityContext.runAsGroup".to_string(), "1000".to_string())].into());
        assert!(users.asked().is_empty(), "{:?}", users.asked());
    }

    #[tokio::test]
    async fn ids_the_owner_set_or_changed_stay() {
        let files = release_file("cert-manager", CERT_MANAGER_VALUES);
        let users = cert_manager_users("65532");
        let found = corrected(&cert_manager(), &files, "cert-manager", &users, &[]).await;
        assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
        assert!(users.asked().is_empty(), "{:?}", users.asked());
        let changed = owned_by(5077, &CERT_MANAGER_KEYS, json!(2000));
        let found = corrected(&cert_manager(), &files, "cert-manager", &users, &changed).await;
        assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
        let elsewhere = owned_by(5077, &["webhook.replicaCount", "webhook.securityContext.runAsGroup"], json!(1000));
        let found = corrected(&cert_manager(), &files, "cert-manager", &users, &elsewhere).await;
        assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
        assert!(found.notes.is_empty(), "{:?}", found.notes);
        let right = owned_by(5077, &CERT_MANAGER_KEYS, json!(65532));
        let files = release_file("cert-manager", &CERT_MANAGER_VALUES.replace("1000", "65532"));
        let found = corrected(&cert_manager(), &files, "cert-manager", &users, &right).await;
        assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
        assert!(found.notes.is_empty(), "{:?}", found.notes);
    }

    #[tokio::test]
    async fn no_evidence_means_no_correction() {
        let files = release_file("cert-manager", CERT_MANAGER_VALUES);
        let owned = owned_by(5077, &CERT_MANAGER_KEYS, json!(1000));
        let found = corrected(&cert_manager(), &files, "cert-manager", &cert_manager_users("nonroot"), &owned).await;
        assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
        assert!(
            found.notes.contains(&"webhook.containerSecurityContext.runAsGroup keeps 1000, which PR #5077 set, because the evidence gives no id for cert-manager-webhook in Deployment/cert-manager-webhook: its image sets USER nonroot, which is not a numeric user and group".to_string()),
            "{:?}",
            found.notes
        );
        let found = corrected(&cert_manager(), &files, "cert-manager", &Users::default(), &owned).await;
        assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
        assert_eq!(found.notes.len(), 4, "{:?}", found.notes);
        assert!(found.notes.iter().all(|note| note.contains("its image config could not be read")), "{:?}", found.notes);
    }

    #[test]
    fn ids_follow_the_rendered_spec_then_the_image_user() {
        let spec = |user: Option<i64>, group: Option<i64>| spec_ids(&Posture { run_as_user: user, run_as_group: group, ..Posture::default() });
        assert_eq!(spec(Some(1000), None), Some(Ids::Group(1000)));
        assert_eq!(spec(Some(1000), Some(2000)), Some(Ids::Nothing("it already sets runAsGroup 2000".into())));
        assert_eq!(spec(None, Some(0)), Some(Ids::Nothing("it already sets runAsGroup 0".into())));
        assert_eq!(spec(Some(0), None), Some(Ids::Nothing("it runs as user 0".into())));
        assert_eq!(spec(Some(4_294_967_294), None), Some(Ids::Nothing("it runs as user 4294967294".into())));
        assert_eq!(spec(None, None), None);
        assert_eq!(image_ids("65532"), Ids::User(65532));
        assert_eq!(image_ids(" 1000:0 "), Ids::User(1000));
        assert_eq!(image_ids("65532:65532"), Ids::Nothing("its image sets USER 65532:65532, which already names a non-zero group".into()));
        assert_eq!(image_ids("0"), Ids::Nothing("its image sets USER 0, which is not a non-root user id".into()));
        assert_eq!(image_ids("0:1000"), Ids::Nothing("its image sets USER 0:1000, which is not a non-root user id".into()));
        assert_eq!(image_ids("4294967295"), Ids::Nothing("its image sets USER 4294967295, which is not a non-root user id".into()));
        assert_eq!(image_ids(""), Ids::Nothing("its image sets no USER, so it runs as root".into()));
        assert_eq!(image_ids("nonroot"), Ids::Nothing("its image sets USER nonroot, which is not a numeric user and group".into()));
        assert_eq!(image_ids("1000:app"), Ids::Nothing("its image sets USER 1000:app, which is not a numeric user and group".into()));
        assert_eq!(image_ids("app user; run as root"), Ids::Nothing("its image sets a USER, which is not a numeric user and group".into()));
        let slot = |workload: &str, container: &str| (workload.to_string(), Some(container.to_string()));
        let ids: BTreeMap<Slot, Ids> = [
            (slot("Deployment/a", "app"), Ids::User(65532)),
            (slot("Deployment/a", "init"), Ids::Group(65532)),
            (slot("Deployment/b", "app"), Ids::Group(1000)),
            (slot("Deployment/c", "app"), Ids::Nothing("its image sets no USER, so it runs as root".into())),
        ]
        .into();
        let slots = |names: &[(&str, &str)]| names.iter().map(|(workload, container)| slot(workload, container)).collect::<BTreeSet<Slot>>();
        assert_eq!(common_id(&ids, &slots(&[("Deployment/a", "app"), ("Deployment/a", "init")])), Some(65532));
        assert_eq!(common_id(&ids, &slots(&[("Deployment/a", "app"), ("Deployment/b", "app")])), None);
        assert_eq!(common_id(&ids, &slots(&[("Deployment/c", "app")])), None);
        assert_eq!(common_id(&ids, &slots(&[("Deployment/d", "app")])), None);
        assert_eq!(common_id(&ids, &BTreeSet::new()), None);
    }

    #[test]
    fn privilege_escalation_stays_for_a_program_that_gains_privileges() {
        let refused = |program: &str| {
            let found = ContainerEvidence { execs: ["/bin/sh".to_string(), program.to_string()].into(), ..profile() };
            verdict(Check::PrivilegeEscalation, "app", &Posture::default(), Some(&found)).err().map(|refusal| (refusal.waiting, refusal.reason))
        };
        assert_eq!(refused("/usr/bin/sudo"), Some((false, "app runs sudo, which needs to gain privileges".to_string())));
        assert_eq!(refused("/usr/bin/sum"), None);
    }

    #[test]
    fn the_token_goes_only_without_any_sign_of_api_use() {
        let pod = json!({"containers": [{"name": "app"}, {"name": "sidecar"}]});
        let workload = Workload::from_document(&json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web"}, "spec": {"template": {"spec": pod}}})).unwrap();
        let cases = [
            (Some(profile()), None),
            (None, Some((true, "no runtime profile of sidecar in Deployment/web exists yet"))),
            (Some(ContainerEvidence { complete: false, ..profile() }), Some((true, "the runtime profile of sidecar in Deployment/web is not complete yet"))),
            (Some(ContainerEvidence { token: true, ..profile() }), Some((false, "sidecar in Deployment/web reads its service account token"))),
            (Some(ContainerEvidence { calls_api: Some(true), ..profile() }), Some((false, "sidecar in Deployment/web talks to the Kubernetes API"))),
            (Some(ContainerEvidence { calls_api: None, ..profile() }), Some((false, "the Kubernetes API addresses could not be read"))),
        ];
        let app = profile();
        for (sidecar, expected) in cases {
            let refused = token_verdict(&workload, &[("app".to_string(), Some(&app)), ("sidecar".to_string(), sidecar.as_ref())]).err();
            assert_eq!(refused.as_ref().map(|refusal| (refusal.waiting, refusal.reason.as_str())), expected);
        }
    }

    #[tokio::test]
    async fn component_and_top_level_layouts_prefer_pod_keys() {
        let backend = ContainerEvidence { calls_api: Some(true), ..profile() };
        let runtime = evidence(vec![("Deployment/loki-read", "loki", profile()), ("StatefulSet/loki-backend", "loki", backend), ("Deployment/loki-gateway", "nginx", profile())]);
        let found = run(&loki(), &release_file("loki", "    deploymentMode: SimpleScalable\n"), "loki", &runtime, Patching::Refused("patches are off".into())).await;
        let expected: BTreeSet<(String, String)> = ["spec.values.loki.podSecurityContext.seccompProfile.type", "spec.values.gateway.podSecurityContext.seccompProfile.type"]
            .into_iter()
            .map(|key| (key.to_string(), RUNTIME_DEFAULT.to_string()))
            .collect();
        assert_eq!(changes(&found), expected);
        let keys = allowed(&found);
        for (key, scope) in [
            ("spec.values.loki.containerSecurityContext", KeyScope::ContainerSecurityContext),
            ("spec.values.gateway.containerSecurityContext", KeyScope::ContainerSecurityContext),
            ("spec.values.loki.podSecurityContext", KeyScope::PodSecurityContext),
            ("spec.values.gateway.podSecurityContext", KeyScope::PodSecurityContext),
            ("spec.values.serviceAccount.automountServiceAccountToken", KeyScope::PodField),
        ] {
            assert!(keys.contains(&(key.to_string(), scope)), "{key}: {keys:?}");
        }
        assert!(found.concerns.iter().any(|concern| concern.contains("loki in StatefulSet/loki-backend talks to the Kubernetes API")), "{:?}", found.concerns);
        assert!(
            found.concerns.iter().any(|concern| concern.contains("no values key of the chart sets automountServiceAccountToken for Deployment/loki-read and patches are off")),
            "{:?}",
            found.concerns
        );
        let option = analyst("loki", &found);
        for key in ["spec.values.loki.containerSecurityContext.seccompProfile.type", "spec.values.gateway.containerSecurityContext.seccompProfile.type"] {
            prompt::check_change(&proposed(key, RUNTIME_DEFAULT), &option).unwrap_or_else(|error| panic!("{key}: {error:#}"));
        }

        let runtime = evidence(vec![("DaemonSet/promtail", "promtail", ContainerEvidence { calls_api: Some(true), ..profile() })]);
        let found = run(&promtail(), &release_file("promtail", "    config:\n      clients: []\n"), "promtail", &runtime, Patching::Refused("patches are off".into())).await;
        let expected: BTreeSet<(String, String)> = [("spec.values.podSecurityContext.seccompProfile.type".to_string(), RUNTIME_DEFAULT.to_string())].into();
        assert_eq!(changes(&found), expected);
        let keys = allowed(&found);
        assert!(keys.contains(&("spec.values.podSecurityContext".to_string(), KeyScope::PodSecurityContext)), "{keys:?}");
        assert!(keys.contains(&("spec.values.containerSecurityContext".to_string(), KeyScope::ContainerSecurityContext)), "{keys:?}");
        assert!(found.concerns.iter().any(|concern| concern.contains("promtail in DaemonSet/promtail runs as user 0")), "{:?}", found.concerns);
        let option = analyst("promtail", &found);
        prompt::check_change(&proposed("spec.values.containerSecurityContext.seccompProfile.type", RUNTIME_DEFAULT), &option).expect("the top-level container context");
        let error = prompt::check_change(&proposed("spec.values.podSecurityContext.runAsUser", "0"), &option).unwrap_err();
        assert!(error.to_string().contains("accepts only"), "{error}");
    }

    #[tokio::test]
    async fn anchored_values_get_local_overrides_and_pod_keys_come_first() {
        let values = "    defaultPodOptions:\n      securityContext:\n        runAsUser: 568\n        runAsGroup: 568\n    controllers:\n      tqm: &controller\n        containers:\n          app:\n            image:\n              repository: ghcr.io/example/tqm\n              tag: v1\n            securityContext:\n              allowPrivilegeEscalation: false\n      orphaned:\n        <<: *controller\n";
        let runtime = evidence(vec![("Deployment/tqm-tqm", "app", profile()), ("Deployment/tqm-orphaned", "app", profile())]);
        let files = release_file("tqm", values);
        let found = run(&app_template(), &files, "tqm", &runtime, Patching::Refused("patches are off".into())).await;
        assert_eq!(found.workloads, vec!["Deployment/tqm-orphaned".to_string(), "Deployment/tqm-tqm".to_string()]);
        let changed = changes(&found);
        assert!(changed.contains(&("spec.values.defaultPodOptions.securityContext.seccompProfile.type".into(), RUNTIME_DEFAULT.into())), "{changed:?}");
        assert!(changed.contains(&("spec.values.defaultPodOptions.securityContext.runAsNonRoot".into(), "true".into())), "{changed:?}");
        assert!(!changed.iter().any(|(key, _)| key.starts_with("spec.values.controllers") && (key.contains("seccompProfile") || key.contains("runAsNonRoot"))), "{changed:?}");
        for workload in ["Deployment/tqm-tqm", "Deployment/tqm-orphaned"] {
            for check in [Check::Seccomp, Check::RunAsNonRoot, Check::Capabilities, Check::ReadOnlyRoot] {
                let fixed = Fixed { workload: workload.into(), container: Some("app".into()), check };
                assert!(found.fixed.contains(&fixed), "{workload} {check:?}: {:?} {:?}", found.fixed, found.concerns);
            }
        }
        let mut content = files[RELEASE_FILE].clone();
        for change in &found.changes {
            content = yamledit::set(&content, None, &change.key, &change.value).expect("every change is written");
        }
        assert!(content.contains("<<: *controller"), "{content}");
        assert!(allowed(&found).contains(&("spec.values.defaultPodOptions.securityContext".into(), KeyScope::PodSecurityContext)), "{:?}", found.allowed);
    }

    #[tokio::test]
    async fn non_root_containers_without_escalation_need_no_capabilities() {
        let searxng = json!({"runAsUser": 977, "runAsGroup": 977, "runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": RUNTIME_DEFAULT}, "capabilities": {"drop": ["ALL"], "add": ["CHOWN", "DAC_OVERRIDE", "SETGID", "SETUID"]}});
        let used = ContainerEvidence { capabilities: ["CHOWN", "SETGID", "SETUID"].into_iter().map(String::from).collect(), ..profile() };
        let runtime = evidence(vec![("Deployment/single", "app", used.clone())]);
        let found = run(&single(searxng), &release_file("searxng", "    replicas: 1\n"), "searxng", &runtime, Patching::Refused("patches are off".into())).await;
        let expected: BTreeSet<(String, String)> = [("spec.values.securityContext.capabilities.add".to_string(), "[]".to_string())].into();
        assert_eq!(changes(&found), expected, "{:?}", found.concerns);
        assert!(found.fixed.contains(&Fixed { workload: "Deployment/single".into(), container: Some("app".into()), check: Check::AddedCapabilities }));

        let valkey = json!({"runAsUser": 1000, "runAsGroup": 1000, "runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
        let runtime = evidence(vec![("Deployment/single", "app", used)]);
        let found = run(&single(valkey), &release_file("ghostfolio", "    replicas: 1\n"), "ghostfolio", &runtime, Patching::Refused("patches are off".into())).await;
        let expected: BTreeSet<(String, String)> = [("spec.values.securityContext.capabilities.drop".to_string(), "[ALL]".to_string())].into();
        assert_eq!(changes(&found), expected, "{:?}", found.concerns);

        let root = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"], "add": ["CHOWN"]}});
        let runtime = evidence(vec![("Deployment/single", "app", profile())]);
        let found = run(&single(root), &release_file("root", "    replicas: 1\n"), "root", &runtime, Patching::Refused("patches are off".into())).await;
        assert!(!found.changes.iter().any(|change| change.key.ends_with("capabilities.add")), "{:?}", found.changes);
        assert!(found.concerns.iter().any(|concern| concern.contains("adds CHOWN and may gain them")), "{:?}", found.concerns);
    }

    #[tokio::test]
    async fn node_seccomp_default_leaves_seccomp_alone() {
        let runtime = evidence(vec![
            ("Deployment/loki-read", "loki", profile()),
            ("StatefulSet/loki-backend", "loki", ContainerEvidence { calls_api: Some(true), ..profile() }),
            ("Deployment/loki-gateway", "nginx", profile()),
        ]);
        let files = release_file("loki", "    deploymentMode: SimpleScalable\n");
        let found = audited(&loki(), &files, "loki", &runtime, Patching::Refused("patches are off".into()), true).await;
        assert!(found.changes.is_empty(), "{:?}", found.changes);
        assert!(!found.gaps.iter().any(|item| item.gap.check == Check::Seccomp), "{:?}", found.gaps);
        assert!(super::super::audit_options("loki", &found).iter().all(|option| option.requires_analyst));
    }

    #[tokio::test]
    async fn settings_without_a_values_key_become_one_post_renderer_patch() {
        let app = ContainerEvidence { capabilities: ["NET_BIND_SERVICE".to_string()].into(), writes: ["/tmp/cache/data".to_string()].into(), ..profile() };
        let runtime = evidence(vec![("Deployment/plain", "app", app)]);
        let files = release_file("plain", "    image:\n      tag: '2'\n");
        let renderers = Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/plain".into()), root: "spec.postRenderers[+]".into() };
        let found = run(&plain(false), &files, "plain", &runtime, Patching::Allowed(renderers)).await;
        assert!(!found.changes.is_empty() && found.changes.len() <= 2, "{:?} {:?}", found.changes, found.concerns);
        let mut settings = Vec::new();
        for change in &found.changes {
            assert_eq!((change.file.as_str(), change.key.as_str()), (RELEASE_FILE, "spec.postRenderers[+]"));
            assert!(change.value.chars().count() <= PATCH_LIMIT, "{}", change.value);
            let (kind, name, described) = describe_patch(&change.value).expect("the patch is described");
            assert_eq!((kind.as_str(), name.as_str()), ("Deployment", "plain"));
            settings.extend(described);
        }
        let change = &found.changes[0];
        for setting in [
            "automountServiceAccountToken to false",
            "seccompProfile.type to RuntimeDefault for app",
            "allowPrivilegeEscalation to false for app",
            "readOnlyRootFilesystem to true for app",
            "capabilities.drop to [ALL] for app",
            "capabilities.add to [NET_BIND_SERVICE] for app",
            "an emptyDir on /tmp for app",
        ] {
            assert!(settings.contains(&setting.to_string()), "{setting}: {settings:?}");
        }
        assert_eq!(found.fixed.len(), 5, "{:?}", found.fixed);
        assert!(found.concerns.iter().any(|concern| concern.contains("app in Deployment/plain sets no runAsUser")), "{:?}", found.concerns);
        let written = yamledit::set(&files[RELEASE_FILE], None, &change.key, &change.value).expect("the post-renderer is written");
        let document: Value = serde_saphyr::from_str(&written).expect("the file stays YAML");
        assert_eq!(document.pointer("/spec/values/image/tag"), Some(&json!("2")));
        let patch = document.pointer("/spec/postRenderers/0/kustomize/patches/0/patch").and_then(Value::as_str).expect("the patch is a string");
        assert!(serde_json::from_str::<Value>(patch).is_ok(), "{patch}");
        let option = super::super::audit_options("plain", &found).into_iter().find(|option| !option.requires_analyst).expect("a deterministic option");
        let (title, body) = super::super::preview("plain", &option, &Default::default()).expect("the proposal renders");
        assert_eq!(title, "Harden the Helm values of plain");
        assert!(body.contains("- Patch Deployment `plain` with a post-renderer that sets"), "{body}");
        assert!(!body.contains("postRenderers"), "{body}");
    }

    #[tokio::test]
    async fn a_container_that_writes_to_tmp_gets_its_volume_with_the_read_only_root() {
        let writing = ContainerEvidence { writes: ["/tmp/upload".to_string()].into(), ..profile() };
        let runtime = evidence(vec![("Deployment/single", "app", writing)]);
        let files = release_file("single", "    replicas: 1\n");
        let renderers = Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/single".into()), root: "spec.postRenderers[+]".into() };
        let expected = vec!["readOnlyRootFilesystem to true for app".to_string(), "an emptyDir on /tmp for app".to_string()];
        for (patching, settings, reason) in [(Patching::Allowed(renderers), expected, None), (Patching::Refused("patches are off".into()), Vec::new(), Some("and patches are off"))] {
            let found = run(&single(json!({})), &files, "single", &runtime, patching).await;
            assert!(changes(&found).contains(&("spec.values.securityContext.allowPrivilegeEscalation".into(), "false".into())), "{:?}", found.changes);
            assert!(found.changes.iter().all(|change| !change.key.ends_with("readOnlyRootFilesystem")), "{:?}", found.changes);
            assert_eq!(found.changes.iter().filter_map(|change| describe_patch(&change.value)).flat_map(|(_, _, settings)| settings).collect::<Vec<_>>(), settings, "{:?}", found.changes);
            assert_eq!(found.concerns.iter().any(|concern| reason.is_some_and(|reason| concern.ends_with(reason))), reason.is_some(), "{:?}", found.concerns);
            assert!(found.concerns.iter().all(|concern| !concern.contains("did not set")), "{:?}", found.concerns);
        }
    }

    #[tokio::test]
    async fn an_application_is_hardened_in_the_values_that_win() {
        let manifest = |inline: &str| format!("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n  namespace: shop\nspec:\n  sources:\n    - repoURL: registry.example.com/charts\n      chart: generic\n      targetRevision: 1.0.0\n      helm:\n        valueFiles:\n          - $values/values.yaml\n{inline}    - repoURL: https://example.com/example/gitops\n      ref: values\n");
        let inline = "        valuesObject:\n          replicas: 2\n";
        let beside = format!("kind: AppProject\nmetadata:\n  name: shop\n---\n{}", manifest(inline));
        let repository = crate::api::RepositorySpec { owner: "example".into(), name: "gitops".into(), ..crate::api::RepositorySpec::default() };
        let cases = [(manifest(""), ("values.yaml", None, "")), (manifest(inline), ("web.yaml", None, "spec.sources[0].helm.valuesObject.")), (beside, ("web.yaml", Some("Application/web"), "spec.sources[0].helm.valuesObject."))];
        for (content, (file, document, root)) in cases {
            let files = Files::from([("values.yaml".to_string(), "replicas: 1\n".to_string()), ("web.yaml".to_string(), content.clone())]);
            let deployed = crate::modules::platforms::named(None, &repository, &files, "shop", "web").await.expect("the application is read").expect("the application is in the repository");
            let runtime = evidence(vec![("Deployment/single", "app", profile()), ("Deployment/plain", "app", profile())]);
            let users = Users::default();
            let setup = || Setup { evidence: &runtime, patching: deployed.patching.clone(), seccomp_default: false, images: &users, owned: &[] };
            let found = examine(&single(json!({})), &files, &deployed, setup()).await;
            let expected = BTreeSet::from(
                [("allowPrivilegeEscalation", "false"), ("capabilities.drop", "[ALL]"), ("readOnlyRootFilesystem", "true"), ("seccompProfile.type", "RuntimeDefault")]
                    .map(|(field, value)| (format!("{root}securityContext.{field}"), value.to_string())),
            );
            assert_eq!(changes(&found), expected, "{content}");
            assert!(found.changes.iter().all(|change| (change.file.as_str(), change.document.as_deref()) == (file, document)), "{content}: {:?}", found.changes);
            assert_eq!(found.fixed.len(), 4, "{content}: {:?}", found.fixed);
            let without_key = examine(&plain(false), &files, &deployed, setup()).await;
            assert!(without_key.changes.is_empty(), "{content}: {:?}", without_key.changes);
            assert!(without_key.concerns.iter().any(|concern| concern.ends_with("and Argo CD runs no post-renderers")), "{content}: {:?}", without_key.concerns);
        }
    }

    #[tokio::test]
    async fn containers_of_custom_kinds_get_no_post_renderer_patch() {
        let chart = |escalation: Value| {
            let template = move |_: &Value| -> Result<Vec<Value>> {
                let sound = json!({
                    "allowPrivilegeEscalation": escalation,
                    "runAsNonRoot": true,
                    "runAsUser": 1000,
                    "runAsGroup": 1000,
                    "readOnlyRootFilesystem": true,
                    "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": RUNTIME_DEFAULT}
                });
                let pod = json!({"containers": [{"name": "app", "image": "example/app:1", "resources": resources(), "securityContext": sound}]});
                let mut worker = workload("Worker", "web", pod);
                worker["apiVersion"] = json!("example.com/v1");
                Ok(vec![worker])
            };
            Fake { defaults: json!({}), template: Box::new(template) }
        };
        let runtime = evidence(vec![("Worker/web", "app", profile())]);
        let files = release_file("web", "    replicas: 1\n");
        let renderers = Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/web".into()), root: "spec.postRenderers[+]".into() };
        let found = run(&chart(json!(false)), &files, "web", &runtime, Patching::Allowed(renderers.clone())).await;
        let described: Vec<_> = found.changes.iter().filter_map(|change| describe_patch(&change.value)).collect();
        assert_eq!(described, vec![("Worker".to_string(), "web".to_string(), vec!["automountServiceAccountToken to false".to_string()])], "{:?}", found.concerns);
        let found = run(&chart(Value::Null), &files, "web", &runtime, Patching::Allowed(renderers.clone())).await;
        assert!(found.changes.is_empty(), "{:?}", found.changes);
        assert!(found.concerns.iter().any(|concern| concern.ends_with("a post-renderer patch would replace all containers of the custom resource Worker/web")), "{:?}", found.concerns);
    }

    #[tokio::test]
    async fn incomplete_profiles_wait_and_keys_with_side_effects_are_refused() {
        let runtime = evidence(vec![
            ("Deployment/loki-read", "loki", ContainerEvidence { complete: false, ..profile() }),
            ("StatefulSet/loki-backend", "loki", profile()),
            ("Deployment/loki-gateway", "nginx", profile()),
        ]);
        let found = run(&loki(), &release_file("loki", "    deploymentMode: SimpleScalable\n"), "loki", &runtime, Patching::Refused("patches are off".into())).await;
        assert!(found.waiting);
        assert!(found.concerns.iter().any(|concern| concern == "the runtime profile of loki in Deployment/loki-read is not complete yet"), "{:?}", found.concerns);
        let expected: BTreeSet<(String, String)> = [("spec.values.gateway.podSecurityContext.seccompProfile.type".to_string(), RUNTIME_DEFAULT.to_string())].into();
        assert_eq!(changes(&found), expected);
        let option = analyst("loki", &found);
        assert!(option.notes.iter().any(|note| note.contains("waiting lets the research decide")), "{:?}", option.notes);

        let runtime = evidence(vec![("Deployment/plain", "app", profile())]);
        let found = run(&plain(true), &release_file("plain", "    image:\n      tag: '2'\n"), "plain", &runtime, Patching::Refused("patches are off".into())).await;
        assert!(found.changes.is_empty(), "{:?}", found.changes);
        assert!(!found.allowed.iter().any(|allowed| allowed.key == "spec.values.securityContext"), "{:?}", found.allowed);
        assert!(found.concerns.iter().any(|concern| concern.contains("no values key of the chart sets") && concern.contains("for app in Deployment/plain")), "{:?}", found.concerns);
    }

    #[tokio::test]
    async fn a_values_file_that_another_release_reads_is_left_alone() {
        let chart = charted(json!({"securityContext": {}, "containerSecurityContext": {}}), vec![Part { kind: "Deployment", name: "web", pod: "securityContext", containers: vec![("containers", "web", "registry.example/web:1", "containerSecurityContext")] }]);
        let runtime = evidence(vec![("Deployment/web", "web", profile())]);
        let users = Users::default();
        let shared = "apps/shared/values.yaml";
        let release = |inline: &str| format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: web\nspec:\n  valuesFrom:\n    - kind: ConfigMap\n      name: web-values\n{inline}");
        let files = |inline: &str| {
            Files::from([
                (RELEASE_FILE.to_string(), release(inline)),
                ("apps/example/kustomization.yaml".to_string(), "configMapGenerator:\n  - name: web-values\n    files:\n      - values.yaml=../shared/values.yaml\n".to_string()),
                (shared.to_string(), "containerSecurityContext:\n  readOnlyRootFilesystem: false\n  runAsUser: 1000\n".to_string()),
            ])
        };
        let worker = ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("apps".into()), name: "worker".into() };
        let owned = [Owned { pull: 7, file: shared.into(), path: vec!["containerSecurityContext".into(), "runAsUser".into()], value: json!(1000), before: None }];
        let setup = || Setup { evidence: &runtime, patching: Patching::Refused("patches are off".into()), seccomp_default: false, images: &users, owned: &owned };
        let written = |found: &Audit| found.changes.iter().map(|change| (change.file.clone(), change.key.clone())).collect::<BTreeSet<_>>();
        for inline in ["  values:\n    replicas: 1\n", ""] {
            let files = files(inline);
            let mut deployed = flux::deployed(&files, None, live("web")).expect("the release resolves");
            let alone = examine(&chart, &files, &deployed, setup()).await;
            assert!(written(&alone).contains(&(shared.to_string(), "containerSecurityContext.allowPrivilegeEscalation".to_string())), "{:?}", alone.changes);
            assert!(!alone.notes.iter().any(|note| note.contains("apps/worker")), "{:?}", alone.notes);
            deployed.readers = vec![(Place::whole(shared), worker.clone())];
            let found = examine(&chart, &files, &deployed, setup()).await;
            assert!(written(&found).contains(&(RELEASE_FILE.to_string(), "spec.values.containerSecurityContext.allowPrivilegeEscalation".to_string())), "{:?}", found.changes);
            assert!(found.changes.iter().all(|change| change.file == RELEASE_FILE), "{:?}", found.changes);
            assert_eq!(found.fixed, alone.fixed, "{inline}");
            assert!(found.notes.contains(&"containerSecurityContext.runAsUser keeps 1000, which PR #7 set, because HelmRelease apps/worker reads apps/shared/values.yaml, too".to_string()), "{:?}", found.notes);
            if inline.is_empty() {
                deployed.release.own = None;
                let patched = examine(&chart, &files, &deployed, setup()).await;
                assert!(!patched.changes.is_empty() && patched.changes.iter().all(|change| change.file == RELEASE_FILE && change.key.starts_with("spec.postRenderers")), "{:?}", patched.changes);
                deployed.patching = Patching::Refused("patches are off".into());
                let blocked = examine(&chart, &files, &deployed, setup()).await;
                assert!(blocked.changes.iter().all(|change| change.file != shared), "{:?}", blocked.changes);
                let reason = "containerSecurityContext.allowPrivilegeEscalation can only be set in apps/shared/values.yaml, which HelmRelease apps/worker reads, too";
                assert!(blocked.concerns.iter().any(|concern| concern == reason), "{:?}", blocked.concerns);
                assert!(!blocked.fixed.iter().any(|fixed| fixed.check == Check::PrivilegeEscalation), "{:?}", blocked.fixed);
                assert!(!blocked.allowed.iter().any(|allowed| allowed.file == shared), "{:?}", blocked.allowed);
            }
        }
    }
}
