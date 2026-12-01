//! Native validation for the bounded in-process subagent task graph.
//!
//! Python owns handler execution, while Rust owns the graph invariants that
//! must hold before any child is admitted: identity, dependency closure,
//! acyclicity and disjoint artifact namespaces.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use blake3::Hasher;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const AGENT_GRAPH_SCHEMA_V1: &str = "aegis-agent-graph-v1";
pub const MAX_AGENT_GRAPH_TASKS: usize = 1_024;
pub const MAX_AGENT_GRAPH_DEPENDENCIES: usize = 16_384;
pub const MAX_AGENT_GRAPH_RESOURCES: usize = 256;
const MAX_AGENT_GRAPH_STRING_BYTES: usize = 4_096;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGraphTask {
    pub task_id: u128,
    pub dependency_ids: Vec<u128>,
    pub artifact_namespace: String,
    pub exclusive_resource_keys: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGraphRequest {
    pub schema: String,
    pub tasks: Vec<AgentGraphTask>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AgentGraphValidation {
    pub schema: &'static str,
    pub authority: &'static str,
    pub status: &'static str,
    pub executable: bool,
    pub graph_hash: String,
    pub topological_order: Vec<u128>,
    pub task_count: usize,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum AgentGraphError {
    #[error("unsupported agent graph schema")]
    Schema,
    #[error("agent graph exceeds its task bound")]
    TaskBound,
    #[error("agent graph exceeds its dependency edge bound")]
    DependencyBound,
    #[error("agent graph exceeds its exclusive resource bound")]
    ResourceBound,
    #[error("agent graph task id is invalid")]
    InvalidTaskId,
    #[error("agent graph task ids must be unique")]
    DuplicateTaskId,
    #[error("agent graph dependency is invalid")]
    InvalidDependency,
    #[error("agent graph references a missing dependency")]
    MissingDependency,
    #[error("agent graph contains a cycle")]
    Cycle,
    #[error("agent graph artifact namespaces must be disjoint")]
    DuplicateNamespace,
    #[error("agent graph string field is invalid")]
    InvalidString,
    #[error("agent graph exclusive resource keys must be unique")]
    DuplicateResourceKey,
    #[error("agent graph serialization failed")]
    Serialization,
}

#[derive(Clone, Debug, Serialize)]
struct CanonicalTask {
    task_id: u128,
    dependency_ids: Vec<u128>,
    artifact_namespace: String,
    exclusive_resource_keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct CanonicalGraph {
    schema: &'static str,
    tasks: Vec<CanonicalTask>,
}

pub fn validate(request: AgentGraphRequest) -> Result<AgentGraphValidation, AgentGraphError> {
    if request.schema != AGENT_GRAPH_SCHEMA_V1 {
        return Err(AgentGraphError::Schema);
    }
    if request.tasks.len() > MAX_AGENT_GRAPH_TASKS {
        return Err(AgentGraphError::TaskBound);
    }

    let mut task_map: BTreeMap<u128, Vec<u128>> = BTreeMap::new();
    let mut namespaces = BTreeSet::new();
    let mut canonical_tasks = Vec::with_capacity(request.tasks.len());
    let mut edge_count = 0usize;

    for task in request.tasks {
        if task.task_id == 0 {
            return Err(AgentGraphError::InvalidTaskId);
        }
        if task_map.contains_key(&task.task_id) {
            return Err(AgentGraphError::DuplicateTaskId);
        }
        if task.artifact_namespace.is_empty()
            || task.artifact_namespace.len() > MAX_AGENT_GRAPH_STRING_BYTES
            || task.artifact_namespace.contains('\0')
        {
            return Err(AgentGraphError::InvalidString);
        }
        if !namespaces.insert(task.artifact_namespace.clone()) {
            return Err(AgentGraphError::DuplicateNamespace);
        }
        if task.dependency_ids.len() > MAX_AGENT_GRAPH_DEPENDENCIES {
            return Err(AgentGraphError::DependencyBound);
        }
        let original_dependency_count = task.dependency_ids.len();
        let mut dependencies = task.dependency_ids;
        dependencies.sort_unstable();
        dependencies.dedup();
        if dependencies.len() != original_dependency_count
            || dependencies
                .iter()
                .any(|dependency| *dependency == 0 || *dependency == task.task_id)
        {
            return Err(AgentGraphError::InvalidDependency);
        }
        let mut resource_keys = task.exclusive_resource_keys;
        for key in &resource_keys {
            if key.is_empty() || key.len() > MAX_AGENT_GRAPH_STRING_BYTES || key.contains('\0') {
                return Err(AgentGraphError::InvalidString);
            }
        }
        let original_resource_count = resource_keys.len();
        resource_keys.sort_unstable();
        resource_keys.dedup();
        if resource_keys.len() != original_resource_count {
            return Err(AgentGraphError::DuplicateResourceKey);
        }
        if resource_keys.len() > MAX_AGENT_GRAPH_RESOURCES {
            return Err(AgentGraphError::ResourceBound);
        }
        edge_count = edge_count
            .checked_add(dependencies.len())
            .ok_or(AgentGraphError::DependencyBound)?;
        if edge_count > MAX_AGENT_GRAPH_DEPENDENCIES {
            return Err(AgentGraphError::DependencyBound);
        }
        task_map.insert(task.task_id, dependencies.clone());
        canonical_tasks.push(CanonicalTask {
            task_id: task.task_id,
            dependency_ids: dependencies,
            artifact_namespace: task.artifact_namespace,
            exclusive_resource_keys: resource_keys,
        });
    }

    for dependencies in task_map.values() {
        if dependencies
            .iter()
            .any(|dependency| !task_map.contains_key(dependency))
        {
            return Err(AgentGraphError::MissingDependency);
        }
    }

    let mut children: BTreeMap<u128, Vec<u128>> = task_map
        .keys()
        .copied()
        .map(|task_id| (task_id, Vec::new()))
        .collect();
    let mut indegree: BTreeMap<u128, usize> = task_map
        .iter()
        .map(|(task_id, dependencies)| (*task_id, dependencies.len()))
        .collect();
    for (task_id, dependencies) in &task_map {
        for dependency in dependencies {
            children
                .get_mut(dependency)
                .expect("dependency existence validated")
                .push(*task_id);
        }
    }
    let mut ready: BTreeSet<u128> = indegree
        .iter()
        .filter_map(|(task_id, degree)| (*degree == 0).then_some(*task_id))
        .collect();
    let mut topological_order = Vec::with_capacity(task_map.len());
    while let Some(task_id) = ready.pop_first() {
        topological_order.push(task_id);
        for child in children.get(&task_id).expect("task exists") {
            let degree = indegree.get_mut(child).expect("child exists");
            *degree -= 1;
            if *degree == 0 {
                ready.insert(*child);
            }
        }
    }
    if topological_order.len() != task_map.len() {
        return Err(AgentGraphError::Cycle);
    }

    canonical_tasks.sort_by_key(|task| task.task_id);
    let canonical = CanonicalGraph {
        schema: AGENT_GRAPH_SCHEMA_V1,
        tasks: canonical_tasks,
    };
    let bytes = serde_json::to_vec(&canonical).map_err(|_| AgentGraphError::Serialization)?;
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-agent-graph-hash-v1");
    hasher.update(&bytes);
    Ok(AgentGraphValidation {
        schema: AGENT_GRAPH_SCHEMA_V1,
        authority: "native_runtime",
        status: "validated",
        executable: true,
        graph_hash: hasher.finalize().to_hex().to_string(),
        topological_order,
        task_count: task_map.len(),
    })
}

/// Parsed hierarchical scope for a resource key (`path:...`, `file:...`, `symbol:...::...`, or opaque).
#[derive(Clone, Debug, Eq, PartialEq)]
enum ParsedResourceScope {
    Path(String),
    Symbol { file_path: String, symbol: String },
    Opaque(String),
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        let trimmed = seg.trim();
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        parts.push(trimmed);
    }
    parts.join("/")
}

fn parse_resource_scope(raw_key: &str) -> ParsedResourceScope {
    let trimmed = raw_key.trim();
    if let Some(rest) = trimmed.strip_prefix("symbol:") {
        if let Some((path_part, sym_part)) = rest.split_once("::") {
            let file_path = normalize_rel_path(path_part);
            let symbol = sym_part.trim().to_string();
            if !file_path.is_empty() && !symbol.is_empty() {
                return ParsedResourceScope::Symbol { file_path, symbol };
            }
        }
    }
    if let Some(rest) = trimmed
        .strip_prefix("path:")
        .or_else(|| trimmed.strip_prefix("file:"))
    {
        if let Some((path_part, sym_part)) = rest.split_once("::") {
            let file_path = normalize_rel_path(path_part);
            let symbol = sym_part.trim().to_string();
            if !file_path.is_empty() && !symbol.is_empty() {
                return ParsedResourceScope::Symbol { file_path, symbol };
            }
        }
        let norm = normalize_rel_path(rest);
        if !norm.is_empty() {
            return ParsedResourceScope::Path(norm);
        }
    }
    if !trimmed.contains(':') {
        if let Some((path_part, sym_part)) = trimmed.split_once("::") {
            if path_part.contains('/') || path_part.contains('\\') || path_part.contains('.') {
                let file_path = normalize_rel_path(path_part);
                let symbol = sym_part.trim().to_string();
                if !file_path.is_empty() && !symbol.is_empty() {
                    return ParsedResourceScope::Symbol { file_path, symbol };
                }
            }
        }
    }
    ParsedResourceScope::Opaque(trimmed.to_string())
}

fn path_overlaps(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    left.strip_prefix(right)
        .is_some_and(|rest| rest.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn symbol_overlaps(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    left.strip_prefix(right)
        .is_some_and(|rest| rest.starts_with("::") || rest.starts_with('.'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with("::") || rest.starts_with('.'))
}

/// Determine whether two resource lease keys conflict hierarchically:
/// - `path:a/b` conflicts with `path:a/b/c.rs` and `symbol:a/b/c.rs::fn_x`
/// - `path:a/b/c.rs` conflicts with `symbol:a/b/c.rs::fn_x`
/// - `symbol:a/b/c.rs::Impl` conflicts with `symbol:a/b/c.rs::Impl::method`
/// - `symbol:a/b/c.rs::fn_x` does NOT conflict with `symbol:a/b/c.rs::fn_y`
pub fn resource_keys_conflict(left: &str, right: &str) -> bool {
    if left.trim() == right.trim() {
        return true;
    }
    match (parse_resource_scope(left), parse_resource_scope(right)) {
        (ParsedResourceScope::Path(lp), ParsedResourceScope::Path(rp)) => path_overlaps(&lp, &rp),
        (ParsedResourceScope::Path(lp), ParsedResourceScope::Symbol { file_path, .. })
        | (ParsedResourceScope::Symbol { file_path, .. }, ParsedResourceScope::Path(lp)) => {
            path_overlaps(&lp, &file_path)
        }
        (
            ParsedResourceScope::Symbol {
                file_path: lf,
                symbol: ls,
            },
            ParsedResourceScope::Symbol {
                file_path: rf,
                symbol: rs,
            },
        ) => lf == rf && symbol_overlaps(&ls, &rs),
        _ => false,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentResourceConflict {
    pub left_task_id: u128,
    pub right_task_id: u128,
    pub left_key: String,
    pub right_key: String,
}

/// Identify pairs of tasks in a validated graph that are NOT ordered by
/// transitive DAG dependencies yet claim hierarchically overlapping resources.
pub fn detect_unserialized_resource_conflicts(
    request: &AgentGraphRequest,
) -> Result<Vec<AgentResourceConflict>, AgentGraphError> {
    let _ = validate(request.clone())?;
    let mut ancestors: BTreeMap<u128, BTreeSet<u128>> = BTreeMap::new();
    let task_by_id: BTreeMap<u128, &AgentGraphTask> =
        request.tasks.iter().map(|t| (t.task_id, t)).collect();

    fn collect_ancestors(
        task_id: u128,
        task_by_id: &BTreeMap<u128, &AgentGraphTask>,
        memo: &mut BTreeMap<u128, BTreeSet<u128>>,
    ) -> BTreeSet<u128> {
        if let Some(cached) = memo.get(&task_id) {
            return cached.clone();
        }
        let mut acc = BTreeSet::new();
        if let Some(task) = task_by_id.get(&task_id) {
            for dep in &task.dependency_ids {
                acc.insert(*dep);
                acc.extend(collect_ancestors(*dep, task_by_id, memo));
            }
        }
        memo.insert(task_id, acc.clone());
        acc
    }

    for &task_id in task_by_id.keys() {
        collect_ancestors(task_id, &task_by_id, &mut ancestors);
    }

    let ordered_tasks: Vec<&AgentGraphTask> = task_by_id.values().copied().collect();
    let mut conflicts = Vec::new();
    for i in 0..ordered_tasks.len() {
        for j in (i + 1)..ordered_tasks.len() {
            let a = ordered_tasks[i];
            let b = ordered_tasks[j];
            let ordered = ancestors
                .get(&a.task_id)
                .is_some_and(|set| set.contains(&b.task_id))
                || ancestors
                    .get(&b.task_id)
                    .is_some_and(|set| set.contains(&a.task_id));
            if ordered {
                continue;
            }
            for lk in &a.exclusive_resource_keys {
                for rk in &b.exclusive_resource_keys {
                    if resource_keys_conflict(lk, rk) {
                        conflicts.push(AgentResourceConflict {
                            left_task_id: a.task_id,
                            right_task_id: b.task_id,
                            left_key: lk.clone(),
                            right_key: rk.clone(),
                        });
                    }
                }
            }
        }
    }
    Ok(conflicts)
}

/// Validate compact machine handle syntax (`@sym:`, `@ev:`, `@fold:`, `@obl:`, `@art:`, `@patch:`).
pub fn is_valid_compact_handle(handle: &str) -> bool {
    if handle.len() > 96 || handle.contains('\0') {
        return false;
    }
    let Some((prefix, digest)) = handle.split_once(':') else {
        return false;
    };
    if !matches!(
        prefix,
        "@sym" | "@ev" | "@fold" | "@obl" | "@art" | "@patch"
    ) {
        return false;
    }
    (8..=64).contains(&digest.len())
        && digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TeamTaskStatus {
    Pending,
    Claimed,
    Blocked,
    Completed,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TeamTaskRecord {
    pub task_id: u128,
    pub blocked_by: Vec<u128>,
    pub blocks: Vec<u128>,
    pub lease_resources: Vec<String>,
    pub status: TeamTaskStatus,
    pub owner_agent_id: Option<String>,
    pub result_handles: Vec<String>,
    pub updated_seq: u64,
    #[serde(default)]
    pub lease_fence_token: u64,
    #[serde(default)]
    pub lease_expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TeamBoardDelta {
    pub latest_seq: u64,
    pub oldest_retained_seq: u64,
    pub resync_required: bool,
    pub changed_tasks: Vec<TeamTaskRecord>,
}

impl TeamTaskStatus {
    fn to_wire_status(self) -> aegis_wire_fec::TaskStatus {
        match self {
            Self::Pending => aegis_wire_fec::TaskStatus::Pending,
            Self::Claimed => aegis_wire_fec::TaskStatus::InProgress,
            Self::Blocked => aegis_wire_fec::TaskStatus::Blocked,
            Self::Completed => aegis_wire_fec::TaskStatus::Completed,
            Self::Failed => aegis_wire_fec::TaskStatus::Failed,
        }
    }
}

impl TeamBoardDelta {
    /// Encode this bounded delta slice into a compact `aegis-wire-fec` binary frame (`AIP-v2-BIN`).
    pub fn to_wire_frame(&self) -> Result<Vec<u8>, &'static str> {
        let latest_seq =
            u16::try_from(self.latest_seq).map_err(|_| "latest_seq exceeds wire u16 range")?;
        let oldest_retained_seq = u16::try_from(self.oldest_retained_seq)
            .map_err(|_| "oldest_retained_seq exceeds wire u16 range")?;
        let mut changed_tasks: aegis_wire_fec::WireVec<
            aegis_wire_fec::TeamBoardDeltaTask,
            { aegis_wire_fec::codec::MAX_DELTA_TASKS },
        > = aegis_wire_fec::WireVec::new();

        for rec in &self.changed_tasks {
            let task_id =
                u16::try_from(rec.task_id).map_err(|_| "task_id exceeds compact wire u16 range")?;
            let fence = u8::try_from(rec.lease_fence_token.min(31))
                .map_err(|_| "fence token out of range")?;
            let updated_seq = u16::try_from(rec.updated_seq)
                .map_err(|_| "updated_seq exceeds compact wire u16 range")?;

            let mut blocked_by: aegis_wire_fec::WireVec<u16, 8> = aegis_wire_fec::WireVec::new();
            for &dep in &rec.blocked_by {
                let d = u16::try_from(dep).map_err(|_| "blocked_by id exceeds wire u16 range")?;
                blocked_by
                    .push(d)
                    .map_err(|_| "blocked_by exceeds wire bound (8)")?;
            }
            let mut blocks: aegis_wire_fec::WireVec<u16, 8> = aegis_wire_fec::WireVec::new();
            for &blk in &rec.blocks {
                let b = u16::try_from(blk).map_err(|_| "blocks id exceeds wire u16 range")?;
                blocks
                    .push(b)
                    .map_err(|_| "blocks exceeds wire bound (8)")?;
            }
            let mut handles: aegis_wire_fec::WireVec<aegis_wire_fec::CompactHandle, 8> =
                aegis_wire_fec::WireVec::new();
            for raw_handle in &rec.result_handles {
                let parsed = aegis_wire_fec::CompactHandle::from_str_handle(raw_handle)
                    .map_err(|_| "invalid compact handle for wire frame")?;
                handles
                    .push(parsed)
                    .map_err(|_| "handles exceed wire bound (8)")?;
            }
            let mut resource_hashes: aegis_wire_fec::WireVec<[u8; 8], 8> =
                aegis_wire_fec::WireVec::new();
            for res in &rec.lease_resources {
                resource_hashes
                    .push(aegis_wire_fec::resource_hash_u64(res))
                    .map_err(|_| "lease_resources exceed wire bound (8)")?;
            }

            changed_tasks
                .push(aegis_wire_fec::TeamBoardDeltaTask {
                    task_id,
                    status: rec.status.to_wire_status(),
                    lease_fence_token: fence,
                    owner_short_id: rec
                        .owner_agent_id
                        .as_deref()
                        .map(aegis_wire_fec::short_id_u16)
                        .unwrap_or(0),
                    updated_seq,
                    blocked_by,
                    blocks,
                    handles,
                    resource_hashes,
                })
                .map_err(|_| "changed_tasks exceed wire frame bound")?;
        }

        let frame = aegis_wire_fec::TeamBoardDeltaFrame {
            latest_seq,
            oldest_retained_seq,
            resync_required: self.resync_required,
            changed_tasks,
        };
        let mut buf = vec![0u8; aegis_wire_fec::MAX_AIP_WIRE_BYTES];
        let written = frame
            .encode(&mut buf)
            .map_err(|_| "failed to encode TeamBoardDeltaFrame")?;
        buf.truncate(written);
        Ok(buf)
    }
}

const DEFAULT_MAX_DELTA_LOG: usize = 2_048;

/// Monotonic delta-synchronized multi-agent task board (`AIP-v2`) enforcing
/// DAG acyclicity, hierarchical file/symbol leases, TTL fencing, rollback cascade,
/// bounded delta history, and 6-prefix compact handle envelopes.
#[derive(Clone, Debug)]
pub struct TeamTaskDeltaBoard {
    seq: u64,
    max_delta_log: usize,
    tasks: BTreeMap<u128, TeamTaskRecord>,
    history: VecDeque<(u64, u128)>,
}

impl Default for TeamTaskDeltaBoard {
    fn default() -> Self {
        Self {
            seq: 0,
            max_delta_log: DEFAULT_MAX_DELTA_LOG,
            tasks: BTreeMap::new(),
            history: VecDeque::new(),
        }
    }
}

impl TeamTaskDeltaBoard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_delta_log(max_delta_log: usize) -> Result<Self, &'static str> {
        if !(16..=65_536).contains(&max_delta_log) {
            return Err("max_delta_log must be within [16, 65536]");
        }
        Ok(Self {
            seq: 0,
            max_delta_log,
            tasks: BTreeMap::new(),
            history: VecDeque::new(),
        })
    }

    pub fn latest_seq(&self) -> u64 {
        self.seq
    }

    pub fn get_task(&self, task_id: u128) -> Option<&TeamTaskRecord> {
        self.tasks.get(&task_id)
    }

    fn has_dependency_path(&self, start_id: u128, target_id: u128) -> bool {
        let mut visited = BTreeSet::new();
        let mut stack = vec![start_id];
        while let Some(cur) = stack.pop() {
            if cur == target_id {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(rec) = self.tasks.get(&cur) {
                stack.extend(&rec.blocked_by);
            }
        }
        false
    }

    fn record_deltas(&mut self, seq: u64, task_ids: &[u128]) {
        let mut seen = BTreeSet::new();
        for &tid in task_ids {
            if seen.insert(tid) {
                self.history.push_back((seq, tid));
            }
        }
        while self.history.len() > self.max_delta_log {
            let Some(&(oldest_seq, _)) = self.history.front() else {
                break;
            };
            if oldest_seq == seq && seen.len() <= self.max_delta_log {
                break;
            }
            while self
                .history
                .front()
                .is_some_and(|&(entry_seq, _)| entry_seq == oldest_seq)
            {
                self.history.pop_front();
            }
            if oldest_seq == seq {
                break;
            }
        }
    }

    /// Reclaim any active `Claimed` leases whose `lease_expires_at_ms <= now_ms`,
    /// bumping `lease_fence_token` atomically under one new board sequence number.
    pub fn expire_stale_leases(&mut self, now_ms: u64) -> Vec<u128> {
        let expired_ids: Vec<u128> = self
            .tasks
            .iter()
            .filter_map(|(&tid, rec)| {
                if rec.status == TeamTaskStatus::Claimed
                    && rec.lease_expires_at_ms.is_some_and(|exp| now_ms >= exp)
                {
                    Some(tid)
                } else {
                    None
                }
            })
            .collect();
        if expired_ids.is_empty() {
            return Vec::new();
        }
        self.seq = self.seq.saturating_add(1);
        let expire_seq = self.seq;
        for &tid in &expired_ids {
            if let Some(rec) = self.tasks.get_mut(&tid) {
                rec.status = TeamTaskStatus::Pending;
                rec.owner_agent_id = None;
                rec.updated_seq = expire_seq;
                rec.lease_fence_token = rec.lease_fence_token.saturating_add(1);
                rec.lease_expires_at_ms = None;
            }
        }
        self.record_deltas(expire_seq, &expired_ids);
        expired_ids
    }

    pub fn upsert_task(
        &mut self,
        task_id: u128,
        mut blocked_by: Vec<u128>,
        mut lease_resources: Vec<String>,
    ) -> Result<u64, &'static str> {
        if task_id == 0 {
            return Err("team task_id must be positive");
        }
        blocked_by.sort_unstable();
        blocked_by.dedup();
        if blocked_by.contains(&task_id) {
            return Err("team task cannot block itself");
        }
        for &dep_id in &blocked_by {
            if dep_id == 0 {
                return Err("dependency task_id must be positive");
            }
            if self.has_dependency_path(dep_id, task_id) {
                return Err("task dependency update introduces a cycle");
            }
        }
        lease_resources.sort();
        lease_resources.dedup();
        if self.tasks.len() >= MAX_AGENT_GRAPH_TASKS && !self.tasks.contains_key(&task_id) {
            return Err("team task board capacity exceeded");
        }

        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let previous = self.tasks.get(&task_id).cloned();
        let existing_blocks: Vec<u128> = self
            .tasks
            .iter()
            .filter_map(|(&tid, rec)| {
                if tid != task_id && rec.blocked_by.contains(&task_id) {
                    Some(tid)
                } else {
                    None
                }
            })
            .collect();
        let fence_token = previous.as_ref().map_or(0, |rec| rec.lease_fence_token);

        self.tasks.insert(
            task_id,
            TeamTaskRecord {
                task_id,
                blocked_by: blocked_by.clone(),
                blocks: existing_blocks,
                lease_resources,
                status: TeamTaskStatus::Pending,
                owner_agent_id: None,
                result_handles: previous
                    .as_ref()
                    .map(|rec| rec.result_handles.clone())
                    .unwrap_or_default(),
                updated_seq: seq,
                lease_fence_token: fence_token,
                lease_expires_at_ms: None,
            },
        );

        let mut touched = vec![task_id];
        let prev_deps: BTreeSet<u128> = previous
            .map(|rec| rec.blocked_by.into_iter().collect())
            .unwrap_or_default();
        let cur_deps: BTreeSet<u128> = blocked_by.iter().copied().collect();

        for &dep_id in cur_deps.difference(&prev_deps) {
            if let Some(dep_task) = self.tasks.get_mut(&dep_id) {
                if !dep_task.blocks.contains(&task_id) {
                    dep_task.blocks.push(task_id);
                    dep_task.blocks.sort_unstable();
                    dep_task.updated_seq = seq;
                    touched.push(dep_id);
                }
            }
        }
        for &removed_id in prev_deps.difference(&cur_deps) {
            if let Some(dep_task) = self.tasks.get_mut(&removed_id) {
                let before_len = dep_task.blocks.len();
                dep_task.blocks.retain(|&id| id != task_id);
                if dep_task.blocks.len() != before_len {
                    dep_task.updated_seq = seq;
                    touched.push(removed_id);
                }
            }
        }
        self.record_deltas(seq, &touched);
        Ok(seq)
    }

    pub fn claim_task(&mut self, task_id: u128, agent_id: &str) -> Result<u64, &'static str> {
        let rec = self.claim_task_with_lease(task_id, agent_id, None, 0, None)?;
        Ok(rec.updated_seq)
    }

    pub fn claim_task_with_lease(
        &mut self,
        task_id: u128,
        agent_id: &str,
        lease_ttl_ms: Option<u64>,
        now_ms: u64,
        expected_fence_token: Option<u64>,
    ) -> Result<TeamTaskRecord, &'static str> {
        if agent_id.trim().is_empty() {
            return Err("agent_id cannot be empty");
        }
        if lease_ttl_ms == Some(0) {
            return Err("lease_ttl_ms must be positive");
        }
        self.expire_stale_leases(now_ms);
        let target = self.tasks.get(&task_id).ok_or("unknown team task")?;
        if let Some(expected_fence) = expected_fence_token {
            if target.lease_fence_token != expected_fence {
                return Err("stale lease fence token");
            }
        }
        if target.status != TeamTaskStatus::Pending {
            return Err("team task is not pending");
        }
        for dep_id in &target.blocked_by {
            match self.tasks.get(dep_id) {
                Some(dep) if dep.status == TeamTaskStatus::Completed => {}
                _ => return Err("team task has incomplete dependencies"),
            }
        }
        let needed_leases = target.lease_resources.clone();
        for other in self.tasks.values() {
            if other.task_id != task_id && other.status == TeamTaskStatus::Claimed {
                for lk in &needed_leases {
                    for rk in &other.lease_resources {
                        if resource_keys_conflict(lk, rk) {
                            return Err("hierarchical resource lease conflict with active agent");
                        }
                    }
                }
            }
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let record = self.tasks.get_mut(&task_id).expect("checked");
        record.status = TeamTaskStatus::Claimed;
        record.owner_agent_id = Some(agent_id.trim().to_string());
        record.updated_seq = seq;
        record.lease_fence_token = record.lease_fence_token.saturating_add(1);
        record.lease_expires_at_ms = lease_ttl_ms.map(|ttl| now_ms.saturating_add(ttl));
        let out = record.clone();
        self.record_deltas(seq, &[task_id]);
        Ok(out)
    }

    pub fn heartbeat_task(
        &mut self,
        task_id: u128,
        agent_id: &str,
        lease_fence_token: u64,
        extend_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<TeamTaskRecord, &'static str> {
        if agent_id.trim().is_empty() || extend_ttl_ms == 0 {
            return Err("heartbeat requires non-empty agent_id and positive extend_ttl_ms");
        }
        self.expire_stale_leases(now_ms);
        let record = self.tasks.get(&task_id).ok_or("unknown team task")?;
        if record.status != TeamTaskStatus::Claimed {
            return Err("team task does not hold an active lease");
        }
        if record.owner_agent_id.as_deref() != Some(agent_id.trim())
            || record.lease_fence_token != lease_fence_token
        {
            return Err("heartbeat owner_agent_id or lease_fence_token mismatch");
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let mut_rec = self.tasks.get_mut(&task_id).expect("checked");
        mut_rec.updated_seq = seq;
        mut_rec.lease_expires_at_ms = Some(now_ms.saturating_add(extend_ttl_ms));
        let out = mut_rec.clone();
        self.record_deltas(seq, &[task_id]);
        Ok(out)
    }

    pub fn rollback_task_cascade(
        &mut self,
        task_id: u128,
        status: TeamTaskStatus,
    ) -> Result<Vec<TeamTaskRecord>, &'static str> {
        if !matches!(status, TeamTaskStatus::Failed | TeamTaskStatus::Pending) {
            return Err("rollback status must be Failed or Pending");
        }
        let root_blocks = self
            .tasks
            .get(&task_id)
            .ok_or("unknown team task")?
            .blocks
            .clone();
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let mut changed = Vec::new();
        {
            let root = self.tasks.get_mut(&task_id).expect("checked");
            root.status = status;
            root.owner_agent_id = None;
            root.updated_seq = seq;
            root.lease_fence_token = root.lease_fence_token.saturating_add(1);
            root.lease_expires_at_ms = None;
            changed.push(root.clone());
        }
        let mut visited = BTreeSet::from([task_id]);
        let mut queue: VecDeque<u128> = root_blocks.into_iter().collect();
        while let Some(dep_id) = queue.pop_front() {
            if !visited.insert(dep_id) {
                continue;
            }
            let Some(next_blocks) = self.tasks.get(&dep_id).map(|rec| rec.blocks.clone()) else {
                continue;
            };
            queue.extend(next_blocks);
            if let Some(dep_rec) = self.tasks.get_mut(&dep_id) {
                if dep_rec.status != TeamTaskStatus::Completed {
                    dep_rec.status = TeamTaskStatus::Blocked;
                    dep_rec.owner_agent_id = None;
                    dep_rec.updated_seq = seq;
                    dep_rec.lease_fence_token = dep_rec.lease_fence_token.saturating_add(1);
                    dep_rec.lease_expires_at_ms = None;
                    changed.push(dep_rec.clone());
                }
            }
        }
        let touched: Vec<u128> = changed.iter().map(|r| r.task_id).collect();
        self.record_deltas(seq, &touched);
        Ok(changed)
    }

    pub fn complete_task(
        &mut self,
        task_id: u128,
        agent_id: &str,
        handles: Vec<String>,
    ) -> Result<u64, &'static str> {
        for handle in &handles {
            if !is_valid_compact_handle(handle) {
                return Err("team result must use compact @sym/@ev/@fold/@obl/@art/@patch handles");
            }
        }
        let record = self.tasks.get_mut(&task_id).ok_or("unknown team task")?;
        if record.status != TeamTaskStatus::Claimed
            || record.owner_agent_id.as_deref() != Some(agent_id.trim())
        {
            return Err("team task is not claimed by this agent");
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        record.status = TeamTaskStatus::Completed;
        record.result_handles = handles;
        record.updated_seq = seq;
        record.lease_expires_at_ms = None;
        self.record_deltas(seq, &[task_id]);
        Ok(seq)
    }

    pub fn delta_since(&self, since_seq: u64) -> Vec<TeamTaskRecord> {
        self.delta_board_since(since_seq).changed_tasks
    }

    pub fn delta_board_since(&self, since_seq: u64) -> TeamBoardDelta {
        let oldest = self.history.front().map(|&(s, _)| s).unwrap_or(self.seq);
        let resync = !self.history.is_empty() && since_seq < oldest.saturating_sub(1);
        let changed = if resync {
            self.tasks.values().cloned().collect()
        } else {
            let mut seen = BTreeSet::new();
            let mut touched = Vec::new();
            for &(seq, tid) in &self.history {
                if seq > since_seq && seen.insert(tid) {
                    if let Some(rec) = self.tasks.get(&tid) {
                        touched.push(rec.clone());
                    }
                }
            }
            touched
        };
        TeamBoardDelta {
            latest_seq: self.seq,
            oldest_retained_seq: oldest,
            resync_required: resync,
            changed_tasks: changed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AGENT_GRAPH_SCHEMA_V1, AgentGraphError, AgentGraphRequest, AgentGraphTask,
        MAX_AGENT_GRAPH_RESOURCES, TeamTaskDeltaBoard, TeamTaskStatus, is_valid_compact_handle,
        validate,
    };

    fn task(task_id: u128, dependency_ids: Vec<u128>, namespace: &str) -> AgentGraphTask {
        AgentGraphTask {
            task_id,
            dependency_ids,
            artifact_namespace: namespace.to_owned(),
            exclusive_resource_keys: Vec::new(),
        }
    }

    #[test]
    fn validates_deterministic_topological_order() {
        let result = validate(AgentGraphRequest {
            schema: AGENT_GRAPH_SCHEMA_V1.to_owned(),
            tasks: vec![
                task(3, vec![1, 2], "agent/3"),
                task(2, vec![], "agent/2"),
                task(1, vec![], "agent/1"),
            ],
        })
        .expect("graph should validate");
        assert_eq!(result.topological_order, vec![1, 2, 3]);
        assert_eq!(result.task_count, 3);
        assert_eq!(result.graph_hash.len(), 64);
    }

    #[test]
    fn rejects_missing_dependency_cycle_and_namespace_collision() {
        let missing = validate(AgentGraphRequest {
            schema: AGENT_GRAPH_SCHEMA_V1.to_owned(),
            tasks: vec![task(1, vec![2], "agent/1")],
        });
        assert_eq!(missing, Err(AgentGraphError::MissingDependency));

        let cycle = validate(AgentGraphRequest {
            schema: AGENT_GRAPH_SCHEMA_V1.to_owned(),
            tasks: vec![task(1, vec![2], "agent/1"), task(2, vec![1], "agent/2")],
        });
        assert_eq!(cycle, Err(AgentGraphError::Cycle));

        let duplicate_namespace = validate(AgentGraphRequest {
            schema: AGENT_GRAPH_SCHEMA_V1.to_owned(),
            tasks: vec![task(1, vec![], "same"), task(2, vec![], "same")],
        });
        assert_eq!(
            duplicate_namespace,
            Err(AgentGraphError::DuplicateNamespace)
        );
    }

    #[test]
    fn rejects_excessive_exclusive_resources() {
        let resource_keys = (0..=MAX_AGENT_GRAPH_RESOURCES)
            .map(|index| format!("resource:{index}"))
            .collect();
        let result = validate(AgentGraphRequest {
            schema: AGENT_GRAPH_SCHEMA_V1.to_owned(),
            tasks: vec![AgentGraphTask {
                task_id: 1,
                dependency_ids: Vec::new(),
                artifact_namespace: "agent/1".to_owned(),
                exclusive_resource_keys: resource_keys,
            }],
        });
        assert_eq!(result, Err(AgentGraphError::ResourceBound));
    }

    #[test]
    fn graph_wire_requires_dependency_and_resource_fields() {
        let decoded: Result<AgentGraphRequest, _> = serde_json::from_str(
            r#"{"schema":"aegis-agent-graph-v1","tasks":[{"task_id":1,"artifact_namespace":"agent/1"}]}"#,
        );
        assert!(decoded.is_err());
    }

    #[test]
    fn compact_handles_accept_all_six_prefixes_and_8_to_64_hex() {
        for prefix in ["@sym", "@ev", "@fold", "@obl", "@art", "@patch"] {
            assert!(is_valid_compact_handle(&format!(
                "{prefix}:{}",
                "a".repeat(8)
            )));
            assert!(is_valid_compact_handle(&format!(
                "{prefix}:{}",
                "f".repeat(64)
            )));
            assert!(!is_valid_compact_handle(&format!(
                "{prefix}:{}",
                "a".repeat(7)
            )));
            assert!(!is_valid_compact_handle(&format!(
                "{prefix}:{}",
                "a".repeat(65)
            )));
            assert!(!is_valid_compact_handle(&format!("{prefix}:ABCDEF12")));
        }
        assert!(!is_valid_compact_handle("@unknown:deadbeef"));
    }

    #[test]
    fn delta_board_enforces_cycles_leases_fences_heartbeat_rollback_and_resync() {
        let mut board = TeamTaskDeltaBoard::with_max_delta_log(16).expect("board");
        board
            .upsert_task(1, vec![], vec!["path:core/rust/src".to_owned()])
            .expect("upsert 1");
        board
            .upsert_task(2, vec![1], vec!["file:core/rust/src/sac.rs".to_owned()])
            .expect("upsert 2");
        board.upsert_task(3, vec![2], vec![]).expect("upsert 3");

        // Adding 1 -> 3 introduces cycle 1 <- 2 <- 3 <- 1
        assert_eq!(
            board.upsert_task(1, vec![3], vec![]),
            Err("task dependency update introduces a cycle")
        );

        let lease1 = board
            .claim_task_with_lease(1, "coder-1", Some(1_000), 10_000, None)
            .expect("claim 1");
        assert_eq!(lease1.lease_fence_token, 1);
        assert_eq!(lease1.lease_expires_at_ms, Some(11_000));

        // Heartbeat with wrong fence fails; right fence extends TTL
        assert!(
            board
                .heartbeat_task(1, "coder-1", 99, 1_000, 10_500)
                .is_err()
        );
        let renewed = board
            .heartbeat_task(1, "coder-1", 1, 2_000, 10_500)
            .expect("renew lease");
        assert_eq!(renewed.lease_expires_at_ms, Some(12_500));

        // After TTL expires, reclaim advances fence token to 2
        let expired = board.expire_stale_leases(12_500);
        assert_eq!(expired, vec![1]);
        assert!(
            board
                .claim_task_with_lease(1, "coder-2", Some(500), 12_600, Some(1))
                .is_err()
        );
        let reclaimed = board
            .claim_task_with_lease(1, "coder-2", Some(500), 12_600, Some(2))
            .expect("reclaim w/ fence 2");
        assert_eq!(reclaimed.lease_fence_token, 3);

        // Rollback cascade transitions downstream pending tasks (2, 3) to Blocked
        let cascaded = board
            .rollback_task_cascade(1, TeamTaskStatus::Failed)
            .expect("rollback");
        assert_eq!(cascaded.len(), 3);
        assert_eq!(board.get_task(2).unwrap().status, TeamTaskStatus::Blocked);
        assert_eq!(board.get_task(3).unwrap().status, TeamTaskStatus::Blocked);

        // Bounded delta log overflow marks stale cursor with resync_required=true
        for idx in 10..40_u128 {
            board
                .upsert_task(idx, vec![], vec![])
                .expect("fill delta log");
        }
        let stale_delta = board.delta_board_since(1);
        assert!(stale_delta.resync_required);
        assert!(stale_delta.changed_tasks.len() >= 30);

        // New complete handles with @art/@patch accepted
        board.upsert_task(99, vec![], vec![]).expect("upsert 99");
        board.claim_task(99, "coder-3").expect("claim 99");
        board
            .complete_task(
                99,
                "coder-3",
                vec![
                    "@art:deadbeef".to_owned(),
                    "@patch:0123456789abcdef".to_owned(),
                ],
            )
            .expect("complete with @art/@patch");

        // Verify binary wire integration via aegis-wire-fec
        let last_delta = board.delta_board_since(stale_delta.latest_seq.saturating_sub(1));
        let encoded = last_delta
            .to_wire_frame()
            .expect("encode compact wire delta");
        assert!(
            encoded.len() <= 64,
            "compact delta exceeded RF budget: {}",
            encoded.len()
        );
        let decoded = aegis_wire_fec::TeamBoardDeltaFrame::decode(&encoded)
            .expect("decode compact wire delta");
        assert_eq!(decoded.latest_seq as u64, last_delta.latest_seq);
        assert_eq!(decoded.changed_tasks.len(), last_delta.changed_tasks.len());
    }
}
