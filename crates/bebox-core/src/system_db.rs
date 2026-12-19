//! Native Rust `dimedb` system state engine (`SystemDb`) for `bebox`.
//!
//! Stores infrastructure state durably in-process with zero Redis dependency:
//! - `rate_limits`: durable token buckets (integer milli-token arithmetic)
//! - `idempotency`: router-level HTTP `Idempotency-Key` response envelopes
//! - `journal`: durable execution step outputs keyed by `(request_id, step)`
//! - `revoked`: instant wait-free API key / token revocation table
//!
//! Works identically on real disk ([`dimedb::disk::FileDir`]) and in-memory
//! simulated disks (`SimDir` in `bebox-sim`), so every primitive survives crashes
//! and restarts cleanly.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dimedb::disk::{Dir, FileDir};
use dimedb::program::{Program, Verdict};
use dimedb::table::{Row, Table};
use dimedb::{Decode, Encode, Engine, Options, Outcome, Tables};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Fixed-point rate-limit token bucket (tokens scaled by 1,000 for exact
/// deterministic integer arithmetic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub struct RateBucketRow {
    pub tokens_milli: u64,
    pub last_ms: u64,
}

/// Durable HTTP response stored for router-level `Idempotency-Key` short-circuiting.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct StoredHttpRow {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub stored_at_ms: u64,
    pub req_body_hash: Vec<u8>,
}

const MAX_SYSTEM_ROWS: usize = 16_384;

/// Maximum number of terminal (`Done` / `Dead` / `Cancelled`) jobs retained in
/// `SystemDb` before oldest terminal records (and their `job_dedupe` entries) are
/// deterministically pruned on terminal transitions.
pub const MAX_TERMINAL_JOBS: usize = 4_096;

/// Maximum number of terminal (`Completed` / `Failed` / `Cancelled`) workflows
/// retained in `SystemDb` before oldest terminal records (and their orphaned
/// `workflow_events` / `journal` entries) are deterministically pruned.
pub const MAX_TERMINAL_WORKFLOWS: usize = 4_096;

fn is_terminal_job(status: JobStatus) -> bool {
    matches!(
        status,
        JobStatus::Done | JobStatus::Dead | JobStatus::Cancelled
    )
}

fn is_terminal_workflow(status: WorkflowStatus) -> bool {
    matches!(
        status,
        WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
    )
}

/// Computes `SystemWrite` deletes to keep terminal jobs bounded at `max_keep`
/// (counting the job `newly_terminal_id` that is transitioning to a terminal state
/// in the current command).
fn append_terminal_job_prunes(
    state: &SystemState,
    newly_terminal_id: &str,
    max_keep: usize,
    writes: &mut Vec<SystemWrite>,
) {
    struct TerminalJob<'a> {
        updated_at_ms: u64,
        id: &'a str,
        dedupe: Option<(&'a str, &'a str)>,
    }
    let mut terminal: Vec<TerminalJob<'_>> = state
        .jobs
        .iter()
        .filter(|(k, j)| k.as_str() != newly_terminal_id && is_terminal_job(j.status))
        .map(|(k, j)| TerminalJob {
            updated_at_ms: j.updated_at_ms,
            id: k.as_str(),
            dedupe: j.dedupe_key.as_deref().map(|dk| (j.queue.as_str(), dk)),
        })
        .collect();
    // Plus 1 for `newly_terminal_id` being written right now.
    let total = terminal.len().saturating_add(1);
    if total <= max_keep {
        return;
    }
    let to_evict = total - max_keep;
    terminal.sort_by(|a, b| {
        a.updated_at_ms
            .cmp(&b.updated_at_ms)
            .then_with(|| a.id.cmp(b.id))
    });
    for evict in terminal.into_iter().take(to_evict) {
        writes.push(SystemWrite::Jobs(Row::Delete(evict.id.to_string())));
        if let Some((q, dk)) = evict.dedupe {
            let dkey = encode_composite_key(&[q, dk]);
            if state
                .job_dedupe
                .get(&dkey)
                .is_some_and(|mapped| mapped.as_str() == evict.id)
            {
                writes.push(SystemWrite::JobDedupe(Row::Delete(dkey)));
            }
        }
    }
}

fn apply_complete_job(
    state: &SystemState,
    id: &str,
    now_ms: u64,
    expected_attempts: Option<u32>,
    result: &[u8],
    meta_write: SystemWrite,
) -> Verdict<SystemWrite, SystemReply> {
    let Some(existing) = state.jobs.get(&id.to_string()) else {
        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
    };
    if matches!(
        existing.status,
        JobStatus::Done | JobStatus::Dead | JobStatus::Cancelled
    ) {
        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
    }
    if let Some(exp) = expected_attempts
        && existing.attempts != exp
    {
        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
    }
    let mut updated = existing.clone();
    updated.status = JobStatus::Done;
    updated.lease_until_ms = 0;
    updated.last_error = None;
    updated.result = Some(result.to_vec());
    updated.updated_at_ms = now_ms;
    let mut writes = vec![
        meta_write,
        SystemWrite::Jobs(Row::Put(id.to_string(), updated)),
    ];
    append_terminal_job_prunes(state, id, MAX_TERMINAL_JOBS, &mut writes);
    Verdict::Accept(writes, SystemReply::Bool(true))
}

fn apply_fail_job(
    state: &SystemState,
    id: &str,
    now_ms: u64,
    expected_attempts: Option<u32>,
    error: &str,
    meta_write: SystemWrite,
) -> Verdict<SystemWrite, SystemReply> {
    let Some(existing) = state.jobs.get(&id.to_string()) else {
        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
    };
    if matches!(
        existing.status,
        JobStatus::Done | JobStatus::Dead | JobStatus::Cancelled
    ) {
        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
    }
    if let Some(exp) = expected_attempts
        && existing.attempts != exp
    {
        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
    }
    let mut updated = existing.clone();
    updated.lease_until_ms = 0;
    updated.last_error = Some(error.to_string());
    updated.updated_at_ms = now_ms;
    let became_dead = if updated.attempts <= updated.max_retries {
        let delay =
            compute_backoff_ms(updated.backoff_ms, updated.max_backoff_ms, updated.attempts);
        updated.status = JobStatus::Pending;
        updated.run_at_ms = now_ms.saturating_add(delay);
        false
    } else {
        updated.status = JobStatus::Dead;
        true
    };
    let mut writes = vec![
        meta_write,
        SystemWrite::Jobs(Row::Put(id.to_string(), updated)),
    ];
    if became_dead {
        append_terminal_job_prunes(state, id, MAX_TERMINAL_JOBS, &mut writes);
    }
    Verdict::Accept(writes, SystemReply::Bool(true))
}

/// Computes `SystemWrite` deletes to keep terminal workflows bounded at `max_keep`,
/// cleaning up any orphaned `workflow_events` or workflow `journal` keys.
fn append_terminal_workflow_prunes(
    state: &SystemState,
    newly_terminal_id: &str,
    max_keep: usize,
    writes: &mut Vec<SystemWrite>,
) {
    let mut terminal: Vec<(u64, &str)> = state
        .workflows
        .iter()
        .filter(|(k, w)| k.as_str() != newly_terminal_id && is_terminal_workflow(w.status))
        .map(|(k, w)| (w.updated_at_ms, k.as_str()))
        .collect();
    let total = terminal.len().saturating_add(1);
    if total <= max_keep {
        return;
    }
    let to_evict = total - max_keep;
    terminal.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let evict_ids: BTreeSet<&str> = terminal
        .into_iter()
        .take(to_evict)
        .map(|(_, id)| id)
        .collect();
    for evict_id in &evict_ids {
        writes.push(SystemWrite::Workflows(Row::Delete((*evict_id).to_string())));
        let ev_prefix = encode_composite_key(&[evict_id]);
        for (ek, _) in state.workflow_events.iter() {
            if ek.starts_with(&ev_prefix) {
                writes.push(SystemWrite::WorkflowEvents(Row::Delete(ek.clone())));
            }
        }
        let j_scope = format!("wf:{evict_id}");
        let j_prefix = encode_composite_key(&[&j_scope]);
        for (jk, _) in state.journal.iter() {
            if jk.starts_with(&j_prefix) {
                writes.push(SystemWrite::Journal(Row::Delete(jk.clone())));
            }
        }
    }
}

fn first_composite_segment(key: &str) -> Option<&str> {
    let (len_str, rest) = key.split_once(':')?;
    let len: usize = len_str.parse().ok()?;
    rest.get(..len)
}

fn is_active_workflow_journal_key(key: &str, workflows: &Table<String, WorkflowRow>) -> bool {
    let Some(scope) = first_composite_segment(key) else {
        return false;
    };
    let Some(wf_id) = scope.strip_prefix("wf:") else {
        return false;
    };
    workflows
        .get(&wf_id.to_string())
        .is_some_and(|w| !is_terminal_workflow(w.status))
}

fn is_active_workflow_version_key(key: &str, workflows: &Table<String, WorkflowRow>) -> bool {
    let wf_id = first_composite_segment(key)
        .and_then(|s| s.strip_prefix("wf:"))
        .or_else(|| key.strip_prefix("wf:"));
    wf_id
        .and_then(|id| workflows.get(&id.to_string()))
        .is_some_and(|w| !is_terminal_workflow(w.status))
}

/// Default `dimedb` retry window for `SystemDb` (5 minutes).
///
/// `SystemDb` stamps every internal command with a fresh UUIDv7-layout timestamped
/// `request_id` and implements application-level idempotency in its own `idempotency`
/// table, so a bounded window lets `dimedb` prune closed `ids-*` files instead of
/// retaining them forever.
pub const SYSTEM_DB_RETRY_WINDOW_MS: u64 = 5 * 60 * 1_000;

/// Default `dimedb` lookup window for `SystemDb` (5 minutes).
///
/// `SystemDb` never performs historical `dimedb` `Engine::lookup` queries, so keeping
/// `lookup_window_ms` equal to `SYSTEM_DB_RETRY_WINDOW_MS` lets old `ids-*` files be
/// reclaimed as soon as their retry horizon passes.
pub const SYSTEM_DB_LOOKUP_WINDOW_MS: u64 = 5 * 60 * 1_000;

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Encodes a `SystemDb` `dimedb` `request_id` with:
/// - top 48 bits: Unix epoch milliseconds (UUIDv7 layout required by `dimedb` `retry_window_ms`)
/// - middle 32 bits: `node_id` (partitions IDs across Raft failover leaders)
/// - bottom 48 bits: monotonic per-instance `seq` (unique even within the same millisecond)
fn encode_system_request_id(ts_ms: u64, node_id: u64, seq: u64) -> u128 {
    ((u128::from(ts_ms & 0x0000_ffff_ffff_ffff)) << 80)
        | ((u128::from(node_id & 0xffff_ffff)) << 48)
        | u128::from(seq & 0x0000_ffff_ffff_ffff)
}

fn collect_claimable_jobs<'a>(
    state: &'a SystemState,
    queue: &str,
    now_ms: u64,
    limit: u32,
    max_in_flight: u32,
) -> (usize, Vec<&'a JobRow>) {
    let mut active = 0u32;
    let mut candidates: Vec<&JobRow> = Vec::new();
    for (_, job) in state.jobs.iter() {
        if job.queue != queue {
            continue;
        }
        match job.status {
            JobStatus::Running if job.lease_until_ms > now_ms => {
                active = active.saturating_add(1);
            }
            JobStatus::Running => {
                // Expired lease from a crashed/stalled worker: reclaim!
                candidates.push(job);
            }
            JobStatus::Pending if job.run_at_ms <= now_ms => {
                candidates.push(job);
            }
            _ => {}
        }
    }
    let slots = max_in_flight.saturating_sub(active).min(limit) as usize;
    (slots, candidates)
}

fn has_claimable_jobs(
    state: &SystemState,
    queue: &str,
    now_ms: u64,
    limit: u32,
    max_in_flight: u32,
) -> bool {
    if limit == 0 || max_in_flight == 0 {
        return false;
    }
    let mut active = 0u32;
    let mut has_candidate = false;
    for (_, job) in state.jobs.iter() {
        if job.queue != queue {
            continue;
        }
        match job.status {
            JobStatus::Running if job.lease_until_ms > now_ms => {
                active = active.saturating_add(1);
                if active >= max_in_flight {
                    return false;
                }
            }
            JobStatus::Running => {
                has_candidate = true;
            }
            JobStatus::Pending if job.run_at_ms <= now_ms => {
                has_candidate = true;
            }
            _ => {}
        }
    }
    has_candidate && active < max_in_flight
}

fn is_workflow_due(wf: &WorkflowRow, now_ms: u64) -> bool {
    match wf.status {
        WorkflowStatus::Running => wf.lease_until_ms <= now_ms && wf.wake_at_ms <= now_ms,
        WorkflowStatus::Sleeping => wf.wake_at_ms <= now_ms,
        WorkflowStatus::WaitingEvent => wf.wake_at_ms > 0 && wf.wake_at_ms <= now_ms,
        _ => false,
    }
}

/// Maximum number of unpinned Cartridge generations retained in `SystemDb` and
/// in-memory engine slots (pinned-aware FIFO: oldest unpinned versions are evicted first).
pub const MAX_STORED_CARTRIDGES: usize = 10;

/// Selects the oldest non-protected Cartridge versions to evict (FIFO) so the total
/// number of retained versions does not exceed `max_keep` (unless more than `max_keep`
/// versions are actively protected).
pub fn select_evictable_cartridges(
    sorted_versions: &[u64],
    protected: &BTreeSet<u64>,
    max_keep: usize,
) -> Vec<u64> {
    let mut excess = sorted_versions.len().saturating_sub(max_keep);
    if excess == 0 {
        return Vec::new();
    }
    let mut evict = Vec::with_capacity(excess);
    for &ver in sorted_versions {
        if excess == 0 {
            break;
        }
        if !protected.contains(&ver) {
            evict.push(ver);
            excess -= 1;
        }
    }
    evict
}

fn collect_protected_cartridges(
    state: &SystemState,
    override_active: Option<u64>,
    extra: impl IntoIterator<Item = u64>,
) -> BTreeSet<u64> {
    let mut protected = BTreeSet::new();
    if let Some(active) = override_active.or_else(|| state.active_cartridge.get(&()).copied()) {
        protected.insert(active);
    }
    for v in extra {
        protected.insert(v);
    }
    for (_, wf) in state.workflows.iter() {
        if matches!(
            wf.status,
            WorkflowStatus::Running | WorkflowStatus::Sleeping | WorkflowStatus::WaitingEvent
        ) {
            protected.insert(wf.cartridge_version);
        }
    }
    for (_, job) in state.jobs.iter() {
        if matches!(job.status, JobStatus::Pending | JobStatus::Running) {
            protected.insert(job.cartridge_version);
        }
    }
    for (req_key, ver) in state.workflow_versions.iter() {
        if !state.idempotency.contains_key(req_key) {
            protected.insert(*ver);
        }
    }
    protected
}

/// Unambiguous length-prefixed composite key encoder (immune to NUL/delimiter injection).
pub fn encode_composite_key(parts: &[&str]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(parts.iter().map(|p| p.len() + 6).sum());
    for part in parts {
        let _ = write!(out, "{}:{part};", part.len());
    }
    out
}

/// Revoked API key or token record.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct RevocationRow {
    pub revoked_at_ms: u64,
    pub reason: String,
}

/// Lifecycle state of a durable `[[job]]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    #[dimedb(tag = 1)]
    Pending,
    #[dimedb(tag = 2)]
    Running,
    #[dimedb(tag = 3)]
    Done,
    #[dimedb(tag = 4)]
    Dead,
    #[dimedb(tag = 5)]
    Cancelled,
}

/// Durable background job record stored in `SystemDb`.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct JobRow {
    pub id: String,
    pub queue: String,
    pub payload: Vec<u8>,
    pub status: JobStatus,
    pub run_at_ms: u64,
    pub attempts: u32,
    pub max_retries: u32,
    pub backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub lease_until_ms: u64,
    pub dedupe_key: Option<String>,
    pub cartridge_version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub last_error: Option<String>,
    pub result: Option<Vec<u8>>,
}

impl JobRow {
    pub fn to_json(&self) -> Value {
        let payload_val = serde_json::from_slice::<Value>(&self.payload).unwrap_or(Value::Null);
        let result_val = self
            .result
            .as_deref()
            .and_then(|b| serde_json::from_slice::<Value>(b).ok());
        json!({
            "id": self.id,
            "queue": self.queue,
            "status": self.status,
            "payload": payload_val,
            "run_at_ms": self.run_at_ms,
            "attempts": self.attempts,
            "max_retries": self.max_retries,
            "backoff_ms": self.backoff_ms,
            "max_backoff_ms": self.max_backoff_ms,
            "lease_until_ms": self.lease_until_ms,
            "dedupe_key": self.dedupe_key,
            "cartridge_version": self.cartridge_version,
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
            "last_error": self.last_error,
            "result": result_val,
        })
    }
}

/// Durable schedule state for a `[[cron]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]
pub struct CronStateRow {
    pub name: String,
    pub last_fired_ms: u64,
    pub next_run_ms: u64,
    pub runs: u64,
    pub last_error: Option<String>,
}

/// Lifecycle state of a durable `[[workflow]]` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowStatus {
    #[dimedb(tag = 1)]
    Running,
    #[dimedb(tag = 2)]
    Sleeping,
    #[dimedb(tag = 3)]
    WaitingEvent,
    #[dimedb(tag = 4)]
    Completed,
    #[dimedb(tag = 5)]
    Failed,
    #[dimedb(tag = 6)]
    Cancelled,
}

/// Durable multi-step workflow run stored in `SystemDb`.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct WorkflowRow {
    pub id: String,
    pub name: String,
    pub input: Vec<u8>,
    pub status: WorkflowStatus,
    pub wake_at_ms: u64,
    pub waiting_event: Option<String>,
    pub attempts: u32,
    pub max_retries: u32,
    pub backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub lease_until_ms: u64,
    pub cartridge_version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub output: Option<Vec<u8>>,
    pub last_error: Option<String>,
}

impl WorkflowRow {
    pub fn to_json(&self) -> Value {
        let input_val = serde_json::from_slice::<Value>(&self.input).unwrap_or(Value::Null);
        let output_val = self
            .output
            .as_deref()
            .and_then(|b| serde_json::from_slice::<Value>(b).ok());
        json!({
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "input": input_val,
            "wake_at_ms": self.wake_at_ms,
            "waiting_event": self.waiting_event,
            "attempts": self.attempts,
            "max_retries": self.max_retries,
            "lease_until_ms": self.lease_until_ms,
            "cartridge_version": self.cartridge_version,
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
            "output": output_val,
            "last_error": self.last_error,
        })
    }
}

fn compute_backoff_ms(backoff_ms: u64, max_backoff_ms: u64, attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(20);
    let scaled = backoff_ms.saturating_mul(1u64 << shift);
    let cap = max_backoff_ms.max(backoff_ms);
    scaled.min(cap)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Tables)]
#[dimedb(writes = SystemWrite)]
pub struct SystemState {
    #[dimedb(table = 1)]
    pub rate_limits: Table<String, RateBucketRow>,
    #[dimedb(table = 2)]
    pub idempotency: Table<String, StoredHttpRow>,
    #[dimedb(table = 3)]
    pub journal: Table<String, Vec<u8>>,
    #[dimedb(table = 4)]
    pub revoked: Table<String, RevocationRow>,
    #[dimedb(table = 5)]
    pub meta: Table<(), u64>,
    /// Pins each in-flight workflow (`request_id`) to the Cartridge version that started it.
    #[dimedb(table = 6)]
    pub workflow_versions: Table<String, u64>,
    /// Durably persisted App Cartridge bundles keyed by version (survives restarts & Raft snapshots).
    #[dimedb(table = 7)]
    pub cartridges: Table<u64, Vec<u8>>,
    /// Currently active persisted Cartridge version.
    #[dimedb(table = 8)]
    pub active_cartridge: Table<(), u64>,
    /// Durable background jobs (`[[job]]`).
    #[dimedb(table = 9)]
    pub jobs: Table<String, JobRow>,
    /// Deduplication index `(queue, dedupe_key) -> job_id`.
    #[dimedb(table = 10)]
    pub job_dedupe: Table<String, String>,
    /// Durable cron watermarks (`[[cron]]`).
    #[dimedb(table = 11)]
    pub crons: Table<String, CronStateRow>,
    /// Durable multi-step workflows (`[[workflow]]`).
    #[dimedb(table = 12)]
    pub workflows: Table<String, WorkflowRow>,
    /// Buffered external workflow signals `(workflow_id, event_name) -> payload JSON bytes`.
    #[dimedb(table = 13)]
    pub workflow_events: Table<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum SystemCommand {
    #[dimedb(tag = 1)]
    TakeRateLimit {
        key: String,
        requests: u32,
        per_ms: u64,
        at_ms: u64,
    },
    #[dimedb(tag = 2)]
    PutIdempotent { key: String, row: StoredHttpRow },
    #[dimedb(tag = 3)]
    PutJournal { key: String, value: Vec<u8> },
    #[dimedb(tag = 4)]
    RevokeKey {
        key: String,
        at_ms: u64,
        reason: String,
    },
    #[dimedb(tag = 5)]
    UnrevokeKey { key: String },
    #[dimedb(tag = 6)]
    PinWorkflowVersion { request_id: String, version: u64 },
    #[dimedb(tag = 7)]
    StoreCartridge {
        version: u64,
        bytes: Vec<u8>,
        activate: bool,
    },
    #[dimedb(tag = 8)]
    ActivateCartridge { version: u64 },
    #[dimedb(tag = 9)]
    EnqueueJob { row: JobRow },
    #[dimedb(tag = 10)]
    ClaimDueJobs {
        queue: String,
        now_ms: u64,
        lease_ms: u64,
        limit: u32,
        max_in_flight: u32,
    },
    #[dimedb(tag = 11)]
    CompleteJob {
        id: String,
        now_ms: u64,
        result: Vec<u8>,
    },
    #[dimedb(tag = 12)]
    FailJob {
        id: String,
        now_ms: u64,
        error: String,
    },
    #[dimedb(tag = 13)]
    CancelJob { id: String, now_ms: u64 },
    #[dimedb(tag = 14)]
    RetryDeadJob { id: String, now_ms: u64 },
    #[dimedb(tag = 15)]
    AdvanceCron {
        name: String,
        now_ms: u64,
        next_run_ms: u64,
        fire: bool,
        error: Option<String>,
    },
    #[dimedb(tag = 16)]
    StartWorkflow { row: WorkflowRow },
    #[dimedb(tag = 17)]
    ClaimDueWorkflows {
        now_ms: u64,
        lease_ms: u64,
        limit: u32,
    },
    #[dimedb(tag = 18)]
    SuspendWorkflowSleep {
        id: String,
        now_ms: u64,
        wake_at_ms: u64,
    },
    #[dimedb(tag = 19)]
    SuspendWorkflowWaitEvent {
        id: String,
        now_ms: u64,
        event: String,
        deadline_ms: u64,
    },
    #[dimedb(tag = 20)]
    CompleteWorkflow {
        id: String,
        now_ms: u64,
        output: Vec<u8>,
    },
    #[dimedb(tag = 21)]
    FailWorkflow {
        id: String,
        now_ms: u64,
        error: String,
    },
    #[dimedb(tag = 22)]
    SignalWorkflow {
        id: String,
        event: String,
        payload: Vec<u8>,
        now_ms: u64,
    },
    #[dimedb(tag = 23)]
    TakeWorkflowEvent { id: String, event: String },
    #[dimedb(tag = 24)]
    CancelWorkflow { id: String, now_ms: u64 },
    /// Atomically replaces all `SystemState` tables from a verified backup snapshot.
    #[dimedb(tag = 25)]
    RestoreSnapshot { snap: Box<SystemSnapshot> },
    /// Attempt-fenced job completion (rejects stale workers whose lease was reclaimed).
    #[dimedb(tag = 26)]
    CompleteJobFenced {
        id: String,
        now_ms: u64,
        expected_attempts: u32,
        result: Vec<u8>,
    },
    /// Attempt-fenced job failure (rejects stale workers whose lease was reclaimed).
    #[dimedb(tag = 27)]
    FailJobFenced {
        id: String,
        now_ms: u64,
        expected_attempts: u32,
        error: String,
    },
}

/// Complete serializable snapshot of all 13 `SystemState` tables for S3/R2 backups & PITR.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
pub struct SystemSnapshot {
    pub meta_seq: u64,
    pub rate_limits: Vec<(String, RateBucketRow)>,
    pub idempotency: Vec<(String, StoredHttpRow)>,
    pub journal: Vec<(String, Vec<u8>)>,
    pub revoked: Vec<(String, RevocationRow)>,
    pub workflow_versions: Vec<(String, u64)>,
    pub cartridges: Vec<(u64, Vec<u8>)>,
    pub active_cartridge: Option<u64>,
    pub jobs: Vec<(String, JobRow)>,
    pub job_dedupe: Vec<(String, String)>,
    pub crons: Vec<(String, CronStateRow)>,
    pub workflows: Vec<(String, WorkflowRow)>,
    pub workflow_events: Vec<(String, Vec<u8>)>,
}

/// One incremental timestamped `SystemDb` WAL command frame for Point-in-Time Recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemWalFrame {
    pub seq: u64,
    pub time_ms: u64,
    pub cmd_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum SystemReply {
    #[dimedb(tag = 1)]
    Ok,
    #[dimedb(tag = 2)]
    RateLimit { wait_ms: u64 },
    #[dimedb(tag = 3)]
    AlreadyStored,
    #[dimedb(tag = 4)]
    PinnedVersion(u64),
    #[dimedb(tag = 5)]
    JobEnqueued { id: String, deduplicated: bool },
    #[dimedb(tag = 6)]
    ClaimedIds(Vec<String>),
    #[dimedb(tag = 7)]
    Bool(bool),
    #[dimedb(tag = 8)]
    WorkflowStarted { id: String, created: bool },
    #[dimedb(tag = 9)]
    Bytes(Option<Vec<u8>>),
}

pub struct SystemProgram;

impl Program for SystemProgram {
    const VERSION: u32 = 1;
    type State = SystemState;
    type Command = SystemCommand;
    type Reply = SystemReply;

    fn check(
        state: &Self::State,
        cmd: &Self::Command,
        _now_ms: u64,
    ) -> Verdict<SystemWrite, Self::Reply> {
        let next_seq = state.meta.get(&()).copied().unwrap_or(0).saturating_add(1);
        let meta_write = SystemWrite::Meta(Row::Put((), next_seq));

        match cmd {
            SystemCommand::TakeRateLimit {
                key,
                requests,
                per_ms,
                at_ms,
            } => {
                let cap_milli = u64::from(*requests).saturating_mul(1_000);
                let per = (*per_ms).max(1);
                let prev = state
                    .rate_limits
                    .get(key)
                    .copied()
                    .unwrap_or(RateBucketRow {
                        tokens_milli: cap_milli,
                        last_ms: *at_ms,
                    });
                let elapsed = at_ms.saturating_sub(prev.last_ms);
                let refill =
                    ((elapsed as u128).saturating_mul(cap_milli as u128) / (per as u128)) as u64;
                let mut tokens = prev.tokens_milli.saturating_add(refill).min(cap_milli);

                let wait_ms = if tokens >= 1_000 {
                    tokens -= 1_000;
                    0
                } else {
                    let deficit = 1_000 - tokens;
                    let w = ((deficit as u128)
                        .saturating_mul(per as u128)
                        .saturating_add(cap_milli.max(1) as u128 - 1)
                        / (cap_milli.max(1) as u128)) as u64;
                    w.max(1)
                };

                let row = RateBucketRow {
                    tokens_milli: tokens,
                    last_ms: *at_ms,
                };
                let mut writes = vec![meta_write];
                if !state.rate_limits.contains_key(key)
                    && state.rate_limits.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) =
                        state.rate_limits.iter().min_by_key(|(_, v)| v.last_ms)
                {
                    writes.push(SystemWrite::RateLimits(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::RateLimits(Row::Put(key.clone(), row)));
                Verdict::Accept(writes, SystemReply::RateLimit { wait_ms })
            }
            SystemCommand::PutIdempotent { key, row } => {
                if state.idempotency.get(key).is_some() {
                    return Verdict::Accept(vec![meta_write], SystemReply::AlreadyStored);
                }
                let mut writes = vec![meta_write];
                if state.idempotency.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) =
                        state.idempotency.iter().min_by_key(|(_, v)| v.stored_at_ms)
                {
                    writes.push(SystemWrite::Idempotency(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::Idempotency(Row::Put(key.clone(), row.clone())));
                Verdict::Accept(writes, SystemReply::Ok)
            }
            SystemCommand::PutJournal { key, value } => {
                let mut writes = vec![meta_write];
                if !state.journal.contains_key(key)
                    && state.journal.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) = state
                        .journal
                        .iter()
                        .find(|(k, _)| !is_active_workflow_journal_key(k, &state.workflows))
                {
                    writes.push(SystemWrite::Journal(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::Journal(Row::Put(key.clone(), value.clone())));
                Verdict::Accept(writes, SystemReply::Ok)
            }
            SystemCommand::RevokeKey { key, at_ms, reason } => Verdict::Accept(
                vec![
                    meta_write,
                    SystemWrite::Revoked(Row::Put(
                        key.clone(),
                        RevocationRow {
                            revoked_at_ms: *at_ms,
                            reason: reason.clone(),
                        },
                    )),
                ],
                SystemReply::Ok,
            ),
            SystemCommand::UnrevokeKey { key } => Verdict::Accept(
                vec![meta_write, SystemWrite::Revoked(Row::Delete(key.clone()))],
                SystemReply::Ok,
            ),
            SystemCommand::PinWorkflowVersion {
                request_id,
                version,
            } => {
                if let Some(&existing) = state.workflow_versions.get(request_id) {
                    return Verdict::Accept(vec![meta_write], SystemReply::PinnedVersion(existing));
                }
                let mut writes = vec![meta_write];
                if state.workflow_versions.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) = state
                        .workflow_versions
                        .iter()
                        .find(|(k, _)| !is_active_workflow_version_key(k, &state.workflows))
                {
                    writes.push(SystemWrite::WorkflowVersions(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::WorkflowVersions(Row::Put(
                    request_id.clone(),
                    *version,
                )));
                Verdict::Accept(writes, SystemReply::PinnedVersion(*version))
            }
            SystemCommand::StoreCartridge {
                version,
                bytes,
                activate,
            } => {
                let mut writes = vec![
                    meta_write,
                    SystemWrite::Cartridges(Row::Put(*version, bytes.clone())),
                ];
                if *activate {
                    writes.push(SystemWrite::ActiveCartridge(Row::Put((), *version)));
                }
                let mut all_versions: Vec<u64> = state.cartridges.iter().map(|(v, _)| *v).collect();
                if !state.cartridges.contains_key(version) {
                    all_versions.push(*version);
                }
                all_versions.sort_unstable();
                let override_active = if *activate { Some(*version) } else { None };
                let protected = collect_protected_cartridges(state, override_active, [*version]);
                for evict_ver in
                    select_evictable_cartridges(&all_versions, &protected, MAX_STORED_CARTRIDGES)
                {
                    writes.push(SystemWrite::Cartridges(Row::Delete(evict_ver)));
                }
                Verdict::Accept(writes, SystemReply::Ok)
            }
            SystemCommand::ActivateCartridge { version } => {
                if !state.cartridges.contains_key(version) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                Verdict::Accept(
                    vec![
                        meta_write,
                        SystemWrite::ActiveCartridge(Row::Put((), *version)),
                    ],
                    SystemReply::Bool(true),
                )
            }
            SystemCommand::EnqueueJob { row } => {
                if let Some(ref dk) = row.dedupe_key {
                    let dkey = encode_composite_key(&[&row.queue, dk]);
                    if let Some(existing_id) = state.job_dedupe.get(&dkey)
                        && state.jobs.contains_key(existing_id)
                    {
                        return Verdict::Accept(
                            vec![meta_write],
                            SystemReply::JobEnqueued {
                                id: existing_id.clone(),
                                deduplicated: true,
                            },
                        );
                    }
                    let mut writes = vec![meta_write];
                    writes.push(SystemWrite::JobDedupe(Row::Put(dkey, row.id.clone())));
                    writes.push(SystemWrite::Jobs(Row::Put(row.id.clone(), row.clone())));
                    return Verdict::Accept(
                        writes,
                        SystemReply::JobEnqueued {
                            id: row.id.clone(),
                            deduplicated: false,
                        },
                    );
                }
                if state.jobs.contains_key(&row.id) {
                    return Verdict::Accept(
                        vec![meta_write],
                        SystemReply::JobEnqueued {
                            id: row.id.clone(),
                            deduplicated: true,
                        },
                    );
                }
                Verdict::Accept(
                    vec![
                        meta_write,
                        SystemWrite::Jobs(Row::Put(row.id.clone(), row.clone())),
                    ],
                    SystemReply::JobEnqueued {
                        id: row.id.clone(),
                        deduplicated: false,
                    },
                )
            }
            SystemCommand::ClaimDueJobs {
                queue,
                now_ms,
                lease_ms,
                limit,
                max_in_flight,
            } => {
                let (slots, mut candidates) =
                    collect_claimable_jobs(state, queue, *now_ms, *limit, *max_in_flight);
                if slots == 0 || candidates.is_empty() {
                    return Verdict::Reject(SystemReply::ClaimedIds(Vec::new()));
                }
                candidates.sort_by(|a, b| {
                    a.run_at_ms
                        .cmp(&b.run_at_ms)
                        .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let mut writes = vec![meta_write];
                let mut claimed = Vec::with_capacity(slots.min(candidates.len()));
                for job in candidates.into_iter().take(slots) {
                    let mut updated = job.clone();
                    updated.status = JobStatus::Running;
                    updated.attempts = updated.attempts.saturating_add(1);
                    updated.lease_until_ms = now_ms.saturating_add((*lease_ms).max(1));
                    updated.updated_at_ms = *now_ms;
                    claimed.push(updated.id.clone());
                    writes.push(SystemWrite::Jobs(Row::Put(updated.id.clone(), updated)));
                }
                Verdict::Accept(writes, SystemReply::ClaimedIds(claimed))
            }
            SystemCommand::CompleteJob { id, now_ms, result } => {
                apply_complete_job(state, id, *now_ms, None, result, meta_write)
            }
            SystemCommand::CompleteJobFenced {
                id,
                now_ms,
                expected_attempts,
                result,
            } => apply_complete_job(
                state,
                id,
                *now_ms,
                Some(*expected_attempts),
                result,
                meta_write,
            ),
            SystemCommand::FailJob { id, now_ms, error } => {
                apply_fail_job(state, id, *now_ms, None, error, meta_write)
            }
            SystemCommand::FailJobFenced {
                id,
                now_ms,
                expected_attempts,
                error,
            } => apply_fail_job(
                state,
                id,
                *now_ms,
                Some(*expected_attempts),
                error,
                meta_write,
            ),
            SystemCommand::CancelJob { id, now_ms } => {
                let Some(existing) = state.jobs.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if !matches!(existing.status, JobStatus::Pending | JobStatus::Running) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let mut updated = existing.clone();
                updated.status = JobStatus::Cancelled;
                updated.lease_until_ms = 0;
                updated.updated_at_ms = *now_ms;
                let mut writes = vec![meta_write, SystemWrite::Jobs(Row::Put(id.clone(), updated))];
                append_terminal_job_prunes(state, id, MAX_TERMINAL_JOBS, &mut writes);
                Verdict::Accept(writes, SystemReply::Bool(true))
            }
            SystemCommand::RetryDeadJob { id, now_ms } => {
                let Some(existing) = state.jobs.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if !matches!(existing.status, JobStatus::Dead | JobStatus::Cancelled) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let mut updated = existing.clone();
                updated.status = JobStatus::Pending;
                updated.attempts = 0;
                updated.run_at_ms = *now_ms;
                updated.lease_until_ms = 0;
                updated.last_error = None;
                updated.updated_at_ms = *now_ms;
                Verdict::Accept(
                    vec![meta_write, SystemWrite::Jobs(Row::Put(id.clone(), updated))],
                    SystemReply::Bool(true),
                )
            }
            SystemCommand::AdvanceCron {
                name,
                now_ms,
                next_run_ms,
                fire,
                error,
            } => {
                let prev = state.crons.get(name);
                if *fire {
                    if let Some(p) = prev
                        && p.next_run_ms > *now_ms
                    {
                        return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                    }
                    let row = CronStateRow {
                        name: name.clone(),
                        last_fired_ms: *now_ms,
                        next_run_ms: *next_run_ms,
                        runs: prev.map(|p| p.runs).unwrap_or(0).saturating_add(1),
                        last_error: error.clone(),
                    };
                    Verdict::Accept(
                        vec![meta_write, SystemWrite::Crons(Row::Put(name.clone(), row))],
                        SystemReply::Bool(true),
                    )
                } else {
                    let monotonic_next = prev
                        .map(|p| p.next_run_ms.max(*next_run_ms))
                        .unwrap_or(*next_run_ms);
                    let row = CronStateRow {
                        name: name.clone(),
                        last_fired_ms: prev.map(|p| p.last_fired_ms).unwrap_or(0),
                        next_run_ms: monotonic_next,
                        runs: prev.map(|p| p.runs).unwrap_or(0),
                        last_error: error
                            .clone()
                            .or_else(|| prev.and_then(|p| p.last_error.clone())),
                    };
                    Verdict::Accept(
                        vec![meta_write, SystemWrite::Crons(Row::Put(name.clone(), row))],
                        SystemReply::Bool(false),
                    )
                }
            }
            SystemCommand::StartWorkflow { row } => {
                if state.workflows.contains_key(&row.id) {
                    return Verdict::Accept(
                        vec![meta_write],
                        SystemReply::WorkflowStarted {
                            id: row.id.clone(),
                            created: false,
                        },
                    );
                }
                Verdict::Accept(
                    vec![
                        meta_write,
                        SystemWrite::Workflows(Row::Put(row.id.clone(), row.clone())),
                    ],
                    SystemReply::WorkflowStarted {
                        id: row.id.clone(),
                        created: true,
                    },
                )
            }
            SystemCommand::ClaimDueWorkflows {
                now_ms,
                lease_ms,
                limit,
            } => {
                if *limit == 0 {
                    return Verdict::Reject(SystemReply::ClaimedIds(Vec::new()));
                }
                let mut candidates: Vec<&WorkflowRow> = state
                    .workflows
                    .iter()
                    .map(|(_, wf)| wf)
                    .filter(|wf| is_workflow_due(wf, *now_ms))
                    .collect();
                if candidates.is_empty() {
                    return Verdict::Reject(SystemReply::ClaimedIds(Vec::new()));
                }
                candidates.sort_by(|a, b| {
                    a.wake_at_ms
                        .cmp(&b.wake_at_ms)
                        .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let mut writes = vec![meta_write];
                let mut claimed = Vec::with_capacity((*limit as usize).min(candidates.len()));
                for wf in candidates.into_iter().take(*limit as usize) {
                    let mut updated = wf.clone();
                    updated.status = WorkflowStatus::Running;
                    updated.lease_until_ms = now_ms.saturating_add((*lease_ms).max(1));
                    updated.updated_at_ms = *now_ms;
                    claimed.push(updated.id.clone());
                    writes.push(SystemWrite::Workflows(Row::Put(
                        updated.id.clone(),
                        updated,
                    )));
                }
                Verdict::Accept(writes, SystemReply::ClaimedIds(claimed))
            }
            SystemCommand::SuspendWorkflowSleep {
                id,
                now_ms,
                wake_at_ms,
            } => {
                let Some(existing) = state.workflows.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if matches!(
                    existing.status,
                    WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
                ) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let mut updated = existing.clone();
                updated.status = WorkflowStatus::Sleeping;
                updated.wake_at_ms = *wake_at_ms;
                updated.waiting_event = None;
                updated.lease_until_ms = 0;
                updated.attempts = 0;
                updated.updated_at_ms = *now_ms;
                Verdict::Accept(
                    vec![
                        meta_write,
                        SystemWrite::Workflows(Row::Put(id.clone(), updated)),
                    ],
                    SystemReply::Bool(true),
                )
            }
            SystemCommand::SuspendWorkflowWaitEvent {
                id,
                now_ms,
                event,
                deadline_ms,
            } => {
                let Some(existing) = state.workflows.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if matches!(
                    existing.status,
                    WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
                ) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let ev_key = encode_composite_key(&[id, event]);
                let mut updated = existing.clone();
                updated.lease_until_ms = 0;
                updated.attempts = 0;
                updated.updated_at_ms = *now_ms;
                // Atomic race check: if the signal arrived while this turn was running,
                // keep the workflow immediately runnable instead of parking it!
                if state.workflow_events.contains_key(&ev_key) {
                    updated.status = WorkflowStatus::Running;
                    updated.waiting_event = None;
                    updated.wake_at_ms = *now_ms;
                } else {
                    updated.status = WorkflowStatus::WaitingEvent;
                    updated.waiting_event = Some(event.clone());
                    updated.wake_at_ms = *deadline_ms;
                }
                Verdict::Accept(
                    vec![
                        meta_write,
                        SystemWrite::Workflows(Row::Put(id.clone(), updated)),
                    ],
                    SystemReply::Bool(true),
                )
            }
            SystemCommand::CompleteWorkflow { id, now_ms, output } => {
                let Some(existing) = state.workflows.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if matches!(
                    existing.status,
                    WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
                ) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let mut updated = existing.clone();
                updated.status = WorkflowStatus::Completed;
                updated.output = Some(output.clone());
                updated.waiting_event = None;
                updated.lease_until_ms = 0;
                updated.last_error = None;
                updated.updated_at_ms = *now_ms;
                let mut writes = vec![
                    meta_write,
                    SystemWrite::Workflows(Row::Put(id.clone(), updated)),
                ];
                append_terminal_workflow_prunes(state, id, MAX_TERMINAL_WORKFLOWS, &mut writes);
                Verdict::Accept(writes, SystemReply::Bool(true))
            }
            SystemCommand::FailWorkflow { id, now_ms, error } => {
                let Some(existing) = state.workflows.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if matches!(
                    existing.status,
                    WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
                ) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let mut updated = existing.clone();
                updated.attempts = updated.attempts.saturating_add(1);
                updated.lease_until_ms = 0;
                updated.last_error = Some(error.clone());
                updated.updated_at_ms = *now_ms;
                let became_failed = if updated.attempts <= updated.max_retries {
                    let delay = compute_backoff_ms(
                        updated.backoff_ms,
                        updated.max_backoff_ms,
                        updated.attempts,
                    );
                    updated.status = WorkflowStatus::Running;
                    updated.wake_at_ms = now_ms.saturating_add(delay);
                    false
                } else {
                    updated.status = WorkflowStatus::Failed;
                    true
                };
                let mut writes = vec![
                    meta_write,
                    SystemWrite::Workflows(Row::Put(id.clone(), updated)),
                ];
                if became_failed {
                    append_terminal_workflow_prunes(state, id, MAX_TERMINAL_WORKFLOWS, &mut writes);
                }
                Verdict::Accept(writes, SystemReply::Bool(true))
            }
            SystemCommand::SignalWorkflow {
                id,
                event,
                payload,
                now_ms,
            } => {
                let Some(existing) = state.workflows.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if matches!(
                    existing.status,
                    WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
                ) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let ev_key = encode_composite_key(&[id, event]);
                let mut writes = vec![
                    meta_write,
                    SystemWrite::WorkflowEvents(Row::Put(ev_key, payload.clone())),
                ];
                if existing.status == WorkflowStatus::WaitingEvent
                    && existing.waiting_event.as_deref() == Some(event.as_str())
                {
                    let mut updated = existing.clone();
                    updated.status = WorkflowStatus::Running;
                    updated.waiting_event = None;
                    updated.wake_at_ms = *now_ms;
                    updated.lease_until_ms = 0;
                    updated.updated_at_ms = *now_ms;
                    writes.push(SystemWrite::Workflows(Row::Put(id.clone(), updated)));
                }
                Verdict::Accept(writes, SystemReply::Bool(true))
            }
            SystemCommand::TakeWorkflowEvent { id, event } => {
                let ev_key = encode_composite_key(&[id, event]);
                if let Some(bytes) = state.workflow_events.get(&ev_key).cloned() {
                    Verdict::Accept(
                        vec![meta_write, SystemWrite::WorkflowEvents(Row::Delete(ev_key))],
                        SystemReply::Bytes(Some(bytes)),
                    )
                } else {
                    Verdict::Accept(vec![meta_write], SystemReply::Bytes(None))
                }
            }
            SystemCommand::CancelWorkflow { id, now_ms } => {
                let Some(existing) = state.workflows.get(id) else {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                };
                if matches!(
                    existing.status,
                    WorkflowStatus::Completed | WorkflowStatus::Failed | WorkflowStatus::Cancelled
                ) {
                    return Verdict::Accept(vec![meta_write], SystemReply::Bool(false));
                }
                let mut updated = existing.clone();
                updated.status = WorkflowStatus::Cancelled;
                updated.waiting_event = None;
                updated.lease_until_ms = 0;
                updated.updated_at_ms = *now_ms;
                let mut writes = vec![
                    meta_write,
                    SystemWrite::Workflows(Row::Put(id.clone(), updated)),
                ];
                append_terminal_workflow_prunes(state, id, MAX_TERMINAL_WORKFLOWS, &mut writes);
                Verdict::Accept(writes, SystemReply::Bool(true))
            }
            SystemCommand::RestoreSnapshot { snap } => {
                let mut writes = Vec::new();
                for (k, _) in state.rate_limits.iter() {
                    writes.push(SystemWrite::RateLimits(Row::Delete(k.clone())));
                }
                for (k, _) in state.idempotency.iter() {
                    writes.push(SystemWrite::Idempotency(Row::Delete(k.clone())));
                }
                for (k, _) in state.journal.iter() {
                    writes.push(SystemWrite::Journal(Row::Delete(k.clone())));
                }
                for (k, _) in state.revoked.iter() {
                    writes.push(SystemWrite::Revoked(Row::Delete(k.clone())));
                }
                for (k, _) in state.workflow_versions.iter() {
                    writes.push(SystemWrite::WorkflowVersions(Row::Delete(k.clone())));
                }
                for (k, _) in state.cartridges.iter() {
                    writes.push(SystemWrite::Cartridges(Row::Delete(*k)));
                }
                if state.active_cartridge.get(&()).is_some() {
                    writes.push(SystemWrite::ActiveCartridge(Row::Delete(())));
                }
                for (k, _) in state.jobs.iter() {
                    writes.push(SystemWrite::Jobs(Row::Delete(k.clone())));
                }
                for (k, _) in state.job_dedupe.iter() {
                    writes.push(SystemWrite::JobDedupe(Row::Delete(k.clone())));
                }
                for (k, _) in state.crons.iter() {
                    writes.push(SystemWrite::Crons(Row::Delete(k.clone())));
                }
                for (k, _) in state.workflows.iter() {
                    writes.push(SystemWrite::Workflows(Row::Delete(k.clone())));
                }
                for (k, _) in state.workflow_events.iter() {
                    writes.push(SystemWrite::WorkflowEvents(Row::Delete(k.clone())));
                }

                writes.push(SystemWrite::Meta(Row::Put((), snap.meta_seq)));
                for (k, v) in &snap.rate_limits {
                    writes.push(SystemWrite::RateLimits(Row::Put(k.clone(), *v)));
                }
                for (k, v) in &snap.idempotency {
                    writes.push(SystemWrite::Idempotency(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.journal {
                    writes.push(SystemWrite::Journal(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.revoked {
                    writes.push(SystemWrite::Revoked(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.workflow_versions {
                    writes.push(SystemWrite::WorkflowVersions(Row::Put(k.clone(), *v)));
                }
                for (k, v) in &snap.cartridges {
                    writes.push(SystemWrite::Cartridges(Row::Put(*k, v.clone())));
                }
                if let Some(active) = snap.active_cartridge {
                    writes.push(SystemWrite::ActiveCartridge(Row::Put((), active)));
                }
                for (k, v) in &snap.jobs {
                    writes.push(SystemWrite::Jobs(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.job_dedupe {
                    writes.push(SystemWrite::JobDedupe(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.crons {
                    writes.push(SystemWrite::Crons(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.workflows {
                    writes.push(SystemWrite::Workflows(Row::Put(k.clone(), v.clone())));
                }
                for (k, v) in &snap.workflow_events {
                    writes.push(SystemWrite::WorkflowEvents(Row::Put(k.clone(), v.clone())));
                }
                Verdict::Accept(writes, SystemReply::Ok)
            }
        }
    }
}

enum SystemBackend {
    Local(Engine<SystemProgram>),
    #[cfg(feature = "cluster")]
    Cluster(Arc<dimedb_consensus::ConsensusNode<SystemProgram>>),
}

/// High-speed native Rust `dimedb` engine holding durable `bebox` system state
/// (either single-node local WAL or RPO=0 multi-host TCP Raft `ConsensusNode`).
pub struct SystemDb {
    backend: SystemBackend,
    node_id: u64,
    next_op_id: AtomicU64,
    /// Authoritative fast-path flag for `SystemBackend::Local` when zero keys are revoked.
    local_has_revocations: AtomicBool,
    /// Serializes `revoke_key`/`unrevoke_key` fast-path updates so `unrevoke_key` cannot mask a concurrent revoke.
    revocation_lock: Mutex<()>,
    wal_capture: AtomicBool,
    wal_clock: OnceLock<Arc<dyn Fn() -> u64 + Send + Sync>>,
    wal_buffer: Mutex<Vec<SystemWalFrame>>,
}

impl SystemDb {
    /// Returns the default `dimedb` [`Options`] used by `SystemDb` (both local and cluster Raft):
    /// compact 4 MiB WAL segments, abort on writer panic, and bounded retry/lookup windows so
    /// closed `ids-*` files are pruned rather than retained forever.
    pub fn default_options() -> Options {
        let mut opts = Options {
            log_size: 4 << 20, // compact 4 MiB WAL segments for system metadata
            abort_on_writer_panic: true,
            ..Options::default()
        };
        opts.limits.retry_window_ms = Some(SYSTEM_DB_RETRY_WINDOW_MS);
        opts.limits.lookup_window_ms = Some(SYSTEM_DB_LOOKUP_WINDOW_MS);
        opts
    }

    /// Opens `SystemDb` on the real filesystem (single-node mode).
    pub fn open(dir: &Path) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create system db dir `{}`: {e}", dir.display()))?;
        let fd = FileDir::open(dir).map_err(|e| e.to_string())?;
        Self::start(fd)
    }

    /// Starts `SystemDb` on any [`Dir`] backend (real disk or in-memory `SimDir`).
    pub fn start<D>(dir: D) -> Result<Arc<Self>, String>
    where
        D: Dir + Clone + Send + Sync + 'static,
        D::File: Send,
    {
        Self::start_with_options(dir, Self::default_options())
    }

    /// Starts `SystemDb` on any [`Dir`] backend with explicit `dimedb` [`Options`].
    pub fn start_with_options<D>(dir: D, opts: Options) -> Result<Arc<Self>, String>
    where
        D: Dir + Clone + Send + Sync + 'static,
        D::File: Send,
    {
        let engine = Engine::<SystemProgram>::start(dir, opts).map_err(|e| e.to_string())?;
        let (recovered_seq, has_revoked) =
            engine.read(|s| (s.meta.get(&()).copied().unwrap_or(0), !s.revoked.is_empty()));
        Ok(Arc::new(Self {
            backend: SystemBackend::Local(engine),
            node_id: 0,
            next_op_id: AtomicU64::new(recovered_seq.saturating_add(1)),
            local_has_revocations: AtomicBool::new(has_revoked),
            revocation_lock: Mutex::new(()),
            wal_capture: AtomicBool::new(false),
            wal_clock: OnceLock::new(),
            wal_buffer: Mutex::new(Vec::new()),
        }))
    }

    /// Attaches `SystemDb` directly to a live multi-host TCP Raft `ConsensusNode<SystemProgram>`
    /// so rate limits, idempotency, journals, revocations, workflow pins, and Cartridges
    /// replicate with RPO=0 across every host in the cluster!
    #[cfg(feature = "cluster")]
    pub fn from_consensus(node: Arc<dimedb_consensus::ConsensusNode<SystemProgram>>) -> Arc<Self> {
        let node_id = node.node_id();
        let recovered_seq = node.read_local(|s| s.meta.get(&()).copied().unwrap_or(0));
        Arc::new(Self {
            backend: SystemBackend::Cluster(node),
            node_id,
            next_op_id: AtomicU64::new(recovered_seq.saturating_add(1)),
            local_has_revocations: AtomicBool::new(true),
            revocation_lock: Mutex::new(()),
            wal_capture: AtomicBool::new(false),
            wal_clock: OnceLock::new(),
            wal_buffer: Mutex::new(Vec::new()),
        })
    }

    /// Enables incremental `SystemWalFrame` capture for S3/R2 continuous PITR streaming.
    pub fn enable_wal_capture(&self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) {
        let _ = self.wal_clock.set(clock);
        self.wal_capture.store(true, Ordering::Release);
    }

    fn read_state<R>(&self, f: impl FnOnce(&SystemState) -> R) -> R {
        match &self.backend {
            SystemBackend::Local(engine) => engine.read(f),
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(node) => node.read_local(f),
        }
    }

    fn call_cmd(&self, cmd: SystemCommand) -> Result<SystemReply, String> {
        let capture = self.wal_capture.load(Ordering::Acquire)
            && !matches!(cmd, SystemCommand::RestoreSnapshot { .. });
        let encoded_cmd = if capture {
            let mut buf = Vec::new();
            cmd.encode(&mut buf);
            Some(buf)
        } else {
            None
        };
        let seq = self.next_op_id.fetch_add(1, Ordering::SeqCst);
        let id = encode_system_request_id(current_unix_ms(), self.node_id, seq);
        let outcome = match &self.backend {
            SystemBackend::Local(engine) => engine.call(id, cmd).map_err(|e| e.to_string())?,
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(node) => node.call(id, cmd).map_err(|e| e.to_string())?,
        };
        match outcome {
            Outcome::Done(reply) => {
                if let Some(cmd_bytes) = encoded_cmd {
                    let meta_seq = self.published_meta_seq();
                    let time_ms = self.wal_clock.get().map(|f| f()).unwrap_or(0);
                    let mut buf = self.wal_buffer.lock().unwrap();
                    let frame = SystemWalFrame {
                        seq: meta_seq,
                        time_ms,
                        cmd_bytes,
                    };
                    if buf.last().is_some_and(|last| last.seq > meta_seq) {
                        let pos = buf.partition_point(|f| f.seq <= meta_seq);
                        buf.insert(pos, frame);
                    } else {
                        buf.push(frame);
                    }
                }
                Ok(reply)
            }
            Outcome::Rejected(reply) => Ok(reply),
            other => Err(format!("system db command failed: {other:?}")),
        }
    }

    pub fn published_meta_seq(&self) -> u64 {
        self.read_state(|s| s.meta.get(&()).copied().unwrap_or(0))
    }

    /// Atomically exports a full consistent snapshot of `SystemState`, returning `(meta_seq, bytes)`.
    pub fn export_snapshot_bytes(&self) -> (u64, Vec<u8>) {
        let snap = self.read_state(|s| SystemSnapshot {
            meta_seq: s.meta.get(&()).copied().unwrap_or(0),
            rate_limits: s.rate_limits.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            idempotency: s
                .idempotency
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            journal: s
                .journal
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            revoked: s
                .revoked
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            workflow_versions: s
                .workflow_versions
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            cartridges: s.cartridges.iter().map(|(k, v)| (*k, v.clone())).collect(),
            active_cartridge: s.active_cartridge.get(&()).copied(),
            jobs: s.jobs.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            job_dedupe: s
                .job_dedupe
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            crons: s
                .crons
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            workflows: s
                .workflows
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            workflow_events: s
                .workflow_events
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        });
        let seq = snap.meta_seq;
        let mut bytes = Vec::new();
        snap.encode(&mut bytes);
        (seq, bytes)
    }

    /// Atomically restores all `SystemState` tables from bytes produced by [`Self::export_snapshot_bytes`].
    pub fn restore_snapshot_bytes(&self, bytes: &[u8]) -> Result<(), String> {
        let mut reader = dimedb::wire::Reader::new(bytes);
        let snap = SystemSnapshot::decode(&mut reader)
            .ok_or_else(|| "corrupt SystemDb snapshot payload".to_string())?;
        let has_revoked = !snap.revoked.is_empty();
        let next_seq = snap.meta_seq.saturating_add(1);
        self.call_cmd(SystemCommand::RestoreSnapshot {
            snap: Box::new(snap),
        })?;
        self.local_has_revocations
            .store(has_revoked, Ordering::Release);
        self.next_op_id.fetch_max(next_seq, Ordering::SeqCst);
        Ok(())
    }

    /// Replays a single `SystemWalFrame::cmd_bytes` during Point-in-Time Recovery.
    pub fn replay_wal_frame(&self, cmd_bytes: &[u8]) -> Result<(), String> {
        let mut reader = dimedb::wire::Reader::new(cmd_bytes);
        let cmd = SystemCommand::decode(&mut reader)
            .ok_or_else(|| "corrupt SystemDb WAL command frame".to_string())?;
        if matches!(cmd, SystemCommand::RevokeKey { .. }) {
            self.local_has_revocations.store(true, Ordering::Release);
        }
        let _ = self.call_cmd(cmd)?;
        Ok(())
    }

    /// Drains all buffered incremental `SystemWalFrame`s captured since the last call.
    pub fn drain_wal_frames(&self) -> Vec<SystemWalFrame> {
        std::mem::take(&mut *self.wal_buffer.lock().unwrap())
    }

    /// Re-prepends WAL frames if an object-store upload failed (so nothing is lost on S3 outage!).
    pub fn requeue_wal_frames(&self, mut failed: Vec<SystemWalFrame>) {
        if failed.is_empty() {
            return;
        }
        let mut buf = self.wal_buffer.lock().unwrap();
        failed.append(&mut *buf);
        *buf = failed;
    }

    /// Durable token-bucket check replacing Redis for `rate_limit` policies.
    pub fn take_rate_limit(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
        at_ms: u64,
    ) -> Result<Option<Duration>, String> {
        let per_ms = per.as_millis().max(1) as u64;
        match self.call_cmd(SystemCommand::TakeRateLimit {
            key: key.to_string(),
            requests,
            per_ms,
            at_ms,
        })? {
            SystemReply::RateLimit { wait_ms: 0 } => Ok(None),
            SystemReply::RateLimit { wait_ms } => Ok(Some(Duration::from_millis(wait_ms))),
            other => Err(format!("unexpected rate limit reply: {other:?}")),
        }
    }

    /// Wait-free principal-scoped lookup for a previously committed HTTP `Idempotency-Key` response.
    pub fn get_idempotent_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
    ) -> Option<StoredHttpRow> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.read_state(|s| s.idempotency.get(&composite).cloned())
    }

    /// Wait-free lookup for a previously committed HTTP `Idempotency-Key` response.
    pub fn get_idempotent(&self, method: &str, path: &str, key: &str) -> Option<StoredHttpRow> {
        self.get_idempotent_scoped("default", method, path, key)
    }

    /// Durably stores a principal-scoped HTTP response for router-level `Idempotency-Key` short-circuiting.
    pub fn put_idempotent_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
        row: StoredHttpRow,
    ) -> Result<(), String> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.call_cmd(SystemCommand::PutIdempotent {
            key: composite,
            row,
        })?;
        Ok(())
    }

    /// Durably stores an HTTP response for router-level `Idempotency-Key` short-circuiting.
    pub fn put_idempotent(
        &self,
        method: &str,
        path: &str,
        key: &str,
        row: StoredHttpRow,
    ) -> Result<(), String> {
        self.put_idempotent_scoped("default", method, path, key, row)
    }

    /// Wait-free lookup of a durable execution step journal entry.
    pub fn journal_get(&self, request_id: &str, step_key: &str) -> Option<Value> {
        let composite = encode_composite_key(&[request_id, step_key]);
        let bytes = self.read_state(|s| s.journal.get(&composite).cloned())?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Durably writes a completed execution step to the `SystemDb` WAL.
    pub fn journal_put(
        &self,
        request_id: &str,
        step_key: &str,
        value: &Value,
    ) -> Result<(), String> {
        let composite = encode_composite_key(&[request_id, step_key]);
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        self.call_cmd(SystemCommand::PutJournal {
            key: composite,
            value: bytes,
        })?;
        Ok(())
    }

    /// Wait-free check whether an API key or token identifier has been revoked.
    #[inline]
    pub fn is_revoked(&self, key: &str) -> Option<RevocationRow> {
        if matches!(self.backend, SystemBackend::Local(_))
            && !self.local_has_revocations.load(Ordering::Acquire)
        {
            return None;
        }
        self.read_state(|s| {
            if s.revoked.is_empty() {
                None
            } else {
                s.revoked.get(&key.to_string()).cloned()
            }
        })
    }

    /// Durably revokes an API key or token identifier (takes effect immediately across the box).
    pub fn revoke_key(
        &self,
        key: &str,
        at_ms: u64,
        reason: impl Into<String>,
    ) -> Result<(), String> {
        let _rev_guard = self
            .revocation_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.local_has_revocations.store(true, Ordering::Release);
        self.call_cmd(SystemCommand::RevokeKey {
            key: key.to_string(),
            at_ms,
            reason: reason.into(),
        })?;
        self.local_has_revocations.store(true, Ordering::Release);
        Ok(())
    }

    /// Re-enables a previously revoked API key or token identifier.
    pub fn unrevoke_key(&self, key: &str) -> Result<(), String> {
        let _rev_guard = self
            .revocation_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.call_cmd(SystemCommand::UnrevokeKey {
            key: key.to_string(),
        })?;
        match &self.backend {
            SystemBackend::Local(engine) => {
                let any_left = engine.read(|s| !s.revoked.is_empty());
                self.local_has_revocations
                    .store(any_left, Ordering::Release);
            }
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(_) => {}
        }
        Ok(())
    }

    /// Wait-free lookup of the Cartridge version pinned to a scoped workflow key.
    pub fn get_workflow_version_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
    ) -> Option<u64> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.read_state(|s| s.workflow_versions.get(&composite).copied())
    }

    /// Durably pins `(scope, method, path, key)` to `version` if not already pinned.
    pub fn pin_workflow_version_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
        version: u64,
    ) -> Result<u64, String> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.pin_workflow_version(&composite, version)
    }

    /// Wait-free lookup of the Cartridge version pinned to `request_id`.
    pub fn get_workflow_version(&self, request_id: &str) -> Option<u64> {
        self.read_state(|s| s.workflow_versions.get(&request_id.to_string()).copied())
    }

    /// Durably pins `request_id` to `version` if not already pinned, returning the
    /// authoritative pinned version (existing version wins on retry!).
    pub fn pin_workflow_version(&self, request_id: &str, version: u64) -> Result<u64, String> {
        match self.call_cmd(SystemCommand::PinWorkflowVersion {
            request_id: request_id.to_string(),
            version,
        })? {
            SystemReply::PinnedVersion(v) => Ok(v),
            other => Err(format!("unexpected pin reply: {other:?}")),
        }
    }

    /// Durably persists a Cartridge blob in `SystemDb` WAL/snapshots so restarts
    /// and Raft followers automatically restore all deployed Cartridge versions.
    pub fn store_cartridge(
        &self,
        version: u64,
        bytes: Vec<u8>,
        activate: bool,
    ) -> Result<(), String> {
        self.call_cmd(SystemCommand::StoreCartridge {
            version,
            bytes,
            activate,
        })?;
        Ok(())
    }

    /// Durably records the active Cartridge version.
    pub fn set_active_cartridge(&self, version: u64) -> Result<(), String> {
        match self.call_cmd(SystemCommand::ActivateCartridge { version })? {
            SystemReply::Bool(true) | SystemReply::Ok => Ok(()),
            SystemReply::Bool(false) => Err(format!(
                "cartridge version {version} is not stored in SystemDb"
            )),
            other => Err(format!("unexpected activate_cartridge reply: {other:?}")),
        }
    }

    /// Wait-free read of all persisted Cartridge versions and the last active version.
    pub fn load_persisted_cartridges(&self) -> (Option<u64>, Vec<(u64, Vec<u8>)>) {
        self.read_state(|s| {
            let active = s.active_cartridge.get(&()).copied();
            let list = s
                .cartridges
                .iter()
                .map(|(ver, bytes)| (*ver, bytes.clone()))
                .collect();
            (active, list)
        })
    }

    /// Wait-free read of the currently active persisted Cartridge `(version, bytes)` and the
    /// highest persisted version number (if any).
    pub fn load_active_cartridge(&self) -> (Option<(u64, Vec<u8>)>, u64) {
        self.read_state(|s| {
            let max_ver = s.cartridges.iter().map(|(v, _)| *v).max().unwrap_or(0);
            let active = s
                .active_cartridge
                .get(&())
                .copied()
                .and_then(|v| s.cartridges.get(&v).map(|b| (v, b.clone())));
            (active, max_ver)
        })
    }

    /// Wait-free set of Cartridge versions currently protected from FIFO eviction
    /// (active version, non-terminal workflows/jobs, and in-flight uncompleted idempotent requests).
    pub fn protected_cartridge_versions(&self) -> BTreeSet<u64> {
        self.read_state(|s| collect_protected_cartridges(s, None, []))
    }

    // --- Transactional Queues (`[[job]]`) ---

    /// Durably enqueues a job, honoring optional `(queue, dedupe_key)` idempotency.
    /// Returns `(job_id, deduplicated)`.
    pub fn enqueue_job(&self, row: JobRow) -> Result<(String, bool), String> {
        match self.call_cmd(SystemCommand::EnqueueJob { row })? {
            SystemReply::JobEnqueued { id, deduplicated } => Ok((id, deduplicated)),
            other => Err(format!("unexpected enqueue_job reply: {other:?}")),
        }
    }

    /// Atomically claims up to `limit` due (or lease-expired) jobs for `queue`,
    /// respecting `max_in_flight`.
    pub fn claim_due_jobs(
        &self,
        queue: &str,
        now_ms: u64,
        lease_ms: u64,
        limit: u32,
        max_in_flight: u32,
    ) -> Result<Vec<JobRow>, String> {
        if limit == 0
            || max_in_flight == 0
            || !self.read_state(|s| has_claimable_jobs(s, queue, now_ms, limit, max_in_flight))
        {
            return Ok(Vec::new());
        }
        let ids = match self.call_cmd(SystemCommand::ClaimDueJobs {
            queue: queue.to_string(),
            now_ms,
            lease_ms,
            limit,
            max_in_flight,
        })? {
            SystemReply::ClaimedIds(ids) => ids,
            other => return Err(format!("unexpected claim_due_jobs reply: {other:?}")),
        };
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.read_state(|s| {
            ids.iter()
                .filter_map(|id| s.jobs.get(id).cloned())
                .collect()
        }))
    }

    pub fn complete_job(&self, id: &str, now_ms: u64, result: &Value) -> Result<bool, String> {
        let bytes = serde_json::to_vec(result).map_err(|e| e.to_string())?;
        match self.call_cmd(SystemCommand::CompleteJob {
            id: id.to_string(),
            now_ms,
            result: bytes,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected complete_job reply: {other:?}")),
        }
    }

    pub fn complete_job_fenced(
        &self,
        id: &str,
        now_ms: u64,
        expected_attempts: u32,
        result: &Value,
    ) -> Result<bool, String> {
        let bytes = serde_json::to_vec(result).map_err(|e| e.to_string())?;
        match self.call_cmd(SystemCommand::CompleteJobFenced {
            id: id.to_string(),
            now_ms,
            expected_attempts,
            result: bytes,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected complete_job_fenced reply: {other:?}")),
        }
    }

    pub fn fail_job(
        &self,
        id: &str,
        now_ms: u64,
        error: impl Into<String>,
    ) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::FailJob {
            id: id.to_string(),
            now_ms,
            error: error.into(),
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected fail_job reply: {other:?}")),
        }
    }

    pub fn fail_job_fenced(
        &self,
        id: &str,
        now_ms: u64,
        expected_attempts: u32,
        error: impl Into<String>,
    ) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::FailJobFenced {
            id: id.to_string(),
            now_ms,
            expected_attempts,
            error: error.into(),
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected fail_job_fenced reply: {other:?}")),
        }
    }

    pub fn cancel_job(&self, id: &str, now_ms: u64) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::CancelJob {
            id: id.to_string(),
            now_ms,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected cancel_job reply: {other:?}")),
        }
    }

    pub fn retry_dead_job(&self, id: &str, now_ms: u64) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::RetryDeadJob {
            id: id.to_string(),
            now_ms,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected retry_dead_job reply: {other:?}")),
        }
    }

    pub fn get_job(&self, id: &str) -> Option<JobRow> {
        self.read_state(|s| s.jobs.get(&id.to_string()).cloned())
    }

    pub fn list_jobs(&self, queue: Option<&str>, status: Option<JobStatus>) -> Vec<JobRow> {
        let mut out: Vec<JobRow> = self.read_state(|s| {
            s.jobs
                .iter()
                .map(|(_, j)| j)
                .filter(|j| queue.is_none_or(|q| j.queue == q))
                .filter(|j| status.is_none_or(|st| j.status == st))
                .cloned()
                .collect()
        });
        out.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    // --- Durable Crons (`[[cron]]`) ---

    pub fn get_cron_state(&self, name: &str) -> Option<CronStateRow> {
        self.read_state(|s| s.crons.get(&name.to_string()).cloned())
    }

    pub fn list_cron_states(&self) -> Vec<CronStateRow> {
        let mut out: Vec<CronStateRow> =
            self.read_state(|s| s.crons.iter().map(|(_, c)| c.clone()).collect());
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn advance_cron(
        &self,
        name: &str,
        now_ms: u64,
        next_run_ms: u64,
        fire: bool,
        error: Option<String>,
    ) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::AdvanceCron {
            name: name.to_string(),
            now_ms,
            next_run_ms,
            fire,
            error,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected advance_cron reply: {other:?}")),
        }
    }

    // --- Durable Workflows (`[[workflow]]`) ---

    /// Durably starts a workflow run (idempotent on `row.id`). Returns `(id, created)`.
    pub fn start_workflow(&self, row: WorkflowRow) -> Result<(String, bool), String> {
        match self.call_cmd(SystemCommand::StartWorkflow { row })? {
            SystemReply::WorkflowStarted { id, created } => Ok((id, created)),
            other => Err(format!("unexpected start_workflow reply: {other:?}")),
        }
    }

    /// Atomically claims up to `limit` due workflows (new, woken from sleep, timed out, or lease-expired).
    pub fn claim_due_workflows(
        &self,
        now_ms: u64,
        lease_ms: u64,
        limit: u32,
    ) -> Result<Vec<WorkflowRow>, String> {
        if limit == 0
            || !self.read_state(|s| {
                s.workflows
                    .iter()
                    .any(|(_, wf)| is_workflow_due(wf, now_ms))
            })
        {
            return Ok(Vec::new());
        }
        let ids = match self.call_cmd(SystemCommand::ClaimDueWorkflows {
            now_ms,
            lease_ms,
            limit,
        })? {
            SystemReply::ClaimedIds(ids) => ids,
            other => return Err(format!("unexpected claim_due_workflows reply: {other:?}")),
        };
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.read_state(|s| {
            ids.iter()
                .filter_map(|id| s.workflows.get(id).cloned())
                .collect()
        }))
    }

    pub fn suspend_workflow_sleep(
        &self,
        id: &str,
        now_ms: u64,
        wake_at_ms: u64,
    ) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::SuspendWorkflowSleep {
            id: id.to_string(),
            now_ms,
            wake_at_ms,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!(
                "unexpected suspend_workflow_sleep reply: {other:?}"
            )),
        }
    }

    pub fn suspend_workflow_wait_event(
        &self,
        id: &str,
        now_ms: u64,
        event: &str,
        deadline_ms: u64,
    ) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::SuspendWorkflowWaitEvent {
            id: id.to_string(),
            now_ms,
            event: event.to_string(),
            deadline_ms,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!(
                "unexpected suspend_workflow_wait_event reply: {other:?}"
            )),
        }
    }

    pub fn complete_workflow(&self, id: &str, now_ms: u64, output: &Value) -> Result<bool, String> {
        let bytes = serde_json::to_vec(output).map_err(|e| e.to_string())?;
        match self.call_cmd(SystemCommand::CompleteWorkflow {
            id: id.to_string(),
            now_ms,
            output: bytes,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected complete_workflow reply: {other:?}")),
        }
    }

    pub fn fail_workflow(
        &self,
        id: &str,
        now_ms: u64,
        error: impl Into<String>,
    ) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::FailWorkflow {
            id: id.to_string(),
            now_ms,
            error: error.into(),
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected fail_workflow reply: {other:?}")),
        }
    }

    pub fn signal_workflow(
        &self,
        id: &str,
        event: &str,
        payload: &Value,
        now_ms: u64,
    ) -> Result<bool, String> {
        let bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        match self.call_cmd(SystemCommand::SignalWorkflow {
            id: id.to_string(),
            event: event.to_string(),
            payload: bytes,
            now_ms,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected signal_workflow reply: {other:?}")),
        }
    }

    pub fn take_workflow_event(&self, id: &str, event: &str) -> Result<Option<Value>, String> {
        match self.call_cmd(SystemCommand::TakeWorkflowEvent {
            id: id.to_string(),
            event: event.to_string(),
        })? {
            SystemReply::Bytes(Some(bytes)) => {
                let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                Ok(Some(val))
            }
            SystemReply::Bytes(None) => Ok(None),
            other => Err(format!("unexpected take_workflow_event reply: {other:?}")),
        }
    }

    pub fn cancel_workflow(&self, id: &str, now_ms: u64) -> Result<bool, String> {
        match self.call_cmd(SystemCommand::CancelWorkflow {
            id: id.to_string(),
            now_ms,
        })? {
            SystemReply::Bool(b) => Ok(b),
            other => Err(format!("unexpected cancel_workflow reply: {other:?}")),
        }
    }

    pub fn get_workflow(&self, id: &str) -> Option<WorkflowRow> {
        self.read_state(|s| s.workflows.get(&id.to_string()).cloned())
    }

    pub fn list_workflows(
        &self,
        name: Option<&str>,
        status: Option<WorkflowStatus>,
    ) -> Vec<WorkflowRow> {
        let mut out: Vec<WorkflowRow> = self.read_state(|s| {
            s.workflows
                .iter()
                .map(|(_, w)| w)
                .filter(|w| name.is_none_or(|n| w.name == n))
                .filter(|w| status.is_none_or(|st| w.status == st))
                .cloned()
                .collect()
        });
        out.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Returns `(jobs_pending, jobs_running, jobs_dead, workflows_active, workflows_failed)`
    /// for lightweight Prometheus/status observability.
    pub fn job_and_workflow_counts(&self) -> (usize, usize, usize, usize, usize) {
        self.read_state(|s| {
            let mut j_pending = 0usize;
            let mut j_running = 0usize;
            let mut j_dead = 0usize;
            for (_, j) in s.jobs.iter() {
                match j.status {
                    JobStatus::Pending => j_pending += 1,
                    JobStatus::Running => j_running += 1,
                    JobStatus::Dead => j_dead += 1,
                    JobStatus::Done | JobStatus::Cancelled => {}
                }
            }
            let mut w_active = 0usize;
            let mut w_failed = 0usize;
            for (_, w) in s.workflows.iter() {
                match w.status {
                    WorkflowStatus::Running
                    | WorkflowStatus::Sleeping
                    | WorkflowStatus::WaitingEvent => w_active += 1,
                    WorkflowStatus::Failed => w_failed += 1,
                    WorkflowStatus::Completed | WorkflowStatus::Cancelled => {}
                }
            }
            (j_pending, j_running, j_dead, w_active, w_failed)
        })
    }

    /// Returns whether this node is currently the Raft leader for `SystemDb` (always `true` in single-node mode).
    pub fn is_leader(&self) -> bool {
        match &self.backend {
            SystemBackend::Local(_) => true,
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(node) => node.role() == dimedb_consensus::Role::Leader,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_system_dir(label: &str) -> PathBuf {
        let n = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bebox-system-db-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn count_ids_files(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("ids-"))
            })
            .count()
    }

    #[test]
    fn default_options_set_bounded_retry_and_lookup_windows() {
        let opts = SystemDb::default_options();
        assert_eq!(opts.log_size, 4 << 20);
        assert!(opts.abort_on_writer_panic);
        assert_eq!(opts.limits.retry_window_ms, Some(SYSTEM_DB_RETRY_WINDOW_MS));
        assert_eq!(
            opts.limits.lookup_window_ms,
            Some(SYSTEM_DB_LOOKUP_WINDOW_MS)
        );
    }

    #[test]
    fn request_id_embeds_uuidv7_timestamp_node_and_seq() {
        let ts = 1_796_593_123_456u64;
        let id1 = encode_system_request_id(ts, 1, 42);
        let id2 = encode_system_request_id(ts, 1, 43);
        let id_other_node = encode_system_request_id(ts, 2, 42);

        assert_eq!((id1 >> 80) as u64, ts);
        assert_eq!((id2 >> 80) as u64, ts);
        assert_eq!((id_other_node >> 80) as u64, ts);
        assert_ne!(id1, id2);
        assert_ne!(id1, id_other_node);
    }

    #[test]
    fn idle_job_and_workflow_claims_do_not_write_wal_or_rotate_logs() {
        let dir = temp_system_dir("idle-noop");
        let mut opts = SystemDb::default_options();
        opts.log_size = 16 << 10; // 16 KiB = 4 blocks (would rotate after just 3 writes)
        let db = SystemDb::start_with_options(FileDir::open(&dir).unwrap(), opts).unwrap();
        db.enable_wal_capture(Arc::new(|| 1_000));

        // Direct Program::check returns Reject on no-op claims so dimedb writes nothing.
        let empty_state = SystemState::default();
        assert_eq!(
            SystemProgram::check(
                &empty_state,
                &SystemCommand::ClaimDueJobs {
                    queue: "emails".to_string(),
                    now_ms: 1_000,
                    lease_ms: 5_000,
                    limit: 4,
                    max_in_flight: 4,
                },
                1_000,
            ),
            Verdict::Reject(SystemReply::ClaimedIds(Vec::new()))
        );
        assert_eq!(
            SystemProgram::check(
                &empty_state,
                &SystemCommand::ClaimDueWorkflows {
                    now_ms: 1_000,
                    lease_ms: 5_000,
                    limit: 16,
                },
                1_000,
            ),
            Verdict::Reject(SystemReply::ClaimedIds(Vec::new()))
        );

        // Seed one future job and one sleeping workflow that are NOT yet due.
        db.enqueue_job(JobRow {
            id: "job-future".to_string(),
            queue: "emails".to_string(),
            payload: b"{}".to_vec(),
            status: JobStatus::Pending,
            run_at_ms: 10_000,
            attempts: 0,
            max_retries: 3,
            backoff_ms: 100,
            max_backoff_ms: 1_000,
            lease_until_ms: 0,
            dedupe_key: None,
            cartridge_version: 1,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
            last_error: None,
            result: None,
        })
        .unwrap();
        db.start_workflow(WorkflowRow {
            id: "wf-sleep".to_string(),
            name: "order".to_string(),
            input: b"{}".to_vec(),
            status: WorkflowStatus::Sleeping,
            wake_at_ms: 10_000,
            waiting_event: None,
            attempts: 0,
            max_retries: 3,
            backoff_ms: 100,
            max_backoff_ms: 1_000,
            lease_until_ms: 0,
            cartridge_version: 1,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
            last_error: None,
            output: None,
        })
        .unwrap();
        let _ = db.drain_wal_frames();
        let seq_before = db.published_meta_seq();

        // Simulate hundreds of idle scheduler ticks: none should mutate state or rotate logs.
        for _ in 0..200 {
            assert!(
                db.claim_due_jobs("emails", 5_000, 1_000, 4, 4)
                    .unwrap()
                    .is_empty()
            );
            assert!(db.claim_due_workflows(5_000, 1_000, 16).unwrap().is_empty());
        }

        assert_eq!(
            db.published_meta_seq(),
            seq_before,
            "idle claims must not advance meta_seq or write WAL entries"
        );
        assert!(
            db.drain_wal_frames().is_empty(),
            "idle claims must not emit PITR WAL frames"
        );
        assert_eq!(
            count_ids_files(&dir),
            0,
            "idle claims must not rotate WAL segments or create ids-* files"
        );

        // Once clock advances past run_at_ms / wake_at_ms, both claim normally.
        let claimed_jobs = db.claim_due_jobs("emails", 10_000, 5_000, 4, 4).unwrap();
        assert_eq!(claimed_jobs.len(), 1);
        assert_eq!(claimed_jobs[0].id, "job-future");
        let claimed_wfs = db.claim_due_workflows(10_000, 5_000, 16).unwrap();
        assert_eq!(claimed_wfs.len(), 1);
        assert_eq!(claimed_wfs[0].id, "wf-sleep");

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_window_prunes_expired_ids_files_and_supports_legacy_upgrade() {
        let dir = temp_system_dir("window-prune");

        // 1. Create a legacy windowless SystemDb (like pre-fix deployments) and rotate a log.
        {
            let legacy_opts = Options {
                log_size: 16 << 10, // 4 blocks: rotates every 3 writes
                abort_on_writer_panic: true,
                ..Options::default()
            };
            let legacy =
                Engine::<SystemProgram>::start(FileDir::open(&dir).unwrap(), legacy_opts).unwrap();
            for seq in 1..=8u64 {
                let outcome = legacy
                    .call(
                        seq as u128,
                        SystemCommand::RevokeKey {
                            key: format!("legacy-{seq}"),
                            at_ms: seq,
                            reason: String::new(),
                        },
                    )
                    .unwrap();
                assert!(matches!(outcome, Outcome::Done(SystemReply::Ok)));
            }
            legacy.close().unwrap();
        }
        assert!(
            count_ids_files(&dir) >= 1,
            "legacy windowless DB should have created at least one ids-* file"
        );

        // 2. Reopen with bounded retry/lookup windows via SystemDb::start_with_options.
        let mut opts = SystemDb::default_options();
        opts.log_size = 16 << 10;
        opts.limits.retry_window_ms = Some(50);
        opts.limits.lookup_window_ms = Some(50);
        let db = SystemDb::start_with_options(FileDir::open(&dir).unwrap(), opts).unwrap();

        // Existing legacy state is intact.
        assert!(db.is_revoked("legacy-1").is_some());
        assert!(db.is_revoked("legacy-8").is_some());

        // Write enough batches to rotate logs, let the window expire, then rotate again.
        for i in 0..8u64 {
            db.revoke_key(&format!("wave1-{i}"), i, "").unwrap();
        }
        std::thread::sleep(Duration::from_millis(80));
        for i in 0..8u64 {
            db.revoke_key(&format!("wave2-{i}"), 100 + i, "").unwrap();
        }
        std::thread::sleep(Duration::from_millis(80));
        for i in 0..8u64 {
            db.revoke_key(&format!("wave3-{i}"), 200 + i, "").unwrap();
        }

        // Wait briefly for dimedb's background housekeeper to flush manifest & prune old ids-*.
        let mut ids_files = count_ids_files(&dir);
        for _ in 0..40 {
            if ids_files <= 4 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
            ids_files = count_ids_files(&dir);
        }
        // 32 total writes across 16 KiB logs (~3 writes/log) would be ~10+ ids-* files if unpruned.
        assert!(
            ids_files <= 4,
            "expected expired ids-* files to be pruned under bounded window, found {ids_files}"
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_jobs_and_workflows_pruning_cleans_dedupe_and_orphaned_events() {
        let mut state = SystemState::default();
        // Insert 3 Done jobs with dedupe keys + 1 Pending job.
        for (idx, ts) in [(1usize, 100u64), (2, 200), (3, 300)] {
            let id = format!("job-{idx}");
            let dk = format!("dk-{idx}");
            let dkey = encode_composite_key(&["emails", &dk]);
            state.job_dedupe.put(dkey, id.clone());
            state.jobs.put(
                id.clone(),
                JobRow {
                    id,
                    queue: "emails".into(),
                    payload: b"{}".to_vec(),
                    status: JobStatus::Done,
                    attempts: 1,
                    max_retries: 3,
                    backoff_ms: 100,
                    max_backoff_ms: 1000,
                    run_at_ms: 0,
                    lease_until_ms: 0,
                    created_at_ms: ts,
                    updated_at_ms: ts,
                    dedupe_key: Some(dk),
                    last_error: None,
                    result: None,
                    cartridge_version: 1,
                },
            );
        }
        state.jobs.put(
            "job-pending".into(),
            JobRow {
                id: "job-pending".into(),
                queue: "emails".into(),
                payload: b"{}".to_vec(),
                status: JobStatus::Pending,
                attempts: 0,
                max_retries: 3,
                backoff_ms: 100,
                max_backoff_ms: 1000,
                run_at_ms: 0,
                lease_until_ms: 0,
                created_at_ms: 50,
                updated_at_ms: 50,
                dedupe_key: Some("dk-pending".into()),
                last_error: None,
                result: None,
                cartridge_version: 1,
            },
        );

        // Completing `job-4` with cap=2 should evict oldest 2 terminal jobs (`job-1`, `job-2`)
        // AND their `job_dedupe` entries, leaving `job-3` and `job-pending` untouched!
        let mut writes = Vec::new();
        append_terminal_job_prunes(&state, "job-4", 2, &mut writes);
        let deleted_jobs: BTreeSet<String> = writes
            .iter()
            .filter_map(|w| match w {
                SystemWrite::Jobs(Row::Delete(k)) => Some(k.clone()),
                _ => None,
            })
            .collect();
        let deleted_dedupe: BTreeSet<String> = writes
            .iter()
            .filter_map(|w| match w {
                SystemWrite::JobDedupe(Row::Delete(k)) => Some(k.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            deleted_jobs,
            BTreeSet::from(["job-1".to_string(), "job-2".to_string()])
        );
        assert_eq!(
            deleted_dedupe,
            BTreeSet::from([
                encode_composite_key(&["emails", "dk-1"]),
                encode_composite_key(&["emails", "dk-2"]),
            ])
        );

        // Workflows: insert 2 Completed workflows with orphaned events & journal keys + 1 Running.
        for (idx, ts) in [(1usize, 100u64), (2, 200)] {
            let id = format!("wf-{idx}");
            state.workflows.put(
                id.clone(),
                WorkflowRow {
                    id: id.clone(),
                    name: "order".into(),
                    input: b"{}".to_vec(),
                    status: WorkflowStatus::Completed,
                    cartridge_version: 1,
                    wake_at_ms: 0,
                    waiting_event: None,
                    lease_until_ms: 0,
                    attempts: 1,
                    max_retries: 3,
                    backoff_ms: 100,
                    max_backoff_ms: 1000,
                    created_at_ms: ts,
                    updated_at_ms: ts,
                    last_error: None,
                    output: None,
                },
            );
            state
                .workflow_events
                .put(encode_composite_key(&[&id, "paid"]), b"true".to_vec());
            state.journal.put(
                encode_composite_key(&[&format!("wf:{id}"), "step1"]),
                b"1".to_vec(),
            );
        }
        let mut wf_writes = Vec::new();
        append_terminal_workflow_prunes(&state, "wf-3", 2, &mut wf_writes);
        assert!(
            wf_writes
                .iter()
                .any(|w| matches!(w, SystemWrite::Workflows(Row::Delete(k)) if k == "wf-1"))
        );
        assert!(wf_writes.iter().any(|w| matches!(
            w,
            SystemWrite::WorkflowEvents(Row::Delete(k)) if k == &encode_composite_key(&["wf-1", "paid"])
        )));
        assert!(wf_writes.iter().any(|w| matches!(
            w,
            SystemWrite::Journal(Row::Delete(k)) if k == &encode_composite_key(&["wf:wf-1", "step1"])
        )));
        assert!(
            !wf_writes
                .iter()
                .any(|w| matches!(w, SystemWrite::Workflows(Row::Delete(k)) if k == "wf-2"))
        );
    }

    #[test]
    fn fenced_job_completion_and_failure_reject_stale_attempts() {
        let mut state = SystemState::default();
        state.jobs.put(
            "job-1".to_string(),
            JobRow {
                id: "job-1".to_string(),
                queue: "q".to_string(),
                payload: Vec::new(),
                status: JobStatus::Running,
                run_at_ms: 0,
                attempts: 2,
                max_retries: 3,
                backoff_ms: 100,
                max_backoff_ms: 1000,
                lease_until_ms: 5000,
                dedupe_key: None,
                cartridge_version: 1,
                created_at_ms: 1,
                updated_at_ms: 2,
                last_error: None,
                result: None,
            },
        );
        let meta = SystemWrite::Meta(Row::Put((), 1));
        match apply_complete_job(&state, "job-1", 10, Some(1), b"{}", meta.clone()) {
            Verdict::Accept(_, SystemReply::Bool(ok)) => assert!(!ok),
            other => panic!("expected rejected stale complete, got {other:?}"),
        }
        match apply_fail_job(&state, "job-1", 10, Some(1), "stale err", meta.clone()) {
            Verdict::Accept(_, SystemReply::Bool(ok)) => assert!(!ok),
            other => panic!("expected rejected stale fail, got {other:?}"),
        }
        match apply_complete_job(&state, "job-1", 10, Some(2), b"\"ok\"", meta) {
            Verdict::Accept(_, SystemReply::Bool(ok)) => assert!(ok),
            other => panic!("expected accepted fenced complete, got {other:?}"),
        }
    }
}
