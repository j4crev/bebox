//! Leader-guarded scheduler & durable execution driver for `[[job]]`, `[[cron]]`,
//! and `[[workflow]]`.
//!
//! Shared identically between:
//! - Production `bebox serve` / `boxc` binaries (via [`spawn_background_scheduler`] /
//!   [`spawn_background_scheduler_with_shutdown`], executing claimed jobs, crons,
//!   and workflows concurrently across bounded per-queue worker tasks)
//! - Deterministic `bebox-sim` tests (via [`tick_scheduler_once`] & [`drain_scheduler_at_now`])

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bebox_abi::HandlerRequest;
use bebox_core::config::{CronConfig, JobConfig};
use bebox_core::{CronMisfire, CronSchedule, JobRow, WorkflowRow};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::engine::{
    BackgroundOutcome, BeboxEngine, CartridgeSlot, WorkflowSuspend, run_blocking_io,
};

const DEFAULT_CRON_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_WORKFLOW_TURN_TIMEOUT_MS: u64 = 30_000;
const MAX_CONCURRENT_WORKFLOWS: usize = 16;
const MAX_CONCURRENT_CRONS: usize = 16;

/// Summary of work performed during one scheduler tick.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerTickReport {
    pub outbox_drained: usize,
    pub crons_fired: usize,
    pub jobs_completed: usize,
    pub jobs_failed: usize,
    pub workflows_completed: usize,
    pub workflows_suspended: usize,
    pub workflows_failed: usize,
}

impl SchedulerTickReport {
    pub fn total_work(&self) -> usize {
        self.outbox_drained
            + self.crons_fired
            + self.jobs_completed
            + self.jobs_failed
            + self.workflows_completed
            + self.workflows_suspended
            + self.workflows_failed
    }

    pub fn merge(&mut self, other: &Self) {
        self.outbox_drained += other.outbox_drained;
        self.crons_fired += other.crons_fired;
        self.jobs_completed += other.jobs_completed;
        self.jobs_failed += other.jobs_failed;
        self.workflows_completed += other.workflows_completed;
        self.workflows_suspended += other.workflows_suspended;
        self.workflows_failed += other.workflows_failed;
    }
}

struct DirectCronInvocation {
    cron: CronConfig,
    handler_raw: String,
    scheduled_at_ms: u64,
    now_ms: u64,
    next_future: u64,
    tick_payload: Value,
}

fn execute_cron_handler(
    engine: &Arc<BeboxEngine>,
    slot: &Arc<CartridgeSlot>,
    inv: DirectCronInvocation,
) {
    let DirectCronInvocation {
        cron,
        handler_raw,
        scheduled_at_ms,
        now_ms,
        next_future,
        tick_payload,
    } = inv;
    let mut ctx_map = Map::new();
    ctx_map.insert("cron".into(), Value::String(cron.name.clone()));
    ctx_map.insert("scheduled_at_ms".into(), Value::from(scheduled_at_ms));
    ctx_map.insert("fired_at_ms".into(), Value::from(now_ms));
    let req = HandlerRequest {
        request_id: format!("cron-{}-{}", cron.name, scheduled_at_ms),
        method: "CRON".to_string(),
        path: format!("/_bebox/crons/{}", cron.name),
        params: Map::new(),
        query: Map::new(),
        headers: BTreeMap::new(),
        body: tick_payload,
        raw_body_base64: None,
        auth: Value::Null,
        context: ctx_map,
    };
    if let Err(e) = engine.invoke_background_handler(
        slot,
        &handler_raw,
        &req,
        None,
        None,
        Some(DEFAULT_CRON_TIMEOUT_MS),
    ) {
        tracing::warn!(cron = %cron.name, error = %e, "cron handler failed");
        let _ = run_blocking_io(|| {
            engine
                .system_db
                .advance_cron(&cron.name, now_ms, next_future, false, Some(e))
        });
    }
}

enum JobExecResult {
    Completed,
    Failed,
}

fn execute_claimed_job(
    engine: &Arc<BeboxEngine>,
    fallback_jcfg: &JobConfig,
    job: JobRow,
) -> JobExecResult {
    let exec_slot = engine.slot_for_version(job.cartridge_version);
    let exec_jcfg = exec_slot
        .compiled
        .jobs
        .iter()
        .find(|j| j.name == job.queue)
        .unwrap_or(fallback_jcfg);
    let payload_val = serde_json::from_slice::<Value>(&job.payload).unwrap_or(Value::Null);
    let mut ctx_map = Map::new();
    ctx_map.insert("job_id".into(), Value::String(job.id.clone()));
    ctx_map.insert("queue".into(), Value::String(job.queue.clone()));
    ctx_map.insert("attempts".into(), Value::from(job.attempts));
    ctx_map.insert("max_retries".into(), Value::from(job.max_retries));

    let req = HandlerRequest {
        request_id: job.id.clone(),
        method: "JOB".to_string(),
        path: format!("/_bebox/jobs/{}", job.queue),
        params: Map::new(),
        query: Map::new(),
        headers: BTreeMap::new(),
        body: payload_val,
        raw_body_base64: None,
        auth: Value::Null,
        context: ctx_map,
    };

    let outcome = engine.invoke_background_handler(
        &exec_slot,
        &exec_jcfg.handler,
        &req,
        Some(format!("job:{}", job.id)),
        None,
        Some(exec_jcfg.timeout_ms.max(1_000)),
    );
    let done_now = engine.clock.now_ms();
    match outcome {
        Ok(BackgroundOutcome::Completed(resp)) if resp.status < 400 => {
            let result_val = resp
                .json
                .unwrap_or_else(|| resp.text.map(Value::String).unwrap_or(Value::Null));
            let _ = run_blocking_io(|| {
                engine
                    .system_db
                    .complete_job_fenced(&job.id, done_now, job.attempts, &result_val)
            });
            JobExecResult::Completed
        }
        Ok(BackgroundOutcome::Completed(resp)) => {
            let err_msg = resp
                .text
                .or_else(|| resp.json.map(|v| v.to_string()))
                .unwrap_or_else(|| format!("job returned HTTP status {}", resp.status));
            let _ = run_blocking_io(|| {
                engine
                    .system_db
                    .fail_job_fenced(&job.id, done_now, job.attempts, err_msg)
            });
            JobExecResult::Failed
        }
        Ok(BackgroundOutcome::Suspended(_)) => {
            let _ = run_blocking_io(|| {
                engine.system_db.fail_job_fenced(
                    &job.id,
                    done_now,
                    job.attempts,
                    "workflow suspension primitives cannot be called inside [[job]]",
                )
            });
            JobExecResult::Failed
        }
        Err(err) => {
            let _ = run_blocking_io(|| {
                engine
                    .system_db
                    .fail_job_fenced(&job.id, done_now, job.attempts, err)
            });
            JobExecResult::Failed
        }
    }
}

enum WorkflowExecResult {
    Completed,
    Suspended,
    Failed,
}

fn execute_claimed_workflow(engine: &Arc<BeboxEngine>, wf: WorkflowRow) -> WorkflowExecResult {
    let exec_slot = engine.slot_for_version(wf.cartridge_version);
    let Some(wcfg) = exec_slot
        .compiled
        .workflows
        .iter()
        .find(|w| w.name == wf.name)
        .cloned()
    else {
        let done_now = engine.clock.now_ms();
        let _ = run_blocking_io(|| {
            engine.system_db.fail_workflow(
                &wf.id,
                done_now,
                format!(
                    "workflow `{}` not found in cartridge v{}",
                    wf.name, exec_slot.version
                ),
            )
        });
        return WorkflowExecResult::Failed;
    };

    let input_val = serde_json::from_slice::<Value>(&wf.input).unwrap_or(Value::Null);
    let mut ctx_map = Map::new();
    ctx_map.insert("workflow_id".into(), Value::String(wf.id.clone()));
    ctx_map.insert("workflow_name".into(), Value::String(wf.name.clone()));
    ctx_map.insert(
        "cartridge_version".into(),
        Value::from(wf.cartridge_version),
    );
    ctx_map.insert("attempts".into(), Value::from(wf.attempts));

    let req = HandlerRequest {
        request_id: wf.id.clone(),
        method: "WORKFLOW".to_string(),
        path: format!("/_bebox/workflows/{}", wf.name),
        params: Map::new(),
        query: Map::new(),
        headers: BTreeMap::new(),
        body: input_val,
        raw_body_base64: None,
        auth: Value::Null,
        context: ctx_map,
    };

    let outcome = engine.invoke_background_handler(
        &exec_slot,
        &wcfg.handler,
        &req,
        Some(format!("wf:{}", wf.id)),
        Some(wf.id.clone()),
        Some(DEFAULT_WORKFLOW_TURN_TIMEOUT_MS),
    );
    let done_now = engine.clock.now_ms();
    match outcome {
        Ok(BackgroundOutcome::Suspended(WorkflowSuspend::Sleep { wake_at_ms })) => {
            let _ = run_blocking_io(|| {
                engine
                    .system_db
                    .suspend_workflow_sleep(&wf.id, done_now, wake_at_ms)
            });
            WorkflowExecResult::Suspended
        }
        Ok(BackgroundOutcome::Suspended(WorkflowSuspend::WaitEvent { event, deadline_ms })) => {
            let _ = run_blocking_io(|| {
                engine
                    .system_db
                    .suspend_workflow_wait_event(&wf.id, done_now, &event, deadline_ms)
            });
            WorkflowExecResult::Suspended
        }
        Ok(BackgroundOutcome::Completed(resp)) if resp.status < 400 => {
            let out_val = resp
                .json
                .unwrap_or_else(|| resp.text.map(Value::String).unwrap_or(Value::Null));
            let _ = run_blocking_io(|| {
                engine
                    .system_db
                    .complete_workflow(&wf.id, done_now, &out_val)
            });
            WorkflowExecResult::Completed
        }
        Ok(BackgroundOutcome::Completed(resp)) => {
            let err_msg = resp
                .text
                .or_else(|| resp.json.map(|v| v.to_string()))
                .unwrap_or_else(|| format!("workflow returned status {}", resp.status));
            let _ = run_blocking_io(|| engine.system_db.fail_workflow(&wf.id, done_now, err_msg));
            WorkflowExecResult::Failed
        }
        Err(err) => {
            let _ = run_blocking_io(|| engine.system_db.fail_workflow(&wf.id, done_now, err));
            WorkflowExecResult::Failed
        }
    }
}

/// Evaluates due `[[cron]]` schedules synchronously for enqueueing jobs/workflows,
/// returning any direct cron handlers that need execution.
fn evaluate_due_crons(
    engine: &Arc<BeboxEngine>,
    slot: &Arc<CartridgeSlot>,
    now_ms: u64,
    max_direct_crons: usize,
) -> (usize, Vec<DirectCronInvocation>) {
    let mut fired = 0usize;
    let mut direct_handlers = Vec::new();
    for cron in &slot.compiled.crons {
        if !cron.enabled {
            continue;
        }
        let Ok(sched) = CronSchedule::parse(&cron.schedule) else {
            continue;
        };
        let existing = engine.system_db.get_cron_state(&cron.name);
        match existing {
            None => {
                if let Some(next_ms) = sched.next_after(now_ms) {
                    let _ = run_blocking_io(|| {
                        engine
                            .system_db
                            .advance_cron(&cron.name, now_ms, next_ms, false, None)
                    });
                }
            }
            Some(state) if state.next_run_ms <= now_ms => {
                let following = sched.next_after(state.next_run_ms).unwrap_or(u64::MAX);
                let missed_multiple = following <= now_ms;
                let next_future = sched.next_after(now_ms).unwrap_or(u64::MAX);

                if missed_multiple && cron.misfire == CronMisfire::Skip {
                    let _ = run_blocking_io(|| {
                        engine
                            .system_db
                            .advance_cron(&cron.name, now_ms, next_future, false, None)
                    });
                    continue;
                }

                if cron.handler.is_some() && direct_handlers.len() >= max_direct_crons {
                    // Defer claiming until a cron execution permit is available.
                    continue;
                }

                let claimed = run_blocking_io(|| {
                    engine
                        .system_db
                        .advance_cron(&cron.name, now_ms, next_future, true, None)
                })
                .unwrap_or(false);
                if !claimed {
                    continue;
                }
                fired += 1;

                let tick_payload = json!({
                    "cron": cron.name,
                    "scheduled_at_ms": state.next_run_ms,
                    "fired_at_ms": now_ms,
                });

                if let Some(ref job_queue) = cron.job {
                    let dedupe = format!("cron:{}:{}", cron.name, state.next_run_ms);
                    if let Err(e) = engine.enqueue_job_for_slot(
                        slot,
                        job_queue,
                        &tick_payload,
                        0,
                        Some(&dedupe),
                    ) {
                        tracing::warn!(cron = %cron.name, job = %job_queue, error = %e, "cron failed to enqueue job");
                    }
                } else if let Some(ref wf_name) = cron.workflow {
                    let run_id = format!("cron_{}_{}", cron.name, state.next_run_ms);
                    if let Err(e) =
                        engine.start_workflow_for_slot(slot, wf_name, &tick_payload, Some(&run_id))
                    {
                        tracing::warn!(cron = %cron.name, workflow = %wf_name, error = %e, "cron failed to start workflow");
                    }
                } else if let Some(ref handler_raw) = cron.handler {
                    direct_handlers.push(DirectCronInvocation {
                        cron: cron.clone(),
                        handler_raw: handler_raw.clone(),
                        scheduled_at_ms: state.next_run_ms,
                        now_ms,
                        next_future,
                        tick_payload,
                    });
                }
            }
            Some(_) => {}
        }
    }
    (fired, direct_handlers)
}

/// Executes one deterministic scheduler pass on `engine`:
/// 1. Unified Raft leader guard (`BeboxEngine::is_cluster_leader()` — followers and
///    split-leader nodes are no-ops so nothing double-fires or hits `NotLeader`).
/// 2. Crash-recovery drain of `[sql]` `__bebox_outbox` into `SystemDb`.
/// 3. Due `[[cron]]` evaluation (honoring `skip` vs `catch_up` misfire policy).
/// 4. Claim & execute due (and lease-expired) `[[job]]` records on their pinned `CartridgeSlot`.
/// 5. Claim & execute due `[[workflow]]` runs on their pinned `CartridgeSlot`.
pub fn tick_scheduler_once(engine: &Arc<BeboxEngine>) -> Result<SchedulerTickReport, String> {
    let mut report = SchedulerTickReport::default();

    // Ephemeral CoW branches are node-local, so every node (leader and followers)
    // reaps its own expired branches to release `rodedb`/`dimedb` snapshot pins.
    let _ = engine.reap_expired_branches();

    // Unified leader-only execution prevents double-firing AND split-leader `NotLeader`
    // failures when `[state]`/`[sql]` Raft leadership is still converging onto `SystemDb`'s leader.
    if !engine.is_cluster_leader() {
        return Ok(report);
    }

    // 1. Drain any committed-but-unflushed `[sql]` transactional outbox rows.
    report.outbox_drained = engine.drain_sql_outbox().unwrap_or(0);

    let slot = engine.active_slot();
    let now_ms = engine.clock.now_ms();

    // 2. Evaluate `[[cron]]` schedules.
    let (crons_fired, direct_crons) = evaluate_due_crons(engine, &slot, now_ms, usize::MAX);
    report.crons_fired = crons_fired;
    for inv in direct_crons {
        execute_cron_handler(engine, &slot, inv);
    }

    // 3. Claim & execute due `[[job]]` entries.
    for jcfg in &slot.compiled.jobs {
        let concurrency = jcfg.concurrency.max(1) as u32;
        let lease_ms = jcfg.timeout_ms.max(1_000);
        let claimed = run_blocking_io(|| {
            engine
                .system_db
                .claim_due_jobs(&jcfg.name, now_ms, lease_ms, concurrency, concurrency)
        })?;
        for job in claimed {
            match execute_claimed_job(engine, jcfg, job) {
                JobExecResult::Completed => report.jobs_completed += 1,
                JobExecResult::Failed => report.jobs_failed += 1,
            }
        }
    }

    // 4. Claim & execute due `[[workflow]]` runs (version-pinned to their starting Cartridge!).
    let claimed_wfs = run_blocking_io(|| {
        engine.system_db.claim_due_workflows(
            now_ms,
            DEFAULT_WORKFLOW_TURN_TIMEOUT_MS,
            MAX_CONCURRENT_WORKFLOWS as u32,
        )
    })?;
    for wf in claimed_wfs {
        match execute_claimed_workflow(engine, wf) {
            WorkflowExecResult::Completed => report.workflows_completed += 1,
            WorkflowExecResult::Suspended => report.workflows_suspended += 1,
            WorkflowExecResult::Failed => report.workflows_failed += 1,
        }
    }

    Ok(report)
}

/// Repeatedly runs [`tick_scheduler_once`] at the current clock timestamp until no more
/// immediately-due work remains (up to `max_rounds` to guard against infinite zero-delay loops).
pub fn drain_scheduler_at_now(
    engine: &Arc<BeboxEngine>,
    max_rounds: usize,
) -> Result<SchedulerTickReport, String> {
    let mut total = SchedulerTickReport::default();
    for _ in 0..max_rounds.max(1) {
        let step = tick_scheduler_once(engine)?;
        let did_work = step.total_work() > 0;
        total.merge(&step);
        if !did_work {
            break;
        }
    }
    Ok(total)
}

/// Spawns the production background Tokio scheduler loop for `bebox serve` / `boxc`.
///
/// Ticks every `poll_interval` (default 50ms), respects per-queue concurrency semaphores,
/// and dispatches claimed jobs, crons, and workflows concurrently across bounded worker
/// tasks so slow handlers never block other queues, crons, workflows, or branch reaping.
pub fn spawn_background_scheduler(
    engine: Arc<BeboxEngine>,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let (_tx, rx) = watch::channel(false);
    spawn_background_scheduler_with_shutdown(engine, poll_interval, rx)
}

/// Spawns the concurrent production background scheduler with graceful shutdown support.
///
/// When `shutdown` transitions to `true`, the scheduler stops claiming new work and
/// awaits completion of all currently executing jobs, crons, and workflow turns.
pub fn spawn_background_scheduler_with_shutdown(
    engine: Arc<BeboxEngine>,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval = poll_interval.max(Duration::from_millis(10));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        // Per-queue in-flight counters preserving exact permit accounting across hot-swaps
        // that raise or lower `jcfg.concurrency`.
        let mut queue_in_flight: HashMap<String, Arc<AtomicUsize>> = HashMap::new();
        struct InFlightQueueGuard(Arc<AtomicUsize>);
        impl Drop for InFlightQueueGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Release);
            }
        }
        let wf_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_WORKFLOWS));
        let cron_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CRONS));
        let mut inflight: JoinSet<()> = JoinSet::new();

        loop {
            // Reap finished background worker tasks without blocking.
            while inflight.try_join_next().is_some() {}

            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = ticker.tick() => {}
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
            if *shutdown.borrow() {
                break;
            }

            // Always reap expired local CoW branches (fast, non-blocking).
            let _ = engine.reap_expired_branches();

            if !engine.is_cluster_leader() {
                continue;
            }

            // Claim phase runs briefly on blocking threadpool; handlers execute concurrently below!
            let slot = engine.active_slot();
            let now_ms = engine.clock.now_ms();

            // Retain in-flight counters for active queues and any removed queue that still has
            // running jobs, preserving exact concurrency limits across hot-swaps.
            let active_queues: std::collections::HashSet<&str> =
                slot.compiled.jobs.iter().map(|j| j.name.as_str()).collect();
            queue_in_flight.retain(|name, cnt| {
                active_queues.contains(name.as_str()) || cnt.load(Ordering::Acquire) > 0
            });
            for jcfg in &slot.compiled.jobs {
                queue_in_flight
                    .entry(jcfg.name.clone())
                    .or_insert_with(|| Arc::new(AtomicUsize::new(0)));
            }

            let mut queue_budgets: Vec<(JobConfig, usize)> = Vec::new();
            for jcfg in &slot.compiled.jobs {
                let target = jcfg.concurrency.max(1);
                if let Some(cnt) = queue_in_flight.get(&jcfg.name) {
                    let in_flight = cnt.load(Ordering::Acquire);
                    let avail = target.saturating_sub(in_flight);
                    if avail > 0 {
                        queue_budgets.push((jcfg.clone(), avail));
                    }
                }
            }
            let wf_avail = wf_sem.available_permits();
            let cron_avail = cron_sem.available_permits();

            let eng_claim = Arc::clone(&engine);
            let slot_claim = Arc::clone(&slot);
            let claim_res = tokio::task::spawn_blocking(move || {
                let _ = eng_claim.drain_sql_outbox();
                let (_, direct_crons) =
                    evaluate_due_crons(&eng_claim, &slot_claim, now_ms, cron_avail);

                let mut claimed_jobs: Vec<(JobConfig, JobRow)> = Vec::new();
                for (jcfg, avail) in queue_budgets {
                    let concurrency = jcfg.concurrency.max(1) as u32;
                    let lease_ms = jcfg.timeout_ms.max(1_000);
                    let limit = (avail as u32).min(concurrency);
                    match eng_claim
                        .system_db
                        .claim_due_jobs(&jcfg.name, now_ms, lease_ms, limit, concurrency)
                    {
                        Ok(jobs) => {
                            for j in jobs {
                                claimed_jobs.push((jcfg.clone(), j));
                            }
                        }
                        Err(e) => {
                            tracing::warn!(queue = %jcfg.name, error = %e, "scheduler claim_due_jobs failed");
                        }
                    }
                }

                let claimed_wfs = if wf_avail > 0 {
                    match eng_claim.system_db.claim_due_workflows(
                        now_ms,
                        DEFAULT_WORKFLOW_TURN_TIMEOUT_MS,
                        (wf_avail as u32).min(MAX_CONCURRENT_WORKFLOWS as u32),
                    ) {
                        Ok(wfs) => wfs,
                        Err(e) => {
                            tracing::warn!(error = %e, "scheduler claim_due_workflows failed");
                            Vec::new()
                        }
                    }
                } else {
                    Vec::new()
                };

                (direct_crons, claimed_jobs, claimed_wfs)
            })
            .await;

            let Ok((direct_crons, claimed_jobs, claimed_wfs)) = claim_res else {
                continue;
            };

            // Dispatch direct cron handlers concurrently.
            for inv in direct_crons {
                if let Ok(permit) = Arc::clone(&cron_sem).try_acquire_owned() {
                    let eng = Arc::clone(&engine);
                    let sl = Arc::clone(&slot);
                    inflight.spawn(async move {
                        let _permit = permit;
                        let _ = tokio::task::spawn_blocking(move || {
                            execute_cron_handler(&eng, &sl, inv);
                        })
                        .await;
                    });
                }
            }

            // Dispatch claimed jobs concurrently with exact per-queue in-flight accounting!
            for (jcfg, job) in claimed_jobs {
                let guard = queue_in_flight.get(&jcfg.name).map(|cnt| {
                    cnt.fetch_add(1, Ordering::AcqRel);
                    InFlightQueueGuard(Arc::clone(cnt))
                });
                let eng = Arc::clone(&engine);
                inflight.spawn(async move {
                    let _guard = guard;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = execute_claimed_job(&eng, &jcfg, job);
                    })
                    .await;
                });
            }

            // Dispatch claimed workflow turns concurrently!
            for wf in claimed_wfs {
                let permit = Arc::clone(&wf_sem).try_acquire_owned().ok();
                let eng = Arc::clone(&engine);
                inflight.spawn(async move {
                    let _permit = permit;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = execute_claimed_workflow(&eng, wf);
                    })
                    .await;
                });
            }
        }

        // Graceful shutdown: drain all in-flight worker tasks before returning.
        while inflight.join_next().await.is_some() {}
    })
}
