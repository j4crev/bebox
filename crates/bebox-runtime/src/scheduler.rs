//! Leader-guarded scheduler & durable execution driver for `[[job]]`, `[[cron]]`,
//! and `[[workflow]]`.
//!
//! Shared identically between:
//! - Production `bebox serve` / `boxc` binaries (via [`spawn_background_scheduler`])
//! - Deterministic `bebox-sim` tests (via [`tick_scheduler_once`] & [`drain_scheduler_at_now`])

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bebox_abi::HandlerRequest;
use bebox_core::{CronMisfire, CronSchedule};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::engine::{BackgroundOutcome, BeboxEngine, WorkflowSuspend, run_blocking_io};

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

/// Executes one deterministic scheduler pass on `engine`:
/// 1. Raft leader guard (`SystemDb::is_leader()` — followers are no-ops so nothing double-fires).
/// 2. Crash-recovery drain of `[sql]` `__bebox_outbox` into `SystemDb`.
/// 3. Due `[[cron]]` evaluation (honoring `skip` vs `catch_up` misfire policy).
/// 4. Claim & execute due (and lease-expired) `[[job]]` records on their pinned `CartridgeSlot`.
/// 5. Claim & execute due `[[workflow]]` runs on their pinned `CartridgeSlot`.
pub fn tick_scheduler_once(engine: &Arc<BeboxEngine>) -> Result<SchedulerTickReport, String> {
    let mut report = SchedulerTickReport::default();

    // Ephemeral CoW branches are node-local, so every node (leader and followers)
    // reaps its own expired branches to release `rodedb`/`dimedb` snapshot pins.
    let _ = engine.reap_expired_branches();

    // Leader-only execution prevents double-firing across multi-node Raft clusters.
    if !engine.system_db.is_leader() {
        return Ok(report);
    }

    // 1. Drain any committed-but-unflushed `[sql]` transactional outbox rows.
    report.outbox_drained = engine.drain_sql_outbox().unwrap_or(0);

    let slot = engine.active_slot();
    let now_ms = engine.clock.now_ms();

    // 2. Evaluate `[[cron]]` schedules.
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
                // First sight of this cron: anchor its next run strictly after `now_ms`.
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

                // Atomically claim this cron firing before running target so failover cannot duplicate it.
                let claimed = run_blocking_io(|| {
                    engine
                        .system_db
                        .advance_cron(&cron.name, now_ms, next_future, true, None)
                })
                .unwrap_or(false);
                if !claimed {
                    continue;
                }
                report.crons_fired += 1;

                let tick_payload = json!({
                    "cron": cron.name,
                    "scheduled_at_ms": state.next_run_ms,
                    "fired_at_ms": now_ms,
                });

                if let Some(ref job_queue) = cron.job {
                    let dedupe = format!("cron:{}:{}", cron.name, state.next_run_ms);
                    if let Err(e) = engine.enqueue_job_for_slot(
                        &slot,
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
                        engine.start_workflow_for_slot(&slot, wf_name, &tick_payload, Some(&run_id))
                    {
                        tracing::warn!(cron = %cron.name, workflow = %wf_name, error = %e, "cron failed to start workflow");
                    }
                } else if let Some(ref handler_raw) = cron.handler {
                    let mut ctx_map = Map::new();
                    ctx_map.insert("cron".into(), Value::String(cron.name.clone()));
                    ctx_map.insert("scheduled_at_ms".into(), Value::from(state.next_run_ms));
                    ctx_map.insert("fired_at_ms".into(), Value::from(now_ms));
                    let req = HandlerRequest {
                        request_id: format!("cron-{}-{}", cron.name, state.next_run_ms),
                        method: "CRON".to_string(),
                        path: format!("/_bebox/crons/{}", cron.name),
                        params: Map::new(),
                        query: Map::new(),
                        headers: BTreeMap::new(),
                        body: tick_payload,
                        auth: Value::Null,
                        context: ctx_map,
                    };
                    if let Err(e) =
                        engine.invoke_background_handler(&slot, handler_raw, &req, None, None)
                    {
                        tracing::warn!(cron = %cron.name, error = %e, "cron handler failed");
                        let _ = run_blocking_io(|| {
                            engine.system_db.advance_cron(
                                &cron.name,
                                now_ms,
                                next_future,
                                false,
                                Some(e),
                            )
                        });
                    }
                }
            }
            Some(_) => {}
        }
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
            let exec_slot = engine.slot_for_version(job.cartridge_version);
            let exec_jcfg = exec_slot
                .compiled
                .jobs
                .iter()
                .find(|j| j.name == job.queue)
                .unwrap_or(jcfg);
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
                auth: Value::Null,
                context: ctx_map,
            };

            let outcome = engine.invoke_background_handler(
                &exec_slot,
                &exec_jcfg.handler,
                &req,
                Some(format!("job:{}", job.id)),
                None,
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
                            .complete_job(&job.id, done_now, &result_val)
                    });
                    report.jobs_completed += 1;
                }
                Ok(BackgroundOutcome::Completed(resp)) => {
                    let err_msg = resp
                        .text
                        .or_else(|| resp.json.map(|v| v.to_string()))
                        .unwrap_or_else(|| format!("job returned HTTP status {}", resp.status));
                    let _ =
                        run_blocking_io(|| engine.system_db.fail_job(&job.id, done_now, err_msg));
                    report.jobs_failed += 1;
                }
                Ok(BackgroundOutcome::Suspended(_)) => {
                    let _ = run_blocking_io(|| {
                        engine.system_db.fail_job(
                            &job.id,
                            done_now,
                            "workflow suspension primitives cannot be called inside [[job]]",
                        )
                    });
                    report.jobs_failed += 1;
                }
                Err(err) => {
                    let _ = run_blocking_io(|| engine.system_db.fail_job(&job.id, done_now, err));
                    report.jobs_failed += 1;
                }
            }
        }
    }

    // 4. Claim & execute due `[[workflow]]` runs (version-pinned to their starting Cartridge!).
    let claimed_wfs = run_blocking_io(|| engine.system_db.claim_due_workflows(now_ms, 30_000, 16))?;
    for wf in claimed_wfs {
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
            report.workflows_failed += 1;
            continue;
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
            auth: Value::Null,
            context: ctx_map,
        };

        let outcome = engine.invoke_background_handler(
            &exec_slot,
            &wcfg.handler,
            &req,
            Some(format!("wf:{}", wf.id)),
            Some(wf.id.clone()),
        );
        let done_now = engine.clock.now_ms();
        match outcome {
            Ok(BackgroundOutcome::Suspended(WorkflowSuspend::Sleep { wake_at_ms })) => {
                let _ = run_blocking_io(|| {
                    engine
                        .system_db
                        .suspend_workflow_sleep(&wf.id, done_now, wake_at_ms)
                });
                report.workflows_suspended += 1;
            }
            Ok(BackgroundOutcome::Suspended(WorkflowSuspend::WaitEvent { event, deadline_ms })) => {
                let _ = run_blocking_io(|| {
                    engine.system_db.suspend_workflow_wait_event(
                        &wf.id,
                        done_now,
                        &event,
                        deadline_ms,
                    )
                });
                report.workflows_suspended += 1;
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
                report.workflows_completed += 1;
            }
            Ok(BackgroundOutcome::Completed(resp)) => {
                let err_msg = resp
                    .text
                    .or_else(|| resp.json.map(|v| v.to_string()))
                    .unwrap_or_else(|| format!("workflow returned status {}", resp.status));
                let _ =
                    run_blocking_io(|| engine.system_db.fail_workflow(&wf.id, done_now, err_msg));
                report.workflows_failed += 1;
            }
            Err(err) => {
                let _ = run_blocking_io(|| engine.system_db.fail_workflow(&wf.id, done_now, err));
                report.workflows_failed += 1;
            }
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
/// Ticks every `poll_interval` (default 50ms) and only executes when this node is the
/// `SystemDb` Raft leader (always true in single-node mode).
pub fn spawn_background_scheduler(
    engine: Arc<BeboxEngine>,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let interval = poll_interval.max(Duration::from_millis(10));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let eng = Arc::clone(&engine);
            let res = tokio::task::spawn_blocking(move || tick_scheduler_once(&eng)).await;
            if let Ok(Err(e)) = res {
                tracing::warn!(error = %e, "background scheduler tick failed");
            }
        }
    })
}
