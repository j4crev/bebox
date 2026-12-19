use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bebox_abi::{CartridgeOp, OutboundResponse};
use bebox_core::config::{ClusterConfig, ClusterPeer, FsSource, MemorySource, pack_cartridge};
use bebox_core::{JobStatus, WorkflowStatus};
use bebox_runtime::{BeboxClusterNode, BoxClock, BoxRng, SystemRng, tick_scheduler_once};
use bebox_sim::{MockOutbound, SimBox, SimClock};
use serde_json::{Value, json};

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got `{}`: {e}",
            String::from_utf8_lossy(bytes)
        )
    })
}

fn free_tcp_ports<const N: usize>() -> [u16; N] {
    let mut listeners = Vec::with_capacity(N);
    let mut ports = [0u16; N];
    for slot in &mut ports {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        *slot = l.local_addr().unwrap().port();
        listeners.push(l);
    }
    drop(listeners);
    ports
}

/// 1. End-to-end `[[job]]` queue lifecycle:
///    - immediate & delayed enqueue
///    - `dedupeKey` idempotency
///    - exponential backoff retries (`max_retries = 2`) -> Dead Letter Queue (`dead`)
///    - admin DLQ retry (`retry_dead_job`) -> completes once downstream recovers
///    - cancellation of a pending delayed job
#[tokio::test]
async fn job_queue_enqueue_delay_dedupe_retries_dlq_and_cancel() {
    let toml = r#"
[app]
name = "jobs-demo"
version = 1

[outbound.mailer]
url = "https://mail.example.test"
methods = ["POST"]
paths = ["/send"]

[[job]]
name = "send_email"
handler = "handlers/jobs.ts#sendEmail"
max_retries = 2
backoff_ms = 1000
max_backoff_ms = 10000
concurrency = 2

[[route]]
path = "/enqueue"
method = "POST"
auth = "none"
handler = "handlers/jobs.ts#enqueueRoute"

[[route]]
path = "/jobs/{id}"
method = "GET"
auth = "none"
handler = "handlers/jobs.ts#getJobRoute"

[[route]]
path = "/jobs/{id}/cancel"
method = "POST"
auth = "none"
handler = "handlers/jobs.ts#cancelJobRoute"
"#;

    let js = r#"
export function enqueueRoute(req, ctx) {
  const res = ctx.jobs.enqueue("send_email", req.body.payload, {
    delayMs: req.body.delayMs || 0,
    dedupeKey: req.body.dedupeKey || undefined,
  });
  return { status: 202, json: res };
}

export function getJobRoute(req, ctx) {
  const job = ctx.jobs.get(req.params.id);
  if (!job) return { status: 404, json: { error: "not found" } };
  return { status: 200, json: job };
}

export function cancelJobRoute(req, ctx) {
  const ok = ctx.jobs.cancel(req.params.id);
  return { status: 200, json: { cancelled: ok } };
}

export function sendEmail(req, ctx) {
  const resp = ctx.fetch("mailer", "POST", "/send", { body: req.body });
  if (resp.status >= 500) {
    return { status: 500, json: { error: "mailer down" } };
  }
  return { status: 200, json: { sentTo: req.body.to, attempt: req.context.attempts } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/jobs.ts", js);

    let sim = SimBox::start(&src, "bebox.toml", 101).expect("SimBox start");

    // Configure outbound mock: succeed for "ok@test", fail 503 for "flaky@test" while counter < 3.
    let flaky_fail_until = Arc::new(AtomicUsize::new(3));
    let flaky_calls = Arc::new(AtomicUsize::new(0));
    let fail_limit = Arc::clone(&flaky_fail_until);
    let calls_ref = Arc::clone(&flaky_calls);
    sim.outbound.set_responder(move |_url, _hdrs, req| {
        let to = req
            .body
            .as_ref()
            .and_then(|b| b.get("to"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if to == "flaky@test" {
            let n = calls_ref.fetch_add(1, Ordering::SeqCst);
            if n < fail_limit.load(Ordering::SeqCst) {
                return Ok(OutboundResponse {
                    status: 503,
                    headers: BTreeMap::new(),
                    multi_headers: Vec::new(),
                    body: json!({ "error": "temporary outage" }),
                    body_base64: None,
                });
            }
        }
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            body: json!({ "ok": true }),
            body_base64: None,
        })
    });

    // 1. Deduplication check: enqueueing twice with the same dedupeKey returns the same job ID.
    let r1 = sim
        .send(
            "POST",
            "/enqueue",
            &[],
            Some(json!({ "payload": { "to": "ok@test" }, "dedupeKey": "welcome-1" })),
        )
        .await;
    assert_eq!(r1.status.as_u16(), 202);
    let j1 = parse_json(&r1.body);
    let j1_id = j1["id"].as_str().unwrap().to_string();
    assert_eq!(j1["deduplicated"], false);

    let r2 = sim
        .send(
            "POST",
            "/enqueue",
            &[],
            Some(json!({ "payload": { "to": "ok@test" }, "dedupeKey": "welcome-1" })),
        )
        .await;
    let j2 = parse_json(&r2.body);
    assert_eq!(j2["id"], j1_id);
    assert_eq!(j2["deduplicated"], true);

    // Drain scheduler -> job runs exactly once and marks `done`.
    let rep = sim.drain_scheduler().unwrap();
    assert_eq!(rep.jobs_completed, 1);
    let status_resp = sim.send("GET", &format!("/jobs/{j1_id}"), &[], None).await;
    let job_doc = parse_json(&status_resp.body);
    assert_eq!(job_doc["status"], "done");
    assert_eq!(job_doc["result"]["sentTo"], "ok@test");

    // 2. Delayed job + cancellation.
    let r_delay = sim
        .send(
            "POST",
            "/enqueue",
            &[],
            Some(json!({ "payload": { "to": "delayed@test" }, "delayMs": 5000 })),
        )
        .await;
    let delay_id = parse_json(&r_delay.body)["id"]
        .as_str()
        .unwrap()
        .to_string();

    let r_cancel = sim
        .send(
            "POST",
            "/enqueue",
            &[],
            Some(json!({ "payload": { "to": "cancel@test" }, "delayMs": 5000 })),
        )
        .await;
    let cancel_id = parse_json(&r_cancel.body)["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Cancel the second delayed job before it runs.
    let c_resp = sim
        .send("POST", &format!("/jobs/{cancel_id}/cancel"), &[], None)
        .await;
    assert_eq!(parse_json(&c_resp.body)["cancelled"], true);

    // At +4000ms nothing should fire yet.
    assert_eq!(sim.advance_and_drain(4000).unwrap().jobs_completed, 0);
    // At +1000ms (total +5000ms) only the non-cancelled delayed job runs!
    assert_eq!(sim.advance_and_drain(1000).unwrap().jobs_completed, 1);
    assert_eq!(
        sim.engine.system_db.get_job(&delay_id).unwrap().status,
        JobStatus::Done
    );
    assert_eq!(
        sim.engine.system_db.get_job(&cancel_id).unwrap().status,
        JobStatus::Cancelled
    );

    // 3. Exponential backoff retries -> DLQ (`dead`) -> manual retry succeeds!
    let r_flaky = sim
        .send(
            "POST",
            "/enqueue",
            &[],
            Some(json!({ "payload": { "to": "flaky@test" } })),
        )
        .await;
    let flaky_id = parse_json(&r_flaky.body)["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Attempt 1 fails -> backoff = 1000ms (status = Pending).
    assert_eq!(sim.drain_scheduler().unwrap().jobs_failed, 1);
    let j = sim.engine.system_db.get_job(&flaky_id).unwrap();
    assert_eq!(j.status, JobStatus::Pending);
    assert_eq!(j.attempts, 1);

    // +500ms: not due yet.
    assert_eq!(sim.advance_and_drain(500).unwrap().total_work(), 0);
    // +500ms (1000ms elapsed): Attempt 2 fails -> backoff = 2000ms.
    assert_eq!(sim.advance_and_drain(500).unwrap().jobs_failed, 1);
    let j = sim.engine.system_db.get_job(&flaky_id).unwrap();
    assert_eq!(j.status, JobStatus::Pending);
    assert_eq!(j.attempts, 2);

    // +1500ms: not due yet; +500ms (2000ms elapsed): Attempt 3 fails -> exhausted -> `Dead`!
    assert_eq!(sim.advance_and_drain(1500).unwrap().total_work(), 0);
    assert_eq!(sim.advance_and_drain(500).unwrap().jobs_failed, 1);
    let j = sim.engine.system_db.get_job(&flaky_id).unwrap();
    assert_eq!(j.status, JobStatus::Dead);
    assert_eq!(j.attempts, 3);

    // Now downstream recovers (4th call succeeds); operator replays DLQ job!
    let retried = sim
        .engine
        .system_db
        .retry_dead_job(&flaky_id, sim.clock.now_ms())
        .unwrap();
    assert!(retried);
    assert_eq!(sim.drain_scheduler().unwrap().jobs_completed, 1);
    let j = sim.engine.system_db.get_job(&flaky_id).unwrap();
    assert_eq!(j.status, JobStatus::Done);
}

/// 2. Atomic SQL transactional outbox (`tx.enqueue` inside `ctx.sql.tx`):
///    - Rollback discards BOTH the SQL write AND the staged job (zero phantom jobs!)
///    - Commit persists BOTH atomically and executes the job
///    - Crash between SQL commit and `SystemDb` drain recovers the job on restart via `__bebox_outbox`
#[tokio::test]
async fn sql_transactional_outbox_commit_rollback_and_crash_recovery() {
    let toml = r#"
[app]
name = "outbox-demo"
version = 1

[sql]
dir = "data/sql"
schema_sql = """
CREATE TABLE orders (
    id INT PRIMARY KEY,
    item TEXT NOT NULL,
    status TEXT NOT NULL
);
"""

[[job]]
name = "fulfill_order"
handler = "handlers/outbox.ts#fulfillOrder"

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/outbox.ts#createOrder"

[[route]]
path = "/orders"
method = "GET"
auth = "none"
handler = "handlers/outbox.ts#listOrders"
"#;

    let js = r#"
export function createOrder(req, ctx) {
  const { id, item, failAfterEnqueue } = req.body;
  try {
    const staged = ctx.sql.tx((tx) => {
      tx.exec("INSERT INTO orders (id, item, status) VALUES ($1, $2, 'pending')", [id, item]);
      const job = tx.enqueue("fulfill_order", { orderId: id }, { dedupeKey: "order-" + id });
      if (failAfterEnqueue) {
        throw new Error("simulated app failure before commit");
      }
      return job;
    });
    return { status: 201, json: { id, job: staged } };
  } catch (e) {
    return { status: 400, json: { rolledBack: true, error: String(e.message || e) } };
  }
}

export function listOrders(_req, ctx) {
  const res = ctx.sql.query("SELECT id, item, status FROM orders ORDER BY id");
  return { status: 200, json: { rows: res.rows } };
}

export function fulfillOrder(req, ctx) {
  ctx.sql.exec("UPDATE orders SET status = 'fulfilled' WHERE id = $1", [req.body.orderId]);
  return { status: 200, json: { fulfilled: req.body.orderId } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/outbox.ts", js);

    let sim = SimBox::start(&src, "bebox.toml", 202).expect("SimBox start");

    // 1. Transaction throws AFTER `tx.enqueue` -> BOTH SQL row AND job MUST roll back!
    let r_fail = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 1, "item": "ghost", "failAfterEnqueue": true })),
        )
        .await;
    assert_eq!(r_fail.status.as_u16(), 400);
    assert_eq!(sim.drain_scheduler().unwrap().total_work(), 0);
    assert!(sim.engine.system_db.list_jobs(None, None).is_empty());
    let orders = parse_json(&sim.send("GET", "/orders", &[], None).await.body);
    assert_eq!(orders["rows"].as_array().unwrap().len(), 0);

    // 2. Transaction commits -> SQL row AND outbox job both land; scheduler fulfills the order!
    let r_ok = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 2, "item": "keyboard", "failAfterEnqueue": false })),
        )
        .await;
    assert_eq!(r_ok.status.as_u16(), 201);
    assert_eq!(sim.drain_scheduler().unwrap().jobs_completed, 1);

    let orders = parse_json(&sim.send("GET", "/orders", &[], None).await.body);
    assert_eq!(orders["rows"].as_array().unwrap().len(), 1);
    assert_eq!(orders["rows"][0]["status"], "fulfilled");

    // 3. Simulate a hard crash right after `rodedb` committed an order + `__bebox_outbox` row,
    //    BEFORE `SystemDb` received the enqueue!
    {
        let sql = sim.engine.sql.as_ref().unwrap();
        let mut tx = sql.begin_tx(false);
        tx.query_sql_json(
            "INSERT INTO orders (id, item, status) VALUES ($1, $2, 'pending')",
            &[json!(3), json!("monitor")],
        )
        .unwrap();
        tx.insert_outbox(&bebox_runtime::sql_bridge::OutboxEntry {
            id: "job_crash_recovered_3".to_string(),
            queue: "fulfill_order".to_string(),
            payload: json!({ "orderId": 3 }),
            run_at_ms: sim.clock.now_ms(),
            dedupe_key: Some("order-3".to_string()),
            cartridge_version: 1,
            created_at_ms: sim.clock.now_ms(),
        })
        .unwrap();
        tx.commit().unwrap();
    }
    // Verify `SystemDb` does NOT have the job yet, while `__bebox_outbox` has 1 durable row.
    assert!(
        sim.engine
            .system_db
            .get_job("job_crash_recovered_3")
            .is_none()
    );

    // Hard crash & restart against the exact same simulated disks!
    let dir = sim.dir.clone();
    let sys_dir = sim.sys_dir.clone();
    let sql_dir = sim.sql_dir.clone();
    let clock = Arc::clone(&sim.clock);
    let outbound = Arc::clone(&sim.outbound);
    drop(sim);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        202,
        dir,
        sys_dir,
        Some(sql_dir),
        clock,
        outbound,
    )
    .expect("restart SimBox");

    let rep = sim2.drain_scheduler().unwrap();
    assert_eq!(rep.outbox_drained, 1);
    assert_eq!(rep.jobs_completed, 1);
    assert!(
        sim2.engine
            .sql
            .as_ref()
            .unwrap()
            .list_outbox(10)
            .unwrap()
            .is_empty()
    );

    let orders2 = parse_json(&sim2.send("GET", "/orders", &[], None).await.body);
    assert_eq!(orders2["rows"].as_array().unwrap().len(), 2);
    assert_eq!(orders2["rows"][1]["id"], 3);
    assert_eq!(orders2["rows"][1]["status"], "fulfilled");
}

/// 3. `[[cron]]` schedules:
///    - direct handler target, `[[job]]` target, and `[[workflow]]` target
///    - `misfire = "skip"` vs `misfire = "catch_up"` across simulated downtime
#[tokio::test]
async fn cron_schedules_misfire_policies_and_targets() {
    let toml = r#"
[app]
name = "cron-demo"
version = 1

[sql]
dir = "data/sql"
schema_sql = """
CREATE TABLE ticks (
    id INT PRIMARY KEY,
    kind TEXT NOT NULL,
    at_ms INT NOT NULL
);
"""

[[job]]
name = "cron_job_worker"
handler = "handlers/crons.ts#onJob"

[[workflow]]
name = "cron_wf"
handler = "handlers/crons.ts#onWorkflow"

[[cron]]
name = "direct_tick"
schedule = "@every 10s"
handler = "handlers/crons.ts#onDirect"
misfire = "skip"

[[cron]]
name = "skip_job_cron"
schedule = "@every 15s"
job = "cron_job_worker"
misfire = "skip"

[[cron]]
name = "catchup_wf_cron"
schedule = "@every 15s"
workflow = "cron_wf"
misfire = "catch_up"

[[route]]
path = "/ticks"
method = "GET"
auth = "none"
handler = "handlers/crons.ts#listTicks"
"#;

    let js = r#"
function recordTick(ctx, kind) {
  const id = Math.floor(ctx.rand() % 1000000000);
  ctx.sql.exec("INSERT INTO ticks (id, kind, at_ms) VALUES ($1, $2, $3)", [id, kind, ctx.nowMs()]);
}

export function onDirect(_req, ctx) {
  recordTick(ctx, "direct");
  return { status: 200, json: { ok: true } };
}

export function onJob(_req, ctx) {
  recordTick(ctx, "job");
  return { status: 200, json: { ok: true } };
}

export function onWorkflow(_req, ctx) {
  recordTick(ctx, "workflow");
  return { status: 200, json: { ok: true } };
}

export function listTicks(_req, ctx) {
  const res = ctx.sql.query("SELECT kind, at_ms FROM ticks ORDER BY at_ms, kind");
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/crons.ts", js);

    let sim = SimBox::start(&src, "bebox.toml", 303).expect("SimBox start");

    // Initial boot anchors next_run_ms strictly in the future (0 immediate fires).
    assert_eq!(sim.drain_scheduler().unwrap().crons_fired, 0);

    // Advance 10s -> only `direct_tick` fires.
    let rep1 = sim.advance_and_drain(10_000).unwrap();
    assert_eq!(rep1.crons_fired, 1);

    // Now simulate 60s of downtime without ticking!
    // Both `skip_job_cron` (every 15s, misfire=skip) and `catchup_wf_cron` (every 15s, misfire=catch_up)
    // missed multiple intervals.
    let rep2 = sim.advance_and_drain(60_000).unwrap();
    // Only `catchup_wf_cron` should fire (1 catch-up run); `direct_tick` and `skip_job_cron` skip!
    assert_eq!(rep2.crons_fired, 1);
    assert_eq!(rep2.workflows_completed, 1);
    assert_eq!(rep2.jobs_completed, 0);

    // Advance 15s cleanly -> both `skip_job_cron` and `catchup_wf_cron` fire on schedule!
    // (`direct_tick` had next at +10s so at +15s it is not multiple intervals behind, so it also fires once.)
    let rep3 = sim.advance_and_drain(15_000).unwrap();
    assert_eq!(rep3.crons_fired, 3);
    assert_eq!(rep3.jobs_completed, 1);
    assert_eq!(rep3.workflows_completed, 1);

    let ticks = parse_json(&sim.send("GET", "/ticks", &[], None).await.body);
    let kinds: Vec<&str> = ticks["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds.iter().filter(|&&k| k == "direct").count(), 2);
    assert_eq!(kinds.iter().filter(|&&k| k == "job").count(), 1);
    assert_eq!(kinds.iter().filter(|&&k| k == "workflow").count(), 2);
}

/// 4. Multi-step Durable Workflows (`ctx.journal` + `ctx.workflow.sleep` + `ctx.workflow.waitEvent`):
///    - crash & restart mid-sleep replays journaled side effects WITHOUT double-firing outbound fetch!
///    - external signal wakes `WaitingEvent` workflow to completion
///    - signal-before-wait (pre-buffered) resolves immediately without suspending
///    - `waitEvent` timeout expires deterministically when no signal arrives
#[tokio::test]
async fn durable_workflow_journal_sleep_wait_event_timeout_and_crash_restart() {
    let toml = r#"
[app]
name = "workflow-demo"
version = 1

[outbound.payments]
url = "https://pay.example.test"
methods = ["POST"]
paths = ["/charge"]

[[workflow]]
name = "approval_flow"
handler = "handlers/wf.ts#approvalFlow"
max_retries = 3

[[route]]
path = "/wf/start"
method = "POST"
auth = "none"
handler = "handlers/wf.ts#startRoute"

[[route]]
path = "/wf/{id}/signal"
method = "POST"
auth = "none"
handler = "handlers/wf.ts#signalRoute"

[[route]]
path = "/wf/{id}"
method = "GET"
auth = "none"
handler = "handlers/wf.ts#getRoute"
"#;

    let js = r#"
export function startRoute(req, ctx) {
  const res = ctx.workflows.start("approval_flow", req.body, { id: req.body.runId });
  return { status: 202, json: res };
}

export function signalRoute(req, ctx) {
  const res = ctx.workflows.signal(req.params.id, req.body.event, req.body.payload);
  return { status: 200, json: res };
}

export function getRoute(req, ctx) {
  const wf = ctx.workflows.get(req.params.id);
  if (!wf) return { status: 404, json: { error: "not found" } };
  return { status: 200, json: wf };
}

export function approvalFlow(req, ctx) {
  const charge = ctx.journal("charge_card", () => {
    const r = ctx.fetch("payments", "POST", "/charge", { body: { amount: req.body.amount } });
    return { status: r.status, txId: r.body.txId };
  });

  ctx.workflow.sleep("cooling_off", "30s");

  const approval = ctx.workflow.waitEvent("approved", { timeout: "2m" });
  if (approval.timedOut) {
    return { status: 200, json: { outcome: "timed_out", txId: charge.txId } };
  }

  return {
    status: 200,
    json: {
      outcome: "approved",
      txId: charge.txId,
      approver: approval.payload.by,
    },
  };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/wf.ts", js);

    let sim = SimBox::start(&src, "bebox.toml", 404).expect("SimBox start");
    sim.outbound.set_responder(|_url, _hdrs, _req| {
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            body: json!({ "txId": "ch_001" }),
            body_base64: None,
        })
    });

    // A) Start run `wf-1` -> Step 1 fires payment ONCE, then suspends in Sleeping for 30s.
    let s1 = sim
        .send(
            "POST",
            "/wf/start",
            &[],
            Some(json!({ "runId": "wf-1", "amount": 4200 })),
        )
        .await;
    assert_eq!(s1.status.as_u16(), 202);
    assert_eq!(sim.drain_scheduler().unwrap().workflows_suspended, 1);
    assert_eq!(sim.outbound.calls().len(), 1);
    assert_eq!(
        sim.engine.system_db.get_workflow("wf-1").unwrap().status,
        WorkflowStatus::Sleeping
    );

    // Hard crash & restart `SimBox` on the exact same disks while `wf-1` is asleep!
    let dir = sim.dir.clone();
    let sys_dir = sim.sys_dir.clone();
    let sql_dir = sim.sql_dir.clone();
    let clock = Arc::clone(&sim.clock);
    let outbound = Arc::clone(&sim.outbound);
    drop(sim);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        404,
        dir,
        sys_dir,
        Some(sql_dir),
        clock,
        outbound,
    )
    .expect("restart SimBox");

    // Advance 30s -> wakes, replays `charge_card` from journal (NO 2nd payment call!), parks in `WaitingEvent`.
    assert_eq!(
        sim2.advance_and_drain(30_000).unwrap().workflows_suspended,
        1
    );
    assert_eq!(
        sim2.outbound.calls().len(),
        1,
        "journaled payment call must NOT fire twice across crash+restart"
    );
    let wf1 = sim2.engine.system_db.get_workflow("wf-1").unwrap();
    assert_eq!(wf1.status, WorkflowStatus::WaitingEvent);
    assert_eq!(wf1.waiting_event.as_deref(), Some("approved"));

    // Send external approval signal -> workflow completes!
    let sig = sim2
        .send(
            "POST",
            "/wf/wf-1/signal",
            &[],
            Some(json!({ "event": "approved", "payload": { "by": "alice" } })),
        )
        .await;
    assert_eq!(sig.status.as_u16(), 200);
    assert_eq!(sim2.drain_scheduler().unwrap().workflows_completed, 1);

    let final_wf = parse_json(&sim2.send("GET", "/wf/wf-1", &[], None).await.body);
    assert_eq!(final_wf["status"], "completed");
    assert_eq!(final_wf["output"]["outcome"], "approved");
    assert_eq!(final_wf["output"]["approver"], "alice");
    assert_eq!(final_wf["output"]["txId"], "ch_001");
    assert_eq!(sim2.outbound.calls().len(), 1);

    // B) Signal-before-wait: signal arrives while `wf-2` is still sleeping!
    let _ = sim2
        .send(
            "POST",
            "/wf/start",
            &[],
            Some(json!({ "runId": "wf-2", "amount": 900 })),
        )
        .await;
    assert_eq!(sim2.drain_scheduler().unwrap().workflows_suspended, 1);
    // Signal arrives BEFORE `waitEvent` is ever reached!
    let _ = sim2
        .send(
            "POST",
            "/wf/wf-2/signal",
            &[],
            Some(json!({ "event": "approved", "payload": { "by": "early-bob" } })),
        )
        .await;
    // Advance past 30s sleep -> immediately consumes pre-buffered signal and completes in one pass!
    assert_eq!(
        sim2.advance_and_drain(30_000).unwrap().workflows_completed,
        1
    );
    let wf2 = parse_json(&sim2.send("GET", "/wf/wf-2", &[], None).await.body);
    assert_eq!(wf2["status"], "completed");
    assert_eq!(wf2["output"]["approver"], "early-bob");

    // C) Timeout path: `wf-3` sleeps 30s, waits 2m with no signal -> completes with `timed_out`.
    let _ = sim2
        .send(
            "POST",
            "/wf/start",
            &[],
            Some(json!({ "runId": "wf-3", "amount": 500 })),
        )
        .await;
    assert_eq!(sim2.drain_scheduler().unwrap().workflows_suspended, 1);
    assert_eq!(
        sim2.advance_and_drain(30_000).unwrap().workflows_suspended,
        1
    );
    // 1 minute elapsed -> still waiting.
    assert_eq!(sim2.advance_and_drain(60_000).unwrap().total_work(), 0);
    // 2nd minute elapsed -> timeout fires and completes!
    assert_eq!(
        sim2.advance_and_drain(60_000).unwrap().workflows_completed,
        1
    );
    let wf3 = parse_json(&sim2.send("GET", "/wf/wf-3", &[], None).await.body);
    assert_eq!(wf3["status"], "completed");
    assert_eq!(wf3["output"]["outcome"], "timed_out");
}

/// 5. Cartridge version pinning:
///    An in-flight sleeping v1 workflow finishes on Cartridge v1 even after Cartridge v2 is deployed,
///    while a newly started workflow runs on Cartridge v2!
#[tokio::test]
async fn durable_workflow_pinned_to_cartridge_v1_across_live_v2_deploy() {
    let toml = r#"
[app]
name = "wf-pinning"
version = 1

[[workflow]]
name = "release_flow"
handler = "handlers/wf.ts#run"

[[route]]
path = "/start"
method = "POST"
auth = "none"
handler = "handlers/wf.ts#start"
"#;

    let js_v1 = r#"
export function start(req, ctx) {
  return { status: 202, json: ctx.workflows.start("release_flow", req.body, { id: req.body.id }) };
}
export function run(req, ctx) {
  ctx.workflow.sleep("pause", "10s");
  return { status: 200, json: { release: "v1", tag: req.body.tag } };
}
"#;

    let src_v1 = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/wf.ts", js_v1);
    let sim = SimBox::start(&src_v1, "bebox.toml", 505).expect("SimBox start");

    // Start v1 workflow and let it enter `Sleeping`.
    let _ = sim
        .send(
            "POST",
            "/start",
            &[],
            Some(json!({ "id": "run-v1", "tag": "alpha" })),
        )
        .await;
    assert_eq!(sim.drain_scheduler().unwrap().workflows_suspended, 1);

    // Pack and hot-deploy Cartridge v2!
    let mut c2 = pack_cartridge(&src_v1, "bebox.toml", 2, sim.clock.now_ms()).unwrap();
    c2.modules.insert(
        "handlers/wf.ts".into(),
        js_v1
            .replace(r#"release: "v1""#, r#"release: "v2""#)
            .into_bytes(),
    );
    sim.engine
        .apply_cartridge_op(1, CartridgeOp::Deploy(c2))
        .expect("deploy v2");
    assert_eq!(sim.engine.active_version(), 2);

    // Start a v2 workflow while `run-v1` is still asleep.
    let _ = sim
        .send(
            "POST",
            "/start",
            &[],
            Some(json!({ "id": "run-v2", "tag": "beta" })),
        )
        .await;
    assert_eq!(sim.drain_scheduler().unwrap().workflows_suspended, 1);

    // Advance 10s -> BOTH workflows wake and finish on their respective pinned Cartridge versions!
    assert_eq!(
        sim.advance_and_drain(10_000).unwrap().workflows_completed,
        2
    );

    let w1 = sim
        .engine
        .system_db
        .get_workflow("run-v1")
        .unwrap()
        .to_json();
    let w2 = sim
        .engine
        .system_db
        .get_workflow("run-v2")
        .unwrap()
        .to_json();
    assert_eq!(w1["cartridge_version"], 1);
    assert_eq!(w1["output"]["release"], "v1");
    assert_eq!(w2["cartridge_version"], 2);
    assert_eq!(w2["output"]["release"], "v2");
}

/// 6. Multi-node TCP Raft cluster (`BeboxClusterNode`):
///    - Follower ticks are strict no-ops (`is_leader() == false`) so crons & jobs never double-fire
///    - Leader enqueues & runs jobs + sleeps workflows, replicating all `SystemDb` state to followers (RPO=0)
#[tokio::test]
async fn raft_cluster_leader_only_scheduler_and_rpo0_replication() {
    let toml = r#"
[app]
name = "raft-jobs"
version = 1

[[job]]
name = "audit"
handler = "handlers/jobs.ts#runAudit"

[[cron]]
name = "heartbeat"
schedule = "@every 5s"
job = "audit"

[[workflow]]
name = "onboarding"
handler = "handlers/jobs.ts#onboard"
"#;

    let js = r#"
export function runAudit(req, _ctx) {
  return { status: 200, json: { audited: req.body } };
}
export function onboard(req, ctx) {
  ctx.workflow.sleep("wait", "60s");
  return { status: 200, json: { welcomed: req.body.user } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/jobs.ts", js);

    let base_tmp = std::env::temp_dir().join(format!(
        "bebox-raft-jobs-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base_tmp);

    let sys_ports = free_tcp_ports::<3>();
    let all_peers: Vec<ClusterPeer> = (0..3)
        .map(|i| ClusterPeer {
            id: (i + 1) as u64,
            addr: format!("127.0.0.1:{}", sys_ports[i]),
            state_addr: None,
            url: format!("http://127.0.0.1:{}", 29200 + i),
        })
        .collect();

    let shared_clock = Arc::new(SimClock::new(1_700_000_000_000));
    let mut engines = Vec::new();
    let mut nodes = Vec::new();
    for (i, &port) in sys_ports.iter().enumerate() {
        let node_id = (i + 1) as u64;
        let cfg = ClusterConfig {
            node_id,
            listen: format!("127.0.0.1:{port}"),
            state_listen: None,
            auth_token: Some("raft-jobs-psk".into()),
            read_consistency: "local".into(),
            forward_to_leader: true,
            compact_threshold: None,
            peers: all_peers.clone(),
        };
        let (eng, node) = BeboxClusterNode::start_node(
            &src,
            "bebox.toml",
            &base_tmp.join(format!("node-{node_id}")),
            &cfg,
            Arc::clone(&shared_clock) as Arc<dyn BoxClock>,
            Arc::new(SystemRng::new()) as Arc<dyn BoxRng>,
            Arc::new(MockOutbound::default()),
            true,
        )
        .expect("start cluster node");
        engines.push(eng);
        nodes.push(node);
    }

    // Wait for `SystemDb` Raft leader election.
    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(pos) = engines.iter().position(|e| e.system_db.is_leader()) {
            break pos;
        }
        assert!(
            Instant::now() < deadline,
            "SystemDb Raft failed to elect leader"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // Enqueue a job and start a workflow on the leader.
    let job_res = engines[leader_idx]
        .enqueue_job("audit", &json!({ "seq": 1 }), 0, Some("audit-1"))
        .expect("leader enqueue");
    let job_id = job_res["id"].as_str().unwrap().to_string();

    let wf_res = engines[leader_idx]
        .start_workflow("onboarding", &json!({ "user": "carol" }), Some("wf-carol"))
        .expect("leader start workflow");
    assert_eq!(wf_res["id"], "wf-carol");

    // Follower ticks MUST be strict no-ops!
    for (idx, eng) in engines.iter().enumerate() {
        if idx != leader_idx {
            assert!(!eng.system_db.is_leader());
            let frep = tick_scheduler_once(eng).unwrap();
            assert_eq!(
                frep.total_work(),
                0,
                "follower must never execute scheduled work"
            );
        }
    }

    // Leader tick executes the job, anchors the cron, and parks the workflow in `Sleeping`.
    let lrep = tick_scheduler_once(&engines[leader_idx]).unwrap();
    assert_eq!(lrep.jobs_completed, 1);
    assert_eq!(lrep.workflows_suspended, 1);

    // Advance virtual clock 5s -> leader fires the cron ONCE and completes its spawned job.
    shared_clock.advance_ms(5_000);
    let lrep2 = tick_scheduler_once(&engines[leader_idx]).unwrap();
    assert_eq!(lrep2.crons_fired, 1);
    assert_eq!(lrep2.jobs_completed, 1);

    // Verify every follower replicated the completed job, cron state, and sleeping workflow (RPO=0)!
    let repl_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let all_synced = engines.iter().all(|e| {
            e.system_db
                .get_job(&job_id)
                .is_some_and(|j| j.status == JobStatus::Done)
                && e.system_db
                    .get_workflow("wf-carol")
                    .is_some_and(|w| w.status == WorkflowStatus::Sleeping)
                && e.system_db
                    .get_cron_state("heartbeat")
                    .is_some_and(|c| c.runs == 1)
        });
        if all_synced {
            break;
        }
        assert!(
            Instant::now() < repl_deadline,
            "followers did not replicate SystemDb jobs/crons/workflows in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Also keep `nodes` alive until verification completes.
    drop(nodes);
    let _ = std::fs::remove_dir_all(&base_tmp);
}

/// 7. Lease expiry recovery: a job left `Running` when a process crashes is automatically
///    reclaimed and completed once `lease_until_ms` elapses after restart.
#[tokio::test]
async fn job_lease_expiry_reclaims_after_simulated_crash() {
    let toml = r#"
[app]
name = "lease-demo"
version = 1

[[job]]
name = "work"
handler = "handlers/work.ts#run"
timeout_ms = 5000
max_retries = 2
"#;
    let js = r#"
export function run(req, _ctx) {
  return { status: 200, json: { done: req.body.n, attempt: req.context.attempts } };
}
"#;
    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/work.ts", js);

    let sim = SimBox::start(&src, "bebox.toml", 707).expect("SimBox start");
    let enq = sim
        .engine
        .enqueue_job("work", &json!({ "n": 42 }), 0, None)
        .unwrap();
    let job_id = enq["id"].as_str().unwrap().to_string();

    // Manually claim the job (simulating a worker that takes a 5s lease and then crashes!).
    let claimed = sim
        .engine
        .system_db
        .claim_due_jobs("work", sim.clock.now_ms(), 5_000, 1, 1)
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(
        sim.engine.system_db.get_job(&job_id).unwrap().status,
        JobStatus::Running
    );

    // Crash & restart!
    let dir = sim.dir.clone();
    let sys_dir = sim.sys_dir.clone();
    let sql_dir = sim.sql_dir.clone();
    let clock = Arc::clone(&sim.clock);
    let outbound = Arc::clone(&sim.outbound);
    drop(sim);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        707,
        dir,
        sys_dir,
        Some(sql_dir),
        clock,
        outbound,
    )
    .unwrap();

    // Before lease expires (+4s): still leased, not reclaimed yet.
    assert_eq!(sim2.advance_and_drain(4_000).unwrap().jobs_completed, 0);
    // At lease expiry (+1s -> 5s total): reclaimed and completed!
    assert_eq!(sim2.advance_and_drain(1_000).unwrap().jobs_completed, 1);
    let row = sim2.engine.system_db.get_job(&job_id).unwrap().to_json();
    assert_eq!(row["status"], "done");
    assert_eq!(row["attempts"], 2);
    assert_eq!(row["result"]["done"], 42);
}

/// 8. Static config validation (`bebox check`) catches invalid cron expressions,
///    duplicate names, and dangling job/workflow references offline.
#[test]
fn config_validation_rejects_invalid_jobs_crons_workflows() {
    // Bad cron expression
    let bad_cron = MemorySource::default()
        .with_text(
            "bebox.toml",
            r#"
[app]
name = "bad"
[[cron]]
name = "c1"
schedule = "99 * * * *"
handler = "h.ts#f"
"#,
        )
        .with_text("h.ts", "export function f() {}");
    assert!(bebox_core::compile_project(&bad_cron, "bebox.toml").is_err());

    // Cron targeting non-existent job
    let bad_target = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "bad"
[[cron]]
name = "c1"
schedule = "@hourly"
job = "does_not_exist"
"#,
    );
    assert!(bebox_core::compile_project(&bad_target, "bebox.toml").is_err());

    // Duplicate workflow name
    let dup_wf = MemorySource::default()
        .with_text(
            "bebox.toml",
            r#"
[app]
name = "bad"
[[workflow]]
name = "w1"
handler = "h.ts#f"
[[workflow]]
name = "w1"
handler = "h.ts#f"
"#,
        )
        .with_text("h.ts", "export function f() {}");
    assert!(bebox_core::compile_project(&dup_wf, "bebox.toml").is_err());
}

/// 9. Verifies the runnable `examples/order-workflows` project end-to-end:
///    - atomic SQL outbox (`POST /orders` -> `send_receipt` job updates `receipt_sent = 1`)
///    - multi-step approval workflow (`POST /orders/1/approval` -> 5s sleep -> signal -> `approved`)
///    - recurring `order_digest` cron (`@every 30s`) populates `digests`
#[tokio::test]
async fn order_workflows_example_end_to_end() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/order-workflows");
    let src = FsSource::new(dir);
    let sim = SimBox::start(&src, "bebox.toml", 909).expect("SimBox start order-workflows");
    let auth = [("x-api-key", "dev-key")];

    // Anchor cron on boot.
    assert_eq!(sim.drain_scheduler().unwrap().crons_fired, 0);

    // 1. Create order 1 -> atomic SQL insert + outbox `send_receipt` job.
    let created = sim
        .send(
            "POST",
            "/orders",
            &auth,
            Some(json!({ "id": 1, "customer": "alice", "total_cents": 15000 })),
        )
        .await;
    assert_eq!(created.status.as_u16(), 201);
    assert_eq!(sim.drain_scheduler().unwrap().jobs_completed, 1);

    let orders = parse_json(&sim.send("GET", "/orders", &auth, None).await.body);
    assert_eq!(orders["orders"][0]["receipt_sent"], 1);
    assert_eq!(orders["orders"][0]["status"], "pending");

    // 2. Start durable approval workflow -> risk_check -> suspends on 5s sleep.
    let started = sim.send("POST", "/orders/1/approval", &auth, None).await;
    assert_eq!(started.status.as_u16(), 202);
    assert_eq!(sim.drain_scheduler().unwrap().workflows_suspended, 1);

    // Advance 5s -> wakes from sleep -> suspends waiting for `approved` signal.
    assert_eq!(sim.advance_and_drain(5_000).unwrap().workflows_suspended, 1);

    // Deliver approval signal -> completes workflow and updates order status to `approved`.
    let approved = sim
        .send(
            "POST",
            "/workflows/approval-order-1/approve",
            &auth,
            Some(json!({ "approver": "bob" })),
        )
        .await;
    assert_eq!(approved.status.as_u16(), 200);
    assert_eq!(sim.drain_scheduler().unwrap().workflows_completed, 1);

    let wf = parse_json(
        &sim.send("GET", "/workflows/approval-order-1", &auth, None)
            .await
            .body,
    );
    assert_eq!(wf["status"], "completed");
    assert_eq!(wf["output"]["outcome"], "approved");
    assert_eq!(wf["output"]["approver"], "bob");
    assert_eq!(wf["output"]["check"]["highValue"], true);

    let orders2 = parse_json(&sim.send("GET", "/orders", &auth, None).await.body);
    assert_eq!(orders2["orders"][0]["status"], "approved");

    // 3. Advance remaining 25s (30s total) -> `order_digest` cron fires!
    assert_eq!(sim.advance_and_drain(25_000).unwrap().crons_fired, 1);
    let digests = parse_json(&sim.send("GET", "/digests", &auth, None).await.body);
    assert_eq!(digests["digests"].as_array().unwrap().len(), 1);
    assert_eq!(digests["digests"][0]["order_count"], 1);
}
