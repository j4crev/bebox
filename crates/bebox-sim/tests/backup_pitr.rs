use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bebox_abi::OutboundResponse;
use bebox_core::JobStatus;
use bebox_core::config::{BackupConfig, ClusterConfig, ClusterPeer, FsSource, MemorySource};
use bebox_runtime::{
    BackupManager, BeboxClusterNode, BoxClock, BoxRng, LocalFsObjectStore, ObjectStore,
    SimObjectStore, SystemRng, derive_encryption_key, load_backup_manifest,
    maybe_auto_restore_on_boot, restore_to_fs, restore_to_sim,
};
use bebox_sim::{MockOutbound, SimBox, SimClock, SimDir, SqlSimDir};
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

fn sim_backup_cfg(encryption_key: Option<&str>) -> BackupConfig {
    BackupConfig {
        enabled: true,
        endpoint: Some("file:///tmp/unused-sim".into()),
        bucket: "sim-bucket".into(),
        region: "auto".into(),
        prefix: Some("prod/app".into()),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        force_path_style: Some(true),
        wal_interval: "5s".into(),
        snapshot_interval: "1h".into(),
        retention_days: 14,
        encryption_key: encryption_key.map(str::to_string),
        auto_restore_if_empty: false,
    }
}

/// 1. Exact Point-in-Time Recovery across `[state]` (`dimedb`), `[sql]` (`rodedb`),
///    and `SystemDb` (jobs/workflows) between two incremental WAL commits.
#[tokio::test]
async fn pitr_exact_timestamp_recovery_across_state_sql_and_system_db() {
    let toml = r#"
[app]
name = "pitr-demo"
version = 1

[state]
dir = "data/state"
preset = "ledger"

[sql]
dir = "data/sql"
schema_sql = """
CREATE TABLE orders (
    id INT PRIMARY KEY,
    note TEXT NOT NULL
);
"""

[[job]]
name = "notify"
handler = "handlers/app.ts#onNotify"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"

[[route]]
path = "/accounts/{id}"
method = "GET"
auth = "none"
handler = "handlers/app.ts#getAccount"

[[route]]
path = "/accounts/{id}/debit"
method = "POST"
auth = "none"
handler = "handlers/app.ts#debitAccount"

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createOrder"

[[route]]
path = "/orders"
method = "GET"
auth = "none"
handler = "handlers/app.ts#listOrders"

[[route]]
path = "/orders/{id}"
method = "DELETE"
auth = "none"
handler = "handlers/app.ts#deleteOrder"
"#;

    let js = r#"
export function createAccount(req, ctx) {
  const res = ctx.state.call("CreateAccount", req.body.reqId, {
    account: req.body.account,
    balance: req.body.balance,
  });
  return { status: 201, json: res };
}
export function getAccount(req, ctx) {
  const row = ctx.state.get("accounts", Number(req.params.id));
  return { status: row ? 200 : 404, json: row || { error: "not found" } };
}
export function debitAccount(req, ctx) {
  const res = ctx.state.call("Debit", req.body.reqId, {
    account: Number(req.params.id),
    amount: req.body.amount,
  });
  return { status: 200, json: res };
}
export function createOrder(req, ctx) {
  ctx.sql.exec("INSERT INTO orders (id, note) VALUES ($1, $2)", [req.body.id, req.body.note]);
  let job = null;
  if (req.body.enqueue) {
    job = ctx.jobs.enqueue("notify", { orderId: req.body.id }, { delayMs: 60000 });
  }
  return { status: 201, json: { ok: true, job } };
}
export function deleteOrder(req, ctx) {
  ctx.sql.exec("DELETE FROM orders WHERE id = $1", [Number(req.params.id)]);
  return { status: 200, json: { deleted: Number(req.params.id) } };
}
export function listOrders(_req, ctx) {
  return { status: 200, json: { rows: ctx.sql.query("SELECT id, note FROM orders ORDER BY id").rows } };
}
export function onNotify(req, _ctx) {
  return { status: 200, json: { notified: req.body.orderId } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/app.ts", js);

    let sim = SimBox::start(&src, "bebox.toml", 601).expect("SimBox start");
    let store = Arc::new(SimObjectStore::new());
    let bcfg = sim_backup_cfg(None);
    let mgr = BackupManager::new(
        Arc::clone(&sim.engine),
        bcfg.clone(),
        Arc::clone(&store) as Arc<dyn ObjectStore>,
    )
    .expect("BackupManager");

    // t0: initial account ($500) + order 1 -> base snapshot!
    let _ = sim
        .send(
            "POST",
            "/accounts",
            &[],
            Some(json!({ "reqId": 1, "account": 1001, "balance": 500 })),
        )
        .await;
    let _ = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 1, "note": "first" })),
        )
        .await;
    let rep0 = mgr.tick_once().expect("initial snapshot");
    assert!(rep0.snapshot_taken);

    // t1 (+10s): legitimate debit ($100 -> balance $400) + order 2 + delayed job -> flush WAL!
    sim.advance_ms(10_000);
    let _ = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[],
            Some(json!({ "reqId": 2, "amount": 100 })),
        )
        .await;
    let r_ord2 = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 2, "note": "good-order", "enqueue": true })),
        )
        .await;
    let job_t1_id = parse_json(&r_ord2.body)["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let pitr_target_ms = sim.clock.now_ms();
    let rep1 = mgr.tick_once().expect("wal flush 1");
    assert!(rep1.wal_segments_uploaded >= 3);

    // t2 (+10s): accidental destructive mistake! Debit $350, delete order 1, insert rogue order 999!
    sim.advance_ms(10_000);
    let _ = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[],
            Some(json!({ "reqId": 3, "amount": 350 })),
        )
        .await;
    let _ = sim.send("DELETE", "/orders/1", &[], None).await;
    let _ = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 999, "note": "accidental" })),
        )
        .await;
    let rep2 = mgr.tick_once().expect("wal flush 2");
    assert!(rep2.wal_segments_uploaded >= 2);

    // Confirm live state currently has the mistake ($50, order 1 deleted, order 999 present).
    let live_acct = parse_json(&sim.send("GET", "/accounts/1001", &[], None).await.body);
    assert_eq!(live_acct["balance"], 50);

    // PITR Restore to `pitr_target_ms` (t1) into completely fresh SimDirs!
    let compiled = bebox_core::compile_project(&src, "bebox.toml").unwrap();
    let r_state = SimDir::new(9001);
    let r_sys = SimDir::new(9002);
    let r_sql = SqlSimDir::new(9003);
    let restore_rep = restore_to_sim(
        &compiled,
        store.as_ref(),
        "prod/app",
        None,
        Some(pitr_target_ms),
        r_state.clone(),
        r_sys.clone(),
        r_sql.clone(),
    )
    .expect("PITR restore");
    assert_eq!(restore_rep.state_wal_replayed, 1);
    assert_eq!(restore_rep.sql_wal_replayed, 1);

    let restored = SimBox::start_with_state(
        &src,
        "bebox.toml",
        601,
        r_state,
        r_sys,
        Some(r_sql),
        Arc::clone(&sim.clock),
        Arc::new(MockOutbound::new()),
    )
    .expect("boot restored SimBox");

    // Account balance MUST be $400 (t1), NOT $50 (t2)!
    let acct = parse_json(&restored.send("GET", "/accounts/1001", &[], None).await.body);
    assert_eq!(acct["balance"], 400);

    // Orders MUST be [1, 2] — order 1 recovered, order 999 gone!
    let orders = parse_json(&restored.send("GET", "/orders", &[], None).await.body);
    let ids: Vec<i64> = orders["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![1, 2]);

    // SystemDb MUST contain the delayed job enqueued at t1!
    assert_eq!(
        restored
            .engine
            .system_db
            .get_job(&job_t1_id)
            .unwrap()
            .status,
        JobStatus::Pending
    );
}

/// 2. Client-side ChaCha20-Poly1305 AEAD encryption + wrong-key & tamper rejection.
#[tokio::test]
async fn encrypted_backup_aead_roundtrip_wrong_key_and_tamper_rejection() {
    let toml = r#"
[app]
name = "enc-demo"
version = 1

[sql]
dir = "data/sql"
schema_sql = "CREATE TABLE secrets (id INT PRIMARY KEY, secret TEXT NOT NULL);"

[[route]]
path = "/secrets"
method = "POST"
auth = "none"
handler = "handlers/s.ts#putSecret"

[[route]]
path = "/secrets"
method = "GET"
auth = "none"
handler = "handlers/s.ts#listSecrets"
"#;
    let js = r#"
export function putSecret(req, ctx) {
  ctx.sql.exec("INSERT INTO secrets (id, secret) VALUES ($1, $2)", [req.body.id, req.body.secret]);
  return { status: 201, json: { ok: true } };
}
export function listSecrets(_req, ctx) {
  return { status: 200, json: { rows: ctx.sql.query("SELECT id, secret FROM secrets").rows } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/s.ts", js);
    let sim = SimBox::start(&src, "bebox.toml", 602).unwrap();
    let store = Arc::new(SimObjectStore::new());
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let bcfg = sim_backup_cfg(Some(key_hex));
    let mgr = BackupManager::new(
        Arc::clone(&sim.engine),
        bcfg,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
    )
    .unwrap();

    let marker = "TOP_SECRET_MARKER_VALUE_98765";
    let _ = sim
        .send(
            "POST",
            "/secrets",
            &[],
            Some(json!({ "id": 1, "secret": marker })),
        )
        .await;
    let (snap, _) = mgr.take_snapshot_now().unwrap();
    assert!(snap.encrypted);

    // Ensure plaintext marker NEVER appears in any raw uploaded object!
    for k in store.keys() {
        let raw = store.get_raw(&k).unwrap();
        assert!(
            !raw.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "plaintext secret leaked into object `{k}`!"
        );
    }

    let compiled = bebox_core::compile_project(&src, "bebox.toml").unwrap();
    let good_key = derive_encryption_key(key_hex);
    let bad_key = derive_encryption_key("wrong-passphrase");

    // No key -> rejected.
    assert!(
        restore_to_sim(
            &compiled,
            store.as_ref(),
            "prod/app",
            None,
            None,
            SimDir::new(1),
            SimDir::new(2),
            SqlSimDir::new(3),
        )
        .is_err()
    );
    // Wrong key -> rejected.
    assert!(
        restore_to_sim(
            &compiled,
            store.as_ref(),
            "prod/app",
            Some(&bad_key),
            None,
            SimDir::new(4),
            SimDir::new(5),
            SqlSimDir::new(6),
        )
        .is_err()
    );
    // Good key -> succeeds!
    let r_state = SimDir::new(7);
    let r_sys = SimDir::new(8);
    let r_sql = SqlSimDir::new(9);
    restore_to_sim(
        &compiled,
        store.as_ref(),
        "prod/app",
        Some(&good_key),
        None,
        r_state.clone(),
        r_sys.clone(),
        r_sql.clone(),
    )
    .expect("restore with valid key");

    let restored = SimBox::start_with_state(
        &src,
        "bebox.toml",
        602,
        r_state,
        r_sys,
        Some(r_sql),
        Arc::clone(&sim.clock),
        Arc::new(MockOutbound::new()),
    )
    .unwrap();
    let rows = parse_json(&restored.send("GET", "/secrets", &[], None).await.body);
    assert_eq!(rows["rows"][0]["secret"], marker);

    // Tamper 1 byte in `sql.snap.bin` -> AEAD rejects restore!
    let sql_snap_key = store
        .keys()
        .into_iter()
        .find(|k| k.ends_with("sql.snap.bin"))
        .unwrap();
    let raw_len = store.get_raw(&sql_snap_key).unwrap().len();
    assert!(store.tamper_byte(&sql_snap_key, raw_len - 5));
    assert!(
        restore_to_sim(
            &compiled,
            store.as_ref(),
            "prod/app",
            Some(&good_key),
            None,
            SimDir::new(10),
            SimDir::new(11),
            SqlSimDir::new(12),
        )
        .is_err()
    );
}

/// 3. Restoring onto a brand-new host resumes sleeping `[[workflow]]` runs (with journaled
///    side effects intact so external APIs do NOT double-fire!) and pending `[[job]]` records.
#[tokio::test]
async fn restore_resumes_sleeping_workflow_and_pending_job_on_fresh_host() {
    let toml = r#"
[app]
name = "wf-dr"
version = 1

[outbound.pay]
url = "https://pay.example.test"
methods = ["POST"]
paths = ["/charge"]

[[job]]
name = "receipt"
handler = "handlers/dr.ts#sendReceipt"

[[workflow]]
name = "checkout_flow"
handler = "handlers/dr.ts#checkoutFlow"

[[route]]
path = "/start"
method = "POST"
auth = "none"
handler = "handlers/dr.ts#start"

[[route]]
path = "/signal"
method = "POST"
auth = "none"
handler = "handlers/dr.ts#signal"
"#;
    let js = r#"
export function start(req, ctx) {
  const wf = ctx.workflows.start("checkout_flow", req.body, { id: "wf-dr-1" });
  const job = ctx.jobs.enqueue("receipt", { id: 1 }, { delayMs: 60000 });
  return { status: 202, json: { wf, job } };
}
export function signal(req, ctx) {
  return { status: 200, json: ctx.workflows.signal("wf-dr-1", "shipped", req.body) };
}
export function sendReceipt(req, _ctx) {
  return { status: 200, json: { receiptFor: req.body.id } };
}
export function checkoutFlow(req, ctx) {
  const ch = ctx.journal("charge", () => ctx.fetch("pay", "POST", "/charge", { body: req.body }).body);
  ctx.workflow.sleep("wait_1m", "60s");
  const ev = ctx.workflow.waitEvent("shipped", { timeout: "10m" });
  return { status: 200, json: { tx: ch.tx, tracking: ev.payload.tracking } };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/dr.ts", js);
    let sim = SimBox::start(&src, "bebox.toml", 603).unwrap();
    let shared_outbound = Arc::new(MockOutbound::new());
    shared_outbound.set_responder(|_, _, _| {
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            body: json!({ "tx": "tx_once_only" }),
            body_base64: None,
        })
    });
    // Use sim.outbound responder directly too.
    sim.outbound.set_responder(|_, _, _| {
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            body: json!({ "tx": "tx_once_only" }),
            body_base64: None,
        })
    });

    let store = Arc::new(SimObjectStore::new());
    let mgr = BackupManager::new(
        Arc::clone(&sim.engine),
        sim_backup_cfg(None),
        Arc::clone(&store) as Arc<dyn ObjectStore>,
    )
    .unwrap();

    // Start workflow + delayed job; let workflow charge ONCE and enter Sleeping.
    let r = sim
        .send("POST", "/start", &[], Some(json!({ "amount": 9900 })))
        .await;
    let job_id = parse_json(&r.body)["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sim.drain_scheduler().unwrap().workflows_suspended, 1);
    assert_eq!(sim.outbound.calls().len(), 1);

    // Back up to object store!
    let _ = mgr.take_snapshot_now().unwrap();

    // Restore onto a brand-new host (fresh SimDirs, fresh MockOutbound that tracks calls).
    let compiled = bebox_core::compile_project(&src, "bebox.toml").unwrap();
    let r_state = SimDir::new(71);
    let r_sys = SimDir::new(72);
    let r_sql = SqlSimDir::new(73);
    restore_to_sim(
        &compiled,
        store.as_ref(),
        "prod/app",
        None,
        None,
        r_state.clone(),
        r_sys.clone(),
        r_sql.clone(),
    )
    .unwrap();

    let recovered = SimBox::start_with_state(
        &src,
        "bebox.toml",
        603,
        r_state,
        r_sys,
        Some(r_sql),
        Arc::clone(&sim.clock),
        Arc::clone(&shared_outbound),
    )
    .unwrap();

    // Advance 60s on the brand-new host -> delayed job completes AND sleeping workflow wakes
    // WITHOUT calling `pay` again (journaled in restored SystemDb!), entering WaitingEvent!
    let rep = recovered.advance_and_drain(60_000).unwrap();
    assert_eq!(rep.jobs_completed, 1);
    assert_eq!(rep.workflows_suspended, 1);
    assert_eq!(
        shared_outbound.calls().len(),
        0,
        "restored workflow MUST replay journaled payment without re-firing outbound fetch!"
    );
    assert_eq!(
        recovered.engine.system_db.get_job(&job_id).unwrap().status,
        JobStatus::Done
    );

    // Deliver signal on the recovered host -> workflow completes cleanly!
    let _ = recovered
        .send(
            "POST",
            "/signal",
            &[],
            Some(json!({ "tracking": "TRK-99" })),
        )
        .await;
    assert_eq!(recovered.drain_scheduler().unwrap().workflows_completed, 1);
    let wf = recovered
        .engine
        .system_db
        .get_workflow("wf-dr-1")
        .unwrap()
        .to_json();
    assert_eq!(wf["status"], "completed");
    assert_eq!(wf["output"]["tx"], "tx_once_only");
    assert_eq!(wf["output"]["tracking"], "TRK-99");
}

/// 4. Transient S3/R2 503 outage re-queues WAL frames and catches up with zero data loss.
#[tokio::test]
async fn transient_s3_outage_requeues_wal_and_recovers() {
    let toml = r#"
[app]
name = "outage-demo"
version = 1

[sql]
dir = "data/sql"
schema_sql = "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);"

[[route]]
path = "/notes"
method = "POST"
auth = "none"
handler = "handlers/n.ts#add"

[[route]]
path = "/notes"
method = "GET"
auth = "none"
handler = "handlers/n.ts#list"
"#;
    let js = r#"
export function add(req, ctx) {
  ctx.sql.exec("INSERT INTO notes (id, body) VALUES ($1, $2)", [req.body.id, req.body.body]);
  return { status: 201, json: { ok: true } };
}
export function list(_req, ctx) {
  return { status: 200, json: { rows: ctx.sql.query("SELECT id, body FROM notes ORDER BY id").rows } };
}
"#;
    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/n.ts", js);
    let sim = SimBox::start(&src, "bebox.toml", 604).unwrap();
    let store = Arc::new(SimObjectStore::new());
    let mgr = BackupManager::new(
        Arc::clone(&sim.engine),
        sim_backup_cfg(None),
        Arc::clone(&store) as Arc<dyn ObjectStore>,
    )
    .unwrap();

    // Base snapshot with note 1.
    let _ = sim
        .send("POST", "/notes", &[], Some(json!({ "id": 1, "body": "a" })))
        .await;
    assert!(mgr.tick_once().unwrap().snapshot_taken);

    // Outage hits! Write note 2 & 3 while S3 is returning 503.
    store.set_offline(true);
    sim.advance_ms(6_000);
    let _ = sim
        .send(
            "POST",
            "/notes",
            &[],
            Some(json!({ "id": 2, "body": "during-outage" })),
        )
        .await;
    assert!(mgr.tick_once().is_err());
    assert!(mgr.status().last_error.is_some());

    sim.advance_ms(6_000);
    let _ = sim
        .send(
            "POST",
            "/notes",
            &[],
            Some(json!({ "id": 3, "body": "still-outage" })),
        )
        .await;
    assert!(mgr.tick_once().is_err());

    // S3 recovers -> single tick uploads ALL queued WAL frames!
    store.set_offline(false);
    let rep = mgr.tick_once().expect("catch-up flush after outage");
    assert!(rep.wal_segments_uploaded >= 1);
    assert!(mgr.status().last_error.is_none());

    // Restore and confirm all 3 notes survived with zero data loss!
    let compiled = bebox_core::compile_project(&src, "bebox.toml").unwrap();
    let r_state = SimDir::new(81);
    let r_sys = SimDir::new(82);
    let r_sql = SqlSimDir::new(83);
    restore_to_sim(
        &compiled,
        store.as_ref(),
        "prod/app",
        None,
        None,
        r_state.clone(),
        r_sys.clone(),
        r_sql.clone(),
    )
    .unwrap();
    let restored = SimBox::start_with_state(
        &src,
        "bebox.toml",
        604,
        r_state,
        r_sys,
        Some(r_sql),
        Arc::clone(&sim.clock),
        Arc::new(MockOutbound::new()),
    )
    .unwrap();
    let rows = parse_json(&restored.send("GET", "/notes", &[], None).await.body);
    assert_eq!(rows["rows"].as_array().unwrap().len(), 3);
    assert_eq!(rows["rows"][1]["body"], "during-outage");
    assert_eq!(rows["rows"][2]["body"], "still-outage");
}

/// 5. Retention pruning + real filesystem `LocalFsObjectStore` + `maybe_auto_restore_on_boot`
///    + isolated local branch restore (`out_root_override`).
#[tokio::test]
async fn retention_pruning_local_fs_auto_restore_and_branch() {
    let base_tmp = std::env::temp_dir().join(format!(
        "bebox-pitr-fs-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base_tmp);
    let proj_dir = base_tmp.join("app");
    let backup_dir = base_tmp.join("backups");
    std::fs::create_dir_all(proj_dir.join("handlers")).unwrap();

    let toml = format!(
        r#"
[app]
name = "fs-backup-demo"
version = 1

[sql]
dir = "data/sql"
schema_sql = "CREATE TABLE items (id INT PRIMARY KEY, name TEXT NOT NULL);"

[backup]
enabled = true
endpoint = "file://{}"
bucket = "bucket1"
prefix = "fs-app"
wal_interval = "5s"
snapshot_interval = "1h"
retention_days = 14
auto_restore_if_empty = true

[[route]]
path = "/items"
method = "POST"
auth = "none"
handler = "handlers/i.ts#add"

[[route]]
path = "/items"
method = "GET"
auth = "none"
handler = "handlers/i.ts#list"
"#,
        backup_dir.display()
    );
    let js = r#"
export function add(req, ctx) {
  ctx.sql.exec("INSERT INTO items (id, name) VALUES ($1, $2)", [req.body.id, req.body.name]);
  return { status: 201, json: { ok: true } };
}
export function list(_req, ctx) {
  return { status: 200, json: { rows: ctx.sql.query("SELECT id, name FROM items ORDER BY id").rows } };
}
"#;
    std::fs::write(proj_dir.join("bebox.toml"), &toml).unwrap();
    std::fs::write(proj_dir.join("handlers/i.ts"), js).unwrap();

    let src = FsSource::new(&proj_dir);
    let clock = Arc::new(SimClock::new(1_700_000_000_000));
    let engine = bebox_runtime::BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::clone(&clock) as Arc<dyn BoxClock>,
        Arc::new(SystemRng::new()) as Arc<dyn BoxRng>,
        Arc::new(MockOutbound::new()),
        true,
    )
    .expect("open fs engine");
    let mgr = BackupManager::from_engine(Arc::clone(&engine))
        .expect("BackupManager::from_engine")
        .expect("backup enabled");

    // Insert item 1 and take snapshot 1 at day 0.
    let req1 = http::Request::builder()
        .method("POST")
        .uri("/items")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(br#"{"id":1,"name":"alpha"}"#))
        .unwrap();
    let _ = engine
        .handle_request(req1, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .await;
    let rep1 = mgr.tick_once().unwrap();
    assert!(rep1.snapshot_taken);
    assert_eq!(rep1.pruned_snapshots, 0);

    // Advance 20 days (> retention_days = 14), insert item 2, take snapshot 2 -> snapshot 1 pruned!
    clock.advance_ms(20 * 86_400_000);
    let req2 = http::Request::builder()
        .method("POST")
        .uri("/items")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(br#"{"id":2,"name":"beta"}"#))
        .unwrap();
    let _ = engine
        .handle_request(req2, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .await;
    let rep2 = mgr.tick_once().unwrap();
    assert!(rep2.snapshot_taken);
    assert_eq!(rep2.pruned_snapshots, 1);
    assert_eq!(mgr.status().total_snapshots, 1);

    drop(mgr);
    drop(engine);

    // 1) Test local snapshot branching (`out_root_override`).
    let compiled = bebox_core::compile_project(&src, "bebox.toml").unwrap();
    let local_store = LocalFsObjectStore::new(backup_dir.join("bucket1")).unwrap();
    let branch_dir = base_tmp.join("branch-preview");
    let branch_rep = restore_to_fs(
        &compiled,
        &src,
        &local_store,
        "fs-app",
        None,
        None,
        Some(&branch_dir),
        false,
    )
    .expect("branch restore");
    assert!(branch_dir.join("data/sql").exists());
    assert!(!branch_rep.snap_id.is_empty());

    // 2) Wipe local `data/` directory and test cold-boot `maybe_auto_restore_on_boot`!
    std::fs::remove_dir_all(proj_dir.join("data")).unwrap();
    let auto_rep = maybe_auto_restore_on_boot(&compiled, &src)
        .expect("auto restore")
        .expect("should have restored empty data dir");
    assert_eq!(auto_rep.snap_id, branch_rep.snap_id);

    // Boot fresh engine on the auto-restored directory and verify both items exist!
    let engine2 = bebox_runtime::BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::clone(&clock) as Arc<dyn BoxClock>,
        Arc::new(SystemRng::new()) as Arc<dyn BoxRng>,
        Arc::new(MockOutbound::new()),
        true,
    )
    .expect("reopen auto-restored engine");
    let list_req = http::Request::builder()
        .method("GET")
        .uri("/items")
        .body(bytes::Bytes::new())
        .unwrap();
    let list_resp = engine2
        .handle_request(
            list_req,
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
        .await;
    let body = parse_json(&list_resp.body);
    assert_eq!(body["rows"].as_array().unwrap().len(), 2);
    assert_eq!(body["rows"][0]["name"], "alpha");
    assert_eq!(body["rows"][1]["name"], "beta");

    drop(engine2);
    let _ = std::fs::remove_dir_all(&base_tmp);
}

/// 6. Multi-node TCP Raft cluster: only the `SystemDb` Raft leader streams snapshots & WAL!
#[tokio::test]
async fn raft_cluster_leader_only_backup_streaming() {
    let toml = r#"
[app]
name = "raft-backup"
version = 1

[[job]]
name = "ping"
handler = "handlers/r.ts#ping"
"#;
    let js = r#"export function ping(req) { return { status: 200, json: req.body }; }"#;
    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text("handlers/r.ts", js);

    let base_tmp = std::env::temp_dir().join(format!(
        "bebox-raft-backup-{}",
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
            url: format!("http://127.0.0.1:{}", 29400 + i),
        })
        .collect();

    let shared_clock = Arc::new(SimClock::new(1_700_000_000_000));
    let shared_store = Arc::new(SimObjectStore::new());
    let mut engines = Vec::new();
    let mut managers = Vec::new();
    let mut nodes = Vec::new();

    for (i, &port) in sys_ports.iter().enumerate() {
        let node_id = (i + 1) as u64;
        let cfg = ClusterConfig {
            node_id,
            listen: format!("127.0.0.1:{port}"),
            state_listen: None,
            auth_token: Some("raft-backup-psk".into()),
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
            Arc::new(MockOutbound::new()),
            true,
        )
        .expect("start cluster node");
        let mgr = BackupManager::new(
            Arc::clone(&eng),
            sim_backup_cfg(None),
            Arc::clone(&shared_store) as Arc<dyn ObjectStore>,
        )
        .unwrap();
        engines.push(eng);
        managers.push(mgr);
        nodes.push(node);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(pos) = engines.iter().position(|e| e.system_db.is_leader()) {
            break pos;
        }
        assert!(Instant::now() < deadline, "Raft failed to elect leader");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // Followers MUST NOT upload anything!
    for (idx, mgr) in managers.iter().enumerate() {
        if idx != leader_idx {
            let rep = mgr.tick_once().unwrap();
            assert!(!rep.snapshot_taken);
            assert_eq!(rep.wal_segments_uploaded, 0);
        }
    }
    assert_eq!(shared_store.put_count(), 0);

    // Leader enqueues a job, takes snapshot, then enqueues another job + flushes WAL.
    let _ = engines[leader_idx]
        .enqueue_job("ping", &json!({ "n": 1 }), 0, Some("p1"))
        .unwrap();
    assert!(managers[leader_idx].tick_once().unwrap().snapshot_taken);

    shared_clock.advance_ms(6_000);
    let _ = engines[leader_idx]
        .enqueue_job("ping", &json!({ "n": 2 }), 0, Some("p2"))
        .unwrap();
    assert!(
        managers[leader_idx]
            .tick_once()
            .unwrap()
            .wal_segments_uploaded
            >= 1
    );

    let manifest = load_backup_manifest(shared_store.as_ref(), "prod/app")
        .unwrap()
        .expect("manifest exists");
    assert_eq!(manifest.snapshots.len(), 1);
    assert!(!manifest.snapshots[0].wal_segments.is_empty());

    // Restore from the cluster backup and verify both jobs exist!
    let compiled = bebox_core::compile_project(&src, "bebox.toml").unwrap();
    let r_sys = SimDir::new(991);
    restore_to_sim(
        &compiled,
        shared_store.as_ref(),
        "prod/app",
        None,
        None,
        SimDir::new(990),
        r_sys.clone(),
        SqlSimDir::new(992),
    )
    .unwrap();
    let restored_sys = bebox_core::SystemDb::start(r_sys).unwrap();
    assert_eq!(restored_sys.list_jobs(Some("ping"), None).len(), 2);

    drop(nodes);
    let _ = std::fs::remove_dir_all(&base_tmp);
}
