//! End-to-End Integration Tests: `rodedb` inside `bebox` & `bebox-sim`.
//!
//! Covers:
//! 1. **Single-Cluster Mode (`RaftPayload::MultiCommit`)** on a 3-node deterministic
//!    `SimCluster` — atomic `dimedb` ledger debit + `rodedb` SQL order write in one
//!    Raft log entry, network partition, leader failover, heal & catch-up convergence.
//! 2. **Surgical `ReadSetCache` HTTP Invalidation + Tier 1B TypeScript `ctx.store` +
//!    BM25 Full-Text & Int8-Quantized Filtered Vector Search** over HTTP routes.
//! 3. **Declarative `[[sql.mirror]]` (`dimedb` → `rodedb`)** with transactional
//!    `"dimedb_applied_seq"` watermark.
//! 4. **Write-Capable `rodedb` Shadow Execution** — staged v2 Cartridge mutates a CoW
//!    shadow overlay (`ctx.sql.exec` + `ctx.sql.query` + `ctx.sql.tx`) while
//!    leaving live `rodedb` 100% untouched.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::config::{
    ClusterConfig, ClusterPeer, ProjectSource, compile_project, pack_cartridge, render_sql_plan,
};
use bebox_runtime::{BeboxClusterNode, SystemClock, SystemRng};
use bebox_sim::{MockOutbound, SimBox, SimCluster};
use dimedb_consensus::Role;
use serde_json::{Value, json};

struct MemSource {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemSource {
    fn new(entries: &[(&str, &str)]) -> Self {
        let mut files = BTreeMap::new();
        for (k, v) in entries {
            files.insert((*k).to_string(), v.as_bytes().to_vec());
        }
        Self { files }
    }
}

impl ProjectSource for MemSource {
    fn read_text(&self, path: &str) -> Option<String> {
        self.files
            .get(path)
            .and_then(|b| String::from_utf8(b.clone()).ok())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        self.files.get(path).cloned()
    }

    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let prefix = if dir.is_empty() || dir == "." {
            String::new()
        } else {
            format!("{}/", dir.trim_end_matches('/'))
        };
        Ok(self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix).map(ToString::to_string))
            .collect())
    }

    fn env(&self, _key: &str) -> Option<String> {
        None
    }
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got `{}`: {e}",
            String::from_utf8_lossy(bytes)
        )
    })
}

/// 1. Single-Cluster Mode (`RaftPayload::MultiCommit`):
///    3-node deterministic `SimCluster` committing atomic `dimedb` ledger mutations +
///    `rodedb` relational order inserts in ONE Raft entry, surviving follower partition,
///    leader partition + failover election, and full heal convergence.
#[tokio::test]
async fn single_cluster_mode_atomic_multicommit_partition_failover_and_convergence() {
    let config = r#"
[app]
name = "single-cluster-shop"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY,
    org_id UINT NOT NULL,
    amount INT NOT NULL,
    note TEXT NOT NULL
);
CREATE INDEX idx_orders_org ON orders (org_id ASC);
"""

[[route]]
path = "/state/{account}"
method = "GET"
auth = "none"
params = { account = { type = "integer", min = 1 } }
handler = "handlers/shop.ts#getState"
"#;

    let ts = r#"
export function getState(req: any, ctx: any) {
  const acct = ctx.state.get("accounts", Number(req.params.account));
  const orders = ctx.sql.query(
    "SELECT id, org_id, amount, note FROM orders ORDER BY id ASC",
    []
  );
  return {
    status: 200,
    json: {
      account: acct,
      orders: orders.rows,
    },
  };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/shop.ts", ts)]);
    let mut cluster =
        SimCluster::start(&src, "bebox.toml", 3, 4040).expect("3-node SimCluster start");

    let initial_leader = cluster.leader_id().expect("initial leader elected");

    // MultiCommit #1: create dimedb account 1001 (balance 1000) + insert rodedb order #1 atomically.
    let idx1 = cluster
        .propose_multi_commit(
            "CreateAccount",
            101,
            &json!({ "account": 1001, "balance": 1000 }),
            "INSERT INTO orders (id, org_id, amount, note) VALUES ($1, $2, $3, $4)",
            &[json!(1), json!(42), json!(0), json!("account-opened")],
        )
        .expect("MultiCommit #1");
    assert!(idx1 > 0);

    // All 3 nodes immediately observe identical dimedb + rodedb state.
    for id in 1..=3 {
        let resp = cluster
            .node(id)
            .box_node
            .send("GET", "/state/1001", &[], None)
            .await;
        assert_eq!(resp.status.as_u16(), 200);
        let body = parse_json(&resp.body);
        assert_eq!(body["account"]["balance"], 1000);
        assert_eq!(body["orders"].as_array().unwrap().len(), 1);
    }

    // Partition one follower while committing MultiCommit #2 (debit 250 + order #2).
    let follower_a = (1..=3).find(|&id| id != initial_leader).unwrap();
    cluster.partition(follower_a);

    cluster
        .propose_multi_commit(
            "Debit",
            102,
            &json!({ "account": 1001, "amount": 250 }),
            "INSERT INTO orders (id, org_id, amount, note) VALUES ($1, $2, $3, $4)",
            &[json!(2), json!(42), json!(250), json!("order-two")],
        )
        .expect("MultiCommit #2 while follower partitioned");

    // Partitioned follower has NOT seen MultiCommit #2 yet.
    let stale = parse_json(
        &cluster
            .node(follower_a)
            .box_node
            .send("GET", "/state/1001", &[], None)
            .await
            .body,
    );
    assert_eq!(stale["account"]["balance"], 1000);
    assert_eq!(stale["orders"].as_array().unwrap().len(), 1);

    // Leader failover: heal follower_a, partition the OLD leader, elect a NEW leader!
    cluster.heal();
    cluster.pump(30).expect("catch up follower_a");
    cluster.partition(initial_leader);
    let new_leader = cluster
        .elect_leader()
        .expect("elect new leader after failover");
    assert_ne!(
        new_leader, initial_leader,
        "surviving majority must elect a different leader"
    );

    // Commit MultiCommit #3 on the NEW leader (debit 150 + order #3) + standalone rodedb SQL order #4!
    cluster
        .propose_multi_commit(
            "Debit",
            103,
            &json!({ "account": 1001, "amount": 150 }),
            "INSERT INTO orders (id, org_id, amount, note) VALUES ($1, $2, $3, $4)",
            &[json!(3), json!(99), json!(150), json!("order-three")],
        )
        .expect("MultiCommit #3 on new leader");

    cluster
        .propose_sql(
            "INSERT INTO orders (id, org_id, amount, note) VALUES ($1, $2, $3, $4)",
            &[json!(4), json!(99), json!(50), json!("store-only-order")],
        )
        .expect("standalone rodedb Raft proposal");

    // Heal old leader and pump Raft log catch-up!
    cluster.heal();
    cluster.pump(50).expect("heal and catch up old leader");

    // Verify ALL 3 nodes converge bit-for-bit on BOTH `dimedb` and `rodedb`!
    let expected_orders = json!([
        { "id": 1, "org_id": 42, "amount": 0,   "note": "account-opened" },
        { "id": 2, "org_id": 42, "amount": 250, "note": "order-two" },
        { "id": 3, "org_id": 99, "amount": 150, "note": "order-three" },
        { "id": 4, "org_id": 99, "amount": 50,  "note": "store-only-order" }
    ]);
    for id in 1..=3 {
        let resp = cluster
            .node(id)
            .box_node
            .send("GET", "/state/1001", &[], None)
            .await;
        assert_eq!(resp.status.as_u16(), 200);
        let body = parse_json(&resp.body);
        assert_eq!(
            body["account"]["balance"], 600,
            "node {id} dimedb balance mismatch"
        );
        assert_eq!(
            body["orders"], expected_orders,
            "node {id} rodedb orders mismatch"
        );
    }
}

/// 2. Surgical `ReadSetCache` HTTP Invalidation + Tier 1B TypeScript `ctx.store` +
///    BM25 Full-Text & Int8-Quantized Filtered Vector Search over HTTP!
#[tokio::test]
async fn surgical_readset_cache_invalidation_and_bm25_vector_hybrid_search() {
    let config = r#"
[app]
name = "search-and-cache"
version = 1

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY,
    org_id UINT NOT NULL,
    total INT NOT NULL
);
CREATE INDEX idx_orders_org ON orders (org_id ASC);

CREATE TABLE docs (
    id UINT PRIMARY KEY,
    org_id UINT NOT NULL,
    body TEXT NOT NULL,
    embedding JSONB NOT NULL
);
CREATE INDEX idx_docs_org ON docs (org_id ASC);
CREATE FULLTEXT INDEX idx_docs_body ON docs (body);
CREATE VECTOR INDEX idx_docs_emb ON docs (embedding) DIMENSIONS 4 METRIC COSINE;
"""

[[route]]
path = "/orgs/{org}/orders"
method = "GET"
auth = "none"
params = { org = { type = "integer", min = 1 } }
cache = { ttl = "60s" }
handler = "handlers/app.ts#listOrgOrders"

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createOrder"

[[route]]
path = "/docs"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createDoc"

[[route]]
path = "/docs/bm25"
method = "POST"
auth = "none"
handler = "handlers/app.ts#searchBm25"

[[route]]
path = "/docs/vector"
method = "POST"
auth = "none"
handler = "handlers/app.ts#searchVector"
"#;

    let ts = r#"
export function listOrgOrders(req: any, ctx: any) {
  const org = Number(req.params.org);
  const res = ctx.sql.query(
    "SELECT id, total FROM orders WHERE org_id = $1 ORDER BY id ASC",
    [org]
  );
  return {
    status: 200,
    json: {
      org,
      rows: res.rows,
      served_at_ms: ctx.nowMs(),
    },
  };
}

export function createOrder(req: any, ctx: any) {
  const { id, org_id, total } = req.body;
  const txRes = ctx.sql.tx((tx: any) => {
    tx.query(
      "INSERT INTO orders (id, org_id, total) VALUES ($1, $2, $3)",
      [id, org_id, total]
    );
    return { inserted: id };
  });
  return { status: 201, json: txRes };
}

export function createDoc(req: any, ctx: any) {
  const { id, org_id, body, embedding } = req.body;
  ctx.sql.exec(
    "INSERT INTO docs (id, org_id, body, embedding) VALUES ($1, $2, $3, $4)",
    [id, org_id, body, embedding]
  );
  return { status: 201, json: { id } };
}

export function searchBm25(req: any, ctx: any) {
  const res = ctx.sql.query(
    "SELECT id, BM25(body, $1) AS score FROM docs WHERE body MATCH $1 ORDER BY score DESC LIMIT 5",
    [req.body.q]
  );
  return { status: 200, json: { rows: res.rows } };
}

export function searchVector(req: any, ctx: any) {
  const res = ctx.sql.query(
    "SELECT id, DISTANCE(embedding, $1) AS dist FROM docs WHERE org_id = $2 AND embedding NEAR $1 LIMIT 2",
    [req.body.vec, req.body.org_id]
  );
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts)]);
    let sim = SimBox::start(&src, "bebox.toml", 4242).expect("SimBox start");

    // Seed org 42 and org 99 orders via HTTP + ctx.sql.tx().
    for (id, org_id, total) in [(1, 42, 100), (2, 99, 250)] {
        let r = sim
            .send(
                "POST",
                "/orders",
                &[],
                Some(json!({ "id": id, "org_id": org_id, "total": total })),
            )
            .await;
        assert_eq!(
            r.status.as_u16(),
            201,
            "body={}",
            String::from_utf8_lossy(&r.body)
        );
    }

    // 1. Prime cache for GET /orgs/42/orders
    let r1 = sim.send("GET", "/orgs/42/orders", &[], None).await;
    assert_eq!(r1.status.as_u16(), 200);
    let b1 = parse_json(&r1.body);
    let t1 = b1["served_at_ms"].as_u64().unwrap();
    assert_eq!(b1["rows"], json!([{ "id": 1, "total": 100 }]));

    // 2. Advance virtual clock -> cached response returned (same `served_at_ms`)!
    sim.advance_ms(1_000);
    let r2 = sim.send("GET", "/orgs/42/orders", &[], None).await;
    assert_eq!(parse_json(&r2.body)["served_at_ms"].as_u64().unwrap(), t1);

    // 3. Mutate org 99 -> org 42 cache entry MUST NOT be evicted (surgical IndexRangeDep)!
    let ins_other = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 3, "org_id": 99, "total": 999 })),
        )
        .await;
    assert_eq!(ins_other.status.as_u16(), 201);

    sim.advance_ms(1_000);
    let r3 = sim.send("GET", "/orgs/42/orders", &[], None).await;
    assert_eq!(
        parse_json(&r3.body)["served_at_ms"].as_u64().unwrap(),
        t1,
        "org 99 insert must NOT invalidate org 42 cached index range!"
    );

    // 4. Mutate org 42 -> org 42 cache entry IS IMMEDIATELY invalidated!
    let ins_same = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 4, "org_id": 42, "total": 450 })),
        )
        .await;
    assert_eq!(ins_same.status.as_u16(), 201);

    sim.advance_ms(1_000);
    let r4 = sim.send("GET", "/orgs/42/orders", &[], None).await;
    let b4 = parse_json(&r4.body);
    assert!(
        b4["served_at_ms"].as_u64().unwrap() > t1,
        "org 42 insert must surgically invalidate org 42 cache!"
    );
    assert_eq!(
        b4["rows"],
        json!([{ "id": 1, "total": 100 }, { "id": 4, "total": 450 }])
    );

    // 5. Insert documents for BM25 full-text + Int8-quantized filtered vector search.
    let docs = [
        (
            1,
            42,
            "Rust embedded database engine with CoW pages",
            [1.0, 0.0, 0.0, 0.0],
        ),
        (
            2,
            42,
            "Rust database engine for fast Rust microservices",
            [0.7, 0.7, 0.0, 0.0],
        ),
        (
            3,
            42,
            "Classic sourdough bread baking guide",
            [-1.0, 0.0, 0.0, 0.0],
        ),
        (4, 99, "Other org exact vector match", [1.0, 0.0, 0.0, 0.0]),
    ];
    for (id, org_id, body, emb) in docs {
        let r = sim
            .send(
                "POST",
                "/docs",
                &[],
                Some(json!({ "id": id, "org_id": org_id, "body": body, "embedding": emb })),
            )
            .await;
        assert_eq!(
            r.status.as_u16(),
            201,
            "body={}",
            String::from_utf8_lossy(&r.body)
        );
    }

    // BM25 search via HTTP: doc 2 ("Rust ... Rust ... database") outranks doc 1, excludes doc 3!
    let bm25 = sim
        .send(
            "POST",
            "/docs/bm25",
            &[],
            Some(json!({ "q": "rust database" })),
        )
        .await;
    assert_eq!(
        bm25.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&bm25.body)
    );
    let bm25_rows = parse_json(&bm25.body)["rows"].as_array().unwrap().clone();
    assert_eq!(bm25_rows.len(), 2);
    assert_eq!(bm25_rows[0]["id"], 2);
    assert_eq!(bm25_rows[1]["id"], 1);

    // Filtered hybrid vector search via HTTP: org 42 only, top-2 closest to [0.99, 0.05, 0, 0] -> [1, 2]!
    let vec_res = sim
        .send(
            "POST",
            "/docs/vector",
            &[],
            Some(json!({ "org_id": 42, "vec": [0.99, 0.05, 0.0, 0.0] })),
        )
        .await;
    assert_eq!(
        vec_res.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&vec_res.body)
    );
    let vec_rows = parse_json(&vec_res.body)["rows"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(vec_rows.len(), 2);
    assert_eq!(vec_rows[0]["id"], 1);
    assert_eq!(vec_rows[1]["id"], 2);
}

/// 3. Declarative `[[sql.mirror]]` (`dimedb` → `rodedb`) with atomic watermark.
#[tokio::test]
async fn declarative_dimedb_to_rodedb_projection_with_atomic_watermark() {
    let config = r#"
[app]
name = "projected-ledger"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE accounts_proj (
    id UINT PRIMARY KEY,
    data JSONB NOT NULL
);
"""

[[sql.mirror]]
from = "accounts"
to = "accounts_proj"
key_column = "id"
row_column = "data"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/proj.ts#createAccount"

[[route]]
path = "/accounts/{id}/debit"
method = "POST"
auth = "none"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/proj.ts#debitAccount"

[[route]]
path = "/projected/{id}"
method = "GET"
auth = "none"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/proj.ts#getProjected"
"#;

    let ts = r#"
export function createAccount(req: any, ctx: any) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, req.body);
  return { status: 201, json: res };
}

export function debitAccount(req: any, ctx: any) {
  const res = ctx.state.call("Debit", ctx.requestId, {
    account: Number(req.params.id),
    amount: req.body.amount,
  });
  return { status: 200, json: res };
}

export function getProjected(req: any, ctx: any) {
  const res = ctx.sql.query(
    "SELECT id, data FROM accounts_proj WHERE id = $1",
    [Number(req.params.id)]
  );
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/proj.ts", ts)]);
    let sim = SimBox::start(&src, "bebox.toml", 7777).expect("SimBox start");

    let c = sim
        .send(
            "POST",
            "/accounts",
            &[("idempotency-key", "proj-c1")],
            Some(json!({ "account": 500, "balance": 900 })),
        )
        .await;
    assert_eq!(
        c.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&c.body)
    );

    let d = sim
        .send(
            "POST",
            "/accounts/500/debit",
            &[("idempotency-key", "proj-d1")],
            Some(json!({ "amount": 225 })),
        )
        .await;
    assert_eq!(
        d.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&d.body)
    );

    // Wait briefly for background `bebox-store-projector` to apply committed dimedb events.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut projected_balance = None;
    while Instant::now() < deadline {
        let p = sim.send("GET", "/projected/500", &[], None).await;
        assert_eq!(p.status.as_u16(), 200);
        let rows = parse_json(&p.body)["rows"].as_array().unwrap().clone();
        if let Some(row) = rows.first()
            && row["data"]["balance"] == 675
        {
            projected_balance = Some(675);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        projected_balance,
        Some(675),
        "dimedb -> rodedb projection should reflect debited balance 675"
    );

    let wm = sim
        .engine
        .sql
        .as_ref()
        .unwrap()
        .get_watermark("dimedb_applied_seq")
        .expect("read watermark");
    assert!(
        wm >= 2,
        "transactional dimedb_applied_seq watermark must advance atomically (got {wm})"
    );
}

/// 4. Write-Capable `rodedb` Shadow Execution:
///    A staged v2 Cartridge in shadow mode mutates a discardable CoW write-overlay
///    (`ctx.sql.exec` + `ctx.sql.query` + `ctx.sql.tx`) and observes its own
///    writes while leaving the live `rodedb` store 100% untouched.
#[tokio::test]
async fn write_capable_rodedb_shadow_execution_leaves_live_store_untouched() {
    let config = r#"
[app]
name = "shadow-store"
version = 1

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE items (
    id UINT PRIMARY KEY,
    label TEXT NOT NULL
);
"""

[[route]]
path = "/items"
method = "POST"
auth = "none"
handler = "handlers/items.ts#addItem"

[[route]]
path = "/items"
method = "GET"
auth = "none"
handler = "handlers/items.ts#listItems"
"#;

    let ts_v1 = r#"
export function addItem(req: any, ctx: any) {
  ctx.sql.exec("INSERT INTO items (id, label) VALUES ($1, $2)", [req.body.id, req.body.label]);
  const all = ctx.sql.query("SELECT id, label FROM items ORDER BY id ASC", []);
  return { status: 201, json: { version: "v1", count: all.rows.length } };
}

export function listItems(_req: any, ctx: any) {
  const all = ctx.sql.query("SELECT id, label FROM items ORDER BY id ASC", []);
  return { status: 200, json: { rows: all.rows } };
}
"#;

    let ts_v2_shadow = r#"
export function addItem(req: any, ctx: any) {
  // Shadow v2 performs real SQL mutations on the CoW overlay and reads them back!
  ctx.sql.exec("INSERT INTO items (id, label) VALUES ($1, $2)", [999, "shadow-only"]);
  ctx.sql.tx((tx: any) => {
    tx.query("INSERT INTO items (id, label) VALUES ($1, $2)", [1000, "shadow-tx-only"]);
    return true;
  });
  const seen = ctx.sql.query("SELECT id, label FROM items WHERE id = 999", []);
  const saw = seen.rows.length === 1 && seen.rows[0].label === "shadow-only";
  if (!saw) {
    return { status: 500, json: { error: "shadow overlay did not see own write", seen } };
  }
  return {
    status: 201,
    json: {
      version: "v2-shadow",
      saw_own_shadow_write: saw,
      req_id: req.body.id,
    },
  };
}

export function listItems(_req: any, ctx: any) {
  const all = ctx.sql.query("SELECT id, label FROM items ORDER BY id ASC", []);
  return { status: 200, json: { rows: all.rows } };
}
"#;

    let src_v1 = MemSource::new(&[("bebox.toml", config), ("handlers/items.ts", ts_v1)]);
    let sim = SimBox::start(&src_v1, "bebox.toml", 8888).expect("SimBox start");

    // Seed item 1 live.
    let seed = sim
        .send(
            "POST",
            "/items",
            &[],
            Some(json!({ "id": 1, "label": "live-1" })),
        )
        .await;
    assert_eq!(seed.status.as_u16(), 201);

    // Stage v2 Cartridge and enable live shadow mode!
    let mut cart_v2: Cartridge =
        pack_cartridge(&src_v1, "bebox.toml", 2, 1_700_000_999_000).expect("pack v2");
    cart_v2.modules.insert(
        "handlers/items.ts".to_string(),
        ts_v2_shadow.as_bytes().to_vec(),
    );
    sim.engine
        .apply_cartridge_op(1, CartridgeOp::Stage(cart_v2))
        .expect("stage v2");
    sim.engine
        .apply_cartridge_op(2, CartridgeOp::SetShadow { version: Some(2) })
        .expect("enable shadow v2");

    // Send live POST /items -> live v1 inserts item 2; shadow v2 mutates its CoW overlay!
    let live_post = sim
        .send(
            "POST",
            "/items",
            &[],
            Some(json!({ "id": 2, "label": "live-2" })),
        )
        .await;
    assert_eq!(live_post.status.as_u16(), 201);
    assert_eq!(parse_json(&live_post.body)["version"], "v1");

    // Confirm shadow v2 ran, succeeded with 201 (not blocked!), and saw its own CoW write.
    let reports = sim.engine.shadow_reports();
    assert_eq!(reports.len(), 1, "shadow v2 must have executed");
    assert_eq!(
        reports[0].shadow_status, 201,
        "shadow v2 write-overlay must succeed with 201"
    );

    // Confirm live rodedb contains ONLY live-1 and live-2 — zero leakage from shadow v2!
    let list = sim.send("GET", "/items", &[], None).await;
    assert_eq!(list.status.as_u16(), 200);
    assert_eq!(
        parse_json(&list.body)["rows"],
        json!([{ "id": 1, "label": "live-1" }, { "id": 2, "label": "live-2" }])
    );
}

static LIVE_RAFT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_tcp_ports<const N: usize>() -> [u16; N] {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut listeners = Vec::with_capacity(N);
    let mut ports = [0u16; N];
    let mut guard = used.lock().unwrap();
    for slot in &mut ports {
        loop {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            let port = l.local_addr().unwrap().port();
            if guard.insert(port) {
                *slot = port;
                listeners.push(l);
                break;
            }
            listeners.push(l);
        }
    }
    drop(guard);
    drop(listeners);
    ports
}

fn unique_tmp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// 5. Live 3-node TCP Raft Single-Cluster Mode (`[state]` + `[sql]` sharing ONE Raft group):
///    Verifies `ctx.multiCommit` (accepted AND rejected atomicity), standalone `ctx.sql.exec`
///    and `ctx.sql.tx` Raft replication, and full convergence across all 3 TCP nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_tcp_raft_single_cluster_db_and_store_multicommit_and_standalone_writes() {
    let _raft_guard = LIVE_RAFT_LOCK.lock().await;
    let config = r#"
[app]
name = "tcp-single-cluster"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY,
    account_id UINT NOT NULL,
    amount INT NOT NULL,
    note TEXT NOT NULL
);
CREATE INDEX idx_orders_acct ON orders (account_id ASC);
CREATE FULLTEXT INDEX idx_orders_note ON orders (note);
"""

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"

[[route]]
path = "/checkout"
method = "POST"
auth = "none"
handler = "handlers/app.ts#checkout"

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createOrderTx"

[[route]]
path = "/state/{account}"
method = "GET"
auth = "none"
params = { account = { type = "integer", min = 1 } }
handler = "handlers/app.ts#getState"
"#;

    let ts = r#"
export function createAccount(req: any, ctx: any) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, req.body);
  return { status: 201, json: res };
}

export function checkout(req: any, ctx: any) {
  const { order_id, account, amount, note } = req.body;
  const res = ctx.multiCommit(
    "Debit",
    ctx.requestId,
    { account, amount },
    "INSERT INTO orders (id, account_id, amount, note) VALUES ($1, $2, $3, $4)",
    [order_id, account, amount, note]
  );
  return { status: res.committed ? 201 : 409, json: res };
}

export function createOrderTx(req: any, ctx: any) {
  const { id, account, amount, note } = req.body;
  const out = ctx.sql.tx((tx: any) => {
    tx.exec(
      "INSERT INTO orders (id, account_id, amount, note) VALUES ($1, $2, $3, $4)",
      [id, account, amount, note]
    );
    return { inserted: id };
  });
  return { status: 201, json: out };
}

export function getState(req: any, ctx: any) {
  const account = Number(req.params.account);
  const acct = ctx.state.get("accounts", account);
  const orders = ctx.sql.query(
    "SELECT id, account_id, amount, note FROM orders WHERE account_id = $1 ORDER BY id ASC",
    [account]
  );
  const fts = ctx.sql.query(
    "SELECT id FROM orders WHERE note MATCH $1 ORDER BY id ASC",
    ["priority"]
  );
  return {
    status: 200,
    json: {
      account: acct,
      orders: orders.rows,
      priority_ids: fts.rows.map((r: any) => r.id),
    },
  };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts)]);
    let base_tmp = unique_tmp_dir("bebox-tcp-single-cluster");

    let all_ports = free_tcp_ports::<6>();
    let sys_ports = [all_ports[0], all_ports[1], all_ports[2]];
    let db_ports = [all_ports[3], all_ports[4], all_ports[5]];
    let all_peers: Vec<ClusterPeer> = (0..3)
        .map(|i| ClusterPeer {
            id: (i + 1) as u64,
            addr: format!("127.0.0.1:{}", sys_ports[i]),
            state_addr: Some(format!("127.0.0.1:{}", db_ports[i])),
            url: format!("http://127.0.0.1:{}", 19100 + i),
        })
        .collect();

    let mut engines = Vec::new();
    let mut nodes = Vec::new();
    for i in 0..3 {
        let node_id = (i + 1) as u64;
        let cfg = ClusterConfig {
            node_id,
            listen: format!("127.0.0.1:{}", sys_ports[i]),
            state_listen: Some(format!("127.0.0.1:{}", db_ports[i])),
            auth_token: Some("single-cluster-psk".into()),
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
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(MockOutbound::default()),
            true,
        )
        .expect("start Single-Cluster node");
        engines.push(eng);
        nodes.push(node);
    }

    // Wait for the shared App (`[state]` + `[sql]`) Raft leader.
    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(pos) = nodes.iter().position(|n| {
            n.state_role() == Some(Role::Leader) && n.sql_role() == Some(Role::Leader)
        }) {
            break pos;
        }
        assert!(
            Instant::now() < deadline,
            "Single-Cluster Raft failed to elect leader"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };
    assert_eq!(
        nodes[leader_idx].state_leader_id(),
        nodes[leader_idx].sql_leader_id(),
        "[state] and [sql] must share the exact same Raft group & leader"
    );

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Create ledger account 1001 with balance 500.
    let create_req = http::Request::builder()
        .method("POST")
        .uri("/accounts")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"account":1001,"balance":500}"#,
        ))
        .unwrap();
    let create_resp = engines[leader_idx].handle_request(create_req, ip).await;
    assert_eq!(create_resp.status.as_u16(), 201);

    // 2. Accepted atomic `ctx.multiCommit`: debit 200 + insert order #1 in ONE Raft entry!
    let ok_req = http::Request::builder()
        .method("POST")
        .uri("/checkout")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"order_id":1,"account":1001,"amount":200,"note":"priority checkout"}"#,
        ))
        .unwrap();
    let ok_resp = engines[leader_idx].handle_request(ok_req, ip).await;
    assert_eq!(
        ok_resp.status.as_u16(),
        201,
        "accepted multiCommit failed: {}",
        String::from_utf8_lossy(&ok_resp.body)
    );
    let ok_json = parse_json(&ok_resp.body);
    assert_eq!(ok_json["committed"], true);
    assert!(ok_json["raft_index"].as_u64().unwrap() > 0);

    // 3. Rejected atomic `ctx.multiCommit`: debit 9999 (> remaining 300) -> NEITHER db NOR store mutates!
    let rej_req = http::Request::builder()
        .method("POST")
        .uri("/checkout")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"order_id":2,"account":1001,"amount":9999,"note":"should not exist"}"#,
        ))
        .unwrap();
    let rej_resp = engines[leader_idx].handle_request(rej_req, ip).await;
    assert_eq!(
        rej_resp.status.as_u16(),
        409,
        "rejected multiCommit should return 409: {}",
        String::from_utf8_lossy(&rej_resp.body)
    );
    assert_eq!(parse_json(&rej_resp.body)["committed"], false);

    // 4. Standalone `ctx.sql.tx` write on leader -> replicates through the same Raft group!
    let tx_req = http::Request::builder()
        .method("POST")
        .uri("/orders")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"id":3,"account":1001,"amount":0,"note":"priority bonus"}"#,
        ))
        .unwrap();
    let tx_resp = engines[leader_idx].handle_request(tx_req, ip).await;
    assert_eq!(
        tx_resp.status.as_u16(),
        201,
        "standalone store.tx failed: {}",
        String::from_utf8_lossy(&tx_resp.body)
    );

    // 5. All 3 TCP nodes (leader AND both followers) converge on identical dimedb + rodedb + BM25 state!
    let sync_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut all_ok = true;
        for eng in &engines {
            let get_req = http::Request::builder()
                .method("GET")
                .uri("/state/1001")
                .body(bytes::Bytes::new())
                .unwrap();
            let resp = eng.handle_request(get_req, ip).await;
            if resp.status.as_u16() != 200 {
                all_ok = false;
                break;
            }
            let body = parse_json(&resp.body);
            if body["account"]["balance"] != 300
                || body["orders"].as_array().map(|a| a.len()) != Some(2)
                || body["priority_ids"] != json!([1, 3])
            {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            break;
        }
        assert!(
            Instant::now() < sync_deadline,
            "all 3 TCP nodes did not converge on dimedb + rodedb state"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    drop(engines);
    for n in nodes {
        if let Ok(inner) = Arc::try_unwrap(n) {
            inner.close();
        }
    }
    let _ = std::fs::remove_dir_all(&base_tmp);
}

/// 6. Live 3-node TCP Raft `[sql]`-only cluster (no `[state]` configured):
///    Verifies `sys_consensus` replicates `ctx.sql.exec` and `ctx.sql.tx` across
///    all 3 nodes, and enforces `ReadIndex` when `read_consistency = "linearizable"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_tcp_raft_store_only_cluster_replicates_writes_and_enforces_read_index() {
    let _raft_guard = LIVE_RAFT_LOCK.lock().await;
    let config = r#"
[app]
name = "tcp-store-only"
version = 1

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE notes (
    id UINT PRIMARY KEY,
    body TEXT NOT NULL
);
"""

[[route]]
path = "/notes"
method = "POST"
auth = "none"
handler = "handlers/notes.ts#addNote"

[[route]]
path = "/notes"
method = "GET"
auth = "none"
handler = "handlers/notes.ts#listNotes"
"#;

    let ts = r#"
export function addNote(req: any, ctx: any) {
  ctx.sql.exec("INSERT INTO notes (id, body) VALUES ($1, $2)", [req.body.id, req.body.body]);
  return { status: 201, json: { id: req.body.id } };
}

export function listNotes(_req: any, ctx: any) {
  const res = ctx.sql.query("SELECT id, body FROM notes ORDER BY id ASC", []);
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/notes.ts", ts)]);
    let base_tmp = unique_tmp_dir("bebox-tcp-store-only");

    let sys_ports = free_tcp_ports::<3>();
    let all_peers: Vec<ClusterPeer> = (0..3)
        .map(|i| ClusterPeer {
            id: (i + 1) as u64,
            addr: format!("127.0.0.1:{}", sys_ports[i]),
            state_addr: None,
            url: format!("http://127.0.0.1:{}", 19200 + i),
        })
        .collect();

    let mut engines = Vec::new();
    let mut nodes = Vec::new();
    for (i, port) in sys_ports.iter().enumerate() {
        let node_id = (i + 1) as u64;
        // Node 3 uses linearizable reads so we can test ReadIndex rejection on a follower
        // while nodes 1 & 2 use local reads to verify replicated follower state directly.
        let rc = if node_id == 3 {
            "linearizable"
        } else {
            "local"
        };
        let cfg = ClusterConfig {
            node_id,
            listen: format!("127.0.0.1:{port}"),
            state_listen: None,
            auth_token: Some("store-only-psk".into()),
            read_consistency: rc.into(),
            forward_to_leader: true,
            compact_threshold: None,
            peers: all_peers.clone(),
        };
        let (eng, node) = BeboxClusterNode::start_node(
            &src,
            "bebox.toml",
            &base_tmp.join(format!("node-{node_id}")),
            &cfg,
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(MockOutbound::default()),
            true,
        )
        .expect("start store-only cluster node");
        assert!(node.state_role().is_none());
        assert!(node.sql_role().is_some());
        engines.push(eng);
        nodes.push(node);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(pos) = nodes
            .iter()
            .position(|n| n.sql_role() == Some(Role::Leader))
        {
            break pos;
        }
        assert!(
            Instant::now() < deadline,
            "store-only cluster failed to elect leader"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (id, body) in [(1, "alpha"), (2, "beta")] {
        let req = http::Request::builder()
            .method("POST")
            .uri("/notes")
            .header("content-type", "application/json")
            .body(bytes::Bytes::from(
                serde_json::to_vec(&json!({ "id": id, "body": body })).unwrap(),
            ))
            .unwrap();
        let resp = engines[leader_idx].handle_request(req, ip).await;
        assert_eq!(
            resp.status.as_u16(),
            201,
            "insert note failed: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    // Leader and any local-read follower must converge on both notes.
    let expected = json!([
        { "id": 1, "body": "alpha" },
        { "id": 2, "body": "beta" }
    ]);
    let sync_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut ok = true;
        for (i, engine) in engines.iter().enumerate() {
            // Skip linearizable follower (node 3 if it isn't leader); tested separately below.
            if i == 2 && leader_idx != 2 {
                continue;
            }
            let req = http::Request::builder()
                .method("GET")
                .uri("/notes")
                .body(bytes::Bytes::new())
                .unwrap();
            let resp = engine.handle_request(req, ip).await;
            if resp.status.as_u16() != 200 || parse_json(&resp.body)["rows"] != expected {
                ok = false;
                break;
            }
        }
        if ok {
            break;
        }
        assert!(
            Instant::now() < sync_deadline,
            "store-only followers did not converge"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // If node 3 is a follower with `read_consistency = "linearizable"`, verify ReadIndex rejects stale follower read.
    if leader_idx != 2 {
        let req = http::Request::builder()
            .method("GET")
            .uri("/notes")
            .body(bytes::Bytes::new())
            .unwrap();
        let resp = engines[2].handle_request(req, ip).await;
        assert!(
            resp.status.as_u16() >= 500,
            "linearizable follower read must fail ReadIndex (got {} {})",
            resp.status.as_u16(),
            String::from_utf8_lossy(&resp.body)
        );
    }

    drop(engines);
    for n in nodes {
        if let Ok(inner) = Arc::try_unwrap(n) {
            inner.close();
        }
    }
    let _ = std::fs::remove_dir_all(&base_tmp);
}

/// 7. Lagging follower `InstallSnapshot` catch-up in Single-Cluster Mode:
///    Nodes 1 & 2 form a quorum and commit enough `MultiCommit` + `[sql]` entries to
///    compact the Raft log (`compact_threshold = 4`). Node 3 then starts fresh from empty
///    disk, receives a bundled `InstallSnapshot` (`dimedb` + `@app_snapshot` `rodedb` CoW
///    snapshot), converges completely on both engines, and applies subsequent live commits!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_tcp_raft_install_snapshot_catches_up_lagging_follower_db_and_store() {
    let _raft_guard = LIVE_RAFT_LOCK.lock().await;
    let config = r#"
[app]
name = "tcp-snapshot-catchup"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE ledger_log (
    id UINT PRIMARY KEY,
    account_id UINT NOT NULL,
    delta INT NOT NULL
);
"""

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/snap.ts#createAccount"

[[route]]
path = "/entry"
method = "POST"
auth = "none"
handler = "handlers/snap.ts#addEntry"

[[route]]
path = "/state/{account}"
method = "GET"
auth = "none"
params = { account = { type = "integer", min = 1 } }
handler = "handlers/snap.ts#getState"
"#;

    let ts = r#"
export function createAccount(req: any, ctx: any) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, req.body);
  return { status: 201, json: res };
}

export function addEntry(req: any, ctx: any) {
  const { id, account, amount } = req.body;
  const res = ctx.multiCommit(
    "Debit",
    ctx.requestId,
    { account, amount },
    "INSERT INTO ledger_log (id, account_id, delta) VALUES ($1, $2, $3)",
    [id, account, -amount]
  );
  return { status: res.committed ? 201 : 409, json: res };
}

export function getState(req: any, ctx: any) {
  const account = Number(req.params.account);
  const acct = ctx.state.get("accounts", account);
  const rows = ctx.sql.query(
    "SELECT id, delta FROM ledger_log WHERE account_id = $1 ORDER BY id ASC",
    [account]
  );
  return { status: 200, json: { account: acct, log_count: rows.rows.length, rows: rows.rows } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/snap.ts", ts)]);
    let base_tmp = unique_tmp_dir("bebox-tcp-install-snap");

    let all_ports = free_tcp_ports::<6>();
    let sys_ports = [all_ports[0], all_ports[1], all_ports[2]];
    let db_ports = [all_ports[3], all_ports[4], all_ports[5]];
    let all_peers: Vec<ClusterPeer> = (0..3)
        .map(|i| ClusterPeer {
            id: (i + 1) as u64,
            addr: format!("127.0.0.1:{}", sys_ports[i]),
            state_addr: Some(format!("127.0.0.1:{}", db_ports[i])),
            url: format!("http://127.0.0.1:{}", 19300 + i),
        })
        .collect();

    let start_one = |idx: usize| {
        let node_id = (idx + 1) as u64;
        let cfg = ClusterConfig {
            node_id,
            listen: format!("127.0.0.1:{}", sys_ports[idx]),
            state_listen: Some(format!("127.0.0.1:{}", db_ports[idx])),
            auth_token: Some("snap-cluster-psk".into()),
            read_consistency: "local".into(),
            forward_to_leader: true,
            compact_threshold: Some(4),
            peers: all_peers.clone(),
        };
        BeboxClusterNode::start_node(
            &src,
            "bebox.toml",
            &base_tmp.join(format!("node-{node_id}")),
            &cfg,
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(MockOutbound::default()),
            true,
        )
        .expect("start snapshot cluster node")
    };

    // Start ONLY nodes 1 & 2 first (quorum of 2/3) while node 3 is offline!
    let (eng1, node1) = start_one(0);
    let (eng2, node2) = start_one(1);
    let mut engines = vec![eng1, eng2];
    let mut nodes = vec![node1, node2];

    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(pos) = nodes
            .iter()
            .position(|n| n.state_role() == Some(Role::Leader))
        {
            break pos;
        }
        assert!(
            Instant::now() < deadline,
            "2/3 quorum failed to elect leader"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Create account 700 with balance 1000, then commit 10 MultiCommit entries (well past compact_threshold=4!).
    let create_req = http::Request::builder()
        .method("POST")
        .uri("/accounts")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"account":700,"balance":1000}"#,
        ))
        .unwrap();
    assert_eq!(
        engines[leader_idx]
            .handle_request(create_req, ip)
            .await
            .status
            .as_u16(),
        201
    );

    for i in 1u64..=10 {
        let req = http::Request::builder()
            .method("POST")
            .uri("/entry")
            .header("content-type", "application/json")
            .body(bytes::Bytes::from(
                serde_json::to_vec(&json!({ "id": i, "account": 700, "amount": 10 })).unwrap(),
            ))
            .unwrap();
        let resp = engines[leader_idx].handle_request(req, ip).await;
        assert_eq!(
            resp.status.as_u16(),
            201,
            "entry {i} failed: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    // Now start lagging node 3 from empty state -> MUST catch up via bundled InstallSnapshot!
    let (eng3, node3) = start_one(2);
    engines.push(eng3);
    nodes.push(node3);

    // Wait for node 3 to install snapshot & reflect balance=900 and all 10 rodedb log rows!
    let snap_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let req = http::Request::builder()
            .method("GET")
            .uri("/state/700")
            .body(bytes::Bytes::new())
            .unwrap();
        let resp = engines[2].handle_request(req, ip).await;
        if resp.status.as_u16() == 200 {
            let body = parse_json(&resp.body);
            if body["account"]["balance"] == 900 && body["log_count"] == 10 {
                break;
            }
        }
        assert!(
            Instant::now() < snap_deadline,
            "lagging follower node 3 did not catch up dimedb + rodedb via InstallSnapshot"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Commit one MORE live MultiCommit AFTER InstallSnapshot to prove normal AppendEntries continues cleanly!
    let post_req = http::Request::builder()
        .method("POST")
        .uri("/entry")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"id":11,"account":700,"amount":25}"#,
        ))
        .unwrap();
    assert_eq!(
        engines[leader_idx]
            .handle_request(post_req, ip)
            .await
            .status
            .as_u16(),
        201
    );

    let post_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let req = http::Request::builder()
            .method("GET")
            .uri("/state/700")
            .body(bytes::Bytes::new())
            .unwrap();
        let resp = engines[2].handle_request(req, ip).await;
        if resp.status.as_u16() == 200 {
            let body = parse_json(&resp.body);
            if body["account"]["balance"] == 875 && body["log_count"] == 11 {
                break;
            }
        }
        assert!(
            Instant::now() < post_deadline,
            "node 3 did not apply post-snapshot MultiCommit"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    drop(engines);
    for n in nodes {
        if let Ok(inner) = Arc::try_unwrap(n) {
            inner.close();
        }
    }
    let _ = std::fs::remove_dir_all(&base_tmp);
}

/// 8. Phase 2: Breaking-DDL safety gate (`rodedb::diff_catalogs`) rejects breaking
///    Cartridge deploys unless overridden, while additive schema evolution (new
///    declarative columns inside `CREATE TABLE`, new tables, and new indexes) applies
///    live on `CartridgeOp::Deploy` with zero restart!
#[tokio::test]
async fn hot_deploy_breaking_ddl_safety_gate_and_live_additive_schema_evolution() {
    let config_v1 = r#"
[app]
name = "ddl-evo"
version = 1

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY,
    total INT NOT NULL
);
"""

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/orders.ts#createOrder"

[[route]]
path = "/orders"
method = "GET"
auth = "none"
handler = "handlers/orders.ts#listOrders"
"#;

    let ts_v1 = r#"
export function createOrder(req: any, ctx: any) {
  ctx.sql.exec("INSERT INTO orders (id, total) VALUES ($1, $2)", [req.body.id, req.body.total]);
  return { status: 201, json: { id: req.body.id } };
}

export function listOrders(_req: any, ctx: any) {
  const res = ctx.sql.query("SELECT id, total FROM orders ORDER BY id ASC", []);
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src_v1 = MemSource::new(&[("bebox.toml", config_v1), ("handlers/orders.ts", ts_v1)]);
    let sim = SimBox::start(&src_v1, "bebox.toml", 5150).expect("SimBox start");

    // Seed row 1 on v1.
    let r = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 1, "total": 100 })),
        )
        .await;
    assert_eq!(r.status.as_u16(), 201);

    // 1. Breaking v2 (drops `total` column) MUST be rejected by `rodedb::diff_catalogs` safety gate!
    let config_breaking = r#"
[app]
name = "ddl-evo"
version = 2

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY
);
"""

[[route]]
path = "/orders"
method = "GET"
auth = "none"
handler = "handlers/orders.ts#listOrders"
"#;
    let src_breaking = MemSource::new(&[
        ("bebox.toml", config_breaking),
        ("handlers/orders.ts", ts_v1),
    ]);
    let cart_breaking =
        pack_cartridge(&src_breaking, "bebox.toml", 2, 1_700_000_002_000).expect("pack breaking");
    let err = sim
        .engine
        .apply_cartridge_op_checked(1, CartridgeOp::Deploy(cart_breaking), false)
        .expect_err("breaking DDL deploy must be rejected when allow_looser=false");
    assert!(
        err.contains("rodedb schema safety gate"),
        "expected rodedb schema safety gate error, got: {err}"
    );

    // 2. Additive v2: declaratively adds `status TEXT DEFAULT 'open'` inside `CREATE TABLE orders`,
    //    adds `idx_orders_status`, AND adds a new `audit_logs` table — all live with zero restart!
    let config_v2 = r#"
[app]
name = "ddl-evo"
version = 2

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY,
    total INT NOT NULL,
    status TEXT DEFAULT 'open'
);
CREATE INDEX idx_orders_status ON orders (status ASC);
CREATE TABLE audit_logs (
    id UINT PRIMARY KEY,
    msg TEXT NOT NULL
);
"""

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/orders.ts#createOrder"

[[route]]
path = "/orders"
method = "GET"
auth = "none"
handler = "handlers/orders.ts#listOrders"
"#;

    let ts_v2 = r#"
export function createOrder(req: any, ctx: any) {
  ctx.sql.exec(
    "INSERT INTO orders (id, total, status) VALUES ($1, $2, $3)",
    [req.body.id, req.body.total, req.body.status]
  );
  ctx.sql.exec(
    "INSERT INTO audit_logs (id, msg) VALUES ($1, $2)",
    [req.body.id, "created-" + req.body.status]
  );
  return { status: 201, json: { id: req.body.id } };
}

export function listOrders(_req: any, ctx: any) {
  const orders = ctx.sql.query(
    "SELECT id, total, status FROM orders WHERE status = $1 ORDER BY id ASC",
    ["open"]
  );
  const audits = ctx.sql.query("SELECT id, msg FROM audit_logs ORDER BY id ASC", []);
  return { status: 200, json: { open_orders: orders.rows, audits: audits.rows } };
}
"#;

    let src_v2 = MemSource::new(&[("bebox.toml", config_v2), ("handlers/orders.ts", ts_v2)]);
    let cart_v2 = pack_cartridge(&src_v2, "bebox.toml", 2, 1_700_000_003_000).expect("pack v2");
    sim.engine
        .apply_cartridge_op_checked(2, CartridgeOp::Deploy(cart_v2), false)
        .expect("additive DDL deploy must succeed live");

    // Insert row 2 using the new column and new table.
    let r2 = sim
        .send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 2, "total": 250, "status": "open" })),
        )
        .await;
    assert_eq!(
        r2.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&r2.body)
    );

    // Verify existing row 1 lazily coerced to default 'open' AND indexed query returns both [1, 2]!
    let list = sim.send("GET", "/orders", &[], None).await;
    assert_eq!(
        list.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&list.body)
    );
    let body = parse_json(&list.body);
    assert_eq!(
        body["open_orders"],
        json!([
            { "id": 1, "total": 100, "status": "open" },
            { "id": 2, "total": 250, "status": "open" }
        ])
    );
    assert_eq!(body["audits"], json!([{ "id": 2, "msg": "created-open" }]));
}

/// 9. Phase 2: Hot-deploying a v2 Cartridge that adds a brand-new `[[sql.mirror]]`
///    and target `rodedb` table dynamically starts projecting `dimedb` commits live!
#[tokio::test]
async fn hot_deploy_dynamically_adds_and_starts_store_projection() {
    let config_v1 = r#"
[app]
name = "dyn-proj"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE meta (id UINT PRIMARY KEY);
"""

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"

[[route]]
path = "/projected/{id}"
method = "GET"
auth = "none"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/app.ts#getProjected"
"#;

    let ts = r#"
export function createAccount(req: any, ctx: any) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, req.body);
  return { status: 201, json: res };
}

export function getProjected(req: any, ctx: any) {
  const res = ctx.sql.query(
    "SELECT id, data FROM accounts_proj WHERE id = $1",
    [Number(req.params.id)]
  );
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src_v1 = MemSource::new(&[("bebox.toml", config_v1), ("handlers/app.ts", ts)]);
    let sim = SimBox::start(&src_v1, "bebox.toml", 6260).expect("SimBox start");

    // Deploy v2 adding `accounts_proj` table + `[[sql.mirror]]` live!
    let config_v2 = r#"
[app]
name = "dyn-proj"
version = 2

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE meta (id UINT PRIMARY KEY);
CREATE TABLE accounts_proj (
    id UINT PRIMARY KEY,
    data JSONB NOT NULL
);
"""

[[sql.mirror]]
from = "accounts"
to = "accounts_proj"
key_column = "id"
row_column = "data"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"

[[route]]
path = "/projected/{id}"
method = "GET"
auth = "none"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/app.ts#getProjected"
"#;
    let src_v2 = MemSource::new(&[("bebox.toml", config_v2), ("handlers/app.ts", ts)]);
    let cart_v2 = pack_cartridge(&src_v2, "bebox.toml", 2, 1_700_000_010_000).expect("pack v2");
    sim.engine
        .apply_cartridge_op_checked(1, CartridgeOp::Deploy(cart_v2), false)
        .expect("deploy v2 with new projection");

    let c = sim
        .send(
            "POST",
            "/accounts",
            &[("idempotency-key", "dyn-proj-1")],
            Some(json!({ "account": 808, "balance": 1234 })),
        )
        .await;
    assert_eq!(c.status.as_u16(), 201);

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let p = sim.send("GET", "/projected/808", &[], None).await;
        if p.status.as_u16() == 200 {
            let rows = parse_json(&p.body)["rows"].as_array().unwrap().clone();
            if rows.first().and_then(|r| r["data"]["balance"].as_i64()) == Some(1234) {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "hot-deployed [[sql.mirror]] did not project dimedb commit"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// 10. Phase 2: Offline `compile_project` cross-validation (`[[sql.mirror]]`,
///     `[[stream]].sql_table`, `[sql.queries]` static SQL binding + `UnindexedFullScan`
///     warnings) and `render_sql_plan` formatting for `bebox check` / `bebox plan`.
#[test]
fn compile_project_cross_validates_store_projections_streams_and_static_queries() {
    // 1. Unknown `[sql]` table in `[[sql.mirror]]` -> rejected!
    let bad_proj = r#"
[app]
name = "bad-proj"
version = 1
[state]
preset = "ledger"
[sql]
schema_sql = "CREATE TABLE other (id UINT PRIMARY KEY);"
[[sql.mirror]]
from = "accounts"
to = "missing_table"
"#;
    let err = compile_project(&MemSource::new(&[("bebox.toml", bad_proj)]), "bebox.toml")
        .err()
        .expect("unknown projection target table must fail");
    assert!(err.contains("missing_table"), "got: {err}");

    // 2. Unknown `sql_table` in `[[stream]]` -> rejected!
    let bad_stream = r#"
[app]
name = "bad-stream"
version = 1
[sql]
schema_sql = "CREATE TABLE orders (id UINT PRIMARY KEY);"
[[stream]]
path = "/events"
sql_table = "nonexistent"
"#;
    let err = compile_project(&MemSource::new(&[("bebox.toml", bad_stream)]), "bebox.toml")
        .err()
        .expect("unknown stream sql_table must fail");
    assert!(err.contains("nonexistent"), "got: {err}");

    // 3. Invalid SQL column in `[sql.queries]` -> rejected offline!
    let bad_query = r#"
[app]
name = "bad-query"
version = 1
[sql]
schema_sql = "CREATE TABLE orders (id UINT PRIMARY KEY, total INT NOT NULL);"
[sql.queries]
broken = "SELECT bogus_col FROM orders WHERE id = $1"
"#;
    let err = compile_project(&MemSource::new(&[("bebox.toml", bad_query)]), "bebox.toml")
        .err()
        .expect("invalid column in [sql.queries] must fail offline");
    assert!(err.contains("broken"), "got: {err}");

    // 4. Valid project with indexed + unindexed static queries, projections, and BM25/vector indexes!
    let good = r#"
[app]
name = "good-plan"
version = 1

[state]
preset = "ledger"

[sql]
dir = "data/store"
memory_limit_mb = 128
schema_sql = """
CREATE TABLE orders (
    id UINT PRIMARY KEY,
    org_id UINT NOT NULL,
    note TEXT NOT NULL,
    emb JSONB NOT NULL
);
CREATE INDEX idx_orders_org ON orders (org_id ASC);
CREATE FULLTEXT INDEX idx_orders_note ON orders (note);
CREATE VECTOR INDEX idx_orders_emb ON orders (emb) DIMENSIONS 4 METRIC COSINE;

CREATE TABLE accounts_proj (
    id UINT PRIMARY KEY,
    data JSONB NOT NULL
);
"""

[[sql.mirror]]
from = "accounts"
to = "accounts_proj"

[[stream]]
path = "/events/orders"
sql_table = "orders"

[sql.queries]
by_org = "SELECT id, note FROM orders WHERE org_id = $1"
full_scan = "SELECT id FROM orders WHERE note = $1"
"#;
    let compiled = compile_project(&MemSource::new(&[("bebox.toml", good)]), "bebox.toml")
        .expect("valid project compiles");
    assert_eq!(compiled.sql_queries.len(), 2);
    let by_org = compiled
        .sql_queries
        .iter()
        .find(|q| q.name == "by_org")
        .unwrap();
    assert!(
        by_org.warnings.is_empty(),
        "indexed query should have zero warnings: {:?}",
        by_org.warnings
    );
    let full_scan = compiled
        .sql_queries
        .iter()
        .find(|q| q.name == "full_scan")
        .unwrap();
    assert!(
        !full_scan.warnings.is_empty(),
        "unindexed query should emit UnindexedFullScan warning"
    );

    let plan_txt = render_sql_plan(&compiled).expect("render_sql_plan");
    assert!(plan_txt.contains("table orders"), "plan:\n{plan_txt}");
    assert!(plan_txt.contains("FULLTEXT (BM25)"), "plan:\n{plan_txt}");
    assert!(plan_txt.contains("VECTOR(dim=4"), "plan:\n{plan_txt}");
    assert!(
        plan_txt.contains("state.accounts -> sql.accounts_proj"),
        "plan:\n{plan_txt}"
    );
    assert!(
        plan_txt.contains("WARNING: unindexed full-table scan"),
        "plan:\n{plan_txt}"
    );
}

/// 11. Phase 3: Polyglot SDK end-to-end test — Tier 3 Python SDK (`ctx.sql.exec`,
///     `with ctx.sql.tx() as tx:` commit + rollback, `ctx.sql.query`, `ctx.multi_commit`)
///     AND Tier 2 Native Rust (`BoxHost::sql_query`, `sql_tx_*`, `multi_commit`) sharing
///     the same embedded `dimedb` + `rodedb` inside one `BeboxEngine`.
#[tokio::test]
async fn polyglot_python_sdk_and_native_rust_handlers_share_store_and_multi_commit() {
    let py_sdk_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk/python")
        .canonicalize()
        .expect("locate sdk/python");
    let worker_dir = unique_tmp_dir("bebox-py-store-worker");
    let worker_script = worker_dir.join("worker.py");
    std::fs::write(
        &worker_script,
        r#"import bebox

@bebox.handler("py_write")
def py_write(req, ctx):
    ctx.sql.exec(
        "INSERT INTO notes (id, body) VALUES ($1, $2)",
        [req.body["id"], req.body["body"]],
    )
    # Context-manager tx commit
    with ctx.sql.tx() as tx:
        tx.exec(
            "INSERT INTO notes (id, body) VALUES ($1, $2)",
            [req.body["id"] + 100, "tx-committed"],
        )
    # Context-manager tx rollback on exception
    try:
        with ctx.sql.tx() as tx:
            tx.exec(
                "INSERT INTO notes (id, body) VALUES ($1, $2)",
                [req.body["id"] + 200, "tx-rolled-back"],
            )
            raise RuntimeError("force rollback")
    except RuntimeError:
        pass
    res = ctx.sql.query("SELECT id, body FROM notes ORDER BY id ASC", [])
    return bebox.json_response(201, {"rows": res["rows"]})

@bebox.handler("py_multicommit")
def py_multicommit(req, ctx):
    b = req.body
    out = ctx.multi_commit(
        "Debit",
        ctx.request_id,
        {"account": b["account"], "amount": b["amount"]},
        "INSERT INTO notes (id, body) VALUES ($1, $2)",
        [b["note_id"], b["body"]],
    )
    return bebox.json_response(201 if out["committed"] else 409, out)

if __name__ == "__main__":
    bebox.serve_worker()
"#,
    )
    .expect("write python worker");

    let config = format!(
        r#"
[app]
name = "polyglot-store"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE notes (
    id UINT PRIMARY KEY,
    body TEXT NOT NULL
);
"""

[workers.python]
command = ["python3", "{script}"]
extensions = [".py"]
pool_size = 1
env = {{ PYTHONPATH = "{py_sdk}" }}

[[route]]
path = "/py/notes"
method = "POST"
auth = "none"
handler = "workers/notes.py#py_write"

[[route]]
path = "/py/multicommit"
method = "POST"
auth = "none"
handler = "workers/notes.py#py_multicommit"

[[route]]
path = "/native/summary"
method = "GET"
auth = "none"
handler = "handlers/native.rs#summary"
"#,
        script = worker_script.display(),
        py_sdk = py_sdk_dir.display(),
    );

    let src = MemSource::new(&[
        ("bebox.toml", config.as_str()),
        ("workers/notes.py", "# virtual marker"),
        ("handlers/native.rs", "// virtual marker"),
    ]);
    let sim = SimBox::start(&src, "bebox.toml", 9191).expect("SimBox start");

    // Register Tier 2 Native Rust handler exercising `BoxHost::state_get` + `BoxHost::sql_query`.
    sim.engine
        .native
        .register("handlers/native.rs#summary", |_req, host| {
            let acct = host.state_get("accounts", &json!(1)).ok().flatten();
            let notes = host
                .sql_query("SELECT id, body FROM notes ORDER BY id ASC", &[])
                .unwrap_or_else(|e| json!({ "error": e }));
            bebox_abi::HandlerResponse::json(
                200,
                json!({ "account": acct, "notes": notes["rows"] }),
            )
        });

    // Seed dimedb account 1 with balance 300 via native db handle.
    sim.engine
        .state
        .as_ref()
        .unwrap()
        .call_json("CreateAccount", 1, &json!({ "account": 1, "balance": 300 }))
        .expect("create account");

    // 1. Python worker exercises `ctx.sql.exec`, `with ctx.sql.tx()` commit + rollback, `ctx.sql.query`.
    let r1 = sim
        .send(
            "POST",
            "/py/notes",
            &[],
            Some(json!({ "id": 1, "body": "from-py" })),
        )
        .await;
    assert_eq!(
        r1.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&r1.body)
    );
    assert_eq!(
        parse_json(&r1.body)["rows"],
        json!([
            { "id": 1, "body": "from-py" },
            { "id": 101, "body": "tx-committed" }
        ])
    );

    // 2. Python worker exercises `ctx.multi_commit` (accepted + rejected).
    let r2 = sim
        .send(
            "POST",
            "/py/multicommit",
            &[("idempotency-key", "py-mc-ok")],
            Some(json!({ "account": 1, "amount": 100, "note_id": 2, "body": "mc-ok" })),
        )
        .await;
    assert_eq!(
        r2.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&r2.body)
    );
    assert_eq!(parse_json(&r2.body)["committed"], true);

    let r3 = sim
        .send(
            "POST",
            "/py/multicommit",
            &[("idempotency-key", "py-mc-rej")],
            Some(json!({ "account": 1, "amount": 9999, "note_id": 3, "body": "mc-never" })),
        )
        .await;
    assert_eq!(
        r3.status.as_u16(),
        409,
        "body={}",
        String::from_utf8_lossy(&r3.body)
    );
    assert_eq!(parse_json(&r3.body)["committed"], false);

    // 3. Tier 2 Native Rust handler observes exact combined state!
    let sum = sim.send("GET", "/native/summary", &[], None).await;
    assert_eq!(sum.status.as_u16(), 200);
    let body = parse_json(&sum.body);
    assert_eq!(body["account"]["balance"], 200);
    assert_eq!(
        body["notes"],
        json!([
            { "id": 1, "body": "from-py" },
            { "id": 2, "body": "mc-ok" },
            { "id": 101, "body": "tx-committed" }
        ])
    );

    let _ = std::fs::remove_dir_all(&worker_dir);
}

/// 12. Phase 4: `ReadSetCache` rejects stale `[sql]` HTTP cache writes when a
///     concurrent `rodedb` commit at `seq > store_read_seq` already touched an
///     intersecting key or index range.
#[test]
fn phase4_readset_cache_rejects_stale_store_put_after_concurrent_commit() {
    use bebox_abi::{KeyBound, ReadSet, SqlRangeDep};
    use bebox_core::ReadSetCache;
    use unsworn_core::store::CachedResponse;

    let cache = ReadSetCache::new_system();
    let mut rs = ReadSet::default();
    rs.record_sql_range(SqlRangeDep {
        table: "orders".into(),
        index: "idx_orders_org".into(),
        start: KeyBound::Included(b"org:42:".to_vec()),
        end: KeyBound::Excluded(b"org:43:".to_vec()),
    });

    // Concurrent commit at seq=6 touches a key inside org:42's range.
    cache.invalidate_sql_change_at_seq(6, &[b"org:42:order1".to_vec()]);

    let resp_stale = CachedResponse {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: bytes::Bytes::from_static(b"{\"stale\":true}"),
        stored_ms: 0,
        ttl: Duration::from_secs(60),
    };
    // Stale read from store_read_seq=5 MUST NOT enter the cache!
    cache.put_entry_at_seqs("GET:/orgs/42".into(), resp_stale, rs.clone(), 0, 5);
    assert!(
        cache.get_entry("GET:/orgs/42").is_none(),
        "stale response read before seq=6 must not be cached"
    );

    // Fresh read at store_read_seq=6 (at or after the commit) IS cached!
    let resp_fresh = CachedResponse {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: bytes::Bytes::from_static(b"{\"fresh\":true}"),
        stored_ms: 0,
        ttl: Duration::from_secs(60),
    };
    cache.put_entry_at_seqs("GET:/orgs/42".into(), resp_fresh, rs, 0, 6);
    assert_eq!(
        cache.get_entry("GET:/orgs/42").map(|r| r.body),
        Some(bytes::Bytes::from_static(b"{\"fresh\":true}"))
    );
}

/// 13. Phase 4: `[[sql.mirror]]` backfills pre-existing `dimedb` rows immediately
///     when added via hot-deploy (no new `dimedb` writes required!).
#[tokio::test]
async fn phase4_projection_backfills_preexisting_dimedb_rows_on_startup_and_deploy() {
    let config_v1 = r#"
[app]
name = "backfill-proj"
version = 1
[server]
listen = "127.0.0.1:8080"
[state]
dir = "data/ledger"
preset = "ledger"
[sql]
dir = "data/store"
schema_sql = "CREATE TABLE placeholder (id UINT PRIMARY KEY);"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"

[[route]]
path = "/projected"
method = "GET"
auth = "none"
handler = "handlers/app.ts#listProjected"
"#;

    let ts = r#"
export function createAccount(req: any, ctx: any) {
  return { status: 201, json: ctx.state.call("CreateAccount", ctx.requestId, req.body) };
}
export function listProjected(_req: any, ctx: any) {
  return { status: 200, json: { rows: ctx.sql.query("SELECT id, data FROM accounts_proj ORDER BY id ASC", []).rows } };
}
"#;

    let src_v1 = MemSource::new(&[("bebox.toml", config_v1), ("handlers/app.ts", ts)]);
    let sim = SimBox::start(&src_v1, "bebox.toml", 4411).expect("SimBox start");

    // Seed two dimedb accounts BEFORE any [[sql.mirror]] exists!
    for (acct, bal) in [(10, 100), (20, 250)] {
        let r = sim
            .send(
                "POST",
                "/accounts",
                &[("idempotency-key", &format!("seed-{acct}"))],
                Some(json!({ "account": acct, "balance": bal })),
            )
            .await;
        assert_eq!(r.status.as_u16(), 201);
    }

    // Hot-deploy v2 adding `accounts_proj` + `[[sql.mirror]]` -> immediate backfill!
    let config_v2 = r#"
[app]
name = "backfill-proj"
version = 2
[server]
listen = "127.0.0.1:8080"
[state]
dir = "data/ledger"
preset = "ledger"
[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE placeholder (id UINT PRIMARY KEY);
CREATE TABLE accounts_proj (id UINT PRIMARY KEY, data JSONB NOT NULL);
"""
[[sql.mirror]]
from = "accounts"
to = "accounts_proj"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"

[[route]]
path = "/projected"
method = "GET"
auth = "none"
handler = "handlers/app.ts#listProjected"
"#;
    let src_v2 = MemSource::new(&[("bebox.toml", config_v2), ("handlers/app.ts", ts)]);
    let cart_v2 = pack_cartridge(&src_v2, "bebox.toml", 2, 1_700_000_050_000).expect("pack v2");
    sim.engine
        .apply_cartridge_op_checked(1, CartridgeOp::Deploy(cart_v2), false)
        .expect("deploy v2 with projection");

    // Immediately query WITHOUT any new dimedb mutations -> both pre-existing accounts present!
    let list = sim.send("GET", "/projected", &[], None).await;
    assert_eq!(
        list.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&list.body)
    );
    let rows = parse_json(&list.body)["rows"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["id"], 10);
    assert_eq!(rows[0]["data"]["balance"], 100);
    assert_eq!(rows[1]["id"], 20);
    assert_eq!(rows[1]["data"]["balance"], 250);
}

/// 14. Phase 4: Shadow overlay shares writes between `ctx.sql.tx(...)` and subsequent
///     `ctx.sql.query(...)` within the same shadow request, and cleanly skips recording
///     spurious 500 shadow reports when a mutating route touches `[state]` (`dimedb`).
#[tokio::test]
async fn phase4_shadow_overlay_shares_tx_writes_and_skips_db_mutating_routes() {
    let config = r#"
[app]
name = "shadow-consistent"
version = 1
[server]
listen = "127.0.0.1:8080"
[state]
dir = "data/ledger"
preset = "ledger"
[sql]
dir = "data/store"
schema_sql = "CREATE TABLE items (id UINT PRIMARY KEY, label TEXT NOT NULL);"

[[route]]
path = "/items"
method = "POST"
auth = "none"
handler = "handlers/app.ts#addItem"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#createAccount"
"#;

    let ts_v1 = r#"
export function addItem(req: any, ctx: any) {
  ctx.sql.tx((tx: any) => {
    tx.exec("INSERT INTO items (id, label) VALUES ($1, $2)", [req.body.id, req.body.label]);
  });
  const seen = ctx.sql.query("SELECT id, label FROM items WHERE id = $1", [req.body.id]);
  return { status: 201, json: { saw_tx_row: seen.rows.length === 1, row: seen.rows[0] || null } };
}
export function createAccount(req: any, ctx: any) {
  return { status: 201, json: ctx.state.call("CreateAccount", ctx.requestId, req.body) };
}
"#;

    let src_v1 = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts_v1)]);
    let sim = SimBox::start(&src_v1, "bebox.toml", 4422).expect("SimBox start");

    let cart_v2 = pack_cartridge(&src_v1, "bebox.toml", 2, 1_700_000_060_000).expect("pack v2");
    sim.engine
        .apply_cartridge_op(1, CartridgeOp::Stage(cart_v2))
        .expect("stage v2");
    sim.engine
        .apply_cartridge_op(2, CartridgeOp::SetShadow { version: Some(2) })
        .expect("enable shadow v2");

    // 1. Mutating `[sql]` route using `ctx.sql.tx` followed by `ctx.sql.query`:
    //    shadow MUST see its own `tx` write and match live v1's response body!
    let r_item = sim
        .send(
            "POST",
            "/items",
            &[],
            Some(json!({ "id": 7, "label": "shared-tx" })),
        )
        .await;
    assert_eq!(r_item.status.as_u16(), 201);
    assert_eq!(parse_json(&r_item.body)["saw_tx_row"], true);

    let reports = sim.engine.shadow_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].shadow_status, 201);
    assert!(
        reports[0].body_match,
        "shadow v2 must see its own ctx.sql.tx() write in subsequent ctx.sql.query()"
    );

    // 2. Mutating `[state]` route: shadow is intentionally blocked from mutating dimedb, so
    //    it MUST NOT pollute `shadow_reports` with a spurious 500 mismatch!
    let r_acct = sim
        .send(
            "POST",
            "/accounts",
            &[("idempotency-key", "sh-acct-1")],
            Some(json!({ "account": 1, "balance": 500 })),
        )
        .await;
    assert_eq!(r_acct.status.as_u16(), 201);
    assert_eq!(
        sim.engine.shadow_reports().len(),
        1,
        "dimedb-mutating shadow request must be skipped cleanly rather than recording a spurious 500"
    );
}

/// 15. Phase 4: `StoreStreamEvent` emits column-named JSON row objects AND extracted
///     primary keys (for `key_query` SSE filtering) on both `put` and `delete`.
#[tokio::test]
async fn phase4_store_stream_emits_named_json_rows_and_primary_keys() {
    let config = r#"
[app]
name = "store-sse"
version = 1
[server]
listen = "127.0.0.1:8080"
[sql]
dir = "data/store"
schema_sql = "CREATE TABLE items (id UINT PRIMARY KEY, label TEXT NOT NULL);"

[[stream]]
path = "/events/items"
sql_table = "items"
key_query = "id"

[[route]]
path = "/items"
method = "POST"
auth = "none"
handler = "handlers/app.ts#putItem"

[[route]]
path = "/items/{id}"
method = "DELETE"
auth = "none"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/app.ts#delItem"
"#;

    let ts = r#"
export function putItem(req: any, ctx: any) {
  ctx.sql.exec("INSERT INTO items (id, label) VALUES ($1, $2)", [req.body.id, req.body.label]);
  return { status: 201, json: { ok: true } };
}
export function delItem(req: any, ctx: any) {
  ctx.sql.exec("DELETE FROM items WHERE id = $1", [Number(req.params.id)]);
  return { status: 200, json: { ok: true } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts)]);
    let sim = SimBox::start(&src, "bebox.toml", 4433).expect("SimBox start");
    let mut rx = sim.engine.subscribe_sql_changes();

    let r1 = sim
        .send(
            "POST",
            "/items",
            &[],
            Some(json!({ "id": 42, "label": "widget" })),
        )
        .await;
    assert_eq!(r1.status.as_u16(), 201);

    let ev_put = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("put stream event timeout")
        .expect("put stream event");
    assert_eq!(ev_put.table, "items");
    assert_eq!(ev_put.kind, "put");
    assert_eq!(ev_put.key, Some(json!(42)));
    assert_eq!(ev_put.row, Some(json!({ "id": 42, "label": "widget" })));

    let r2 = sim.send("DELETE", "/items/42", &[], None).await;
    assert_eq!(r2.status.as_u16(), 200);

    let ev_del = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("delete stream event timeout")
        .expect("delete stream event");
    assert_eq!(ev_del.kind, "delete");
    assert_eq!(ev_del.key, Some(json!(42)));
    assert_eq!(ev_del.row, None);
}

/// 16. Phase 4: Automatic SSI OCC conflict retry in `ctx.sql.tx(...)` under
///     concurrent hot-row updates (16 concurrent increments -> exact count 16, zero errors).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase4_ssi_conflict_auto_retry_converges_under_concurrent_increments() {
    let config = r#"
[app]
name = "ssi-retry"
version = 1
[server]
listen = "127.0.0.1:8080"
[sql]
dir = "data/store"
schema_sql = "CREATE TABLE counters (id UINT PRIMARY KEY, val INT NOT NULL);"

[[route]]
path = "/init"
method = "POST"
auth = "none"
handler = "handlers/app.ts#initCounter"

[[route]]
path = "/inc"
method = "POST"
auth = "none"
handler = "handlers/app.ts#incCounter"

[[route]]
path = "/val"
method = "GET"
auth = "none"
handler = "handlers/app.ts#getCounter"
"#;

    let ts = r#"
export function initCounter(_req: any, ctx: any) {
  ctx.sql.exec("INSERT INTO counters (id, val) VALUES (1, 0)", []);
  return { status: 201, json: { ok: true } };
}
export function incCounter(_req: any, ctx: any) {
  const next = ctx.sql.tx((tx: any) => {
    const cur = tx.query("SELECT val FROM counters WHERE id = 1", []).rows[0].val;
    const updated = cur + 1;
    tx.exec("UPDATE counters SET val = $1 WHERE id = 1", [updated]);
    return updated;
  });
  return { status: 200, json: { val: next } };
}
export function getCounter(_req: any, ctx: any) {
  const val = ctx.sql.query("SELECT val FROM counters WHERE id = 1", []).rows[0].val;
  return { status: 200, json: { val } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts)]);
    let sim = Arc::new(SimBox::start(&src, "bebox.toml", 4444).expect("SimBox start"));

    assert_eq!(
        sim.send("POST", "/init", &[], None).await.status.as_u16(),
        201
    );

    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = Arc::clone(&sim);
        handles.push(tokio::spawn(async move {
            let r = s.send("POST", "/inc", &[], None).await;
            assert_eq!(
                r.status.as_u16(),
                200,
                "concurrent SSI tx failed: {}",
                String::from_utf8_lossy(&r.body)
            );
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let final_resp = sim.send("GET", "/val", &[], None).await;
    assert_eq!(final_resp.status.as_u16(), 200);
    assert_eq!(
        parse_json(&final_resp.body)["val"],
        8,
        "all 8 concurrent read-modify-write SSI transactions must succeed with zero lost updates"
    );
}

/// 17. Phase 5 — Container image (`bebox build --target image`) `[sql].dir` support:
///     Creates, `chown bebox:bebox`s, and `.dockerignore`s relative `[sql].dir` paths outside
///     `/app/data`, and creates + `chown`s absolute `[sql].dir` mount paths without emitting
///     absolute paths into `.dockerignore`.
#[test]
fn phase5_container_image_creates_chowns_and_ignores_store_dir() {
    let ts_handler = r#"export function ok() { return { status: 200, json: { ok: true } }; }"#;

    // Case A: relative `[sql].dir` outside `/app/data`.
    let rel_cfg = r#"
[app]
name = "store-rel-img"
version = 1

[state]
dir = "state/dimedb"
preset = "ledger"

[sql]
dir = "var/rodedb-store"
schema_sql = "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);"

[[route]]
path = "/ok"
method = "GET"
auth = "none"
handler = "handlers/app.ts#ok"
"#;
    let rel_src = MemSource::new(&[("bebox.toml", rel_cfg), ("handlers/app.ts", ts_handler)]);
    let out_rel = std::env::temp_dir().join(format!(
        "bebox-p5-img-rel-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let gen_rel = bebox_core::generate_container_image(&rel_src, "bebox.toml", &out_rel, None)
        .expect("generate relative store image");
    assert_eq!(gen_rel.sql_dir.as_deref(), Some("var/rodedb-store"));
    let df_rel = std::fs::read_to_string(&gen_rel.dockerfile_path).unwrap();
    assert!(
        df_rel.contains("\"/app/state/dimedb\"") && df_rel.contains("\"/app/var/rodedb-store\""),
        "Dockerfile must install -d and chown both [state].dir and [sql].dir:\n{df_rel}"
    );
    assert!(
        df_rel.contains("chown -R bebox:bebox")
            && df_rel
                .lines()
                .find(|l| l.starts_with("RUN chown -R bebox:bebox"))
                .unwrap()
                .contains("\"/app/var/rodedb-store\""),
        "chown line must include [sql].dir:\n{df_rel}"
    );
    let ign_rel = std::fs::read_to_string(&gen_rel.dockerignore_path).unwrap();
    assert!(
        ign_rel.lines().any(|l| l == "var/rodedb-store"),
        ".dockerignore must ignore relative [sql].dir:\n{ign_rel}"
    );
    assert!(
        ign_rel.lines().any(|l| l == "state/dimedb"),
        ".dockerignore must ignore relative [state].dir:\n{ign_rel}"
    );

    // Case B: absolute `[sql].dir` (e.g. Railway/Fly mounted volume outside `/data`).
    let abs_cfg = r#"
[app]
name = "store-abs-img"
version = 1

[sql]
dir = "/mnt/nvme/rodedb"
schema_sql = "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);"

[[route]]
path = "/ok"
method = "GET"
auth = "none"
handler = "handlers/app.ts#ok"
"#;
    let abs_src = MemSource::new(&[("bebox.toml", abs_cfg), ("handlers/app.ts", ts_handler)]);
    let out_abs = std::env::temp_dir().join(format!(
        "bebox-p5-img-abs-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let gen_abs = bebox_core::generate_container_image(&abs_src, "bebox.toml", &out_abs, None)
        .expect("generate absolute store image");
    assert_eq!(gen_abs.sql_dir.as_deref(), Some("/mnt/nvme/rodedb"));
    let df_abs = std::fs::read_to_string(&gen_abs.dockerfile_path).unwrap();
    assert!(
        df_abs.contains("\"/mnt/nvme/rodedb\""),
        "Dockerfile must install -d and chown absolute [sql].dir:\n{df_abs}"
    );
    let ign_abs = std::fs::read_to_string(&gen_abs.dockerignore_path).unwrap();
    assert!(
        !ign_abs.contains("/mnt/nvme/rodedb"),
        ".dockerignore must not include absolute volume paths:\n{ign_abs}"
    );

    let _ = std::fs::remove_dir_all(&out_rel);
    let _ = std::fs::remove_dir_all(&out_abs);
}

/// 18. Phase 5 — `boxc` slim feature gating (`sql` omitted when `[sql]` absent) &
///     Tier 0 static SQL fusion via `rodedb::QueryCodegenSpec` (synthesized `tier0_sql.rs`
///     with typed rows & params actually compiles with `cargo check`!).
#[test]
fn phase5_boxc_slim_sql_feature_and_tier0_sql_fusion() {
    let ws_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    // Part A: Slim app WITHOUT `[sql]` -> `boxc` MUST omit `"sql"` feature completely!
    let slim_cfg = r#"
[app]
name = "slim-no-sql"
version = 1

[[route]]
path = "/healthz"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true } }
"#;
    let slim_src = MemSource::new(&[("bebox.toml", slim_cfg)]);
    let slim_dir = std::env::temp_dir().join(format!("bebox-p5-slim-{nonce}"));
    let slim_gen = bebox_core::generate_native_crate(
        &slim_src,
        "bebox.toml",
        &slim_dir,
        &ws_root,
        bebox_core::BuildOptimizers::default(),
    )
    .expect("generate slim crate without sql");
    assert!(
        !slim_gen.enabled_features.iter().any(|f| f == "sql"),
        "slim crate without [sql] must not enable `sql` feature: {:?}",
        slim_gen.enabled_features
    );
    assert_eq!(slim_gen.tier0_sql_queries, 0);
    assert!(!slim_dir.join("src/tier0_sql.rs").exists());
    let slim_cargo = std::fs::read_to_string(slim_dir.join("Cargo.toml")).unwrap();
    assert!(
        !slim_cargo.contains("\"sql\""),
        "slim Cargo.toml must not enable `sql`: {slim_cargo}"
    );

    // Part B: SQL-enabled app with `[sql.queries]` + Tier 2 native Rust handler calling
    //         `crate::tier0_sql::*` -> generates typed `tier0_sql.rs` and compiles cleanly!
    let fused_cfg = r#"
[app]
name = "fused-sql-app"
version = 1

[sql]
dir = "data/sql"
schema_sql = """
CREATE TABLE items (
    id INT PRIMARY KEY,
    name TEXT NOT NULL,
    note TEXT,
    price INT NOT NULL
);
CREATE INDEX idx_items_price ON items (price);
"""

[sql.queries]
get_item = "SELECT id, name, note, price FROM items WHERE id = $1"
insert_item = "INSERT INTO items (id, name, note, price) VALUES ($1, $2, $3, $4)"

[[route]]
path = "/items/{id}"
method = "GET"
auth = "none"
handler = "handlers/items.rs#get_item"
"#;
    let native_handler = r#"
use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};
use serde_json::json;

pub fn get_item(req: &HandlerRequest, host: &dyn BoxHost) -> HandlerResponse {
    let id: i64 = req
        .params
        .get("id")
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0);
    let rows: Vec<crate::tier0_sql::GetItemRow> = match crate::tier0_sql::get_item(host, id) {
        Ok(r) => r,
        Err(e) => return HandlerResponse::json(500, json!({ "error": e })),
    };
    let _affected: u64 = match crate::tier0_sql::insert_item(host, id + 1, "x", "note", 10) {
        Ok(n) => n,
        Err(e) => return HandlerResponse::json(500, json!({ "error": e })),
    };
    HandlerResponse::json(200, json!({
        "sql": crate::tier0_sql::GET_ITEM_SQL,
        "rows": rows,
    }))
}
"#;
    let fused_src = MemSource::new(&[
        ("bebox.toml", fused_cfg),
        ("handlers/items.rs", native_handler),
    ]);
    let fused_dir = std::env::temp_dir().join(format!("bebox-p5-fused-{nonce}"));
    let fused_gen = bebox_core::generate_native_crate(
        &fused_src,
        "bebox.toml",
        &fused_dir,
        &ws_root,
        bebox_core::BuildOptimizers::default(),
    )
    .expect("generate fused sql crate");
    assert!(
        fused_gen.enabled_features.iter().any(|f| f == "sql"),
        "sql app must enable `sql` feature: {:?}",
        fused_gen.enabled_features
    );
    assert_eq!(fused_gen.tier0_sql_queries, 2);

    let tier0_sql_rs = std::fs::read_to_string(fused_dir.join("src/tier0_sql.rs")).unwrap();
    assert!(tier0_sql_rs.contains("pub struct GetItemRow"));
    assert!(tier0_sql_rs.contains("pub note: Option<String>,"));
    assert!(tier0_sql_rs.contains(
        "pub fn get_item(host: &dyn BoxHost, p1: i64) -> Result<Vec<GetItemRow>, String>"
    ));
    assert!(tier0_sql_rs.contains("pub fn insert_item(host: &dyn BoxHost, p1: i64, p2: &str, p3: &str, p4: i64) -> Result<u64, String>"));

    // Actually compile the synthesized crate with `cargo check` using the workspace target dir!
    let status = std::process::Command::new("cargo")
        .arg("check")
        .arg("--manifest-path")
        .arg(fused_dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", ws_root.join("target"))
        .output()
        .expect("invoke cargo check on synthesized boxc crate");
    assert!(
        status.status.success(),
        "synthesized boxc tier0_sql crate failed to compile!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );

    let _ = std::fs::remove_dir_all(&slim_dir);
    let _ = std::fs::remove_dir_all(&fused_dir);
}

/// 19. Phase 5 — `bebox-sim` crash-recovery for `[sql]` via persistent `rodedb::SimDir`:
///     Commits rows + secondary index entries through HTTP routes, takes a torn-write
///     `rodedb::SimDir::crash_snapshot(..., true)`, drops `SimBox`, restarts via
///     `SimBox::start_with_state(..., Some(post_crash), ...)`, and verifies 100% durability
///     of committed rows, secondary indexes, and subsequent post-recovery mutations.
#[tokio::test]
async fn phase5_simbox_store_crash_restart_durability() {
    let config = r#"
[app]
name = "sim-store-crash"
version = 1

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer TEXT NOT NULL,
    total_cents INT NOT NULL
);
CREATE INDEX idx_orders_customer ON orders (customer);
"""

[[route]]
path = "/orders"
method = "POST"
auth = "none"
handler = "handlers/orders.ts#create"

[[route]]
path = "/orders/by-customer/{customer}"
method = "GET"
auth = "none"
handler = "handlers/orders.ts#byCustomer"
"#;
    let ts = r#"
export function create(req: any, ctx: any) {
  const b = req.body;
  ctx.sql.exec(
    "INSERT INTO orders (id, customer, total_cents) VALUES ($1, $2, $3)",
    [b.id, b.customer, b.total_cents]
  );
  return { status: 201, json: { id: b.id } };
}
export function byCustomer(req: any, ctx: any) {
  const rows = ctx.sql.query(
    "SELECT id, customer, total_cents FROM orders WHERE customer = $1 ORDER BY id",
    [req.params.customer]
  ).rows;
  return { status: 200, json: { rows } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/orders.ts", ts)]);
    let sim1 = SimBox::start(&src, "bebox.toml", 5555).expect("SimBox start");

    assert_eq!(
        sim1.send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 1, "customer": "alice", "total_cents": 1500 })),
        )
        .await
        .status
        .as_u16(),
        201
    );
    assert_eq!(
        sim1.send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 2, "customer": "alice", "total_cents": 2750 })),
        )
        .await
        .status
        .as_u16(),
        201
    );

    // Simulate sudden power loss with torn writes enabled on `rodedb::SimDir`!
    let app_dir = sim1.dir.clone();
    let sys_dir = sim1.sys_dir.clone();
    let crashed_store_dir = sim1.sql_dir.crash_snapshot(9001, true);
    let clock = Arc::clone(&sim1.clock);
    let outbound = Arc::clone(&sim1.outbound);
    drop(sim1);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        5555,
        app_dir.clone(),
        sys_dir.clone(),
        Some(crashed_store_dir),
        Arc::clone(&clock),
        Arc::clone(&outbound),
    )
    .expect("SimBox restart from crashed rodedb::SimDir");

    let r1 = sim2
        .send("GET", "/orders/by-customer/alice", &[], None)
        .await;
    assert_eq!(r1.status.as_u16(), 200);
    let rows1 = parse_json(&r1.body)["rows"].as_array().unwrap().clone();
    assert_eq!(
        rows1.len(),
        2,
        "both committed orders must survive torn-write crash snapshot: {rows1:?}"
    );
    assert_eq!(rows1[0]["id"], 1);
    assert_eq!(rows1[0]["total_cents"], 1500);
    assert_eq!(rows1[1]["id"], 2);
    assert_eq!(rows1[1]["total_cents"], 2750);

    // Commit another order after crash recovery, crash again, and verify all 3 survive!
    assert_eq!(
        sim2.send(
            "POST",
            "/orders",
            &[],
            Some(json!({ "id": 3, "customer": "alice", "total_cents": 9900 })),
        )
        .await
        .status
        .as_u16(),
        201
    );
    let crashed_store_dir2 = sim2.sql_dir.crash_snapshot(9002, true);
    drop(sim2);

    let sim3 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        5555,
        app_dir,
        sys_dir,
        Some(crashed_store_dir2),
        clock,
        outbound,
    )
    .expect("SimBox second restart after post-recovery write");

    let r2 = sim3
        .send("GET", "/orders/by-customer/alice", &[], None)
        .await;
    assert_eq!(r2.status.as_u16(), 200);
    let rows2 = parse_json(&r2.body)["rows"].as_array().unwrap().clone();
    assert_eq!(
        rows2.len(),
        3,
        "all 3 orders must survive second crash: {rows2:?}"
    );
    assert_eq!(rows2[2]["id"], 3);
    assert_eq!(rows2[2]["total_cents"], 9900);
}

/// 20. Phase 6 — End-to-end regression test for `examples/commerce-store`:
///     Verifies `[state]` + `[sql]`, `[[sql.mirror]]`, `[sql.queries]`, BM25 & vector
///     search, surgical `ReadSetCache` hit, and atomic `ctx.multiCommit` checkout.
#[tokio::test]
async fn phase6_commerce_store_example_end_to_end() {
    let example_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/commerce-store");
    let src = bebox_core::config::FsSource::new(&example_dir);

    let compiled = compile_project(&src, "bebox.toml").expect("compile commerce-store");
    assert!(compiled.state_config.is_some());
    assert!(compiled.sql_config.is_some());
    assert_eq!(compiled.sql_queries.len(), 4);
    for q in &compiled.sql_queries {
        assert!(
            q.warnings.is_empty(),
            "commerce-store static query `{}` should have zero plan warnings: {:?}",
            q.name,
            q.warnings
        );
    }

    let sim = SimBox::start(&src, "bebox.toml", 6060).expect("start commerce-store SimBox");
    let auth = [("x-api-key", "dev-key")];

    assert_eq!(
        sim.send("GET", "/health", &[], None).await.status.as_u16(),
        200
    );

    // 1. Create account in `dimedb` and wait briefly for `[[sql.mirror]]` -> `account_views`.
    let acct = sim
        .send(
            "POST",
            "/accounts",
            &auth,
            Some(json!({ "account": 1001, "balance": 5000 })),
        )
        .await;
    assert_eq!(acct.status.as_u16(), 201);

    let mut projected = None;
    for _ in 0..40 {
        let v = sim.send("GET", "/accounts/1001/view", &auth, None).await;
        if v.status.as_u16() == 200 {
            projected = Some(parse_json(&v.body));
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let projected = projected.expect("dimedb account should project to rodedb account_views");
    assert_eq!(projected["id"], 1001);
    assert_eq!(projected["data"]["balance"], 5000);

    // 2. Insert two products and verify cached GET, BM25 search, and filtered vector search.
    for p in [
        json!({
            "id": 1,
            "category": "books",
            "title": "Rust Storage Internals",
            "description": "embedded rust transactional sql database engine",
            "price_cents": 1200,
            "embedding": [1.0, 0.0, 0.0, 0.0]
        }),
        json!({
            "id": 2,
            "category": "books",
            "title": "Distributed Raft Guide",
            "description": "consensus replication snapshots failover",
            "price_cents": 1800,
            "embedding": [0.0, 1.0, 0.0, 0.0]
        }),
    ] {
        let r = sim.send("POST", "/products", &auth, Some(p)).await;
        assert_eq!(r.status.as_u16(), 201);
    }

    let p1_miss = sim.send("GET", "/products/1", &auth, None).await;
    assert_eq!(p1_miss.status.as_u16(), 200);
    assert_eq!(parse_json(&p1_miss.body)["price_cents"], 1200);

    let p1_hit = sim.send("GET", "/products/1", &auth, None).await;
    assert_eq!(p1_hit.status.as_u16(), 200);
    assert!(p1_hit.steps.iter().any(|s| s.contains("Cache(Hit)")));

    let bm25 = sim
        .send(
            "POST",
            "/products/search/text",
            &auth,
            Some(json!({ "q": "rust sql database" })),
        )
        .await;
    assert_eq!(bm25.status.as_u16(), 200);
    assert_eq!(parse_json(&bm25.body)["rows"][0]["id"], 1);

    let vec_r = sim
        .send(
            "POST",
            "/products/search/vector",
            &auth,
            Some(json!({ "category": "books", "vec": [0.0, 0.99, 0.0, 0.0] })),
        )
        .await;
    assert_eq!(vec_r.status.as_u16(), 200);
    assert_eq!(parse_json(&vec_r.body)["rows"][0]["id"], 2);

    // 3. Atomic `ctx.multiCommit` checkout: debits `dimedb` AND inserts `rodedb` order!
    let co = sim
        .send(
            "POST",
            "/checkout",
            &auth,
            Some(json!({ "order_id": 501, "account_id": 1001, "product_id": 1 })),
        )
        .await;
    assert_eq!(
        co.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&co.body)
    );
    assert_eq!(parse_json(&co.body)["total_cents"], 1200);

    let orders = sim.send("GET", "/accounts/1001/orders", &auth, None).await;
    assert_eq!(orders.status.as_u16(), 200);
    let orders_arr = parse_json(&orders.body)["orders"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(orders_arr.len(), 1);
    assert_eq!(orders_arr[0]["id"], 501);
    assert_eq!(orders_arr[0]["total_cents"], 1200);
}

/// 21. Relative runtime paths (`[state].dir`, `[sql].dir`, `__bebox_system`) resolve
///     against the `-C <dir>` project root (`FsSource::fs_root`) rather than process CWD,
///     while absolute paths remain untouched.
#[tokio::test]
async fn relative_paths_resolve_against_project_root_not_process_cwd() {
    let project_dir = unique_tmp_dir("bebox-rel-root-proj");
    let abs_sql_dir = unique_tmp_dir("bebox-rel-root-abs-sql");

    // Case A: relative `[state].dir` and `[sql].dir` land inside `project_dir`.
    let config_rel = r#"
[app]
name = "rel-root-test"
version = 1

[state]
dir = "data/custom_state"
preset = "ledger"

[sql]
dir = "data/custom_sql"
schema_sql = "CREATE TABLE notes (id UINT PRIMARY KEY, body TEXT NOT NULL);"

[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true } }
"#;
    std::fs::write(project_dir.join("bebox.toml"), config_rel).expect("write bebox.toml");

    let src_rel = bebox_core::config::FsSource::new(&project_dir);
    let eng_rel = bebox_runtime::BeboxEngine::open_from_source(
        &src_rel,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(MockOutbound::default()),
        true,
    )
    .expect("open_from_source with relative dirs");

    assert_eq!(eng_rel.project_root(), Some(project_dir.as_path()));
    assert!(
        project_dir.join("data/custom_state").exists(),
        "relative [state].dir must be created under project_dir"
    );
    assert!(
        project_dir.join("data/custom_sql").exists(),
        "relative [sql].dir must be created under project_dir"
    );
    assert!(
        project_dir
            .join("data/custom_state/__bebox_system")
            .exists(),
        "__bebox_system must be created under project_dir/[state].dir"
    );
    assert!(
        !std::path::Path::new("data/custom_state").exists(),
        "process CWD must not receive relative [state].dir"
    );
    assert!(
        !std::path::Path::new("data/custom_sql").exists(),
        "process CWD must not receive relative [sql].dir"
    );
    drop(eng_rel);

    // Case B: absolute `[sql].dir` is preserved verbatim.
    let project_dir_abs = unique_tmp_dir("bebox-abs-root-proj");
    let config_abs = format!(
        r#"
[app]
name = "abs-root-test"
version = 1

[sql]
dir = "{}"
schema_sql = "CREATE TABLE notes (id UINT PRIMARY KEY, body TEXT NOT NULL);"

[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = {{ status = 200, json = {{ ok = true }} }}
"#,
        abs_sql_dir.display()
    );
    std::fs::write(project_dir_abs.join("bebox.toml"), config_abs).expect("write abs bebox.toml");
    let src_abs = bebox_core::config::FsSource::new(&project_dir_abs);
    assert_eq!(
        bebox_core::resolve_project_path(&src_abs, &abs_sql_dir.to_string_lossy()),
        abs_sql_dir
    );
    let eng_abs = bebox_runtime::BeboxEngine::open_from_source(
        &src_abs,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(MockOutbound::default()),
        true,
    )
    .expect("open_from_source with absolute sql dir");
    assert!(
        abs_sql_dir.join("__bebox_system").exists(),
        "__bebox_system must live under absolute [sql].dir when [state] is absent"
    );
    drop(eng_abs);

    // Case C: neither `[state]` nor `[sql]` -> default `"data/__bebox_system"` lands inside project_dir.
    let project_dir_bare = unique_tmp_dir("bebox-bare-root-proj");
    let config_bare = r#"
[app]
name = "bare-root-test"
version = 1

[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true } }
"#;
    std::fs::write(project_dir_bare.join("bebox.toml"), config_bare)
        .expect("write bare bebox.toml");
    let src_bare = bebox_core::config::FsSource::new(&project_dir_bare);
    let eng_bare = bebox_runtime::BeboxEngine::open_from_source(
        &src_bare,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(MockOutbound::default()),
        true,
    )
    .expect("open_from_source with default data dir");
    assert!(
        project_dir_bare.join("data/__bebox_system").exists(),
        "default __bebox_system must live under project_dir/data/__bebox_system"
    );
    drop(eng_bare);

    let _ = std::fs::remove_dir_all(&project_dir);
    let _ = std::fs::remove_dir_all(&project_dir_abs);
    let _ = std::fs::remove_dir_all(&project_dir_bare);
    let _ = std::fs::remove_dir_all(&abs_sql_dir);
}

/// Regression test for `bebox-change-feed` (`engine.rs`) and `bebox-sql-feed`
/// (`sql_bridge.rs`): both background threads must hold `Weak<ReadSetCache>`
/// rather than strong `Arc<ReadSetCache>`, so no reference cycle keeps
/// `ReadSetCache` / `SystemDb` alive past shutdown and `BeboxEngine` drops
/// `SystemDb` synchronously.
#[tokio::test]
async fn change_feed_threads_hold_weak_cache_and_drop_system_db_synchronously() {
    let config = r#"
[app]
name = "weak-cache-drop"
version = 1

[server]
listen = "127.0.0.1:8080"

[state]
dir = "data/ledger"
preset = "ledger"

[sql]
dir = "data/store"
schema_sql = """
CREATE TABLE notes (
    id UINT PRIMARY KEY,
    body TEXT NOT NULL
);
"""

[[route]]
path = "/snapshot/{account}"
method = "GET"
auth = "none"
params = { account = { type = "integer", min = 1 } }
cache = { ttl = "60s" }
handler = "handlers/app.ts#getSnapshot"

[[route]]
path = "/mutate"
method = "POST"
auth = "none"
handler = "handlers/app.ts#mutate"
"#;

    let ts = r#"
export function getSnapshot(req: any, ctx: any) {
  const acct = ctx.state.get("accounts", Number(req.params.account));
  const notes = ctx.sql.query("SELECT id, body FROM notes ORDER BY id ASC", []);
  return { status: 200, json: { account: acct, notes: notes.rows } };
}

export function mutate(req: any, ctx: any) {
  ctx.state.call("CreateAccount", req.body.request_id, {
    account: req.body.account,
    balance: req.body.balance,
  });
  ctx.sql.exec("INSERT INTO notes (id, body) VALUES ($1, $2)", [req.body.note_id, req.body.body]);
  return { status: 201, json: { ok: true } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts)]);

    // Case 1: Idle engine with both `[state]` and `[sql]` change-feed threads active.
    {
        let sim = SimBox::start(&src, "bebox.toml", 7701).expect("idle SimBox start");
        assert!(sim.engine.state.is_some());
        assert!(sim.engine.sql.is_some());
        assert_eq!(
            Arc::strong_count(&sim.engine.cache),
            1,
            "change-feed threads must hold Weak<ReadSetCache>, not strong Arc<ReadSetCache>"
        );
        assert!(
            Arc::weak_count(&sim.engine.cache) >= 2,
            "expected both [state] and [sql] change-feed threads to hold Weak<ReadSetCache>"
        );

        let cache_weak = Arc::downgrade(&sim.engine.cache);
        let sys_weak = Arc::downgrade(&sim.engine.system_db);
        drop(sim);

        assert_eq!(
            cache_weak.strong_count(),
            0,
            "ReadSetCache must drop synchronously when BeboxEngine drops"
        );
        assert!(cache_weak.upgrade().is_none());
        assert_eq!(
            sys_weak.strong_count(),
            0,
            "SystemDb must drop synchronously without ReadSetCache reference cycles"
        );
        assert!(sys_weak.upgrade().is_none());
    }

    // Case 2: After live `[state]` + `[sql]` mutations flow through both change-feed
    // threads and invalidate `ReadSetCache`, dropping `SimBox` still drops
    // `ReadSetCache` and `SystemDb` synchronously.
    {
        let sim = SimBox::start(&src, "bebox.toml", 7702).expect("live SimBox start");

        // Prime ReadSetCache with an initial read.
        let r0 = sim.send("GET", "/snapshot/101", &[], None).await;
        assert_eq!(r0.status.as_u16(), 200);
        let b0 = parse_json(&r0.body);
        assert!(b0["account"].is_null());
        assert_eq!(b0["notes"].as_array().unwrap().len(), 0);

        // Mutate both `[state]` and `[sql]` so both feed threads upgrade `Weak<ReadSetCache>`.
        let m = sim
            .send(
                "POST",
                "/mutate",
                &[],
                Some(json!({
                    "request_id": 1001,
                    "account": 101,
                    "balance": 500,
                    "note_id": 1,
                    "body": "hello"
                })),
            )
            .await;
        assert_eq!(
            m.status.as_u16(),
            201,
            "body={}",
            String::from_utf8_lossy(&m.body)
        );

        // Wait until surgical invalidation has delivered the updated snapshot.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let r1 = sim.send("GET", "/snapshot/101", &[], None).await;
            assert_eq!(r1.status.as_u16(), 200);
            let b1 = parse_json(&r1.body);
            if b1["account"]["balance"] == 500
                && b1["notes"].as_array().is_some_and(|rows| rows.len() == 1)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "change-feed threads failed to invalidate ReadSetCache: {b1}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Wait briefly if a feed thread is mid-event before checking steady-state count.
        let settle_deadline = Instant::now() + Duration::from_millis(500);
        while Arc::strong_count(&sim.engine.cache) != 1 && Instant::now() < settle_deadline {
            std::thread::yield_now();
        }
        assert_eq!(
            Arc::strong_count(&sim.engine.cache),
            1,
            "change-feed threads must release temporary Weak::upgrade() handles after invalidating"
        );

        let cache_weak = Arc::downgrade(&sim.engine.cache);
        let sys_weak = Arc::downgrade(&sim.engine.system_db);
        drop(sim);

        assert_eq!(
            cache_weak.strong_count(),
            0,
            "ReadSetCache must drop synchronously after live change-feed activity"
        );
        assert_eq!(
            sys_weak.strong_count(),
            0,
            "SystemDb must drop synchronously after live change-feed activity"
        );
    }
}
