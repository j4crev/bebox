//! End-to-End Integration Tests: `rodedb` inside `bebox` & `bebox-sim`.
//!
//! Covers:
//! 1. **Single-Cluster Mode (`RaftPayload::MultiCommit`)** on a 3-node deterministic
//!    `SimCluster` — atomic `dimedb` ledger debit + `rodedb` SQL order write in one
//!    Raft log entry, network partition, leader failover, heal & catch-up convergence.
//! 2. **Surgical `ReadSetCache` HTTP Invalidation + Tier 1B TypeScript `ctx.store` +
//!    BM25 Full-Text & Int8-Quantized Filtered Vector Search** over HTTP routes.
//! 3. **Declarative `[[store.projection]]` (`dimedb` → `rodedb`)** with transactional
//!    `"dimedb_applied_seq"` watermark.
//! 4. **Write-Capable `rodedb` Shadow Execution** — staged v2 Cartridge mutates a CoW
//!    shadow overlay (`ctx.store.exec` + `ctx.store.query` + `ctx.store.tx`) while
//!    leaving live `rodedb` 100% untouched.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::config::{ProjectSource, pack_cartridge};
use bebox_sim::{SimBox, SimCluster};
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

[db]
dir = "data/ledger"
preset = "ledger"

[store]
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
  const acct = ctx.db.get("accounts", Number(req.params.account));
  const orders = ctx.store.query(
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
    let new_leader = cluster.elect_leader().expect("elect new leader after failover");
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
        .propose_store_sql(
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

[store]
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
  const res = ctx.store.query(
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
  const txRes = ctx.store.tx((tx: any) => {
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
  ctx.store.exec(
    "INSERT INTO docs (id, org_id, body, embedding) VALUES ($1, $2, $3, $4)",
    [id, org_id, body, embedding]
  );
  return { status: 201, json: { id } };
}

export function searchBm25(req: any, ctx: any) {
  const res = ctx.store.query(
    "SELECT id, BM25(body, $1) AS score FROM docs WHERE body MATCH $1 ORDER BY score DESC LIMIT 5",
    [req.body.q]
  );
  return { status: 200, json: { rows: res.rows } };
}

export function searchVector(req: any, ctx: any) {
  const res = ctx.store.query(
    "SELECT id, DISTANCE(embedding, $1) AS dist FROM docs WHERE org_id = $2 AND embedding NEAR $1 LIMIT 2",
    [req.body.vec, req.body.org_id]
  );
  return { status: 200, json: { rows: res.rows } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", config), ("handlers/app.ts", ts)]);
    let sim = SimBox::start(&src, "bebox.toml", 4242).expect("SimBox start");

    // Seed org 42 and org 99 orders via HTTP + ctx.store.tx().
    for (id, org_id, total) in [(1, 42, 100), (2, 99, 250)] {
        let r = sim
            .send(
                "POST",
                "/orders",
                &[],
                Some(json!({ "id": id, "org_id": org_id, "total": total })),
            )
            .await;
        assert_eq!(r.status.as_u16(), 201, "body={}", String::from_utf8_lossy(&r.body));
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
        (1, 42, "Rust embedded database engine with CoW pages", [1.0, 0.0, 0.0, 0.0]),
        (2, 42, "Rust database engine for fast Rust microservices", [0.7, 0.7, 0.0, 0.0]),
        (3, 42, "Classic sourdough bread baking guide", [-1.0, 0.0, 0.0, 0.0]),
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
        assert_eq!(r.status.as_u16(), 201, "body={}", String::from_utf8_lossy(&r.body));
    }

    // BM25 search via HTTP: doc 2 ("Rust ... Rust ... database") outranks doc 1, excludes doc 3!
    let bm25 = sim
        .send("POST", "/docs/bm25", &[], Some(json!({ "q": "rust database" })))
        .await;
    assert_eq!(bm25.status.as_u16(), 200, "body={}", String::from_utf8_lossy(&bm25.body));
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
    let vec_rows = parse_json(&vec_res.body)["rows"].as_array().unwrap().clone();
    assert_eq!(vec_rows.len(), 2);
    assert_eq!(vec_rows[0]["id"], 1);
    assert_eq!(vec_rows[1]["id"], 2);
}

/// 3. Declarative `[[store.projection]]` (`dimedb` → `rodedb`) with atomic watermark.
#[tokio::test]
async fn declarative_dimedb_to_rodedb_projection_with_atomic_watermark() {
    let config = r#"
[app]
name = "projected-ledger"
version = 1

[server]
listen = "127.0.0.1:8080"

[db]
dir = "data/ledger"
preset = "ledger"

[store]
dir = "data/store"
schema_sql = """
CREATE TABLE accounts_proj (
    id UINT PRIMARY KEY,
    data JSONB NOT NULL
);
"""

[[store.projection]]
from_db_table = "accounts"
into_table = "accounts_proj"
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
  const res = ctx.db.call("CreateAccount", ctx.requestId, req.body);
  return { status: 201, json: res };
}

export function debitAccount(req: any, ctx: any) {
  const res = ctx.db.call("Debit", ctx.requestId, {
    account: Number(req.params.id),
    amount: req.body.amount,
  });
  return { status: 200, json: res };
}

export function getProjected(req: any, ctx: any) {
  const res = ctx.store.query(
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
    assert_eq!(c.status.as_u16(), 201, "body={}", String::from_utf8_lossy(&c.body));

    let d = sim
        .send(
            "POST",
            "/accounts/500/debit",
            &[("idempotency-key", "proj-d1")],
            Some(json!({ "amount": 225 })),
        )
        .await;
    assert_eq!(d.status.as_u16(), 200, "body={}", String::from_utf8_lossy(&d.body));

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
        .store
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
///    (`ctx.store.exec` + `ctx.store.query` + `ctx.store.tx`) and observes its own
///    writes while leaving the live `rodedb` store 100% untouched.
#[tokio::test]
async fn write_capable_rodedb_shadow_execution_leaves_live_store_untouched() {
    let config = r#"
[app]
name = "shadow-store"
version = 1

[server]
listen = "127.0.0.1:8080"

[store]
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
  ctx.store.exec("INSERT INTO items (id, label) VALUES ($1, $2)", [req.body.id, req.body.label]);
  const all = ctx.store.query("SELECT id, label FROM items ORDER BY id ASC", []);
  return { status: 201, json: { version: "v1", count: all.rows.length } };
}

export function listItems(_req: any, ctx: any) {
  const all = ctx.store.query("SELECT id, label FROM items ORDER BY id ASC", []);
  return { status: 200, json: { rows: all.rows } };
}
"#;

    let ts_v2_shadow = r#"
export function addItem(req: any, ctx: any) {
  // Shadow v2 performs real SQL mutations on the CoW overlay and reads them back!
  ctx.store.exec("INSERT INTO items (id, label) VALUES ($1, $2)", [999, "shadow-only"]);
  ctx.store.tx((tx: any) => {
    tx.query("INSERT INTO items (id, label) VALUES ($1, $2)", [1000, "shadow-tx-only"]);
    return true;
  });
  const seen = ctx.store.query("SELECT id, label FROM items WHERE id = 999", []);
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
  const all = ctx.store.query("SELECT id, label FROM items ORDER BY id ASC", []);
  return { status: 200, json: { rows: all.rows } };
}
"#;

    let src_v1 = MemSource::new(&[("bebox.toml", config), ("handlers/items.ts", ts_v1)]);
    let sim = SimBox::start(&src_v1, "bebox.toml", 8888).expect("SimBox start");

    // Seed item 1 live.
    let seed = sim
        .send("POST", "/items", &[], Some(json!({ "id": 1, "label": "live-1" })))
        .await;
    assert_eq!(seed.status.as_u16(), 201);

    // Stage v2 Cartridge and enable live shadow mode!
    let mut cart_v2: Cartridge =
        pack_cartridge(&src_v1, "bebox.toml", 2, 1_700_000_999_000).expect("pack v2");
    cart_v2
        .modules
        .insert("handlers/items.ts".to_string(), ts_v2_shadow.as_bytes().to_vec());
    sim.engine
        .apply_cartridge_op(1, CartridgeOp::Stage(cart_v2))
        .expect("stage v2");
    sim.engine
        .apply_cartridge_op(2, CartridgeOp::SetShadow { version: Some(2) })
        .expect("enable shadow v2");

    // Send live POST /items -> live v1 inserts item 2; shadow v2 mutates its CoW overlay!
    let live_post = sim
        .send("POST", "/items", &[], Some(json!({ "id": 2, "label": "live-2" })))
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
