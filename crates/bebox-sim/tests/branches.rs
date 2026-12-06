//! End-to-End Integration Tests: Ephemeral Copy-on-Write Branches + Per-Branch Candidate Cartridges.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bebox_abi::OutboundResponse;
use bebox_core::config::{ProjectSource, pack_cartridge};
use bebox_runtime::branch::{BranchMockRule, CreateBranchRequest};
use bebox_runtime::outbound::build_https_client;
use bebox_runtime::server::serve_engine;
use bebox_runtime::{BeboxEngine, BoxClock, SystemClock, SystemRng};
use bebox_sim::SimBox;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tokio::net::TcpListener;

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

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

const BASE_TOML: &str = r#"
[app]
name = "branch-shop"
version = 1

[server]
listen = "127.0.0.1:0"

[admin]
token = "admin-secret-token"

[branches]
enabled = true
max_active = 128
default_ttl_secs = 60
max_ttl_secs = 300
max_overlay_mb = 8
max_total_overlay_mb = 128
allow_candidate_cartridge = true
default_outbound = "block"

[auth.api]
type = "api_key"
header = "X-Api-Key"
keys = ["user-key"]

[outbound.payments]
url = "https://payments.example.test"
methods = ["GET", "POST"]
paths = ["/status", "/charge"]

[state]
dir = "data/state"
preset = "ledger"

[sql]
dir = "data/sql"
schema = "schema.sql"

[[sql.mirror]]
from = "accounts"
to = "accounts_mirror"
key_column = "id"
row_column = "data"

[[job]]
name = "receipts"
handler = "handlers/shop.ts#onReceipt"

[[route]]
method = "POST"
path = "/seed"
auth = "none"
handler = "handlers/shop.ts#seed"

[[route]]
method = "GET"
path = "/account/{id}"
auth = "none"
params = { id = { type = "integer", min = 1 } }
cache = { ttl = "60s" }
handler = "handlers/shop.ts#getAccount"

[[route]]
method = "POST"
path = "/buy"
auth = "api"
handler = "handlers/shop.ts#buy"

[[route]]
method = "POST"
path = "/charge-ext"
auth = "none"
handler = "handlers/shop.ts#chargeExt"

[[route]]
method = "GET"
path = "/ext-status"
auth = "none"
handler = "handlers/shop.ts#extStatus"

[[route]]
method = "GET"
path = "/now"
auth = "none"
handler = "handlers/shop.ts#now"

[[route]]
method = "GET"
path = "/orders"
auth = "none"
handler = "handlers/shop.ts#listOrders"
"#;

const BASE_SCHEMA_SQL: &str = r#"
CREATE TABLE orders (
    id INT PRIMARY KEY,
    account_id INT NOT NULL,
    amount INT NOT NULL,
    note TEXT NOT NULL
);

CREATE TABLE accounts_mirror (
    id INT PRIMARY KEY,
    data JSON NOT NULL
);
"#;

const BASE_HANDLER_TS: &str = r#"
export function seed(req, ctx) {
    const id = req.body.id;
    const balance = req.body.balance;
    const r = ctx.state.call("CreateAccount", ctx.requestId, { account: id, balance: balance });
    return { status: 200, json: { seeded: id, balance, res: r } };
}

export function getAccount(req, ctx) {
    const id = Number(req.params.id);
    const acc = ctx.state.get("accounts", id);
    const mirror = ctx.sql.query("SELECT id, data FROM accounts_mirror WHERE id = $1", [id]);
    return { status: 200, json: { version: "v1", account: acc, mirror: mirror.rows } };
}

export function buy(req, ctx) {
    const { order_id, from, to, amount, note } = req.body;
    const reqId = req.body.req_id ? String(req.body.req_id) : ctx.requestId;
    const res = ctx.multiCommit(
        "Transfer",
        reqId,
        { from, to, amount },
        "INSERT INTO orders (id, account_id, amount, note) VALUES ($1, $2, $3, $4)",
        [order_id, from, amount, note || "v1-order"]
    );
    const job = ctx.jobs.enqueue("receipts", { order_id, amount }, { delayMs: 500 });
    return { status: 200, json: { version: "v1", multi: res, job } };
}

export function chargeExt(req, ctx) {
    try {
        const r = ctx.fetch("payments", "POST", "/charge", {
            body: req.body || {}
        });
        return { status: 200, json: { ok: true, upstream: r } };
    } catch (e) {
        return { status: 403, json: { ok: false, error: String(e) } };
    }
}

export function extStatus(_req, ctx) {
    try {
        const r = ctx.fetch("payments", "GET", "/status", {});
        return { status: 200, json: { ok: true, upstream: r } };
    } catch (e) {
        return { status: 403, json: { ok: false, error: String(e) } };
    }
}

export function now(_req, ctx) {
    return { status: 200, json: { now_ms: ctx.nowMs() } };
}

export function listOrders(_req, ctx) {
    const res = ctx.sql.query("SELECT * FROM orders ORDER BY id", []);
    return { status: 200, json: { rows: res.rows } };
}

export function onReceipt(req, _ctx) {
    return { status: 200, json: { handled: req.body } };
}
"#;

fn base_source() -> MemSource {
    MemSource::new(&[
        ("bebox.toml", BASE_TOML),
        ("schema.sql", BASE_SCHEMA_SQL),
        ("handlers/shop.ts", BASE_HANDLER_TS),
    ])
}

async fn prod_get(sim: &SimBox, path: &str) -> bebox_runtime::HandledResponse {
    let req = http::Request::builder()
        .method("GET")
        .uri(path)
        .body(Bytes::new())
        .unwrap();
    sim.engine
        .handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await
}

async fn prod_post_json(sim: &SimBox, path: &str, body: &Value) -> bebox_runtime::HandledResponse {
    let req = http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Bytes::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    sim.engine
        .handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await
}

async fn branch_req(
    engine: &Arc<BeboxEngine>,
    branch_id: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> bebox_runtime::HandledResponse {
    let br = engine
        .branches
        .get(branch_id, engine.clock.now_ms())
        .expect("branch must exist");
    let mut builder = http::Request::builder().method(method).uri(path);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let bytes = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Bytes::from(serde_json::to_vec(&v).unwrap())
        }
        None => Bytes::new(),
    };
    let req = builder.body(bytes).unwrap();
    engine
        .handle_request_on_branch(br, req, IpAddr::V4(Ipv4Addr::LOCALHOST), false)
        .await
}

/// 1. 100-branch bulk fork + complete isolation of `[state]`, `[sql]`,
///    synchronous `[[sql.mirror]]`, atomic `ctx.multiCommit`, `ReadSetCache`,
///    `SystemDb` outbox/idempotency, and nested branch-of-a-branch.
#[tokio::test]
async fn bulk_100_branches_full_isolation_mirror_multicommit_and_nested_fork() {
    let sim = SimBox::start(&base_source(), "bebox.toml", 42).expect("start SimBox");

    // Seed live production accounts 1 (balance 1000) and 2 (balance 500).
    let r1 = prod_post_json(&sim, "/seed", &json!({ "id": 1, "balance": 1000 })).await;
    assert_eq!(r1.status, 200);
    let r2 = prod_post_json(&sim, "/seed", &json!({ "id": 2, "balance": 500 })).await;
    assert_eq!(r2.status, 200);

    // Populate prod ReadSetCache for GET /account/1.
    let cached_prod = prod_get(&sim, "/account/1").await;
    assert_eq!(cached_prod.status, 200);
    assert_eq!(parse_json(&cached_prod.body)["account"]["balance"], 1000);

    // Bulk-fork 100 isolated branches against one shared base snapshot.
    let created = sim
        .engine
        .create_branches(CreateBranchRequest {
            count: 100,
            ttl_secs: Some(60),
            ..Default::default()
        })
        .expect("bulk create 100 branches");
    assert_eq!(created.len(), 100);
    assert_eq!(sim.engine.branches.active_count(sim.clock.now_ms()), 100);

    // Each branch executes an atomic multiCommit transfer + SQL order + job enqueue.
    for (i, summary) in created.iter().enumerate() {
        let amount = (i as u64) + 1; // 1..=100
        let order_id = 1000 + i as u64;
        let resp = branch_req(
            &sim.engine,
            &summary.id,
            "POST",
            "/buy",
            &[("x-api-key", "user-key"), ("idempotency-key", "idem-buy-1")],
            Some(json!({
                "order_id": order_id,
                "from": 1,
                "to": 2,
                "amount": amount,
                "note": format!("branch-{i}")
            })),
        )
        .await;
        assert_eq!(resp.status, 200, "branch {i} buy failed: {:?}", resp.body);
        assert_eq!(
            resp.headers
                .get("x-bebox-branch")
                .unwrap()
                .to_str()
                .unwrap(),
            summary.id
        );
        let j = parse_json(&resp.body);
        assert_eq!(j["multi"]["committed"], true);
    }

    // Verify branch-local Idempotency-Key replay on branch 0 does not double-debit and never touches prod SystemDb.
    let replay = branch_req(
        &sim.engine,
        &created[0].id,
        "POST",
        "/buy",
        &[("x-api-key", "user-key"), ("idempotency-key", "idem-buy-1")],
        Some(json!({
            "order_id": 1000,
            "from": 1,
            "to": 2,
            "amount": 1,
            "note": "branch-0"
        })),
    )
    .await;
    assert_eq!(replay.status, 200);
    assert_eq!(
        replay
            .headers
            .get("x-bebox-idempotent-replay")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Spot-check branches 0, 49, and 99: each sees ONLY its own transfer, SQL order, and mirrored row!
    for idx in [0usize, 49, 99] {
        let amount = (idx as u64) + 1;
        let acc_resp = branch_req(
            &sim.engine,
            &created[idx].id,
            "GET",
            "/account/1",
            &[],
            None,
        )
        .await;
        let acc_json = parse_json(&acc_resp.body);
        assert_eq!(acc_json["account"]["balance"], 1000 - amount);
        // Synchronous `[[sql.mirror]]` updated `accounts_mirror` inside the branch!
        assert_eq!(acc_json["mirror"].as_array().unwrap().len(), 1);
        assert_eq!(acc_json["mirror"][0]["data"]["balance"], 1000 - amount);

        let ord_resp = branch_req(&sim.engine, &created[idx].id, "GET", "/orders", &[], None).await;
        let rows = parse_json(&ord_resp.body)["rows"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], 1000 + idx as u64);
        assert_eq!(rows[0]["amount"], amount);

        let br = sim
            .engine
            .branches
            .get(&created[idx].id, sim.clock.now_ms())
            .unwrap();
        let diff = br.diff_json().expect("diff");
        assert_eq!(diff["outbox"]["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(
            diff["sql"]["tables"]["orders"]["puts"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    // Nested branch-of-a-branch from branch 49 (balance currently 950).
    let child = sim
        .engine
        .create_branches(CreateBranchRequest {
            from_branch: Some(created[49].id.clone()),
            count: 1,
            ..Default::default()
        })
        .expect("fork child branch");
    assert_eq!(
        child[0].parent_branch_id.as_deref(),
        Some(created[49].id.as_str())
    );
    let child_buy = branch_req(
        &sim.engine,
        &child[0].id,
        "POST",
        "/buy",
        &[("x-api-key", "user-key")],
        Some(json!({ "order_id": 9999, "from": 1, "to": 2, "amount": 100, "req_id": 999900 })),
    )
    .await;
    assert_eq!(child_buy.status, 200);
    let child_acc = parse_json(
        &branch_req(&sim.engine, &child[0].id, "GET", "/account/1", &[], None)
            .await
            .body,
    );
    assert_eq!(child_acc["account"]["balance"], 850);
    // Parent branch 49 is untouched (still 950)!
    let parent_acc = parse_json(
        &branch_req(&sim.engine, &created[49].id, "GET", "/account/1", &[], None)
            .await
            .body,
    );
    assert_eq!(parent_acc["account"]["balance"], 950);

    // Production `[state]`, `[sql]`, and `SystemDb` jobs remain 100% untouched!
    let prod_acc = parse_json(&prod_get(&sim, "/account/1").await.body);
    assert_eq!(prod_acc["account"]["balance"], 1000);
    let prod_orders = parse_json(&prod_get(&sim, "/orders").await.body);
    assert_eq!(prod_orders["rows"].as_array().unwrap().len(), 0);
    assert!(sim.engine.system_db.list_jobs(None, None).is_empty());
}

/// 2. Per-branch candidate Cartridge: inline `files` override (with additive SQL DDL),
///    packed `.cartridge` bundle (`cartridge_base64`), and in-place hot-swap via
///    `update_branch_cartridge` while preserving branch CoW state!
#[tokio::test]
async fn per_branch_candidate_cartridge_files_patch_bundle_and_hotswap() {
    let sim = SimBox::start(&base_source(), "bebox.toml", 99).expect("start SimBox");
    assert_eq!(
        prod_post_json(&sim, "/seed", &json!({ "id": 1, "balance": 1000 }))
            .await
            .status,
        200
    );
    assert_eq!(
        prod_post_json(&sim, "/seed", &json!({ "id": 2, "balance": 0 }))
            .await
            .status,
        200
    );

    // Candidate v2: 50% promo discount + additive `coupon TEXT` column on `orders`!
    let v2_schema = format!("{BASE_SCHEMA_SQL}\nALTER TABLE orders ADD COLUMN coupon TEXT;\n");
    let v2_handler = BASE_HANDLER_TS
        .replace("version: \"v1\"", "version: \"v2-promo\"")
        .replace(
            "\"INSERT INTO orders (id, account_id, amount, note) VALUES ($1, $2, $3, $4)\",\n        [order_id, from, amount, note || \"v1-order\"]",
            "\"INSERT INTO orders (id, account_id, amount, note, coupon) VALUES ($1, $2, $3, $4, $5)\",\n        [order_id, from, Math.floor(amount / 2), note || \"v2-promo\", \"HALF_OFF\"]"
        )
        .replace(
            "{ from, to, amount }",
            "{ from, to, amount: Math.floor(amount / 2) }"
        );

    let mut files = BTreeMap::new();
    files.insert("schema.sql".to_string(), v2_schema.clone());
    files.insert("handlers/shop.ts".to_string(), v2_handler.clone());

    let branch_a = sim
        .engine
        .create_branches(CreateBranchRequest {
            count: 1,
            files,
            ..Default::default()
        })
        .expect("create branch with inline candidate files");
    assert!(branch_a[0].cartridge.starts_with("candidate:"));

    // Execute /buy on branch A (amount=200 => promo charges 100 and writes `coupon = 'HALF_OFF'`).
    let res_a = branch_req(
        &sim.engine,
        &branch_a[0].id,
        "POST",
        "/buy",
        &[("x-api-key", "user-key")],
        Some(json!({ "order_id": 1, "from": 1, "to": 2, "amount": 200, "req_id": 5001 })),
    )
    .await;
    assert_eq!(res_a.status, 200, "v2 buy failed: {:?}", res_a.body);
    assert_eq!(parse_json(&res_a.body)["version"], "v2-promo");

    let acc_a = parse_json(
        &branch_req(&sim.engine, &branch_a[0].id, "GET", "/account/1", &[], None)
            .await
            .body,
    );
    assert_eq!(acc_a["version"], "v2-promo");
    assert_eq!(acc_a["account"]["balance"], 900);

    let ord_a = parse_json(
        &branch_req(&sim.engine, &branch_a[0].id, "GET", "/orders", &[], None)
            .await
            .body,
    );
    assert_eq!(ord_a["rows"][0]["amount"], 100);
    assert_eq!(ord_a["rows"][0]["coupon"], "HALF_OFF");

    // Hot-swap branch A's candidate Cartridge to v3 handler while keeping its existing CoW state (balance 900)!
    let mut v3_files = BTreeMap::new();
    v3_files.insert("schema.sql".to_string(), v2_schema);
    v3_files.insert(
        "handlers/shop.ts".to_string(),
        v2_handler.replace("v2-promo", "v3-hotswapped"),
    );
    let updated = sim
        .engine
        .update_branch_cartridge(&branch_a[0].id, None, &v3_files, false)
        .expect("hot-swap branch cartridge");
    assert!(updated.cartridge.starts_with("candidate:"));

    let acc_a_v3 = parse_json(
        &branch_req(&sim.engine, &branch_a[0].id, "GET", "/account/1", &[], None)
            .await
            .body,
    );
    assert_eq!(acc_a_v3["version"], "v3-hotswapped");
    assert_eq!(acc_a_v3["account"]["balance"], 900);

    // Packed `.cartridge` bundle attached exclusively to branch B (`cartridge_base64`).
    let bundle_handler = BASE_HANDLER_TS.replace("version: \"v1\"", "version: \"v9-bundle\"");
    let bundle_src = MemSource::new(&[
        ("bebox.toml", BASE_TOML),
        ("schema.sql", BASE_SCHEMA_SQL),
        ("handlers/shop.ts", &bundle_handler),
    ]);
    let cart = pack_cartridge(&bundle_src, "bebox.toml", 9, 0).expect("pack cartridge");
    let cart_b64 = encode_base64(&cart.to_bytes().expect("cart bytes"));

    let branch_b = sim
        .engine
        .create_branches(CreateBranchRequest {
            count: 1,
            cartridge_base64: Some(cart_b64),
            ..Default::default()
        })
        .expect("create branch with packed cartridge");
    let acc_b = parse_json(
        &branch_req(&sim.engine, &branch_b[0].id, "GET", "/account/1", &[], None)
            .await
            .body,
    );
    assert_eq!(acc_b["version"], "v9-bundle");
    assert_eq!(acc_b["account"]["balance"], 1000);

    // Production still runs v1 and has original balance 1000!
    let prod = parse_json(&prod_get(&sim, "/account/1").await.body);
    assert_eq!(prod["version"], "v1");
    assert_eq!(prod["account"]["balance"], 1000);
}

/// 3. Outbound isolation (`block`, `mock`, `readonly`, `live`), virtual clock
///    (`advance_clock`), and automatic TTL reaping.
#[tokio::test]
async fn branch_outbound_policies_virtual_clock_and_ttl_reaping() {
    let sim = SimBox::start(&base_source(), "bebox.toml", 7).expect("start SimBox");
    sim.outbound.set_responder(|_url, _hdrs, req| {
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: json!({ "live_upstream": true, "method": req.method, "path": req.path }),
        })
    });

    // Block (default)
    let br_block = sim
        .engine
        .create_branches(CreateBranchRequest {
            outbound: Some("block".into()),
            ttl_secs: Some(5),
            ..Default::default()
        })
        .unwrap();
    let r_block = branch_req(
        &sim.engine,
        &br_block[0].id,
        "POST",
        "/charge-ext",
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(r_block.status, 403);
    assert!(sim.outbound.calls().is_empty());

    // Mock
    let br_mock = sim
        .engine
        .create_branches(CreateBranchRequest {
            outbound: Some("mock".into()),
            mocks: vec![BranchMockRule {
                service: "payments".into(),
                method: Some("POST".into()),
                path_prefix: Some("/charge".into()),
                status: 201,
                headers: BTreeMap::new(),
                body: json!({ "charge_id": "ch_mock_123" }),
            }],
            ttl_secs: Some(60),
            ..Default::default()
        })
        .unwrap();
    let r_mock = branch_req(
        &sim.engine,
        &br_mock[0].id,
        "POST",
        "/charge-ext",
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(r_mock.status, 200);
    let j_mock = parse_json(&r_mock.body);
    assert_eq!(j_mock["upstream"]["status"], 201);
    assert_eq!(j_mock["upstream"]["body"]["charge_id"], "ch_mock_123");
    assert!(sim.outbound.calls().is_empty());
    let mock_diff = sim
        .engine
        .branches
        .get(&br_mock[0].id, sim.clock.now_ms())
        .unwrap()
        .diff_json()
        .unwrap();
    assert_eq!(
        mock_diff["outbox"]["outbound_calls"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(mock_diff["outbox"]["outbound_calls"][0]["mocked"], true);

    // ReadOnly: GET allowed, POST blocked
    let br_ro = sim
        .engine
        .create_branches(CreateBranchRequest {
            outbound: Some("readonly".into()),
            ttl_secs: Some(60),
            ..Default::default()
        })
        .unwrap();
    let r_ro_get = branch_req(&sim.engine, &br_ro[0].id, "GET", "/ext-status", &[], None).await;
    assert_eq!(r_ro_get.status, 200);
    assert_eq!(
        parse_json(&r_ro_get.body)["upstream"]["body"]["live_upstream"],
        true
    );
    let r_ro_post = branch_req(
        &sim.engine,
        &br_ro[0].id,
        "POST",
        "/charge-ext",
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(r_ro_post.status, 403);
    assert_eq!(sim.outbound.calls().len(), 1);

    // Live: POST allowed
    let br_live = sim
        .engine
        .create_branches(CreateBranchRequest {
            outbound: Some("live".into()),
            ttl_secs: Some(60),
            ..Default::default()
        })
        .unwrap();
    let r_live = branch_req(
        &sim.engine,
        &br_live[0].id,
        "POST",
        "/charge-ext",
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(r_live.status, 200);
    assert_eq!(sim.outbound.calls().len(), 2);

    // Virtual clock shift affects ONLY the target branch.
    let base_now = parse_json(&prod_get(&sim, "/now").await.body)["now_ms"]
        .as_u64()
        .unwrap();
    sim.engine
        .branches
        .get(&br_mock[0].id, sim.clock.now_ms())
        .unwrap()
        .advance_clock(3_600_000);
    let br_now = parse_json(
        &branch_req(&sim.engine, &br_mock[0].id, "GET", "/now", &[], None)
            .await
            .body,
    )["now_ms"]
        .as_u64()
        .unwrap();
    assert_eq!(br_now, base_now + 3_600_000);
    let prod_now = parse_json(&prod_get(&sim, "/now").await.body)["now_ms"]
        .as_u64()
        .unwrap();
    assert_eq!(prod_now, base_now);

    // TTL reaping: advance SimClock by 10 seconds -> `br_block` (ttl=5s) gets reaped while others survive!
    sim.clock.advance_ms(10_000);
    let reaped = sim.engine.reap_expired_branches();
    assert_eq!(reaped, 1);
    assert!(
        sim.engine
            .branches
            .get(&br_block[0].id, sim.clock.now_ms())
            .is_none()
    );
    assert!(
        sim.engine
            .branches
            .get(&br_mock[0].id, sim.clock.now_ms())
            .is_some()
    );
}

/// 4. Live HTTP Server end-to-end: Admin API (`/_bebox/branches*`), auth gating on
///    `X-Bebox-Branch` + `X-Bebox-Branch-Token`, per-branch candidate hot-swap over HTTP,
///    virtual clock, `/_bebox/status`, and DELETE teardown.
#[tokio::test]
async fn live_http_server_branches_admin_api_auth_and_routing() {
    let dir = std::env::temp_dir().join(format!(
        "bebox-branches-http-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("handlers")).unwrap();
    std::fs::write(dir.join("bebox.toml"), BASE_TOML).unwrap();
    std::fs::write(dir.join("schema.sql"), BASE_SCHEMA_SQL).unwrap();
    std::fs::write(dir.join("handlers/shop.ts"), BASE_HANDLER_TS).unwrap();

    let src = bebox_core::config::FsSource::new(&dir);
    let engine = BeboxEngine::start_with_dirs(
        &src,
        "bebox.toml",
        None::<dimedb::disk::FileDir>,
        None::<dimedb::disk::FileDir>,
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(bebox_runtime::outbound::HyperOutbound::new(
            tokio::runtime::Handle::current(),
        )),
        false,
    )
    .expect("start BeboxEngine");

    let probe = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let eng_srv = Arc::clone(&engine);
    let srv_client = build_https_client(&[], false).unwrap();
    let listen_str = addr.to_string();
    let srv = tokio::spawn(async move {
        let _ = serve_engine(eng_srv, srv_client, None, Some(listen_str)).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let client = build_https_client(&[], false).unwrap();
    let base = format!("http://{addr}");

    let send = |method: http::Method,
                uri: String,
                hdrs: Vec<(&'static str, String)>,
                body: Option<Value>| {
        let client = client.clone();
        async move {
            let mut b = http::Request::builder().method(method).uri(uri);
            for (k, v) in hdrs {
                b = b.header(k, v);
            }
            let raw = match body {
                Some(v) => {
                    b = b.header("content-type", "application/json");
                    Bytes::from(serde_json::to_vec(&v).unwrap())
                }
                None => Bytes::new(),
            };
            let resp = client
                .request(b.body(Full::new(raw)).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (status, headers, parse_json(&bytes))
        }
    };

    // Seed prod account 1 = 500, account 2 = 100.
    let (st, _, _) = send(
        http::Method::POST,
        format!("{base}/seed"),
        vec![],
        Some(json!({ "id": 1, "balance": 500 })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _) = send(
        http::Method::POST,
        format!("{base}/seed"),
        vec![],
        Some(json!({ "id": 2, "balance": 100 })),
    )
    .await;
    assert_eq!(st, 200);

    // 1. Create branch via Admin API (`POST /_bebox/branches`).
    let (st, _, created) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches"),
        vec![("authorization", "Bearer admin-secret-token".into())],
        Some(json!({ "ttl_secs": 120 })),
    )
    .await;
    assert_eq!(st, 201);
    let br_id = created["branch"]["id"].as_str().unwrap().to_string();
    let br_tok = created["branch"]["token"].as_str().unwrap().to_string();
    assert!(br_id.starts_with("br_"));
    assert!(br_tok.starts_with("bbx_br_"));

    // 2. Public request with `X-Bebox-Branch` but NO branch token or admin token -> 401!
    let (st, _, _) = send(
        http::Method::GET,
        format!("{base}/account/1"),
        vec![("x-bebox-branch", br_id.clone())],
        None,
    )
    .await;
    assert_eq!(st, 401);

    // 3. Request with `X-Bebox-Branch` + `X-Bebox-Branch-Token` -> 200 + mutates branch!
    let (st, hdrs, buy_j) = send(
        http::Method::POST,
        format!("{base}/buy"),
        vec![
            ("x-bebox-branch", br_id.clone()),
            ("x-bebox-branch-token", br_tok.clone()),
            ("x-api-key", "user-key".into()),
        ],
        Some(json!({ "order_id": 77, "from": 1, "to": 2, "amount": 150, "req_id": 7700 })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(hdrs.get("x-bebox-branch").unwrap().to_str().unwrap(), br_id);
    assert_eq!(buy_j["multi"]["committed"], true);

    // 4. Inspect `/_bebox/branches/{id}/diff` and `/_bebox/status`.
    let (st, _, diff_j) = send(
        http::Method::GET,
        format!("{base}/_bebox/branches/{br_id}/diff"),
        vec![("authorization", "Bearer admin-secret-token".into())],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        diff_j["sql"]["tables"]["orders"]["puts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(diff_j["outbox"]["jobs"].as_array().unwrap().len(), 1);

    let (st, _, status_j) = send(
        http::Method::GET,
        format!("{base}/_bebox/status"),
        vec![("authorization", "Bearer admin-secret-token".into())],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(status_j["active_branches"], 1);

    // 5. Hot-swap candidate file patch over HTTP (`POST /_bebox/branches/{id}/cartridge`).
    let patched_ts = BASE_HANDLER_TS.replace("version: \"v1\"", "version: \"v2-http\"");
    let (st, _, _) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches/{br_id}/cartridge"),
        vec![("authorization", "Bearer admin-secret-token".into())],
        Some(json!({ "files": { "handlers/shop.ts": patched_ts } })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, acc_br) = send(
        http::Method::GET,
        format!("{base}/account/1"),
        vec![
            ("x-bebox-branch", br_id.clone()),
            ("x-bebox-branch-token", br_tok.clone()),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(acc_br["version"], "v2-http");
    assert_eq!(acc_br["account"]["balance"], 350);

    // Prod still sees v1 and balance 500!
    let (st, _, acc_prod) =
        send(http::Method::GET, format!("{base}/account/1"), vec![], None).await;
    assert_eq!(st, 200);
    assert_eq!(acc_prod["version"], "v1");
    assert_eq!(acc_prod["account"]["balance"], 500);

    // 6. DELETE `/_bebox/branches/{id}` -> tears down branch; further requests get 404.
    let (st, _, _) = send(
        http::Method::DELETE,
        format!("{base}/_bebox/branches/{br_id}"),
        vec![("authorization", "Bearer admin-secret-token".into())],
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, _) = send(
        http::Method::GET,
        format!("{base}/account/1"),
        vec![("x-bebox-branch", br_id), ("x-bebox-branch-token", br_tok)],
        None,
    )
    .await;
    assert_eq!(st, 404);

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
