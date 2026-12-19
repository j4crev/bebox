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

    fn with_bytes(mut self, path: &str, bytes: Vec<u8>) -> Self {
        self.files.insert(path.to_string(), bytes);
        self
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
            from_branch_token: created[49].token.clone(),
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
            multi_headers: Vec::new(),
            body: json!({ "live_upstream": true, "method": req.method, "path": req.path }),
            body_base64: None,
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

/// 5. Branch Candidate Cartridge Promotion (`POST /_bebox/branches/{id}/promote`):
///    - Rejects promoting a branch with no candidate Cartridge (`400`).
///    - Promotes a verified candidate Cartridge to `"shadow"` (staged + shadow enabled,
///      active stays v1), then to `"live"` with `delete_branch: true`.
///    - Verifies production immediately executes the promoted code while production data
///      is NEVER modified by the branch's CoW data overlay!
#[tokio::test]
async fn live_http_branch_candidate_cartridge_promotion_shadow_and_live() {
    let dir = std::env::temp_dir().join(format!(
        "bebox-branches-promote-test-{}-{}",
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
    let admin_hdr = || vec![("authorization", "Bearer admin-secret-token".to_string())];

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
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (status, parse_json(&bytes))
        }
    };

    // Seed prod accounts.
    let (st, _) = send(
        http::Method::POST,
        format!("{base}/seed"),
        vec![],
        Some(json!({ "id": 1, "balance": 500 })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send(
        http::Method::POST,
        format!("{base}/seed"),
        vec![],
        Some(json!({ "id": 2, "balance": 100 })),
    )
    .await;
    assert_eq!(st, 200);

    // 1. Plain branch (no candidate cartridge) cannot be promoted -> 400.
    let (st, plain_br) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches"),
        admin_hdr(),
        Some(json!({ "ttl_secs": 120 })),
    )
    .await;
    assert_eq!(st, 201);
    let plain_id = plain_br["branch"]["id"].as_str().unwrap().to_string();
    assert_eq!(plain_br["branch"]["has_candidate_cartridge"], false);

    let (st, err_j) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches/{plain_id}/promote"),
        admin_hdr(),
        Some(json!({ "target": "live" })),
    )
    .await;
    assert_eq!(st, 400);
    assert!(
        err_j["error"]
            .as_str()
            .unwrap_or("")
            .contains("does not have a candidate Cartridge")
    );

    // 2. Attach candidate Cartridge patch to the branch and mutate data inside the branch.
    let patched_ts = BASE_HANDLER_TS.replace("version: \"v1\"", "version: \"v2-promoted\"");
    let (st, updated_br) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches/{plain_id}/cartridge"),
        admin_hdr(),
        Some(json!({ "files": { "handlers/shop.ts": patched_ts } })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(updated_br["has_candidate_cartridge"], true);

    let br_tok = plain_br["branch"]["token"].as_str().unwrap().to_string();
    let (st, buy_j) = send(
        http::Method::POST,
        format!("{base}/buy"),
        vec![
            ("x-bebox-branch", plain_id.clone()),
            ("x-bebox-branch-token", br_tok.clone()),
            ("x-api-key", "user-key".into()),
        ],
        Some(json!({ "order_id": 91, "from": 1, "to": 2, "amount": 200, "req_id": 9100 })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(buy_j["multi"]["committed"], true);

    let (st, br_acc) = send(
        http::Method::GET,
        format!("{base}/account/1"),
        vec![
            ("x-bebox-branch", plain_id.clone()),
            ("x-bebox-branch-token", br_tok.clone()),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(br_acc["version"], "v2-promoted");
    assert_eq!(br_acc["account"]["balance"], 300);

    // 3. Promote candidate Cartridge to `"shadow"` first -> active stays v1, shadow becomes v2.
    let (st, shadow_res) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches/{plain_id}/promote"),
        admin_hdr(),
        Some(json!({ "target": "shadow" })),
    )
    .await;
    assert_eq!(st, 200, "shadow promote failed: {shadow_res}");
    assert_eq!(shadow_res["promoted"], true);
    assert_eq!(shadow_res["target"], "shadow");
    assert_eq!(shadow_res["active_version"], 1);
    assert_eq!(shadow_res["shadow_version"], shadow_res["version"]);
    assert_eq!(shadow_res["deleted_branch"], false);

    // Prod still returns v1 while shadow is staged.
    let (st, prod_acc) = send(http::Method::GET, format!("{base}/account/1"), vec![], None).await;
    assert_eq!(st, 200);
    assert_eq!(prod_acc["version"], "v1");
    assert_eq!(prod_acc["account"]["balance"], 500);

    // 4. Promote candidate Cartridge to `"live"` with `delete_branch: true`.
    let (st, live_res) = send(
        http::Method::POST,
        format!("{base}/_bebox/branches/{plain_id}/promote"),
        admin_hdr(),
        Some(json!({ "target": "live", "delete_branch": true })),
    )
    .await;
    assert_eq!(st, 200, "live promote failed: {live_res}");
    assert_eq!(live_res["promoted"], true);
    assert_eq!(live_res["target"], "live");
    assert_eq!(live_res["active_version"], live_res["version"]);
    assert_eq!(live_res["deleted_branch"], true);

    // Prod now executes `v2-promoted` code, while prod data is STILL untouched (balance = 500)!
    let (st, prod_after) = send(http::Method::GET, format!("{base}/account/1"), vec![], None).await;
    assert_eq!(st, 200);
    assert_eq!(prod_after["version"], "v2-promoted");
    assert_eq!(prod_after["account"]["balance"], 500);

    // Branch was automatically deleted.
    let (st, _) = send(
        http::Method::GET,
        format!("{base}/_bebox/branches/{plain_id}"),
        admin_hdr(),
        None,
    )
    .await;
    assert_eq!(st, 404);

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

const MCP_SOPHIE_SCHEMA_SQL: &str = r#"
CREATE TABLE memories (
  id INTEGER PRIMARY KEY,
  topic TEXT NOT NULL,
  fact TEXT NOT NULL
);
CREATE TABLE rules (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  body TEXT NOT NULL
);
"#;

const MCP_SOPHIE_HANDLER_TS: &str = r#"
export function learn(req: any, ctx: any) {
  const { id, topic, fact } = req.body;
  ctx.sql.query("INSERT INTO memories (id, topic, fact) VALUES ($1, $2, $3)", [id, topic, fact]);
  return { status: 200, json: { learned: id, topic } };
}

export function codify(req: any, ctx: any) {
  const { id, name, body } = req.body;
  ctx.sql.query("INSERT INTO rules (id, name, body) VALUES ($1, $2, $3)", [id, name, body]);
  return { status: 200, json: { codified: id, name } };
}

export function recall(req: any, ctx: any) {
  const mems = ctx.sql.query("SELECT id, topic, fact FROM memories ORDER BY id", []);
  const rules = ctx.sql.query("SELECT id, name, body FROM rules ORDER BY id", []);
  if (req.body && req.body.fail_now) {
    return { status: 400, json: { error: "intentional recall failure" } };
  }
  return {
    status: 200,
    json: {
      memories_count: mems.rows.length,
      rules_count: rules.rows.length,
      memories: mems.rows,
      rules: rules.rows,
    },
  };
}

export function adminReset(_req: any, ctx: any) {
  ctx.sql.query("DELETE FROM memories", []);
  return { status: 200, json: { reset: true } };
}
"#;

fn mcp_sophie_toml(branch_mcp_enabled: bool, allow_cartridge: bool) -> String {
    format!(
        r#"
[app]
name = "sophie-mcp"
version = 1

[sql]
dir = "data/sql"
schema = "schema.sql"

[auth.agent]
type = "api_key"
header = "x-agent-key"
keys = ["agent-token"]

[auth.admin_key]
type = "api_key"
header = "x-admin-key"
keys = ["super-admin"]

[branches]
enabled = true
max_active = 16

[branches.mcp]
enabled = {branch_mcp_enabled}
allow_cartridge = {allow_cartridge}
max_batch_calls = 64

[mcp]
path = "/mcp"
name = "sophie"
auth = "agent"

[[mcp.tool]]
name = "learn"
description = "Store a learned fact in SQL"
handler = "handlers/memory.ts#learn"
input = {{ type = "object", properties = {{ id = {{ type = "integer" }}, topic = {{ type = "string" }}, fact = {{ type = "string" }} }}, required = ["id", "topic", "fact"] }}

[[mcp.tool]]
name = "codify"
description = "Store a codified rule in SQL"
handler = "handlers/memory.ts#codify"
input = {{ type = "object", properties = {{ id = {{ type = "integer" }}, name = {{ type = "string" }}, body = {{ type = "string" }} }}, required = ["id", "name", "body"] }}

[[mcp.tool]]
name = "recall"
description = "Read memories and rules from SQL"
handler = "handlers/memory.ts#recall"
input = {{ type = "object", properties = {{ fail_now = {{ type = "boolean" }} }} }}

[[mcp.tool]]
name = "admin_reset"
description = "Admin-only reset"
handler = "handlers/memory.ts#adminReset"
auth = "admin_key"
input = {{ type = "object" }}
"#
    )
}

async fn mcp_rpc(
    engine: &Arc<BeboxEngine>,
    method: &str,
    tool_name: Option<&str>,
    mut params: Value,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "test-agent", "version": "1" }
    });
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }))
    .unwrap();
    let mut b = http::Request::builder()
        .method(http::Method::POST)
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", method)
        .header("x-agent-key", "agent-token");
    if let Some(t) = tool_name {
        b = b.header("mcp-name", t);
    }
    for (k, v) in extra_headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Bytes::from(body)).unwrap();
    let resp = engine
        .handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    (resp.status.as_u16(), parse_json(&resp.body))
}

fn unwrap_mcp_tool_json(rpc_resp: &Value) -> Value {
    if let Some(sc) = rpc_resp.pointer("/result/structuredContent") {
        return sc.clone();
    }
    let text = rpc_resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("{}");
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
}

/// 6. Opt-in MCP-Native Branch Tools (`[branches.mcp]`) + Single & Batched `branch_call`:
///    - Hidden by default (`[branches.mcp].enabled = false`).
///    - When enabled: `tools/list` exposes `branch_create`, `branch_call`, `branch_diff`, `branch_rm`.
///    - Single `branch_call` + 20-call batched `branch_call` (13 `learn` + 5 `codify` + 2 `recall`)
///      execute sequentially in ONE MCP round-trip with full CoW isolation from prod!
///    - Enforces `branch_token`, blocks recursive `branch_*`, enforces inner tool `auth`,
///      respects `stop_on_error`, and gates `branch_cartridge` behind `allow_cartridge = true`.
#[tokio::test]
async fn mcp_native_branch_tools_single_and_batched_sophie_workflow() {
    // Part A: Disabled by default -> `tools/list` does NOT include `branch_*`.
    let toml_off = mcp_sophie_toml(false, false);
    let src_off = MemSource::new(&[
        ("bebox.toml", &toml_off),
        ("schema.sql", MCP_SOPHIE_SCHEMA_SQL),
        ("handlers/memory.ts", MCP_SOPHIE_HANDLER_TS),
    ]);
    let sim_off = SimBox::start(&src_off, "bebox.toml", 42).expect("start sim_off");
    let (st, list_off) = mcp_rpc(&sim_off.engine, "tools/list", None, json!({}), &[]).await;
    assert_eq!(st, 200);
    let names_off: Vec<&str> = list_off["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names_off.contains(&"learn"));
    assert!(!names_off.contains(&"branch_create"));
    assert!(!names_off.contains(&"branch_call"));

    // Part B: Enabled with `allow_cartridge = false`.
    let toml_on = mcp_sophie_toml(true, false);
    let src = MemSource::new(&[
        ("bebox.toml", &toml_on),
        ("schema.sql", MCP_SOPHIE_SCHEMA_SQL),
        ("handlers/memory.ts", MCP_SOPHIE_HANDLER_TS),
    ]);
    let sim = SimBox::start(&src, "bebox.toml", 43).expect("start sim");

    let (st, list_on) = mcp_rpc(&sim.engine, "tools/list", None, json!({}), &[]).await;
    assert_eq!(st, 200);
    let names_on: Vec<&str> = list_on["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names_on.contains(&"branch_create"));
    assert!(names_on.contains(&"branch_call"));
    assert!(names_on.contains(&"branch_diff"));
    assert!(names_on.contains(&"branch_rm"));
    assert!(!names_on.contains(&"branch_cartridge"));

    // Creating a branch with `files` when `allow_cartridge = false` is rejected.
    let (_st, denied_cart) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_create"),
        json!({
            "name": "branch_create",
            "arguments": { "files": { "handlers/memory.ts": "// nope" } }
        }),
        &[],
    )
    .await;
    assert_eq!(denied_cart["result"]["isError"], true);

    // 1. Create an isolated branch over MCP (`branch_create`).
    let (st, created_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_create"),
        json!({
            "name": "branch_create",
            "arguments": { "ttl_secs": 120 }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200, "branch_create rpc failed: {created_rpc}");
    assert_ne!(created_rpc["result"]["isError"], true);
    let created = unwrap_mcp_tool_json(&created_rpc);
    let br_id = created["branch"]["id"].as_str().unwrap().to_string();
    let br_tok = created["branch"]["token"].as_str().unwrap().to_string();

    // 2. Single `branch_call` invokes `learn` inside the branch.
    let (st, single_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": br_id,
                "branch_token": br_tok,
                "tool": "learn",
                "arguments": { "id": 1, "topic": "init", "fact": "single call works" }
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let single = unwrap_mcp_tool_json(&single_rpc);
    assert_eq!(single["is_error"], false);
    assert_eq!(single["result"]["learned"], 1);

    // 3. Batched `branch_call` — 20 sequential calls in ONE round-trip (13 learn + 5 codify + 2 recall)!
    let mut batch_calls = Vec::new();
    for i in 2..=14 {
        batch_calls.push(json!({
            "tool": "learn",
            "arguments": { "id": i, "topic": "retro", "fact": format!("fact #{i}") }
        }));
    }
    for i in 1..=5 {
        batch_calls.push(json!({
            "tool": "codify",
            "arguments": { "id": i, "name": format!("rule_{i}"), "body": format!("always check #{i}") }
        }));
    }
    batch_calls.push(json!({ "tool": "recall", "arguments": {} }));
    batch_calls.push(json!({ "tool": "recall", "arguments": {} }));
    assert_eq!(batch_calls.len(), 20);

    let (st, batch_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": br_id,
                "branch_token": br_tok,
                "calls": batch_calls,
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200, "batched branch_call failed: {batch_rpc}");
    let batch = unwrap_mcp_tool_json(&batch_rpc);
    assert_eq!(batch["count"], 20);
    assert_eq!(batch["executed"], 20);
    assert_eq!(batch["succeeded"], 20);
    assert_eq!(batch["failed"], 0);
    assert_eq!(batch["stopped_early"], false);
    let final_recall = &batch["results"][19]["result"];
    assert_eq!(final_recall["memories_count"], 14);
    assert_eq!(final_recall["rules_count"], 5);

    // 4. Production `[sql]` is completely untouched (`0` memories, `0` rules)!
    let (st, prod_recall_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("recall"),
        json!({ "name": "recall", "arguments": {} }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let prod_recall = unwrap_mcp_tool_json(&prod_recall_rpc);
    assert_eq!(prod_recall["memories_count"], 0);
    assert_eq!(prod_recall["rules_count"], 0);

    // 5. `branch_diff` over MCP shows the 14 memories + 5 rules inserted in SQL overlay.
    let (st, diff_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_diff"),
        json!({
            "name": "branch_diff",
            "arguments": { "branch_id": br_id, "branch_token": br_tok }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let diff = unwrap_mcp_tool_json(&diff_rpc);
    assert_eq!(
        diff["sql"]["tables"]["memories"]["puts"]
            .as_array()
            .unwrap()
            .len(),
        14
    );
    assert_eq!(
        diff["sql"]["tables"]["rules"]["puts"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    // 6. Security checks: invalid token, recursive meta-tool, and inner tool auth enforcement.
    let (_st, bad_tok) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_diff"),
        json!({
            "name": "branch_diff",
            "arguments": { "branch_id": br_id, "branch_token": "wrong-token" }
        }),
        &[],
    )
    .await;
    assert_eq!(bad_tok["result"]["isError"], true);

    let (_st, rec_err) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": br_id,
                "branch_token": br_tok,
                "tool": "branch_create",
                "arguments": {}
            }
        }),
        &[],
    )
    .await;
    assert_eq!(rec_err["result"]["isError"], true);

    // Inner tool `admin_reset` requires `x-admin-key`: fails without it, succeeds with it!
    let (st, unauth_inner_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": br_id,
                "branch_token": br_tok,
                "tool": "admin_reset",
                "arguments": {}
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let unauth_inner = unwrap_mcp_tool_json(&unauth_inner_rpc);
    assert_eq!(unauth_inner["is_error"], true);
    assert_eq!(unauth_inner["status"], 401);

    let (st, auth_inner_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": br_id,
                "branch_token": br_tok,
                "tool": "admin_reset",
                "arguments": {}
            }
        }),
        &[("x-admin-key", "super-admin")],
    )
    .await;
    assert_eq!(st, 200);
    let auth_inner = unwrap_mcp_tool_json(&auth_inner_rpc);
    assert_eq!(auth_inner["is_error"], false);
    assert_eq!(auth_inner["result"]["reset"], true);

    // 7. `stop_on_error: true` halts batch immediately after first error.
    let (st, stop_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": br_id,
                "branch_token": br_tok,
                "stop_on_error": true,
                "calls": [
                    { "tool": "recall", "arguments": {} },
                    { "tool": "recall", "arguments": { "fail_now": true } },
                    { "tool": "learn", "arguments": { "id": 999, "topic": "never", "fact": "skipped" } }
                ]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let stop_res = unwrap_mcp_tool_json(&stop_rpc);
    assert_eq!(stop_res["count"], 3);
    assert_eq!(stop_res["executed"], 2);
    assert_eq!(stop_res["succeeded"], 1);
    assert_eq!(stop_res["failed"], 1);
    assert_eq!(stop_res["stopped_early"], true);

    // 8. `branch_rm` destroys the branch cleanly.
    let (st, rm_rpc) = mcp_rpc(
        &sim.engine,
        "tools/call",
        Some("branch_rm"),
        json!({
            "name": "branch_rm",
            "arguments": { "branch_id": br_id, "branch_token": br_tok }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(unwrap_mcp_tool_json(&rm_rpc)["deleted"], br_id);
    assert!(
        sim.engine
            .branches
            .get(&br_id, sim.clock.now_ms())
            .is_none()
    );

    // Part C: `allow_cartridge = true` exposes `branch_cartridge` and lets agents hot-swap code on a branch.
    let toml_cart = mcp_sophie_toml(true, true);
    let src_cart = MemSource::new(&[
        ("bebox.toml", &toml_cart),
        ("schema.sql", MCP_SOPHIE_SCHEMA_SQL),
        ("handlers/memory.ts", MCP_SOPHIE_HANDLER_TS),
    ]);
    let sim_cart = SimBox::start(&src_cart, "bebox.toml", 44).expect("start sim_cart");
    let (st, list_cart) = mcp_rpc(&sim_cart.engine, "tools/list", None, json!({}), &[]).await;
    assert_eq!(st, 200);
    assert!(
        list_cart["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "branch_cartridge")
    );
    let (_st, cr_rpc) = mcp_rpc(
        &sim_cart.engine,
        "tools/call",
        Some("branch_create"),
        json!({ "name": "branch_create", "arguments": { "ttl_secs": 120 } }),
        &[],
    )
    .await;
    let cr = unwrap_mcp_tool_json(&cr_rpc);
    let cid = cr["branch"]["id"].as_str().unwrap().to_string();
    let ctok = cr["branch"]["token"].as_str().unwrap().to_string();
    let patched_handler =
        MCP_SOPHIE_HANDLER_TS.replace("reset: true", "reset: true, patched: \"v2\"");
    let (st, swap_rpc) = mcp_rpc(
        &sim_cart.engine,
        "tools/call",
        Some("branch_cartridge"),
        json!({
            "name": "branch_cartridge",
            "arguments": {
                "branch_id": cid,
                "branch_token": ctok,
                "files": { "handlers/memory.ts": patched_handler }
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        unwrap_mcp_tool_json(&swap_rpc)["has_candidate_cartridge"],
        true
    );
    let (st, call_v2_rpc) = mcp_rpc(
        &sim_cart.engine,
        "tools/call",
        Some("branch_call"),
        json!({
            "name": "branch_call",
            "arguments": {
                "branch_id": cid,
                "branch_token": ctok,
                "tool": "admin_reset",
                "arguments": {}
            }
        }),
        &[("x-admin-key", "super-admin")],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        unwrap_mcp_tool_json(&call_v2_rpc)["result"]["patched"],
        "v2"
    );
}

/// Builds a tiny portable Wasm handler module that keeps a mutable `(global $hits (mut i32))`
/// and increments it on every `bebox_handle` call, returning `{"status":200,"json":{"hits":N}}`
/// (for 1 <= N <= 9). Used to verify Wasm instance pools never leak state between prod and branches.
fn build_stateful_counter_wasm() -> Vec<u8> {
    fn push_uleb(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn push_sleb_i32(out: &mut Vec<u8>, mut v: i32) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
            if done {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }
    fn push_sleb_i64(out: &mut Vec<u8>, mut v: i64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
            if done {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }
    fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
        wasm.push(id);
        push_uleb(wasm, payload.len() as u32);
        wasm.extend_from_slice(payload);
    }

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section (id = 1):
    // type 0: (i32) -> i32  [bebox_alloc]
    // type 1: (i32, i32, i32, i32) -> i64  [bebox_handle]
    let types = vec![
        0x02, // 2 types
        0x60, 0x01, 0x7f, 0x01, 0x7f, // (i32) -> i32
        0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7e, // (i32*4) -> i64
    ];
    push_section(&mut wasm, 1, &types);

    // Function section (id = 3): func 0 -> type 0, func 1 -> type 1
    push_section(&mut wasm, 3, &[0x02, 0x00, 0x01]);

    // Memory section (id = 5): 1 page (64 KiB)
    push_section(&mut wasm, 5, &[0x01, 0x00, 0x01]);

    // Global section (id = 6):
    // global 0 ($hits): mut i32 = 0
    // global 1 ($bump): mut i32 = 2048
    let mut globals = vec![0x02];
    globals.extend_from_slice(&[0x7f, 0x01, 0x41]); // i32, mut, i32.const
    push_sleb_i32(&mut globals, 0);
    globals.push(0x0b);
    globals.extend_from_slice(&[0x7f, 0x01, 0x41]); // i32, mut, i32.const
    push_sleb_i32(&mut globals, 2048);
    globals.push(0x0b);
    push_section(&mut wasm, 6, &globals);

    // Export section (id = 7): memory, bebox_alloc (func 0), bebox_handle (func 1)
    let mut exports = vec![0x03];
    for (name, kind, idx) in [
        ("memory", 0x02u8, 0u8),
        ("bebox_alloc", 0x00u8, 0u8),
        ("bebox_handle", 0x00u8, 1u8),
    ] {
        push_uleb(&mut exports, name.len() as u32);
        exports.extend_from_slice(name.as_bytes());
        exports.push(kind);
        exports.push(idx);
    }
    push_section(&mut wasm, 7, &exports);

    // Code section (id = 10):
    // func 0 (bebox_alloc): local 1 = $bump; $bump += param 0; return local 1
    let mut f0 = vec![
        0x01, 0x01, 0x7f, // 1 local of type i32 (index 1)
        0x23, 0x01, // global.get 1 ($bump)
        0x22, 0x01, // local.tee 1
        0x20, 0x00, // local.get 0 ($len)
        0x6a, // i32.add
        0x24, 0x01, // global.set 1 ($bump)
        0x20, 0x01, // local.get 1
        0x0b, // end
    ];
    // func 1 (bebox_handle):
    //   $hits = $hits + 1
    //   memory[1053] = 48 + $hits
    //   return (1024 << 32) | 32
    let template = br#"{"status":200,"json":{"hits":0}}"#;
    assert_eq!(template.len(), 32);
    assert_eq!(template[29], b'0');
    let mut f1 = vec![
        0x00, // 0 locals
        0x23, 0x00, // global.get 0 ($hits)
        0x41, 0x01, // i32.const 1
        0x6a, // i32.add
        0x24, 0x00, // global.set 0 ($hits)
        0x41, // i32.const 1053
    ];
    push_sleb_i32(&mut f1, 1024 + 29);
    f1.extend_from_slice(&[
        0x41, 48, // i32.const '0'
        0x23, 0x00, // global.get 0 ($hits)
        0x6a, // i32.add
        0x3a, 0x00, 0x00, // i32.store8 align=0 offset=0
        0x42, // i64.const ((1024 << 32) | 32)
    ]);
    let packed = ((1024u64 << 32) | (template.len() as u64)) as i64;
    push_sleb_i64(&mut f1, packed);
    f1.push(0x0b); // end

    let mut code = vec![0x02];
    push_uleb(&mut code, f0.len() as u32);
    code.append(&mut f0);
    push_uleb(&mut code, f1.len() as u32);
    code.append(&mut f1);
    push_section(&mut wasm, 10, &code);

    // Data section (id = 11): active segment at mem 0, offset 1024
    let mut data = vec![0x01, 0x00, 0x41];
    push_sleb_i32(&mut data, 1024);
    data.push(0x0b);
    push_uleb(&mut data, template.len() as u32);
    data.extend_from_slice(template);
    push_section(&mut wasm, 11, &data);

    wasm
}

#[tokio::test]
async fn branch_isolates_js_wasm_pools_and_rate_limit_buckets() {
    let toml = r#"
[app]
name = "branch-isolation-test"
version = 1

[server]
listen = "127.0.0.1:0"

[admin]
token = "admin-secret"

[branches]
enabled = true
max_active = 32
default_ttl_secs = 60
max_ttl_secs = 300

[[route]]
method = "POST"
path = "/js-bump"
auth = "none"
handler = "handlers/stateful.ts#bump"

[[route]]
method = "POST"
path = "/wasm-bump"
auth = "none"
handler = "handlers/counter.wasm#bump"

[[route]]
method = "GET"
path = "/limited"
auth = "none"
rate_limit = { requests = 2, per = "1m" }
handler = "handlers/stateful.ts#limited"
"#;

    let js_handler = r#"
let hits = 0;
export function bump() {
    hits += 1;
    return { status: 200, json: { hits } };
}
export function limited(_req, ctx) {
    return { status: 200, json: { ok: true, now: ctx.nowMs() } };
}
"#;

    let src = MemSource::new(&[("bebox.toml", toml), ("handlers/stateful.ts", js_handler)])
        .with_bytes("handlers/counter.wasm", build_stateful_counter_wasm());
    let sim = SimBox::start(&src, "bebox.toml", 77).expect("start SimBox");

    // Bulk-fork two sibling branches reusing the active CartridgeSlot (no candidate cartridge).
    let created = sim
        .engine
        .create_branches(CreateBranchRequest {
            count: 2,
            ..Default::default()
        })
        .expect("create 2 sibling branches");
    let b1 = sim
        .engine
        .branches
        .get(&created[0].id, sim.clock.now_ms())
        .unwrap();
    let b2 = sim
        .engine
        .branches
        .get(&created[1].id, sim.clock.now_ms())
        .unwrap();

    // 1. QuickJS isolate pool isolation: prod, b1, and b2 each maintain independent module globals.
    assert_eq!(
        parse_json(&prod_post_json(&sim, "/js-bump", &json!({})).await.body)["hits"],
        1
    );
    assert_eq!(
        parse_json(&prod_post_json(&sim, "/js-bump", &json!({})).await.body)["hits"],
        2
    );

    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b1.id,
                "POST",
                "/js-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        1
    );
    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b1.id,
                "POST",
                "/js-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        2
    );
    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b1.id,
                "POST",
                "/js-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        3
    );

    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b2.id,
                "POST",
                "/js-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        1
    );
    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b2.id,
                "POST",
                "/js-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        2
    );

    // Production's JS isolate was never touched by b1 or b2.
    assert_eq!(
        parse_json(&prod_post_json(&sim, "/js-bump", &json!({})).await.body)["hits"],
        3
    );

    // 2. Wasm instance pool isolation: prod, b1, and b2 never share Wasm linear memory / globals.
    assert_eq!(
        parse_json(&prod_post_json(&sim, "/wasm-bump", &json!({})).await.body)["hits"],
        1
    );
    assert_eq!(
        parse_json(&prod_post_json(&sim, "/wasm-bump", &json!({})).await.body)["hits"],
        2
    );

    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b1.id,
                "POST",
                "/wasm-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        1
    );
    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b1.id,
                "POST",
                "/wasm-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        2
    );

    assert_eq!(
        parse_json(
            &branch_req(
                &sim.engine,
                &b2.id,
                "POST",
                "/wasm-bump",
                &[],
                Some(json!({}))
            )
            .await
            .body
        )["hits"],
        1
    );

    // Production's Wasm instance was never touched by b1 or b2.
    assert_eq!(
        parse_json(&prod_post_json(&sim, "/wasm-bump", &json!({})).await.body)["hits"],
        3
    );

    // 3. Per-branch rate-limit buckets: enforced within each branch, isolated from prod & siblings,
    //    and driven by the branch's virtual clock (`advance_clock`).
    assert_eq!(
        branch_req(&sim.engine, &b1.id, "GET", "/limited", &[], None)
            .await
            .status
            .as_u16(),
        200
    );
    assert_eq!(
        branch_req(&sim.engine, &b1.id, "GET", "/limited", &[], None)
            .await
            .status
            .as_u16(),
        200
    );
    assert_eq!(
        branch_req(&sim.engine, &b1.id, "GET", "/limited", &[], None)
            .await
            .status
            .as_u16(),
        429,
        "third request inside b1 must hit the 2/1m rate limit"
    );

    // Production and sibling branch b2 have independent untouched buckets.
    assert_eq!(prod_get(&sim, "/limited").await.status.as_u16(), 200);
    assert_eq!(prod_get(&sim, "/limited").await.status.as_u16(), 200);
    assert_eq!(
        branch_req(&sim.engine, &b2.id, "GET", "/limited", &[], None)
            .await
            .status
            .as_u16(),
        200
    );

    // Advancing b1's virtual clock refills ONLY b1's bucket without touching prod's clock.
    b1.advance_clock(61_000);
    assert_eq!(
        branch_req(&sim.engine, &b1.id, "GET", "/limited", &[], None)
            .await
            .status
            .as_u16(),
        200,
        "advancing branch virtual clock must refill branch rate-limit bucket"
    );
}

#[tokio::test]
async fn branch_strict_overlay_budget_rolls_back_and_accounts_outbox_and_idempotency() {
    let toml = r#"
[app]
name = "branch-budget-test"
version = 1

[server]
listen = "127.0.0.1:0"

[admin]
token = "admin-secret"

[branches]
enabled = true
max_active = 16
default_ttl_secs = 60
max_ttl_secs = 300
max_overlay_mb = 1
max_total_overlay_mb = 2

[auth.api]
type = "api_key"
header = "X-Api-Key"
keys = ["user-key"]

[sql]
dir = "data/sql"
schema = "schema.sql"

[[job]]
name = "work"
handler = "handlers/budget.ts#onWork"

[[route]]
method = "POST"
path = "/insert"
auth = "none"
max_body = "4mb"
handler = "handlers/budget.ts#insertRow"

[[route]]
method = "GET"
path = "/rows"
auth = "none"
handler = "handlers/budget.ts#listRows"

[[route]]
method = "POST"
path = "/enqueue"
auth = "none"
max_body = "4mb"
handler = "handlers/budget.ts#enqueueWork"

[[route]]
method = "POST"
path = "/idem"
auth = "api"
handler = "handlers/budget.ts#idemResp"
"#;

    let schema = r#"
CREATE TABLE items (
    id INT PRIMARY KEY,
    body TEXT NOT NULL
);
"#;

    let handler = r#"
export function insertRow(req, ctx) {
    try {
        ctx.sql.exec("INSERT INTO items (id, body) VALUES ($1, $2)", [req.body.id, req.body.body]);
        return { status: 200, json: { ok: true, id: req.body.id } };
    } catch (e) {
        return { status: 413, json: { ok: false, error: String(e) } };
    }
}
export function listRows(_req, ctx) {
    const r = ctx.sql.query("SELECT id FROM items ORDER BY id ASC", []);
    return { status: 200, json: { rows: r.rows } };
}
export function enqueueWork(req, ctx) {
    try {
        const j = ctx.jobs.enqueue("work", { blob: req.body.blob });
        return { status: 200, json: { ok: true, job: j } };
    } catch (e) {
        return { status: 413, json: { ok: false, error: String(e) } };
    }
}
export function idemResp(req) {
    const pad = "x".repeat(req.body.size || 64);
    return { status: 200, json: { pad } };
}
export function onWork() {
    return { status: 200, json: { ok: true } };
}
"#;

    let src = MemSource::new(&[
        ("bebox.toml", toml),
        ("schema.sql", schema),
        ("handlers/budget.ts", handler),
    ]);
    let sim = SimBox::start(&src, "bebox.toml", 88).expect("start SimBox");

    let created = sim
        .engine
        .create_branches(CreateBranchRequest::default())
        .expect("create branch");
    let br = sim
        .engine
        .branches
        .get(&created[0].id, sim.clock.now_ms())
        .unwrap();

    // 1. Small SQL insert succeeds.
    let r1 = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/insert",
        &[],
        Some(json!({ "id": 1, "body": "small" })),
    )
    .await;
    assert_eq!(r1.status.as_u16(), 200);
    let bytes_after_r1 = br.overlay_bytes();
    assert!(bytes_after_r1 > 0 && bytes_after_r1 <= br.max_overlay_bytes);

    // 2. Oversized SQL insert (> 1 MiB) MUST fail AND roll back completely!
    let huge = "A".repeat(1_400_000);
    let r2 = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/insert",
        &[],
        Some(json!({ "id": 2, "body": huge })),
    )
    .await;
    assert_eq!(r2.status.as_u16(), 413);
    assert!(
        parse_json(&r2.body)["error"]
            .as_str()
            .unwrap()
            .contains("overlay memory cap exceeded")
    );
    assert!(
        br.overlay_bytes() <= br.max_overlay_bytes,
        "rolled-back write must leave overlay_bytes ({}) <= max ({})",
        br.overlay_bytes(),
        br.max_overlay_bytes
    );
    // Row 2 must NOT exist in SQL or in diff_json().
    let rows = parse_json(
        &branch_req(&sim.engine, &br.id, "GET", "/rows", &[], None)
            .await
            .body,
    );
    assert_eq!(rows["rows"], json!([{ "id": 1 }]));
    let diff = br.diff_json().expect("diff_json");
    assert_eq!(
        diff["sql"]["tables"]["items"]["puts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Subsequent normal insert still works cleanly after rollback.
    let r3 = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/insert",
        &[],
        Some(json!({ "id": 3, "body": "still-fits" })),
    )
    .await;
    assert_eq!(r3.status.as_u16(), 200);
    let rows2 = parse_json(
        &branch_req(&sim.engine, &br.id, "GET", "/rows", &[], None)
            .await
            .body,
    );
    assert_eq!(rows2["rows"], json!([{ "id": 1 }, { "id": 3 }]));

    // 3. Outbox bytes are counted in overlay_bytes and oversized job payloads are rejected cleanly.
    let before_job = br.overlay_bytes();
    let j_ok = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/enqueue",
        &[],
        Some(json!({ "blob": "j".repeat(65_536) })),
    )
    .await;
    assert_eq!(j_ok.status.as_u16(), 200);
    assert!(
        br.overlay_bytes() >= before_job + 65_536,
        "outbox job payload must be reflected in branch overlay_bytes"
    );

    let j_big = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/enqueue",
        &[],
        Some(json!({ "blob": "Z".repeat(1_200_000) })),
    )
    .await;
    assert_eq!(j_big.status.as_u16(), 413);
    assert_eq!(br.outbox.lock().unwrap().jobs.len(), 1);
    assert!(br.overlay_bytes() <= br.max_overlay_bytes);

    // 4. Branch-local idempotency entries are counted in overlay_bytes and capped cleanly.
    let before_idem = br.overlay_bytes();
    let id_ok = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/idem",
        &[("x-api-key", "user-key"), ("idempotency-key", "idem-64k")],
        Some(json!({ "size": 65_536 })),
    )
    .await;
    assert_eq!(id_ok.status.as_u16(), 200);
    assert!(
        br.overlay_bytes() >= before_idem + 65_536,
        "branch idempotency response must be reflected in branch overlay_bytes"
    );

    // Oversized idempotency response must not push branch past max_overlay_bytes.
    let id_big = branch_req(
        &sim.engine,
        &br.id,
        "POST",
        "/idem",
        &[("x-api-key", "user-key"), ("idempotency-key", "idem-huge")],
        Some(json!({ "size": 1_200_000 })),
    )
    .await;
    assert_eq!(id_big.status.as_u16(), 200);
    assert!(
        br.overlay_bytes() <= br.max_overlay_bytes,
        "oversized idempotency response must not exceed max_overlay_bytes"
    );
}

#[tokio::test]
async fn branch_candidate_cartridge_cleans_up_pku_vault_on_delete_hotswap_and_error() {
    // 2 KiB outbound secret header: 40 leaked candidate cartridges would exceed the 64 KiB PKU page!
    let big_secret = format!("Bearer {}", "s".repeat(2048));
    let toml = format!(
        r#"
[app]
name = "branch-pku-cleanup"
version = 1

[server]
listen = "127.0.0.1:0"

[admin]
token = "admin-secret"

[branches]
enabled = true
max_active = 32
default_ttl_secs = 60
max_ttl_secs = 300
allow_candidate_cartridge = true

[outbound.payments]
url = "https://payments.example.test"
methods = ["POST"]
paths = ["/charge"]
headers = {{ Authorization = "{big_secret}" }}

[[route]]
method = "GET"
path = "/ping"
auth = "none"
handler = "handlers/app.ts#ping"
"#
    );
    let handler_v1 = r#"export function ping() { return { status: 200, json: { v: 1 } }; }"#;
    let src = MemSource::new(&[("bebox.toml", &toml), ("handlers/app.ts", handler_v1)]);
    let sim = SimBox::start(&src, "bebox.toml", 99).expect("start SimBox");

    let baseline_keys: std::collections::BTreeSet<String> =
        sim.engine.pku.read_all_secrets().into_keys().collect();
    assert!(baseline_keys.contains("v1:payments:authorization"));
    assert!(baseline_keys.contains("payments:authorization"));

    // 1. Create + delete 45 candidate-cartridge branches (> 90 KiB cumulative secrets if leaked).
    for i in 0..45 {
        let mut files = BTreeMap::new();
        files.insert(
            "handlers/app.ts".to_string(),
            format!("export function ping() {{ return {{ status: 200, json: {{ v: {i} }} }}; }}"),
        );
        let created = sim
            .engine
            .create_branches(CreateBranchRequest {
                files,
                ..Default::default()
            })
            .unwrap_or_else(|e| panic!("candidate branch {i} failed (PKU vault leaked?): {e}"));
        let bid = &created[0].id;
        let br = sim.engine.branches.get(bid, sim.clock.now_ms()).unwrap();
        let ver = br.cartridge_slot().version;
        let expected_key = format!("v{ver}:payments:authorization");
        assert!(
            sim.engine
                .pku
                .read_all_secrets()
                .contains_key(&expected_key),
            "live candidate branch must have its versioned secret sealed in PKU vault"
        );
        drop(br);
        let _ = sim.engine.branches.remove(bid);
        assert!(
            !sim.engine
                .pku
                .read_all_secrets()
                .contains_key(&expected_key),
            "deleted candidate branch must immediately remove its versioned secret from PKU vault"
        );
    }

    // 2. Hot-swapping a branch's candidate cartridge removes the old versioned PKU secret.
    let mut files_a = BTreeMap::new();
    files_a.insert(
        "handlers/app.ts".to_string(),
        r#"export function ping() { return { status: 200, json: { v: "a" } }; }"#.to_string(),
    );
    let created = sim
        .engine
        .create_branches(CreateBranchRequest {
            files: files_a,
            ttl_secs: Some(30),
            ..Default::default()
        })
        .expect("create candidate branch");
    let bid = created[0].id.clone();
    let old_ver = sim
        .engine
        .branches
        .get(&bid, sim.clock.now_ms())
        .unwrap()
        .cartridge_slot()
        .version;
    let mut files_b = BTreeMap::new();
    files_b.insert(
        "handlers/app.ts".to_string(),
        r#"export function ping() { return { status: 200, json: { v: "b" } }; }"#.to_string(),
    );
    sim.engine
        .update_branch_cartridge(&bid, None, &files_b, false)
        .expect("hot-swap branch cartridge");
    let new_ver = sim
        .engine
        .branches
        .get(&bid, sim.clock.now_ms())
        .unwrap()
        .cartridge_slot()
        .version;
    assert_ne!(old_ver, new_ver);
    let after_swap = sim.engine.pku.read_all_secrets();
    assert!(!after_swap.contains_key(&format!("v{old_ver}:payments:authorization")));
    assert!(after_swap.contains_key(&format!("v{new_ver}:payments:authorization")));

    // 3. Reaping an expired branch also drops its CartridgeSlot and cleans up its PKU secret.
    sim.clock.advance_ms(60_000);
    assert_eq!(sim.engine.reap_expired_branches(), 1);
    assert!(
        !sim.engine
            .pku
            .read_all_secrets()
            .contains_key(&format!("v{new_ver}:payments:authorization"))
    );

    // 4. Failed candidate cartridge compilation (e.g. broken TS syntax) rolls back PKU secrets too.
    let mut bad_files = BTreeMap::new();
    bad_files.insert(
        "handlers/app.ts".to_string(),
        "export function ping( { broken syntax".to_string(),
    );
    assert!(
        sim.engine
            .create_branches(CreateBranchRequest {
                files: bad_files,
                ..Default::default()
            })
            .is_err()
    );

    // Final PKU keys must match baseline exactly (zero leaked v1000000+ entries, prod intact).
    let final_keys: std::collections::BTreeSet<String> =
        sim.engine.pku.read_all_secrets().into_keys().collect();
    assert_eq!(final_keys, baseline_keys);
}
