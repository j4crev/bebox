use std::path::PathBuf;

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::config::{FsSource, pack_cartridge};
use bebox_sim::{SimBox, SimCluster};
use serde_json::{Value, json};

fn example_source() -> FsSource {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/polyglot-wallet");
    FsSource::new(dir)
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got `{}`: {e}",
            String::from_utf8_lossy(bytes)
        )
    })
}

/// Builds a modified v2 Cartridge from `examples/polyglot-wallet`:
/// - adds `"api_release": "v2"` to `getAccount`
/// - adds a brand-new `GET /v2/ping` route
/// - changes `debitAccount`'s journal step key to `"v2-different-step"` and tags `"handler_version": "v2"`
fn build_v2_cartridge(src: &FsSource) -> Cartridge {
    let mut c = pack_cartridge(src, "bebox.toml", 2, 1_700_000_123_000).expect("pack v2");

    c.config_toml.push_str(
        r#"
[[route]]
path = "/v2/ping"
method = "GET"
auth = "none"
respond = { status = 200, json = { release = "v2" } }
"#,
    );

    let ts_bytes = c
        .modules
        .get("handlers/wallet.ts")
        .expect("handlers/wallet.ts in cartridge");
    let ts_v1 = String::from_utf8(ts_bytes.clone()).expect("utf8 ts");
    let ts_v2 = ts_v1
        .replace(
            "served_at_ms: ctx.nowMs(),",
            "served_at_ms: ctx.nowMs(),\n      api_release: \"v2\",",
        )
        .replace("\"notify-webhook\"", "\"v2-different-step\"")
        .replace(
            "webhook_status: webhook.status,",
            "webhook_status: webhook.status,\n      handler_version: \"v2\",",
        );
    c.modules
        .insert("handlers/wallet.ts".to_string(), ts_v2.into_bytes());
    c
}

#[tokio::test]
async fn raft_cluster_atomic_cartridge_deploy_partition_catchup_and_instant_rollback() {
    let src = example_source();
    let mut cluster = SimCluster::start(&src, "bebox.toml", 3, 2026).expect("SimCluster start");
    let auth = [("x-api-key", "dev-key")];

    for id in 1..=3 {
        assert_eq!(cluster.node(id).box_node.engine.active_version(), 1);
    }

    // Create hot in-memory account on node 1 before deploy (must survive hot-swap!).
    let leader_id = cluster.leader_id().expect("leader elected");
    let created = cluster
        .node(leader_id)
        .box_node
        .send(
            "POST",
            "/accounts",
            &[("x-api-key", "dev-key"), ("idempotency-key", "raft-init-1")],
            Some(json!({ "account": 1001, "balance": 500 })),
        )
        .await;
    assert_eq!(created.status.as_u16(), 201);

    // Pick a follower to partition during deployment.
    let partitioned_id = (1..=3).find(|&id| id != leader_id).unwrap();
    let other_connected_id = (1..=3)
        .find(|&id| id != leader_id && id != partitioned_id)
        .unwrap();
    cluster.partition(partitioned_id);

    // Deploy Cartridge v2 as a Raft transaction while `partitioned_id` is isolated!
    let v2 = build_v2_cartridge(&src);
    let deploy_raft_idx = cluster
        .propose_op(CartridgeOp::Deploy(v2))
        .expect("propose v2 deploy");

    // Leader and connected follower both cut over atomically at the EXACT SAME Raft index!
    for id in [leader_id, other_connected_id] {
        let node = cluster.node(id);
        assert_eq!(node.box_node.engine.active_version(), 2);
        assert_eq!(node.applied_ops, vec![(deploy_raft_idx, 2)]);

        let ping = node.box_node.send("GET", "/v2/ping", &[], None).await;
        assert_eq!(ping.status.as_u16(), 200);
        assert_eq!(parse_json(&ping.body)["release"], "v2");
    }

    // Leader's hot dimedb state survived the hot-swap with zero restart, and now serves v2 handler!
    let acct = cluster
        .node(leader_id)
        .box_node
        .send("GET", "/accounts/1001", &auth, None)
        .await;
    assert_eq!(acct.status.as_u16(), 200);
    let acct_json = parse_json(&acct.body);
    assert_eq!(acct_json["balance"], 500);
    assert_eq!(acct_json["api_release"], "v2");
    assert_eq!(acct.cartridge_version, 2);

    // Partitioned follower is still cleanly on v1.
    assert_eq!(
        cluster
            .node(partitioned_id)
            .box_node
            .engine
            .active_version(),
        1
    );
    let old_ping = cluster
        .node(partitioned_id)
        .box_node
        .send("GET", "/v2/ping", &[], None)
        .await;
    assert_eq!(old_ping.status.as_u16(), 404);

    // Heal the partition and let Raft AppendEntries catch up the lagging follower!
    cluster.heal();
    cluster.pump(15).expect("raft catch-up pump");

    let healed = cluster.node(partitioned_id);
    assert_eq!(healed.box_node.engine.active_version(), 2);
    assert_eq!(
        healed.applied_ops,
        vec![(deploy_raft_idx, 2)],
        "healed follower must apply v2 at the exact same Raft log index"
    );
    let healed_ping = healed.box_node.send("GET", "/v2/ping", &[], None).await;
    assert_eq!(healed_ping.status.as_u16(), 200);
    assert_eq!(parse_json(&healed_ping.body)["release"], "v2");

    // Instant cluster-wide rollback to v1 via Raft Activate (no recompilation!).
    let rollback_idx = cluster
        .propose_op(CartridgeOp::Activate { version: 1 })
        .expect("propose rollback to v1");
    assert!(rollback_idx > deploy_raft_idx);

    for id in 1..=3 {
        let node = cluster.node(id);
        assert_eq!(node.box_node.engine.active_version(), 1);
        assert_eq!(
            node.applied_ops,
            vec![(deploy_raft_idx, 2), (rollback_idx, 1)]
        );
        let ping = node.box_node.send("GET", "/v2/ping", &[], None).await;
        assert_eq!(ping.status.as_u16(), 404);
    }
}

#[tokio::test]
async fn version_pinned_durable_workflow_survives_breaking_v2_deploy() {
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 5150).expect("SimBox start");

    assert_eq!(
        sim.send(
            "POST",
            "/accounts",
            &[("x-api-key", "dev-key"), ("idempotency-key", "acct-1001")],
            Some(json!({ "account": 1001, "balance": 500 })),
        )
        .await
        .status
        .as_u16(),
        201
    );

    // 1. Start workflow `wf-pin-1` on Cartridge v1: debits 75, fires webhook under
    //    journal step `"notify-webhook"`, then fails with 500 before replying.
    let failed = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[
                ("x-api-key", "dev-key"),
                ("idempotency-key", "wf-pin-1"),
                ("x-fail-after-webhook", "1"),
            ],
            Some(json!({ "amount": 75 })),
        )
        .await;
    assert_eq!(failed.status.as_u16(), 500);
    assert_eq!(failed.cartridge_version, 1);
    assert_eq!(sim.outbound.calls().len(), 1);

    // 2. Deploy a BREAKING Cartridge v2 (renamed journal step key `"v2-different-step"`!)
    //    BEFORE `wf-pin-1` retries!
    let v2 = build_v2_cartridge(&src);
    let receipt = sim
        .engine
        .apply_cartridge_op(10, CartridgeOp::Deploy(v2))
        .expect("deploy v2");
    assert_eq!(receipt.active_version, 2);
    assert_eq!(receipt.loaded_versions, vec![1, 2]);

    // 3. Retry `wf-pin-1`: automatically routed to pinned Cartridge v1!
    //    Because it runs on v1, it hits `"notify-webhook"` in SystemDb's journal and
    //    does NOT fire a duplicate external webhook!
    let retry = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[("x-api-key", "dev-key"), ("idempotency-key", "wf-pin-1")],
            Some(json!({ "amount": 75 })),
        )
        .await;
    assert_eq!(retry.status.as_u16(), 200);
    assert_eq!(retry.cartridge_version, 1);
    assert_eq!(
        retry
            .headers
            .get("x-bebox-cartridge-version")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        sim.outbound.calls().len(),
        1,
        "pinned v1 workflow must replay v1 journal step without duplicate webhook"
    );

    // 4. A brand-new workflow `wf-new-2` runs immediately on Cartridge v2!
    let fresh = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[("x-api-key", "dev-key"), ("idempotency-key", "wf-new-2")],
            Some(json!({ "amount": 25 })),
        )
        .await;
    assert_eq!(fresh.status.as_u16(), 200);
    assert_eq!(fresh.cartridge_version, 2);
    let fresh_json = parse_json(&fresh.body);
    assert_eq!(fresh_json["handler_version"], "v2");
    assert_eq!(fresh_json["debit"]["reply"]["balance"], 400);
    assert_eq!(sim.outbound.calls().len(), 2);
}

#[tokio::test]
async fn live_in_process_shadow_testing_and_promotion() {
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 8080).expect("SimBox start");
    let auth = [("x-api-key", "dev-key")];

    assert_eq!(
        sim.send(
            "POST",
            "/accounts",
            &auth,
            Some(json!({ "account": 1001, "balance": 500 }))
        )
        .await
        .status
        .as_u16(),
        201
    );

    // Stage v2 WITHOUT activating it, and enable live in-process shadow mode!
    let v2 = build_v2_cartridge(&src);
    sim.engine
        .apply_cartridge_op(1, CartridgeOp::Stage(v2))
        .expect("stage v2");
    sim.engine
        .apply_cartridge_op(2, CartridgeOp::SetShadow { version: Some(2) })
        .expect("enable shadow v2");

    assert_eq!(sim.engine.active_version(), 1);
    assert_eq!(sim.engine.shadow_version(), Some(2));

    // Live GET is answered by v1, while v2 shadows it in-process and records the diff!
    let live = sim.send("GET", "/accounts/1001", &auth, None).await;
    assert_eq!(live.status.as_u16(), 200);
    assert_eq!(live.cartridge_version, 1);
    let live_json = parse_json(&live.body);
    assert!(live_json.get("api_release").is_none());

    let reports = sim.engine.shadow_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].active_version, 1);
    assert_eq!(reports[0].shadow_version, 2);
    assert_eq!(reports[0].active_status, 200);
    assert_eq!(reports[0].shadow_status, 200);
    assert!(
        !reports[0].body_match,
        "shadow report should detect v2's added `api_release` field"
    );

    // Promote v2 to active and turn off shadow mode!
    sim.engine
        .apply_cartridge_op(3, CartridgeOp::Activate { version: 2 })
        .expect("promote v2");
    sim.engine
        .apply_cartridge_op(4, CartridgeOp::SetShadow { version: None })
        .expect("clear shadow");
    sim.engine.cache.invalidate_row("accounts", &json!(1001));

    let promoted = sim.send("GET", "/accounts/1001", &auth, None).await;
    assert_eq!(promoted.status.as_u16(), 200);
    assert_eq!(promoted.cartridge_version, 2);
    assert_eq!(parse_json(&promoted.body)["api_release"], "v2");
}
