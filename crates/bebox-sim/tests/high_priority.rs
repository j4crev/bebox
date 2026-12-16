use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::config::{ClusterConfig, ClusterPeer, FsSource, MemorySource, pack_cartridge};
use bebox_runtime::{BeboxClusterNode, SystemClock, SystemRng};
use bebox_sim::{MockOutbound, SimBox};
use dimedb_consensus::Role;
use serde_json::Value;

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

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn build_v2_safe_cartridge(src: &FsSource) -> Cartridge {
    let mut c = pack_cartridge(src, "bebox.toml", 2, 1_700_000_200_000).expect("pack v2");
    c.config_toml.push_str(
        r#"
[[route]]
path = "/v2/ping"
method = "GET"
auth = "api_key"
respond = { status = 200, json = { release = "v2", secured = true } }
"#,
    );
    c
}

#[tokio::test]
async fn unsworn_plan_diff_safety_gate_rejects_loosened_deploy_unless_allowed() {
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 11).expect("SimBox start");

    // Build a v2 cartridge that silently loosens `/accounts/{id}` from `api_key` -> `none`!
    let mut unsafe_v2 = pack_cartridge(&src, "bebox.toml", 2, 1_700_000_200_000).expect("pack");
    unsafe_v2.config_toml = unsafe_v2.config_toml.replacen(
        "path = \"/accounts/{id}\"\nmethod = \"GET\"\nauth = \"api_key\"",
        "path = \"/accounts/{id}\"\nmethod = \"GET\"\nauth = \"none\"",
        1,
    );

    // Without `--allow-looser`, the safety gate MUST reject the deploy!
    let err = sim
        .engine
        .apply_cartridge_op_checked(1, CartridgeOp::Deploy(unsafe_v2.clone()), false)
        .expect_err("expected safety gate rejection");
    assert!(
        err.contains("safety gate") && err.contains("loosened"),
        "unexpected error: {err}"
    );
    assert_eq!(sim.engine.active_version(), 1);

    // With `--allow-looser`, the deploy succeeds!
    let receipt = sim
        .engine
        .apply_cartridge_op_checked(2, CartridgeOp::Deploy(unsafe_v2), true)
        .expect("deploy with allow_looser=true");
    assert_eq!(receipt.active_version, 2);
}

#[tokio::test]
async fn admin_control_plane_auth_and_loopback_guards() {
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let remote = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

    // 1. No `[admin].token` configured: loopback allowed, remote forbidden (403).
    let no_tok_src = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "admin-test"

[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true } }
"#,
    );
    let sim_no_tok = SimBox::start(&no_tok_src, "bebox.toml", 1).expect("start");
    let empty_hdrs = http::HeaderMap::new();
    assert!(
        sim_no_tok
            .engine
            .verify_admin_request(&empty_hdrs, loopback)
            .is_ok()
    );
    let (status, _) = sim_no_tok
        .engine
        .verify_admin_request(&empty_hdrs, remote)
        .expect_err("non-loopback without token must be rejected");
    assert_eq!(status.as_u16(), 403);

    // 2. `[admin].token = "{env.BEBOX_ADMIN_TOKEN}"`: requires matching Bearer token everywhere!
    let tok_src = MemorySource::default()
        .with_env("BEBOX_ADMIN_TOKEN", "super-secret-admin-42")
        .with_text(
            "bebox.toml",
            r#"
[app]
name = "admin-auth-test"

[admin]
token = "{env.BEBOX_ADMIN_TOKEN}"

[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true } }
"#,
        );
    let sim_tok = SimBox::start(&tok_src, "bebox.toml", 2).expect("start");

    // Missing token fails even on loopback (401).
    let (st1, _) = sim_tok
        .engine
        .verify_admin_request(&empty_hdrs, loopback)
        .expect_err("missing token must fail");
    assert_eq!(st1.as_u16(), 401);

    // Wrong token fails (401).
    let mut bad_hdrs = http::HeaderMap::new();
    bad_hdrs.insert("authorization", "Bearer wrong-token".parse().unwrap());
    let (st2, _) = sim_tok
        .engine
        .verify_admin_request(&bad_hdrs, remote)
        .expect_err("wrong token must fail");
    assert_eq!(st2.as_u16(), 401);

    // Valid Bearer token succeeds from remote IP!
    let mut good_hdrs = http::HeaderMap::new();
    good_hdrs.insert(
        "authorization",
        "Bearer super-secret-admin-42".parse().unwrap(),
    );
    assert!(
        sim_tok
            .engine
            .verify_admin_request(&good_hdrs, remote)
            .is_ok()
    );
}

#[tokio::test]
async fn persisted_cartridge_survives_node_restart_via_system_db() {
    let src = example_source();
    let sim1 = SimBox::start(&src, "bebox.toml", 303).expect("start");

    let v2 = build_v2_safe_cartridge(&src);
    sim1.engine
        .apply_cartridge_op_checked(5, CartridgeOp::Deploy(v2), false)
        .expect("deploy v2");
    assert_eq!(sim1.engine.active_version(), 2);

    // Drop the entire node and restart a brand-new engine on the same SystemDb WAL!
    let app_dir = sim1.dir.clone();
    let sys_dir = sim1.sys_dir.clone();
    let clock = Arc::clone(&sim1.clock);
    let outbound = Arc::clone(&sim1.outbound);
    drop(sim1);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        303,
        app_dir,
        sys_dir,
        None,
        clock,
        outbound,
    )
    .expect("restart");
    assert_eq!(
        sim2.engine.active_version(),
        2,
        "restarted node must automatically restore persisted v2 Cartridge"
    );
    assert_eq!(sim2.engine.loaded_versions(), vec![1, 2]);

    let ping = sim2
        .send("GET", "/v2/ping", &[("x-api-key", "dev-key")], None)
        .await;
    assert_eq!(ping.status.as_u16(), 200);
    assert_eq!(parse_json(&ping.body)["release"], "v2");
}

#[tokio::test]
async fn live_three_node_tcp_raft_cluster_replicates_app_db_system_db_and_cartridges() {
    let src = example_source();
    let base_tmp = std::env::temp_dir().join(format!(
        "bebox-tcp-raft-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&base_tmp).unwrap();

    let sys_ports = [free_tcp_port(), free_tcp_port(), free_tcp_port()];
    let db_ports = [free_tcp_port(), free_tcp_port(), free_tcp_port()];
    let sys_addrs = [
        format!("127.0.0.1:{}", sys_ports[0]),
        format!("127.0.0.1:{}", sys_ports[1]),
        format!("127.0.0.1:{}", sys_ports[2]),
    ];
    let db_addrs = [
        format!("127.0.0.1:{}", db_ports[0]),
        format!("127.0.0.1:{}", db_ports[1]),
        format!("127.0.0.1:{}", db_ports[2]),
    ];

    let all_peers = vec![
        ClusterPeer {
            id: 1,
            addr: sys_addrs[0].clone(),
            state_addr: Some(db_addrs[0].clone()),
            url: "http://127.0.0.1:18081".to_string(),
        },
        ClusterPeer {
            id: 2,
            addr: sys_addrs[1].clone(),
            state_addr: Some(db_addrs[1].clone()),
            url: "http://127.0.0.1:18082".to_string(),
        },
        ClusterPeer {
            id: 3,
            addr: sys_addrs[2].clone(),
            state_addr: Some(db_addrs[2].clone()),
            url: "http://127.0.0.1:18083".to_string(),
        },
    ];

    let mut engines = Vec::new();
    let mut nodes = Vec::new();

    for i in 0..3 {
        let node_id = (i + 1) as u64;
        let node_dir = base_tmp.join(format!("node-{node_id}"));
        let cfg = ClusterConfig {
            node_id,
            listen: sys_addrs[i].clone(),
            state_listen: Some(db_addrs[i].clone()),
            auth_token: Some("cluster-secret-token".to_string()),
            // Use local reads so we can directly query followers' Raft-replicated state!
            read_consistency: "local".to_string(),
            forward_to_leader: true,
            compact_threshold: None,
            peers: all_peers.clone(),
        };

        let (engine, cluster_node) = BeboxClusterNode::start_node(
            &src,
            "bebox.toml",
            &node_dir,
            &cfg,
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(MockOutbound::default()),
            true,
        )
        .expect("start clustered BeboxEngine + BeboxClusterNode");

        engines.push(engine);
        nodes.push(cluster_node);
    }

    // 1. Wait for BOTH the System/Cartridge Raft leader AND the App `[state]` Raft leader.
    let deadline = Instant::now() + Duration::from_secs(10);
    let (sys_leader_idx, db_leader_idx) = loop {
        let sys_pos = nodes.iter().position(|n| n.role() == Role::Leader);
        let db_pos = nodes
            .iter()
            .position(|n| n.state_role() == Some(Role::Leader));
        if let (Some(s), Some(d)) = (sys_pos, db_pos) {
            break (s, d);
        }
        assert!(
            Instant::now() < deadline,
            "3-node TCP Raft cluster failed to elect both leaders within 10s (sys={:?}, db={:?})",
            nodes.iter().map(|n| n.role()).collect::<Vec<_>>(),
            nodes.iter().map(|n| n.state_role()).collect::<Vec<_>>(),
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 2. Verify App `[state]` (`DynamicClusterNode`) RPO=0 replication across all 3 TCP nodes!
    let create_req = http::Request::builder()
        .method("POST")
        .uri("/accounts")
        .header("x-api-key", "dev-key")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(
            br#"{"account":1001,"balance":500}"#,
        ))
        .unwrap();
    let create_resp = engines[db_leader_idx].handle_request(create_req, ip).await;
    assert_eq!(
        create_resp.status.as_u16(),
        201,
        "create account on db leader failed: {}",
        String::from_utf8_lossy(&create_resp.body)
    );

    let debit_req = http::Request::builder()
        .method("POST")
        .uri("/accounts/1001/debit")
        .header("x-api-key", "dev-key")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(br#"{"amount":120}"#))
        .unwrap();
    let debit_resp = engines[db_leader_idx].handle_request(debit_req, ip).await;
    assert_eq!(
        debit_resp.status.as_u16(),
        200,
        "debit on db leader failed: {}",
        String::from_utf8_lossy(&debit_resp.body)
    );

    // Every node (leader AND both TCP followers) must replicate `balance == 380`!
    let db_sync_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut all_synced = true;
        for eng in &engines {
            let get_req = http::Request::builder()
                .method("GET")
                .uri("/accounts/1001")
                .header("x-api-key", "dev-key")
                .body(bytes::Bytes::new())
                .unwrap();
            let resp = eng.handle_request(get_req, ip).await;
            if resp.status.as_u16() != 200 || parse_json(&resp.body)["balance"] != 380 {
                all_synced = false;
                break;
            }
        }
        if all_synced {
            break;
        }
        assert!(
            Instant::now() < db_sync_deadline,
            "App [state] followers did not replicate balance=380 over TCP Raft in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Verify `SystemDb` (`ConsensusNode<SystemProgram>`) RPO=0 replication across all 3 TCP nodes!
    // Revoke a key on the System Raft leader and verify EVERY node rejects it with 401.
    let sys_leader_eng = Arc::clone(&engines[sys_leader_idx]);
    tokio::task::spawn_blocking(move || {
        sys_leader_eng.system_db.revoke_key(
            "stolen-api-key",
            1_700_000_000_000,
            "compromised in cluster test",
        )
    })
    .await
    .unwrap()
    .expect("revoke_key on System Raft leader");

    let sys_sync_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if engines
            .iter()
            .all(|e| e.system_db.is_revoked("stolen-api-key").is_some())
        {
            break;
        }
        assert!(
            Instant::now() < sys_sync_deadline,
            "SystemDb followers did not replicate key revocation over TCP Raft in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for eng in &engines {
        let req = http::Request::builder()
            .method("GET")
            .uri("/accounts/1001")
            .header("x-api-key", "stolen-api-key")
            .body(bytes::Bytes::new())
            .unwrap();
        let resp = eng.handle_request(req, ip).await;
        assert_eq!(
            resp.status.as_u16(),
            401,
            "revoked key must be rejected on every cluster node"
        );
        assert_eq!(parse_json(&resp.body)["error"], "credential revoked");
    }

    // 4. Verify Cartridge deploy (`RaftPayload::AppBlob`) replication across all 3 TCP nodes!
    let v2 = build_v2_safe_cartridge(&src);
    let op = CartridgeOp::Deploy(v2);

    engines[sys_leader_idx]
        .check_op_safety(&op, false)
        .expect("v2 safe");

    let leader_node = Arc::clone(&nodes[sys_leader_idx]);
    let committed_idx = tokio::task::spawn_blocking(move || leader_node.propose_cartridge_op(&op))
        .await
        .unwrap()
        .expect("TCP Raft propose_cartridge_op");

    let apply_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if engines.iter().all(|e| e.active_version() == 2) {
            break;
        }
        assert!(
            Instant::now() < apply_deadline,
            "followers did not apply v2 over TCP Raft in time: versions={:?}",
            engines
                .iter()
                .map(|e| e.active_version())
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for i in 0..3 {
        let receipts = nodes[i].applied_receipts();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].raft_index, committed_idx);
        assert_eq!(receipts[0].active_version, 2);

        let req = http::Request::builder()
            .method("GET")
            .uri("/v2/ping")
            .header("x-api-key", "dev-key")
            .body(bytes::Bytes::new())
            .unwrap();
        let resp = engines[i].handle_request(req, ip).await;
        assert_eq!(resp.status.as_u16(), 200);
        assert_eq!(parse_json(&resp.body)["release"], "v2");
    }

    // Drop engines first so `Arc<BeboxClusterNode>` holds the sole remaining references to
    // the Raft nodes, then close cleanly.
    drop(engines);
    for node in nodes {
        if let Ok(inner) = Arc::try_unwrap(node) {
            inner.close();
        }
    }
    let _ = std::fs::remove_dir_all(&base_tmp);
}
