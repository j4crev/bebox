use std::path::PathBuf;
use std::sync::Arc;

use bebox_core::config::FsSource;
use bebox_runtime::BoxClock;
use bebox_sim::SimBox;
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

#[tokio::test]
async fn polyglot_in_process_ts_and_wasm_share_dimedb() {
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 42).expect("SimBox start");

    // 1. Declarative auth enforced by unsworn-core before any handler runs.
    let unauth = sim.send("GET", "/accounts/1001", &[], None).await;
    assert_eq!(unauth.status.as_u16(), 401);

    // 2. Declarative param validation enforced by unsworn-core.
    let bad_param = sim
        .send(
            "GET",
            "/accounts/not-an-int",
            &[("x-api-key", "dev-key")],
            None,
        )
        .await;
    assert_eq!(bad_param.status.as_u16(), 400);

    // 3. Create account via TypeScript handler (oxc -> QuickJS-NG) -> embedded dimedb.
    let created = sim
        .send(
            "POST",
            "/accounts",
            &[("x-api-key", "dev-key"), ("idempotency-key", "create-1001")],
            Some(json!({ "account": 1001, "balance": 500 })),
        )
        .await;
    assert_eq!(
        created.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&created.body)
    );

    // 4. Audit account via Rust `bebox-sdk` Wasm handler reading the same dimedb in-process!
    let audit1 = sim
        .send(
            "GET",
            "/accounts/1001/audit",
            &[("x-api-key", "dev-key")],
            None,
        )
        .await;
    assert_eq!(
        audit1.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&audit1.body)
    );
    let a1 = parse_json(&audit1.body);
    assert_eq!(a1["engine"], "rust-wasm");
    assert_eq!(a1["balance"], 500);
    assert_eq!(a1["invariant_ok"], true);

    // 5. Debit via TypeScript -> calls Rust Wasm `audit_risk` in-process (zero IPC!) -> dimedb -> outbound webhook.
    let debit = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[("x-api-key", "dev-key"), ("idempotency-key", "debit-1")],
            Some(json!({ "amount": 120 })),
        )
        .await;
    assert_eq!(
        debit.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&debit.body)
    );
    let d = parse_json(&debit.body);
    assert_eq!(d["risk"]["engine"], "rust-wasm");
    assert_eq!(d["risk"]["allowed"], true);
    assert_eq!(d["debit"]["outcome"], "done");
    assert_eq!(d["debit"]["reply"]["balance"], 380);
    assert_eq!(d["webhook_status"], 200);

    // Verify outbound secret was injected by bebox host (never held by TS handler).
    let outbound_calls = sim.outbound.calls();
    assert_eq!(outbound_calls.len(), 1);
    assert_eq!(outbound_calls[0].service, "webhooks");
    assert_eq!(outbound_calls[0].path, "/events/debit");
    assert_eq!(
        outbound_calls[0]
            .injected_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str()),
        Some("Bearer top-secret-webhook-token")
    );

    // 6. Over-limit debit rejected by Rust Wasm risk engine called from TypeScript.
    let blocked = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[("x-api-key", "dev-key"), ("idempotency-key", "debit-huge")],
            Some(json!({ "amount": 99999 })),
        )
        .await;
    assert_eq!(blocked.status.as_u16(), 403);

    // 7. Rust Wasm audit reflects updated balance = 380.
    let audit2 = sim
        .send(
            "GET",
            "/accounts/1001/audit",
            &[("x-api-key", "dev-key")],
            None,
        )
        .await;
    assert_eq!(audit2.status.as_u16(), 200);
    let a2 = parse_json(&audit2.body);
    assert_eq!(a2["balance"], 380);
    assert_eq!(a2["debited"], 120);
    assert_eq!(a2["invariant_ok"], true);
}

#[tokio::test]
async fn exact_read_set_cache_invalidation() {
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 77).expect("SimBox start");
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
    assert_eq!(
        sim.send(
            "POST",
            "/accounts",
            &auth,
            Some(json!({ "account": 1002, "balance": 900 }))
        )
        .await
        .status
        .as_u16(),
        201
    );

    let g1 = sim.send("GET", "/accounts/1001", &auth, None).await;
    assert_eq!(g1.status.as_u16(), 200);
    assert!(
        g1.steps.iter().any(|s| s.contains("Miss")),
        "steps={:?}",
        g1.steps
    );
    assert_eq!(parse_json(&g1.body)["balance"], 500);
    assert!(!g1.read_set.rows.is_empty());

    let g2 = sim.send("GET", "/accounts/1002", &auth, None).await;
    assert_eq!(g2.status.as_u16(), 200);
    assert!(g2.steps.iter().any(|s| s.contains("Miss")));
    assert_eq!(parse_json(&g2.body)["balance"], 900);

    sim.advance_ms(5_000);
    let g1_hit = sim.send("GET", "/accounts/1001", &auth, None).await;
    assert!(
        g1_hit.steps.iter().any(|s| s.contains("Hit")),
        "steps={:?}",
        g1_hit.steps
    );
    assert_eq!(
        parse_json(&g1_hit.body)["served_at_ms"],
        parse_json(&g1.body)["served_at_ms"]
    );

    let g2_hit = sim.send("GET", "/accounts/1002", &auth, None).await;
    assert!(
        g2_hit.steps.iter().any(|s| s.contains("Hit")),
        "steps={:?}",
        g2_hit.steps
    );

    let deb = sim
        .send(
            "POST",
            "/accounts/1001/debit",
            &[
                ("x-api-key", "dev-key"),
                ("idempotency-key", "cache-test-1"),
            ],
            Some(json!({ "amount": 50 })),
        )
        .await;
    assert_eq!(deb.status.as_u16(), 200);

    sim.advance_ms(1_000);
    let g1_fresh = sim.send("GET", "/accounts/1001", &auth, None).await;
    assert!(
        g1_fresh.steps.iter().any(|s| s.contains("Miss")),
        "expected surgical cache invalidation for account 1001, got steps={:?}",
        g1_fresh.steps
    );
    assert_eq!(parse_json(&g1_fresh.body)["balance"], 450);

    let g2_still_hit = sim.send("GET", "/accounts/1002", &auth, None).await;
    assert!(
        g2_still_hit.steps.iter().any(|s| s.contains("Hit")),
        "expected untouched account 1002 to remain cached, got steps={:?}",
        g2_still_hit.steps
    );
}

#[tokio::test]
async fn durable_journal_and_router_idempotency_survive_hard_crash_and_restart() {
    let src = example_source();
    let sim1 = SimBox::start(&src, "bebox.toml", 99).expect("SimBox start");

    assert_eq!(
        sim1.send(
            "POST",
            "/accounts",
            &[("x-api-key", "dev-key"), ("idempotency-key", "c-1001")],
            Some(json!({ "account": 1001, "balance": 500 })),
        )
        .await
        .status
        .as_u16(),
        201
    );

    // Attempt 1: debits dimedb, fires webhook (journaled durably to SystemDb WAL!),
    // then fails with 500 (simulating a hard process crash before responding).
    let failed = sim1
        .send(
            "POST",
            "/accounts/1001/debit",
            &[
                ("x-api-key", "dev-key"),
                ("idempotency-key", "pay-crash-42"),
                ("x-fail-after-webhook", "1"),
            ],
            Some(json!({ "amount": 75 })),
        )
        .await;
    assert_eq!(failed.status.as_u16(), 500);
    assert_eq!(sim1.outbound.calls().len(), 1);

    // Simulate a FULL PROCESS CRASH & RESTART: keep only the simulated WAL disks + clock + outbound log!
    let app_dir = sim1.dir.clone();
    let sys_dir = sim1.sys_dir.clone();
    let clock = Arc::clone(&sim1.clock);
    let outbound = Arc::clone(&sim1.outbound);
    drop(sim1);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        99,
        app_dir.clone(),
        sys_dir.clone(),
        None,
        Arc::clone(&clock),
        Arc::clone(&outbound),
    )
    .expect("SimBox restart after crash");

    // Attempt 2 on the restarted process:
    // - dimedb recovered from WAL and deduplicates `pay-crash-42` (balance stays 425)
    // - SystemDb recovered the durable journal from WAL (webhook is NOT fired a second time!)
    let retry = sim2
        .send(
            "POST",
            "/accounts/1001/debit",
            &[
                ("x-api-key", "dev-key"),
                ("idempotency-key", "pay-crash-42"),
            ],
            Some(json!({ "amount": 75 })),
        )
        .await;
    assert_eq!(
        retry.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&retry.body)
    );
    let retry_body = parse_json(&retry.body);
    assert_eq!(retry_body["debit"]["reply"]["balance"], 425);
    assert_eq!(retry_body["webhook_status"], 200);
    assert_eq!(
        outbound.calls().len(),
        1,
        "durable WAL journal must survive crash+restart without firing webhook twice"
    );

    // Simulate ANOTHER restart, then send Attempt 3 with the same Idempotency-Key:
    // Router-level Idempotency-Key short-circuiting answers directly from SystemDb
    // WITHOUT invoking QuickJS or Wasm at all!
    drop(sim2);
    let sim3 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        99,
        app_dir,
        sys_dir,
        None,
        clock,
        Arc::clone(&outbound),
    )
    .expect("SimBox second restart");

    let short_circuited = sim3
        .send(
            "POST",
            "/accounts/1001/debit",
            &[
                ("x-api-key", "dev-key"),
                ("idempotency-key", "pay-crash-42"),
            ],
            Some(json!({ "amount": 75 })),
        )
        .await;
    assert_eq!(short_circuited.status.as_u16(), 200);
    assert_eq!(
        short_circuited
            .headers
            .get("x-bebox-idempotent-replay")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(
        short_circuited
            .steps
            .iter()
            .any(|s| s == "Idempotency(Hit)"),
        "steps={:?}",
        short_circuited.steps
    );
    assert_eq!(parse_json(&short_circuited.body), retry_body);
    assert_eq!(outbound.calls().len(), 1);
}

#[tokio::test]
async fn zero_redis_durable_rate_limit_and_instant_key_revocation() {
    let src = example_source();
    let sim1 = SimBox::start(&src, "bebox.toml", 123).expect("SimBox start");
    let auth = [("x-api-key", "temp-key")];

    // Route `/limited` allows 2 requests per 10s per API key.
    assert_eq!(
        sim1.send("GET", "/limited", &auth, None)
            .await
            .status
            .as_u16(),
        200
    );
    assert_eq!(
        sim1.send("GET", "/limited", &auth, None)
            .await
            .status
            .as_u16(),
        200
    );
    assert_eq!(
        sim1.send("GET", "/limited", &auth, None)
            .await
            .status
            .as_u16(),
        429
    );

    // Restart the entire box on the same disks -> durable token bucket survives restart!
    let app_dir = sim1.dir.clone();
    let sys_dir = sim1.sys_dir.clone();
    let clock = Arc::clone(&sim1.clock);
    let outbound = Arc::clone(&sim1.outbound);
    drop(sim1);

    let sim2 = SimBox::start_with_state(
        &src,
        "bebox.toml",
        123,
        app_dir,
        sys_dir,
        None,
        clock,
        outbound,
    )
    .expect("SimBox restart");

    assert_eq!(
        sim2.send("GET", "/limited", &auth, None)
            .await
            .status
            .as_u16(),
        429,
        "durable SystemDb rate limit must survive restart"
    );

    // Advance virtual clock past the 10s refill window -> allowed again!
    sim2.advance_ms(10_500);
    assert_eq!(
        sim2.send("GET", "/limited", &auth, None)
            .await
            .status
            .as_u16(),
        200
    );

    // Instant wait-free API key revocation in SystemDb (zero Redis, zero restart!).
    sim2.engine
        .system_db
        .revoke_key("temp-key", sim2.clock.now_ms(), "compromised key")
        .expect("revoke_key");

    let denied = sim2.send("GET", "/limited", &auth, None).await;
    assert_eq!(denied.status.as_u16(), 401);
    assert_eq!(denied.steps, vec!["Revoked".to_string()]);
    assert_eq!(parse_json(&denied.body)["reason"], "compromised key");

    // Other keys remain unaffected.
    assert_eq!(
        sim2.send("GET", "/limited", &[("x-api-key", "dev-key")], None)
            .await
            .status
            .as_u16(),
        200
    );

    // Unrevoking immediately restores access.
    sim2.engine
        .system_db
        .unrevoke_key("temp-key")
        .expect("unrevoke_key");
    assert_eq!(
        sim2.send("GET", "/limited", &auth, None)
            .await
            .status
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn deterministic_simulation_is_bit_for_bit_reproducible() {
    async fn run_scenario(seed: u64) -> Vec<bebox_sim::FlightRecord> {
        let src = example_source();
        let sim = SimBox::start(&src, "bebox.toml", seed).expect("SimBox start");
        let auth = [("x-api-key", "dev-key")];

        sim.send(
            "POST",
            "/accounts",
            &auth,
            Some(json!({ "account": 7, "balance": 1000 })),
        )
        .await;
        sim.advance_ms(250);
        sim.send("GET", "/accounts/7", &auth, None).await;
        sim.advance_ms(500);
        sim.send(
            "POST",
            "/accounts/7/debit",
            &[("x-api-key", "dev-key"), ("idempotency-key", "k1")],
            Some(json!({ "amount": 333 })),
        )
        .await;
        sim.advance_ms(125);
        sim.send("GET", "/accounts/7/audit", &auth, None).await;

        sim.transcript()
    }

    let run1 = run_scenario(0xCAFE_BABE).await;
    let run2 = run_scenario(0xCAFE_BABE).await;
    assert_eq!(
        run1, run2,
        "same seed must yield identical whole-backend transcripts"
    );

    let run3 = run_scenario(0xDEAD_BEEF).await;
    assert_ne!(
        run1, run3,
        "different seeds should diverge in timestamps/PRNG"
    );
}
