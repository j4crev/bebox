use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse, OutboundRequest};
use bebox_core::config::FsSource;
use bebox_runtime::PkuVault;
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

fn fast_audit_handler(req: &HandlerRequest, ctx: &dyn BoxHost) -> HandlerResponse {
    let id = req.params.get("id").cloned().unwrap_or(Value::Null);
    let account = match ctx.state_get("accounts", &id) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return HandlerResponse::json(404, json!({ "error": "account not found", "id": id }));
        }
        Err(e) => return HandlerResponse::json(500, json!({ "error": e })),
    };
    let balance = account.get("balance").and_then(Value::as_u64).unwrap_or(0);
    let credited = account.get("credited").and_then(Value::as_u64).unwrap_or(0);
    let debited = account.get("debited").and_then(Value::as_u64).unwrap_or(0);
    HandlerResponse::json(
        200,
        json!({
            "tier": "tier2-native-rust",
            "id": id,
            "balance": balance,
            "credited": credited,
            "debited": debited,
            "invariant_ok": credited.saturating_sub(debited) == balance,
            "at_ms": ctx.now_ms(),
        }),
    )
}

#[tokio::test]
async fn tier2_native_handler_read_set_cache_and_panic_containment() {
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 404).expect("SimBox start");
    let auth = [("x-api-key", "dev-key")];

    // Register Tier 2 native handlers (including one that deliberately panics).
    let pku_handle = Arc::clone(&sim.engine.pku);
    sim.engine
        .native
        .register("handlers/fast_audit.rs#fast_audit", move |req, ctx| {
            // Verify hardware PKU domain is locked while Tier 2 native handler executes!
            let pku_locked = pku_handle.is_domain_locked_now();
            let mut resp = fast_audit_handler(req, ctx);
            if let Some(obj) = resp.json.as_mut().and_then(Value::as_object_mut) {
                obj.insert("pku_locked_during_handler".into(), Value::Bool(pku_locked));
            }
            resp
        });
    sim.engine
        .native
        .register("handlers/fast_audit.rs#panic_demo", |_req, _ctx| {
            panic!("deliberate tier2 native handler panic");
        });

    // 1. Seed account via Tier 1B TypeScript handler.
    assert_eq!(
        sim.send(
            "POST",
            "/accounts",
            &[("x-api-key", "dev-key"), ("idempotency-key", "t2-create")],
            Some(json!({ "account": 1001, "balance": 500 })),
        )
        .await
        .status
        .as_u16(),
        201
    );

    // 2. Read via Tier 2 Native Rust handler (zero IPC, zero Wasm/JS overhead, ReadSet cached!).
    let r1 = sim
        .send("GET", "/accounts/1001/fast-audit", &auth, None)
        .await;
    assert_eq!(
        r1.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&r1.body)
    );
    let j1 = parse_json(&r1.body);
    assert_eq!(j1["tier"], "tier2-native-rust");
    assert_eq!(j1["balance"], 500);
    assert_eq!(j1["invariant_ok"], true);
    if sim.engine.pku.status().hardware_enabled {
        assert_eq!(
            j1["pku_locked_during_handler"], true,
            "PKU hardware domain must be locked during Tier 2 native execution"
        );
    }

    // 3. Repeat GET hits cache; mutating account 1001 via TS surgically invalidates Tier 2 cache!
    sim.advance_ms(2_000);
    let r1_hit = sim
        .send("GET", "/accounts/1001/fast-audit", &auth, None)
        .await;
    assert!(r1_hit.steps.iter().any(|s| s.contains("Hit")));

    assert_eq!(
        sim.send(
            "POST",
            "/accounts/1001/debit",
            &[("x-api-key", "dev-key"), ("idempotency-key", "t2-debit")],
            Some(json!({ "amount": 50 })),
        )
        .await
        .status
        .as_u16(),
        200
    );

    // 4. Trigger a hard panic inside Tier 2 native Rust handler:
    //    `catch_unwind` contains the panic -> 500/502, PKRU restored, dimedb stays 100% alive!
    let panicked = sim.send("GET", "/panic-demo", &auth, None).await;
    assert!(
        panicked.status.as_u16() >= 500,
        "expected 5xx from panicking native handler, got {}",
        panicked.status
    );
    assert_eq!(
        sim.engine.pku.is_domain_locked_now(),
        sim.engine.pku.status().hardware_enabled,
        "PKRU must be cleanly restored to default-deny after native handler panic unwind"
    );

    // 5. Database & server survived the native panic with zero data loss and fresh invalidated read!
    let r2 = sim
        .send("GET", "/accounts/1001/fast-audit", &auth, None)
        .await;
    assert_eq!(r2.status.as_u16(), 200);
    assert!(r2.steps.iter().any(|s| s.contains("Miss")));
    let j2 = parse_json(&r2.body);
    assert_eq!(j2["balance"], 450);
    assert_eq!(j2["invariant_ok"], true);
}

#[tokio::test]
async fn pku_hardware_vault_locks_unlocks_trampoline_and_restores_on_panic() {
    let vault = PkuVault::new();
    let status = vault.status();

    let mut secrets = BTreeMap::new();
    secrets.insert(
        "webhooks:authorization".to_string(),
        "Bearer hardware-protected-secret".to_string(),
    );
    vault
        .store_secrets(&secrets)
        .expect("store secrets in PKU vault");

    assert_eq!(vault.is_domain_locked_now(), status.hardware_enabled);

    // Lock domain (WRPKRU ~20 ns), verify lock is active on real hardware, call trampoline
    // (`read_all_secrets`), and verify domain is immediately re-locked afterward!
    vault.with_domain_locked(|| {
        if status.hardware_enabled {
            assert!(
                vault.is_domain_locked_now(),
                "expected PKRU bit set inside locked domain on PKU-capable CPU"
            );
        }
        let read_back = vault.read_all_secrets();
        assert_eq!(
            read_back.get("webhooks:authorization").map(String::as_str),
            Some("Bearer hardware-protected-secret")
        );
        if status.hardware_enabled {
            assert!(
                vault.is_domain_locked_now(),
                "host trampoline must re-lock PKRU before returning to handler"
            );
        }
    });
    assert_eq!(vault.is_domain_locked_now(), status.hardware_enabled);

    // Verify PKRU restores cleanly even if the locked closure panics.
    let res = catch_unwind(AssertUnwindSafe(|| {
        vault.with_domain_locked(|| {
            if status.hardware_enabled {
                assert!(vault.is_domain_locked_now());
            }
            panic!("boom inside pku domain");
        });
    }));
    assert!(res.is_err());
    assert_eq!(
        vault.is_domain_locked_now(),
        status.hardware_enabled,
        "PkruRestoreGuard must restore PKRU on unwind"
    );

    // Also verify Tier 2 native handler calling `ctx.fetch` crosses the PKU host trampoline!
    let src = example_source();
    let sim = SimBox::start(&src, "bebox.toml", 707).expect("SimBox start");
    let pku = Arc::clone(&sim.engine.pku);
    sim.engine
        .native
        .register("handlers/fast_audit.rs#fast_audit", move |_req, ctx| {
            let locked_before = pku.is_domain_locked_now();
            let fetched = ctx
                .fetch(OutboundRequest {
                    service: "webhooks".into(),
                    method: "POST".into(),
                    path: "/events/native-ping".into(),
                    headers: BTreeMap::new(),
                    body: Some(json!({ "from": "tier2-native" })),
                    body_text: None,
                    body_base64: None,
                })
                .expect("outbound fetch via PKU trampoline");
            let locked_after = pku.is_domain_locked_now();
            HandlerResponse::json(
                200,
                json!({
                    "outbound_status": fetched.status,
                    "locked_before": locked_before,
                    "locked_after": locked_after,
                }),
            )
        });

    let resp = sim
        .send(
            "GET",
            "/accounts/1/fast-audit",
            &[("x-api-key", "dev-key")],
            None,
        )
        .await;
    assert_eq!(resp.status.as_u16(), 200);
    let body = parse_json(&resp.body);
    assert_eq!(body["outbound_status"], 200);
    if sim.engine.pku.status().hardware_enabled {
        assert_eq!(body["locked_before"], true);
        assert_eq!(body["locked_after"], true);
    }
    let calls = sim.outbound.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0]
            .injected_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str()),
        Some("Bearer top-secret-webhook-token")
    );
}
