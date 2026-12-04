//! Tier 2 native in-process Rust handlers (`#![forbid(unsafe_code)]` enforced by `boxc`).
//!
//! Runs directly inside the compiled `bebox` binary at 100% native CPU speed
//! (~50 ns dispatch, zero IPC, zero Wasm linear-memory copy), gated by hardware
//! PKU memory domains and `catch_unwind` panic containment.

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};
use serde_json::{Value, json};

pub fn fast_audit(req: &HandlerRequest, ctx: &dyn BoxHost) -> HandlerResponse {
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

pub fn panic_demo(_req: &HandlerRequest, _ctx: &dyn BoxHost) -> HandlerResponse {
    panic!("deliberate tier2 native handler panic");
}
