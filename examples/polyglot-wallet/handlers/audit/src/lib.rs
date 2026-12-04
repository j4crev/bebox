//! Tier 1A Rust -> Wasm handler (`audit.wasm`) built with `bebox-sdk` (zero `unsafe`!).

use bebox_sdk::{BeboxContext, HandlerRequest, HandlerResponse, Value, export_handlers, json};

fn audit_account(req: &HandlerRequest, ctx: &BeboxContext) -> HandlerResponse {
    let id = req.params.get("id").cloned().unwrap_or(Value::Null);
    let account = match ctx.state().get("accounts", &id) {
        Ok(Some(v)) => v,
        Ok(None) => return HandlerResponse::json(404, json!({ "error": "account not found", "id": id })),
        Err(e) => return HandlerResponse::json(500, json!({ "error": e })),
    };

    let balance = account.get("balance").and_then(Value::as_u64).unwrap_or(0);
    let credited = account.get("credited").and_then(Value::as_u64).unwrap_or(0);
    let debited = account.get("debited").and_then(Value::as_u64).unwrap_or(0);
    let balanced = credited.saturating_sub(debited) == balance;

    HandlerResponse::json(
        200,
        json!({
            "engine": "rust-wasm",
            "id": id,
            "balance": balance,
            "credited": credited,
            "debited": debited,
            "invariant_ok": balanced,
            "audited_at_ms": ctx.now_ms(),
        }),
    )
}

fn audit_risk(req: &HandlerRequest, ctx: &BeboxContext) -> HandlerResponse {
    let account_id = req.body.get("account").cloned().unwrap_or(Value::Null);
    let amount = req.body.get("amount").and_then(Value::as_u64).unwrap_or(0);

    let balance = ctx
        .state()
        .get("accounts", &account_id)
        .ok()
        .flatten()
        .and_then(|v| v.get("balance").and_then(Value::as_u64))
        .unwrap_or(0);
    let allowed = amount <= 10_000 && amount <= balance;

    HandlerResponse::json(
        200,
        json!({
            "engine": "rust-wasm",
            "allowed": allowed,
            "checked_balance": balance,
            "requested_amount": amount,
        }),
    )
}

export_handlers! {
    "auditAccount" => audit_account,
    "auditRisk" => audit_risk,
}
