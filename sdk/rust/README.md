# `bebox-sdk`

Zero-boilerplate Rust SDK for writing in-process `bebox` Tier 1A WebAssembly handlers (`wasm32-unknown-unknown`).

## Example

```rust
use bebox_sdk::{BeboxContext, HandlerRequest, HandlerResponse, export_handlers, json};

fn hello(req: &HandlerRequest, ctx: &BeboxContext) -> HandlerResponse {
    HandlerResponse::json(200, json!({
        "path": req.path,
        "now_ms": ctx.now_ms(),
    }))
}

export_handlers! {
    "hello" => hello,
}
```

Compile to WebAssembly:

```sh
cargo build --target wasm32-unknown-unknown --release
```

## Capabilities

- `req.raw_body_bytes()` / `req.raw_body_text()` and `HandlerResponse::bytes(status, &[u8])` for raw binary payloads and webhook verification
- `ctx.state()` / `ctx.sql()` / `ctx.multi_commit(...)` — embedded `dimedb` and `rodedb`
- `ctx.blobs()` — `[blobs.<name>]` object storage (`put`, `get`, `head`, `delete`, `list`, `presign`, `presign_get`, `presign_put`)
- `ctx.ws()` — native `[[ws]]` WebSocket rooms and messaging (`send`, `send_bytes`, `send_to`, `broadcast`, `join`, `leave`, `close`)
- `ctx.fetch(...)` / `ctx.fetch_all(...)` — declared outbound HTTP and concurrent fan-out
- `ctx.jobs()` / `ctx.workflows()` / `ctx.workflow()` / `ctx.journal(...)` — durable background work
