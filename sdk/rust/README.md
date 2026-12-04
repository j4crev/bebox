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
