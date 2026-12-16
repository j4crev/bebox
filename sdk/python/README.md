# bebox Python SDK

First-class Python SDK for `bebox` backends—supporting both Tier 3 supervised native Python workers (`bebox.serve_worker()`) and Tier 1A WebAssembly handlers.

## Install

```sh
pip install bebox
```

## Example

```python
import bebox

@bebox.handler("get_account")
def get_account(req: bebox.HandlerRequest, ctx: bebox.BeboxContext) -> bebox.HandlerResponse:
    row = ctx.state.get("accounts", int(req.params["id"]))
    if row is None:
        return bebox.json_response(404, {"error": "not found"})
    return bebox.json_response(200, row)

if __name__ == "__main__":
    bebox.serve_worker()
```

## Capabilities

- `req.raw_body_bytes()` / `req.raw_body_text()` and `bebox.bytes_response(status, data)` for binary payloads
- `ctx.state` / `ctx.sql` / `ctx.multi_commit(...)` — embedded `dimedb` and `rodedb`
- `ctx.blobs` — `[blobs.<name>]` object storage (`put`, `get`, `head`, `delete`, `list`, `presign_get`, `presign_put`)
- `ctx.ws` — native `[[ws]]` WebSocket rooms and messaging (`send`, `send_to`, `broadcast`, `join`, `leave`, `close`)
- `ctx.jobs` / `ctx.workflows` / `ctx.journal(...)` — durable queues and workflows
- `ctx.fetch(...)` / `ctx.fetch_all(...)` — declared outbound HTTP and concurrent fan-out
