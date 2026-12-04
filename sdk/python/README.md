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
