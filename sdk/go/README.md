# bebox Go SDK

Go SDK for writing `bebox` handlers—supporting both Tier 1A in-process WebAssembly reactors (`GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared`) and Tier 3 supervised native Go workers (`bebox.ServeWorker()`).

## Install

```sh
go get github.com/j4crev/bebox/sdk/go@latest
```

## Example (Tier 1A Wasm reactor)

```go
package main

import (
	"strconv"

	bebox "github.com/j4crev/bebox/sdk/go"
)

func init() {
	bebox.Handle("get", func(req *bebox.Request, ctx *bebox.Context) (bebox.Response, error) {
		id, _ := strconv.ParseUint(req.Params["id"].(string), 10, 64)
		var row map[string]any
		found, err := ctx.State.Get("accounts", id, &row)
		if err != nil {
			return bebox.JSON(500, map[string]any{"error": err.Error()}), nil
		}
		if !found {
			return bebox.JSON(404, map[string]any{"error": "not found"}), nil
		}
		return bebox.JSON(200, row), nil
	})
}

func main() {}
```

Compile to a Wasm reactor:

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o handlers/account.wasm .
```
