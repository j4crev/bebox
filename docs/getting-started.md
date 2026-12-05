# Getting Started with `bebox`

This guide walks you from zero to a running, polyglot, cluster-ready `bebox` backend in minutes.

---

## 1. Prerequisites

- **Rust** (1.85+ / Edition 2024) for building `bebox` and Tier 1A/2 Rust handlers.
- Optional toolchains depending on which handler languages you choose:
  - **TypeScript / JavaScript:** *None required!* `bebox` embeds `oxc` (TypeScript transpiler) and QuickJS-NG directly.
  - **Go:** Go 1.24+ (`GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared`) or TinyGo.
  - **Python:** Python 3.10+ (stdlib only for the `bebox` SDK; install PyTorch/NumPy/etc. in your venv as needed).
  - **C / C++ / Zig:** `clang --target=wasm32` or `zig`.

---

## 2. Create Your First Project

Create a directory with a `bebox.toml` and a TypeScript handler:

```bash
mkdir my-app && mkdir my-app/handlers
```

### `my-app/bebox.toml`

```toml
[app]
name = "my-wallet"
version = 1

[server]
listen = "127.0.0.1:8080"

[auth.api_key]
type = "api_key"
header = "x-api-key"
keys = ["dev-key"]

# Embedded transactional state engine (zero external DB server!)
[state]
dir = "data/state"
preset = "ledger"

# Reactive SSE stream fed directly by dimedb's live change feed
[[stream]]
path = "/events/accounts"
state_table = "accounts"

[[route]]
path = "/accounts"
method = "POST"
auth = "api_key"
handler = "handlers/wallet.ts#createAccount"

[[route]]
path = "/accounts/{id}"
method = "GET"
auth = "api_key"
# Automatically invalidated the instant row `id` changes in dimedb!
cache = { ttl = "60s", vary = ["x-api-key"] }
handler = "handlers/wallet.ts#getAccount"
```

### `my-app/handlers/wallet.ts`

```ts
export function createAccount(req, ctx) {
  const account = Number(req.body.account);
  const balance = Number(req.body.balance ?? 0);
  const res = ctx.state.call("CreateAccount", ctx.requestId, { account, balance });
  return { status: res.outcome === "done" ? 201 : 409, json: { account, res } };
}

export function getAccount(req, ctx) {
  const id = Number(req.params.id);
  const row = ctx.state.get("accounts", id);
  if (!row) return { status: 404, json: { error: "not found" } };
  return { status: 200, json: { id, ...row } };
}
```

### Run in Live-Reload Dev Mode

From inside `my-app/` (or pass `-C my-app` from another directory):

```bash
cd my-app
bebox dev
```

Save edits to `bebox.toml` or `handlers/wallet.ts`—`bebox dev` automatically packs a new Cartridge and hot-swaps it in milliseconds **without restarting `dimedb` or losing in-memory state**.

Test it with `curl`:

```bash
curl -s -X POST http://127.0.0.1:8080/accounts \
  -H "x-api-key: dev-key" \
  -H "idempotency-key: acct-create-1" \
  -H "content-type: application/json" \
  -d '{"account": 1001, "balance": 500}'

curl -s http://127.0.0.1:8080/accounts/1001 -H "x-api-key: dev-key"
```

---

## 3. Choosing `[state]` (`dimedb`) vs. `[sql]` (`rodedb`)

`bebox` embeds two complementary transactional storage engines—use either one alone or combine both in the same `bebox.toml`:

| Engine | Section | Storage Model | Best For |
| :--- | :--- | :--- | :--- |
| **`dimedb`** | `[state]` | In-memory B-Tree state machine + WAL/snapshots + deterministic command rules | Ledgers, balances, holds, counters, state machines requiring microsecond deterministic invariants |
| **`rodedb`** | `[sql]` | CoW-paged B+Tree SQL database (larger-than-RAM SIEVE buffer pool) + SSI OCC + BM25 full-text + Int8 vector indexes | Catalogs, orders, user profiles, multi-table SQL joins, full-text/vector hybrid search, analytics |

### Adding `[sql]`, `[[sql.mirror]]`, BM25/Vector Search & `ctx.multiCommit`

```toml
[state]
dir = "data/state"
preset = "ledger"

[sql]
dir = "data/sql"
memory_limit_mb = 64
schema_sql = """
CREATE TABLE products (
    id INT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    price_cents INT NOT NULL,
    embedding JSON
);
CREATE FULLTEXT INDEX idx_products_fts ON products (description);
CREATE VECTOR INDEX idx_products_vec ON products (embedding) DIMENSIONS 4 METRIC COSINE;

CREATE TABLE account_views (
    id INT PRIMARY KEY,
    data JSON NOT NULL
);

CREATE TABLE orders (
    id INT PRIMARY KEY,
    account_id INT NOT NULL,
    product_id INT NOT NULL,
    total_cents INT NOT NULL
);
CREATE INDEX idx_orders_account ON orders (account_id);
"""

# Live transactional mirror: state.accounts -> sql.account_views (with startup backfill & lag recovery)
[[sql.mirror]]
from = "accounts"
to = "account_views"
key_column = "id"
row_column = "data"

# Statically verified by `bebox check` / `bebox plan` and fused into typed Rust by `boxc`!
[sql.queries]
get_product = "SELECT id, title, price_cents FROM products WHERE id = $1"
orders_for_account = "SELECT id, product_id, total_cents FROM orders WHERE account_id = $1 ORDER BY id"

# Reactive SSE stream fed directly by rodedb's live change feed (supports ?key=<pk> filtering!)
[[stream]]
path = "/events/orders"
sql_table = "orders"
key_query = "key"
```

Handlers in **TypeScript, Rust, Go, Python, C, and Zig** can query `[sql]`, run auto-retrying SSI transactions, perform BM25/vector search, and atomically commit across `[state]` + `[sql]` in a single Raft entry via `multiCommit`:

```ts
// BM25 full-text & filtered vector search (with exact ReadSetCache invalidation!)
export function searchProducts(req, ctx) {
  const q = req.query.q ?? "";
  const rows = ctx.sql.query(
    "SELECT id, title, price_cents, BM25(description, $1) AS score FROM products WHERE description MATCH $1 ORDER BY score DESC LIMIT 10",
    [q]
  ).rows;
  return { status: 200, json: { rows } };
}

// Atomic Single-Cluster commit: debit dimedb ledger AND insert rodedb order in ONE Raft entry!
export function checkout(req, ctx) {
  const { account, orderId, productId, amount } = req.body;
  const res = ctx.multiCommit(
    "Debit",
    ctx.requestId,
    { account, amount },
    "INSERT INTO orders (id, account_id, product_id, total_cents) VALUES ($1, $2, $3, $4)",
    [orderId, account, productId, amount]
  );
  return { status: 201, json: res };
}
```

See [examples/commerce-store](../examples/commerce-store) for a complete runnable project combining `[state]`, `[sql]`, `[[sql.mirror]]`, BM25/vector search, `[sql.queries]`, `multiCommit`, and `[[stream]]` SSE.

---

## 4. Adding Polyglot Handlers

All languages share the exact same `BoxHost` capabilities (`state.*`, `sql.query`, `sql.exec`, `sql.tx`, `multi_commit`, `fetch`, `call`, `journal`, `now_ms`, `rand_u64`, `log`).

### Go (Tier 1A In-Process Wasm Reactor)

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

Compile and wire into `bebox.toml`:

```bash
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o handlers/go_wallet.wasm .
```

```toml
[[route]]
path = "/go/accounts/{id}"
method = "GET"
auth = "api_key"
handler = "handlers/go_wallet.wasm#get"
```

*(Need full multi-core goroutines or `cgo`? Call `bebox.ServeWorker()` in `main()` and register it under `[workers.go]` as a Tier 3 supervised worker!)*

### Python (Tier 3 Supervised Worker — PyTorch / NumPy / AI Ready)

```python
# workers/ml.py
from bebox import handler, json_response, serve_worker

@handler("score")
def score(req, ctx):
    row = ctx.state.get("accounts", int(req.params["id"]))
    verdict = ctx.journal("ml_score", lambda: {"risk": "low", "balance": row["balance"]})
    return json_response(200, verdict)

if __name__ == "__main__":
    serve_worker()
```

Register in `bebox.toml`:

```toml
[workers.python]
command = ["python3", "workers/ml.py"]
extensions = [".py"]
env = { PYTHONPATH = "../sdk/python" }

[[route]]
path = "/accounts/{id}/score"
method = "GET"
auth = "api_key"
handler = "workers/ml.py#score"
```

### Rust (Tier 1A Wasm & Tier 2 Static Native Fusion)

- **Tier 1A Wasm:** Depend on `bebox-sdk` and compile with `--target wasm32-unknown-unknown` (see `examples/polyglot-wallet/handlers/audit`).
- **Tier 2 Native Rust:** Write a safe `#![forbid(unsafe_code)]` Rust handler (`examples/polyglot-wallet/handlers/fast_audit.rs`) and link it directly into the binary with `bebox build --target native --dist`. On Linux x86_64 CPUs with Intel/AMD PKU, outbound credentials stay locked in a hardware-protected memory domain while native handlers execute.

### C / C++ / Zig (Tier 1A Wasm)

Include `sdk/c/bebox.h` (for C/C++) or import `sdk/zig/bebox.zig` (for Zig), export `bebox_handle`, and compile to `wasm32`. Any TypeScript, Go, Python, or Rust route can call it in-process with `ctx.call("my_fn", args)`.

---

## 5. Transactional Queues, Crons, and Durable Workflows

`bebox` includes durable background job queues (`[[job]]`), UTC cron schedules (`[[cron]]`), atomic SQL transactional outbox (`tx.enqueue`), and multi-step replay-based durable workflows (`[[workflow]]`) backed by `SystemDb` WAL/Raft—with zero Redis, SQS, Cron daemon, or Temporal infrastructure.

### Declaring Jobs, Crons, and Workflows in `bebox.toml`

```toml
[[job]]
name = "send_receipt"
handler = "handlers/orders.ts#sendReceipt"
max_retries = 3
backoff_ms = 1000
max_backoff_ms = 30000
concurrency = 4

[[cron]]
name = "nightly_digest"
schedule = "0 0 * * *"          # 5-field UTC cron, @hourly/@daily/@weekly, or @every 30s
handler = "handlers/orders.ts#recordDigest"  # or `job = "..."` / `workflow = "..."`
misfire = "skip"                # "skip" (default) or "catch_up"

[[workflow]]
name = "order_approval"
handler = "handlers/orders.ts#orderApprovalFlow"
max_retries = 5
```

### Atomic SQL Transactional Outbox (`tx.enqueue`)

Stage jobs inside `ctx.sql.tx(...)` so the SQL write and queued job commit—or roll back—atomically together:

```ts
export function createOrder(req, ctx) {
  const { id, customer, total_cents } = req.body;
  const job = ctx.sql.tx((tx) => {
    tx.exec(
      "INSERT INTO orders (id, customer, total_cents, status, receipt_sent) VALUES ($1, $2, $3, 'pending', 0)",
      [id, customer, total_cents],
    );
    // Rolls back automatically if the transaction throws or hits an SSI conflict;
    // crash-recovers automatically if the node dies right after SQL commit!
    return tx.enqueue("send_receipt", { orderId: id, customer }, { dedupeKey: "receipt-" + id });
  });
  return { status: 201, json: { id, receipt_job: job } };
}
```

### Multi-Step Durable Workflows (`ctx.journal`, `sleep`, `waitEvent`)

Workflows are version-pinned to the `Cartridge` that started them and replay cleanly across process restarts, live deploys, and Raft leader failovers:

```ts
export function orderApprovalFlow(req, ctx) {
  const { orderId } = req.body;

  // Runs once and caches the result in SystemDb WAL
  const check = ctx.journal("risk_check", () => ({ orderId, ok: true }));

  // Durably suspends until 5 seconds elapse (accepts ms or "30s" / "5m" / "1h" / "1d")
  ctx.workflow.sleep("grace_period", "5s");

  // Durably suspends until `ctx.workflows.signal(workflowId, "approved", payload)` arrives
  const sig = ctx.workflow.waitEvent("approved", { timeout: "5m" });
  if (sig.timedOut) {
    return { status: 200, json: { orderId, outcome: "expired", check } };
  }

  return { status: 200, json: { orderId, outcome: "approved", approver: sig.payload.approver } };
}
```

- **Cluster safety:** In `[cluster]` mode, only the `SystemDb` Raft leader runs the scheduler loop so crons, retries, and workflow steps never double-fire; on failover, the new leader resumes pending jobs and sleeping workflows with `RPO = 0`.
- **Admin inspection & DLQ recovery:** Use `GET /_bebox/jobs`, `POST /_bebox/jobs/{id}/retry`, `POST /_bebox/jobs/{id}/cancel`, `GET /_bebox/crons`, `GET /_bebox/workflows`, `POST /_bebox/workflows/{id}/signal`, and `POST /_bebox/workflows/{id}/cancel`.
- **Runnable example:** See [examples/order-workflows](../examples/order-workflows).

---

## 6. Deterministic Testing (`bebox sim`)

Run your entire backend—router, auth, `dimedb`, `rodedb`, `SystemDb`, Wasm/Go/JS handlers, and mocked outbound HTTP—inside a deterministic single-process simulation:

```bash
cd examples/polyglot-wallet
bebox sim --seed 42 --req "GET /health"
# Or from another directory: bebox -C examples/polyglot-wallet sim --seed 42 --req "GET /health"
```

In Rust tests, use `bebox_sim::SimBox` (including `SimBox::tick()` / `advance_and_drain(ms)` for deterministic crons, retries, and workflow sleeps, plus persistent `rodedb::SimDir::crash_snapshot` torn-write testing via `SimBox::start_with_state`) and `bebox_sim::SimCluster` to reproduce crashes, network partitions, and deploys bit-for-bit from a single seed.

---

## 7. Multi-Host Encrypted Raft Clustering & Single-Cluster Mode (Zero VPN)

To run a 3-node HA cluster (`RPO = 0` for App `[state]`, App `[sql]`, `SystemDb`, and Cartridge deploys), add `[cluster]` and `[admin]` to each node's `bebox.toml`:

```toml
[admin]
token = "{env.BEBOX_ADMIN_TOKEN}"

[cluster]
node_id = 1
listen = "10.0.0.1:9101"         # SystemDb + Cartridge Raft (encrypted X25519+PSK+ChaCha20-Poly1305)
state_listen = "10.0.0.1:10101"  # App [state] Raft (defaults to listen port + 1000)
auth_token = "{env.BEBOX_CLUSTER_TOKEN}"
read_consistency = "linearizable"
forward_to_leader = true

[[cluster.peers]]
id = 1
addr = "10.0.0.1:9101"
url = "https://node1.example.com"

[[cluster.peers]]
id = 2
addr = "10.0.0.2:9101"
url = "https://node2.example.com"

[[cluster.peers]]
id = 3
addr = "10.0.0.3:9101"
url = "https://node3.example.com"
```

Whenever `auth_token` is set, inter-node Raft TCP traffic is **automatically encrypted** using an ephemeral X25519 + PSK + ChaCha20-Poly1305 handshake (mutual authentication + forward secrecy, zero certificates or VPN required).

When both `[state]` and `[sql]` are configured, **Single-Cluster Mode** automatically attaches `rodedb` to the `app_cluster` Raft group (`state_listen`) so both databases share one leader, linearizable `ReadIndex` barrier, bundled `InstallSnapshot`, and atomic `ctx.multiCommit(...)`. When only `[sql]` is configured, `rodedb` replicates over `sys_consensus` (`listen`) with zero extra Raft ports.

---

## 8. Native TLS 1.3, Automatic ACME (Let's Encrypt), HTTP → HTTPS Redirect & HTTP/3 (QUIC)

Enable native HTTPS (TLS 1.3 + HTTP/1.1 + HTTP/2), HTTP/3 (QUIC), automatic Let's Encrypt certificate issuance & renewal (RFC 8555 HTTP-01), and automatic `308 Permanent Redirect` from HTTP to HTTPS directly in `bebox.toml`:

```toml
[server]
listen = "0.0.0.0:443"

[tls]
enabled = true
domains = ["bebox.run", "www.bebox.run"]
acme_email = "ops@bebox.run"
cache_dir = "data/acme"
http3 = true
# Automatically binds 0.0.0.0:80 when listening on :443 to serve
# /.well-known/acme-challenge/* and 308-redirect HTTP -> HTTPS.
# Override with `http_listen = "0.0.0.0:80"` (or `BEBOX_HTTP_LISTEN=off`),
# `http_redirect = true`, `acme_staging = false`, `renew_before_days = 30`, `hsts = true`.
```

How automatic ACME works:
- `bebox` starts the companion port-80 HTTP listener **before** initiating ACME HTTP-01 validation so Let's Encrypt challenges succeed immediately on first boot.
- Plaintext HTTP requests (other than `/.well-known/acme-challenge/*`) receive a `308 Permanent Redirect` to `https://`—with strict `Host` validation against `[tls].domains` to prevent open-redirect attacks.
- Issued certificates are persisted atomically to `cache_dir` (`fullchain.pem` and `0600` `privkey.pem` alongside `account.key.pem`) and hot-swapped live into both TCP HTTPS (HTTP/1.1 + HTTP/2) and UDP HTTP/3 (QUIC) with zero downtime.
- Background renewal automatically renews certificates within `renew_before_days` (default `30` days before expiry) or whenever `[tls].domains` changes.
- Inspect live certificate state or trigger an immediate renewal via the authenticated admin API: `GET /_bebox/tls/status` and `POST /_bebox/tls/renew`.

For local HTTPS/HTTP3 testing without a public domain:

```toml
[tls]
enabled = true
self_signed = true
http3 = true
```

---

## 9. Zero-Downtime Deploys & Slim Production Binaries

### Hot-Swap a Cartridge Across a Live Cluster

```bash
# Pack config + handlers into an immutable Cartridge (run from your project directory, or pass -C <dir>)
bebox pack --version 2 -o v2.cartridge

# Deploy atomically through Raft (enforces `unsworn plan --diff` AND `rodedb::diff_catalogs` safety gates!)
bebox deploy v2.cartridge --url https://node1.example.com --token "$BEBOX_ADMIN_TOKEN"
```

Additive `[sql]` schema changes (new tables, new nullable/defaulted columns, new indexes) and updated `[[sql.mirror]]` rules apply live during deploy without restarting the node; breaking DDL changes are rejected unless explicitly overridden.

### Build a Slim Standalone Executable (`boxc`)

```bash
cd examples/polyglot-wallet
bebox build --target native --dist
```

`boxc` automatically:
1. Transpiles `.ts` → `.js` at build time (drops `oxc` from the runtime binary).
2. AOT-compiles `.wasm` → native `.cwasm` (drops Cranelift JIT from the runtime binary).
3. Fuses declarative `[state]` schemas into zero-allocation native Rust **Tier 0** `dimedb` structs (`tier0_state.rs`) and `[sql.queries]` into strongly typed Rust query wrappers (`tier0_sql.rs`).
4. Feature-gates `bebox-core` and `bebox-runtime` (including `sql`, `js`, `wasm`, `cluster`, `tls`) to link **only** what your app uses and strips debug symbols (`--profile dist`).
