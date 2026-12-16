# Getting Started with `bebox`

This guide walks you from zero to a running, polyglot, cluster-ready `bebox` backend in minutes. For the full list of `bebox.toml` sections and keys, see the **[Configuration Reference](reference.md)**.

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

The fastest way to bootstrap a new project (with `bebox.toml`, handlers, SQL schema, TypeScript SDK types, and a runnable simulation test suite) is `bebox init`:

```bash
bebox init my-app                       # fullstack starter (SQL + cache + jobs + tests)
# Or: bebox init my-app --template minimal
cd my-app
bebox test                              # runs tests/*.test.ts in-memory via bebox-sim!
bebox dev                               # starts live-reload dev server
```

Or create a `[state]` wallet project manually with a `bebox.toml` and a TypeScript handler:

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

**Why it's structured this way:**
- **Config-level security (`auth`, `params`, `require`, `rate_limit`):** Powered by `unsworn`, rules live in `bebox.toml` instead of scattered middleware, so invalid or unauthorized requests are rejected before your handler runs. Run `bebox plan` at any time to inspect the effective rules for every route.
- **Safe retries out of the box (`ctx.requestId`):** Every `[state]` write takes a request ID (populated from `Idempotency-Key` when sent) and runs **at most once**. If a client or AI agent retries after a network timeout, `dimedb` returns the original outcome without applying the debit or create twice.
- **Zero-stale HTTP caching (`cache`):** You don't have to guess short TTLs or wire manual cache-busting code—`bebox` records which rows a cached `GET` read and evicts it automatically the moment those rows change.
- **Zero-infra live updates (`[[stream]]`):** Instead of standing up Redis pub/sub or WebSocket glue, `[[stream]]` turns live table changes straight into Server-Sent Events (SSE) using the same auth rules as your routes.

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

- **Use `[state]` (`dimedb`) for fast, strict state changes:** Your active dataset stays in memory for microsecond reads and writes while every commit is logged and snapshotted to disk. Instead of ad-hoc SQL, you run named commands (built-in presets like `ledger` or `holds`, declarative rules, or Wasm) that check invariants against the latest state—for example, preventing an account from going negative—with built-in `request_id` deduplication so retries are always safe. *(Note: `dimedb` has no auto-incrementing IDs; your app supplies each row's ID.)*
- **Use `[sql]` (`rodedb`) when data grows past RAM or needs SQL and search:** Data lives on disk while hot pages stay cached within `memory_limit_mb`. Mix typed relational columns with flexible `JSONB` documents, run non-blocking ACID transactions (reads never block writes, writes never block reads, and interactive transactions auto-retry on write conflicts), and add `FULLTEXT` (`BM25`) keyword or `VECTOR` (`NEAR`) semantic search indexes in the same database—with zero sync lag and no separate Postgres, Elasticsearch, or vector service to run.

| Engine | Section | Storage Model | Best For |
| :--- | :--- | :--- | :--- |
| **`dimedb`** | `[state]` | In-memory B-Tree state machine + WAL/snapshots + deterministic command rules | Ledgers, balances, holds, quotas, counters, state machines requiring strict invariants and at-most-once retries |
| **`rodedb`** | `[sql]` | On-disk CoW-paged B+Tree SQL database (larger-than-RAM SIEVE buffer pool) + SSI OCC + BM25 full-text + Int8 vector indexes | Catalogs, orders, user profiles, multi-table SQL joins, full-text/vector hybrid search, analytics |

### Adding `[sql]`, `[[sql.mirror]]`, BM25/Vector Search & `ctx.multiCommit`

When an app uses both engines, three built-in features eliminate the usual sync and dual-write headaches:

- **`[[sql.mirror]]` (Live `[state]` → `[sql]` views):** Keep authoritative writes in `[state]` for speed and strict invariants, while automatically mirroring committed rows into a `[sql]` table so you can join, filter, paginate, or search them alongside orders and users without building custom ETL or sync jobs.
- **`[sql.queries]` (Offline-checked static queries):** Declare important queries in `bebox.toml` so `bebox check` and `bebox plan` validate them against your schema before deploy and warn you about accidental full-table scans or unindexed joins (and `bebox build` compiles them into typed Rust).
- **`ctx.multiCommit` (Atomic cross-engine writes):** When one request must update both engines—like debiting a balance in `[state]` and inserting an order in `[sql]`—`multiCommit` commits both together in a single Raft entry so a crash never leaves you with a debited account and no order.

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

**Why mix languages in one backend?** Instead of forcing your whole team into one language—or splitting into separate microservices just to run one Python ML endpoint or one Rust hot path—`bebox` lets you pick the best language per route behind one router, one security config, and one deploy. Handlers can also call each other across languages by name (`ctx.call(...)`) with no HTTP or RPC boilerplate in between.

All languages share the exact same `BoxHost` capabilities (`state.*`, `sql.query`, `sql.exec`, `sql.tx`, `multi_commit`, `fetch`, `call`, `journal`, `now_ms`, `rand_u64`, `log`):

- **TypeScript / JavaScript (Tier 1B):** Great default for CRUD and business logic—runs in-process with zero external runtime install and hot-swaps in milliseconds.
- **Rust, Go, C, Zig via Wasm (Tier 1A):** Use for CPU-heavy or latency-sensitive endpoints while keeping strong sandboxing and instant Cartridge hot-swaps.
- **Native Rust (Tier 2):** Compile hot-path Rust handlers straight into the `bebox` binary via `bebox build --target native` when you want maximum throughput.
- **Python / External Workers (Tier 3):** Escape hatch when you need full CPython (PyTorch, NumPy, SciPy), Node/Bun packages, or `cgo` libraries that belong in an OS process.

> **Tip — Calling external APIs safely (`[outbound.*]` + `ctx.fetch`):** Instead of putting `STRIPE_KEY` or `OPENAI_API_KEY` in a handler's environment where any third-party dependency (or prompt-injected AI tool) could read or leak it, declare an `[outbound.<name>]` block in `bebox.toml` with allowed `methods`/`paths` and auth headers. Handlers call `ctx.fetch("stripe", "/v1/charges", ...)` and `bebox` injects the secret on egress—the handler never holds the key.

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

### Exposing Routes & Handlers to AI Agents (MCP)

Any route or standalone handler in any language can also be exposed over Streamable HTTP as an authenticated, rate-limited Model Context Protocol (MCP) tool by adding `[mcp]` and either `mcp = { tool = "..." }` on a `[[route]]` or `[[mcp.tool]]` entries—with OAuth protected-resource metadata, scope-filtered `tools/list`, and `Origin` checks built in. See **[MCP Servers for AI Agents](mcp.md)** for full configuration examples.

---

## 5. Transactional Queues, Crons, and Durable Workflows

`bebox` includes durable background job queues (`[[job]]`), UTC cron schedules (`[[cron]]`), atomic SQL transactional outbox (`tx.enqueue`), and multi-step replay-based durable workflows (`[[workflow]]`) backed by `SystemDb` WAL/Raft—with zero Redis, SQS, Cron daemon, or Temporal infrastructure.

**When to use each:**
- **`[[job]]` + `tx.enqueue` (Transactional Outbox):** Sending an email or calling a webhook inside an HTTP request slows down the caller and breaks on transient errors—and enqueuing a job *after* a database commit risks losing the job if the process crashes in between. Staging the job with `tx.enqueue(...)` inside `ctx.sql.tx(...)` guarantees the SQL write and queued job commit—or roll back—atomically together, with automatic retries, backoff, deduplication, and dead-letter recovery.
- **`[[cron]]` (Cluster-Safe Schedules):** Run recurring tasks (nightly digests, cleanup sweeps, billing checks) without a separate cron daemon—and without worrying about duplicate runs when you scale to a multi-node cluster.
- **`[[workflow]]` (`ctx.journal`, `sleep`, `waitEvent`):** Use for multi-step processes that span minutes, days, or human approvals (like order approval, KYC, or trial reminders). Plain HTTP handlers can't wait around and lose progress on restart; workflows save each completed step in `SystemDb` and durably suspend across sleeps and external signals, replaying cleanly after crashes, deploys, or leader failovers without re-running completed side effects.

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

## 6. Deterministic Testing (`bebox test` & `bebox sim`)

**Why simulate?** Bugs involving retries, race conditions, scheduled jobs, leader failover, or power-loss crashes are notoriously hard to reproduce against live servers and real wall clocks. `bebox` swaps the network, disk, blobs, and clock for deterministic in-memory equivalents driven by a single `--seed`—so you can test your entire backend (router, auth, `dimedb`, `rodedb`, `[blobs]`, `SystemDb`, Wasm/Go/JS handlers, and mocked outbound HTTP) fast on any laptop or CI runner, and replay any failure bit-for-bit.

### Writing TypeScript/JS Tests (`bebox test`)

Write `tests/*.test.ts` files importing `@bebox/test` (scaffolded automatically by `bebox init`) and run them with zero Node/Bun install:

```ts
import { test, assertEqual } from "@bebox/test";

test("creates and reads an item deterministically", (sim) => {
  const created = sim.post("/items", { title: "Ship v1" });
  assertEqual(created.status, 201);

  sim.advanceMs(5_000);
  sim.drainScheduler(); // executes due [[job]], [[cron]], and [[workflow]] turns!

  const fetched = sim.get("/items/" + created.json().id);
  assertEqual(fetched.status, 200);
});
```

```bash
bebox test                              # discovers tests/**/*.test.{ts,js} and *.test.{ts,js}
bebox test --seed 1337 -k "creates"     # replay a specific seed or filter by test name
```

### Ad-Hoc CLI & Rust Simulation (`bebox sim` / `bebox-sim`)

```bash
cd examples/polyglot-wallet
bebox sim --seed 42 --req "GET /health"
# Or from another directory: bebox -C examples/polyglot-wallet sim --seed 42 --req "GET /health"
```

In Rust tests, use `bebox_sim::SimBox` (including `SimBox::tick()` / `advance_and_drain(ms)` for deterministic crons, retries, and workflow sleeps, plus persistent `rodedb::SimDir::crash_snapshot` torn-write testing via `SimBox::start_with_state`) and `bebox_sim::SimCluster` to reproduce crashes, network partitions, and deploys bit-for-bit from a single seed.

---

## 6.5 File Uploads (`[blobs]`), `req.formData()`, & Native WebSockets (`[[ws]]`)

### Object Storage & Binary-Safe Multipart Uploads

Declare buckets under `[blobs.<name>]`—they automatically store files on local disk in dev, use AWS S3 / Cloudflare R2 / MinIO in production, run in memory under `bebox test` / `bebox-sim`, and isolate mutations in CoW branches:

```toml
[blobs.uploads]
dir              = "data/uploads"       # local disk in dev (or set bucket/endpoint/keys for S3/R2)
max_object_bytes = 10485760             # 10 MiB per object
```

```ts
export function uploadAvatar(req, ctx) {
  const form = req.formData();          // binary-safe multipart/form-data & form-urlencoded
  const file = form.getFile("avatar");
  if (!file) return { status: 400, json: { error: "missing avatar" } };

  ctx.blobs.put("uploads", `avatars/${file.filename}`, file.bytes, { contentType: file.contentType });
  const signed = ctx.blobs.presignGet("uploads", `avatars/${file.filename}`, 300);
  return { status: 201, json: { size: file.size, url: signed.url } };
}
```

### Native WebSockets (`[[ws]]`) & Room Pub/Sub

Declare `[[ws]]` endpoints with the same `auth`, `require`, `ip`, `cors`, and `rate_limit` policies as HTTP routes (enforced by `unsworn-core` before upgrading to RFC 6455):

```toml
[[ws]]
path    = "/ws/rooms/{room}"
auth    = "api_key"
handler = "handlers/chat.ts"
```

```ts
export function onConnect(req, ctx) {
  ctx.ws.join(req.params.room);
  return { json: { type: "welcome", connId: req.context.conn_id } };
}

export function onMessage(req, ctx) {
  ctx.ws.broadcast(req.params.room, { type: "chat", body: req.body }, { excludeSelf: true });
}

export function onClose(req, ctx) {
  ctx.ws.broadcast(req.params.room, { type: "left", connId: req.context.conn_id });
}
```

Regular HTTP routes and background jobs can also push to connected sockets at any time using `ctx.ws.broadcast(room, payload)` or `ctx.ws.sendTo(connId, payload)`.

---

## 7. Multi-Host Encrypted Raft Clustering & Single-Cluster Mode (Zero VPN)

**Why cluster?** A single `bebox` node is plenty to start, but if that machine goes down your app is offline until it recovers. Adding `[cluster]` across 3–5 nodes gives you **zero data loss (`RPO = 0`)** for `[state]`, `[sql]`, `SystemDb`, and Cartridge deploys, with automatic leader failover and transparent follower-to-leader forwarding—so you get high availability without operating a separate replicated database cluster or setting up a VPN.

Add `[cluster]` and `[admin]` to each node's `bebox.toml`:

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

> **Tip — `{env.VAR}` values:** `bebox dev` automatically loads a local `.env` file if present (override with `--env-file <path>` or disable with `--no-env-file`), and you can provide defaults inline with `{env.VAR:-default}`. In production (`bebox serve`), variables come from the process environment only. See [Environment Variables (`{env.VAR}`)](reference.md#environment-variables-envvar) for the full list of supported fields.

When both `[state]` and `[sql]` are configured, **Single-Cluster Mode** automatically attaches `rodedb` to the `app_cluster` Raft group (`state_listen`) so both databases share one leader, linearizable `ReadIndex` barrier, bundled `InstallSnapshot`, and atomic `ctx.multiCommit(...)`. When only `[sql]` is configured, `rodedb` replicates over `sys_consensus` (`listen`) with zero extra Raft ports.

---

## 8. Native TLS 1.3, Automatic ACME (Let's Encrypt), HTTP → HTTPS Redirect & HTTP/3 (QUIC)

**Why built-in TLS?** On a VPS or bare-metal host, you don't need to configure and maintain NGINX, Caddy, or Certbot in front of your backend just to terminate HTTPS. Enable native HTTPS (TLS 1.3 + HTTP/1.1 + HTTP/2), HTTP/3 (QUIC), automatic Let's Encrypt certificate issuance & renewal (RFC 8555 HTTP-01), and automatic `308 Permanent Redirect` from HTTP to HTTPS directly in `bebox.toml`:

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

**Why Cartridges?** Restarting a server on every code change drops active connections (including SSE streams) and forces an in-memory database to reload from disk. Packing your config, handlers, and static assets into a `.cartridge` lets you ship updates in milliseconds while the process stays up—with built-in safety checks that reject accidental auth loosening or breaking SQL migrations, and instant `bebox rollback <version>` if a release misbehaves:

```bash
# Pack config + handlers into an immutable Cartridge (run from your project directory, or pass -C <dir>)
bebox pack --version 2 -o v2.cartridge

# Deploy atomically through Raft (enforces `unsworn plan --diff` AND `rodedb::diff_catalogs` safety gates!)
bebox deploy v2.cartridge --url https://node1.example.com --token "$BEBOX_ADMIN_TOKEN"
```

Additive `[sql]` schema changes (new tables, new nullable/defaulted columns, new indexes) and updated `[[sql.mirror]]` rules apply live during deploy without restarting the node; breaking DDL changes are rejected unless explicitly overridden.

### Build a Slim Standalone Executable (`boxc`)

**Why `bebox build`?** When you want the smallest, fastest production artifact—for a lean container image, edge box, or Tier 2 native Rust handlers—`boxc` compiles your app and only the `bebox` subsystems it actually uses into a single stripped binary:

```bash
cd examples/polyglot-wallet
bebox build --target native --dist
```

`boxc` automatically:
1. Transpiles `.ts` → `.js` at build time (drops `oxc` from the runtime binary).
2. AOT-compiles `.wasm` → native `.cwasm` (drops Cranelift JIT from the runtime binary).
3. Fuses declarative `[state]` schemas into zero-allocation native Rust **Tier 0** `dimedb` structs (`tier0_state.rs`) and `[sql.queries]` into strongly typed Rust query wrappers (`tier0_sql.rs`).
4. Feature-gates `bebox-core` and `bebox-runtime` (including `sql`, `js`, `wasm`, `cluster`, `tls`) to link **only** what your app uses and strips debug symbols (`--profile dist`).
