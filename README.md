# bebox

`bebox` ("Backend-in-a-Box") is a single-binary backend runtime. Instead of setting up and wiring together a separate reverse proxy, API gateway, Redis instance, app server, and database, you configure your routes, security rules, and storage in one `bebox.toml` file and write your endpoint handlers in the languages you already use.

In early development; do not use for production data.

## The basics

- **API rules live in config, not scattered middleware:** Declare routes, authentication (API keys, JWTs/JWKS), authorization rules, input validation, rate limits, CORS, and outbound API credentials in `bebox.toml` (powered by `unsworn`). Requests that fail a rule are rejected before your handler code ever runs, external API keys stay out of handler memory so dependencies can't leak them, and `bebox plan` prints every route's effective rules for review.
- **Use the right language for each route:** Write endpoints in TypeScript/JavaScript (runs built-in with no Node or Bun install needed), Rust, Go, Python, or C/Zig—and mix them freely in the same app. Keep CRUD in TypeScript, ML/AI in Python, and hot paths in Rust or Go behind one router and one deploy, calling across languages with `ctx.call(...)` with no microservice plumbing.
- **Built-in databases & object storage for strict state, SQL, and binary blobs:**
  - **`[state]` (`dimedb`):** In-memory transactional storage saved durably to disk. Ideal for balances, ledgers, holds, quotas, and counters where every write must be checked against the latest state (like preventing an account from going negative). Every write takes a `request_id` and runs **at most once**, so retried client or AI-agent requests never apply twice.
  - **`[sql]` (`rodedb`):** On-disk SQL tables and `JSONB` documents that grow well past RAM within a configurable memory limit, with non-blocking ACID transactions. Includes built-in full-text (`BM25`) and vector (`NEAR`) search right in SQL—no separate Postgres, Elasticsearch, or vector database required.
  - **`[blobs.<name>]` & `req.formData()`:** First-class object storage (local disk in dev, S3 / Cloudflare R2 / MinIO in production, pure-Rust SigV4 presigned URLs, deterministic in-memory `SimObjectStore` in tests, and CoW branch overlay isolation) plus binary-safe RFC 7578 `multipart/form-data` uploads.
- **Zero-stale caching, automatic compression, SSE (`[[stream]]`), and native WebSockets (`[[ws]]`):** Cache `GET` responses without guessing TTLs or writing manual cache-busting code—`bebox` tracks which `[state]` and `[sql]` rows each response read and invalidates it the moment those rows change, and automatically compresses eligible responses (`zstd`, `br`, `gzip`) via `Accept-Encoding`. Stream live table changes over Server-Sent Events (`[[stream]]`) or build real-time bidirectional rooms with native WebSockets (`[[ws]]` + `ctx.ws.*`) using the same declarative auth, CORS, and rate limits—with no external pub/sub broker.
- **Built-in background jobs, crons, and durable workflows:** Run retries (`[[job]]`), recurring UTC schedules (`[[cron]]`), and multi-step workflows (`[[workflow]]` with `journal`, `sleep`, and `waitEvent`) with no Redis, SQS, or Temporal. Enqueue jobs inside a SQL transaction (`tx.enqueue`) so a job is never lost on crash or fired if the write rolls back.
- **Built-in MCP support & CoW sandboxes for AI agents:** Expose existing REST routes (`mcp = { tool = "..." }`) or standalone multi-language handlers (`[[mcp.tool]]`) as authenticated, rate-limited remote Model Context Protocol (MCP) tools over stateless Streamable HTTP (`2026-07-28` plus `2025-11-25` / `2025-06-18` / `2025-03-26` clients)—or sit `bebox` in front of an existing MCP server with per-tool policies. OAuth protected-resource metadata, scope-filtered `tools/list`, `Origin` checks, input validation, host-held `[outbound.*]` credentials, and opt-in ephemeral Copy-on-Write branch tools (`[branches.mcp]`: `branch_create`, single/batched `branch_call`, `branch_diff`, `branch_rm`) work out of the box.
- **Zero-downtime reloads and deploys:** `bebox dev` hot-swaps config and code changes in milliseconds without restarting your database or dropping connections. In production, push `.cartridge` bundles live (with automatic safety checks and instant `bebox rollback`), or compile your whole backend into a single slim standalone binary with `bebox build`.
- **Deterministic testing (`bebox test` & `bebox sim`), built-in HTTPS, and clustering:** Scaffold a runnable project in one command (`bebox init`) and run deterministic TypeScript/JS test suites (`bebox test`) in memory from a single `--seed`—reproducing HTTP requests, retries, schedules, and crashes with zero sockets or disk I/O. When you need production hardening, turn on automatic Let's Encrypt HTTPS/HTTP3, continuous S3/R2 backups with point-in-time recovery, or a 3–5 node Raft cluster.

## Quick start

Install the `bebox` CLI (Linux x86_64/arm64, macOS Apple Silicon/Intel):

```sh
curl -fsSL https://raw.githubusercontent.com/j4crev/bebox/main/install.sh | sh
```

Or build from source (requires Rust 1.85+):

```sh
cargo install --git https://github.com/j4crev/bebox bebox
```

**(Start a brand-new project in seconds with `bebox init my-app && cd my-app && bebox test && bebox dev`, or try an included sample app right away: `cd examples/polyglot-wallet && bebox dev`.)**

### 1. Create `my-app/bebox.toml`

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

[state]
dir = "data/state"
preset = "ledger"

[[route]]
path = "/accounts"
method = "POST"
auth = "api_key"
handler = "handlers/wallet.ts#createAccount"

[[route]]
path = "/accounts/{id}"
method = "GET"
auth = "api_key"
params = { id = { type = "integer", min = 1 } }
cache = { ttl = "60s", vary = ["x-api-key"] }
handler = "handlers/wallet.ts#getAccount"
```

### 2. Create `my-app/handlers/wallet.ts`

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

Notice what your handler *doesn't* have to write: `bebox` enforces the API key and integer `id` check before `getAccount` runs, passes `ctx.requestId` to `[state]` so retries apply at most once, and automatically invalidates the cached `GET /accounts/{id}` response the instant that account changes.

### 3. Validate and run

From inside `my-app/` (or pass `-C my-app` from another directory):

```sh
cd my-app
bebox check   # validate config, routes, and database schema
bebox plan    # inspect the effective security and storage plan
bebox dev     # start server with live reload on http://127.0.0.1:8080
```

Test it from another terminal:

```sh
curl -s -X POST http://127.0.0.1:8080/accounts \
  -H "x-api-key: dev-key" \
  -H "content-type: application/json" \
  -d '{"account": 1001, "balance": 500}'

curl -s http://127.0.0.1:8080/accounts/1001 -H "x-api-key: dev-key"
```

When you are ready to ship, compile a self-contained binary:

```sh
bebox build --target native --dist
```

## Documentation

- **[Getting Started](docs/getting-started.md)** — Writing handlers in TypeScript, Rust, Go, and Python, using `[state]` and `[sql]`, clustering, and TLS.
- **[Configuration Reference](docs/reference.md)** — Every `bebox.toml` section and option (routing, auth, policies, MCP, `[state]`, `[sql]`, `[blobs]`, `[branches]`, `[[stream]]`, `[[ws]]`, jobs, crons, workflows, workers, TLS, clustering, and backups).
- **[Ephemeral CoW Branches](docs/branches.md)** — Microsecond Copy-on-Write backend forks, AI agent swarm sandboxes, per-branch candidate Cartridges, outbound mocking, and structured diffs.
- **[MCP for AI Agents](docs/mcp.md)** — Exposing REST routes or standalone handlers as authenticated, rate-limited remote MCP tools (Streamable HTTP `2026-07-28` and `2025-*` clients, fronting existing servers, and opt-in `[branches.mcp]` CoW sandboxes).
- **[Cloud Deployment](docs/cloud.md)** — Deploying to Railway, Fly.io, Render, Cloudflare, Vercel, and Docker.
- **[Architecture](docs/architecture.md)** — How the runtime, embedded databases, security model, clustering, and simulation work.
- **[Benchmarks](docs/benchmarks.md)** — Throughput and latency numbers across handler languages and clusters.
- **[Roadmap](docs/roadmap.md)** — Planned work and upcoming features.

## License

Licensed under the [MIT License](LICENSE).
