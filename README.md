# bebox

`bebox` ("Backend-in-a-Box") is a single-binary backend runtime. Instead of setting up and wiring together a separate reverse proxy, API gateway, Redis instance, app server, and database, you configure your routes, security rules, and storage in one `bebox.toml` file and write your endpoint handlers in the languages you already use.

## The basics

- **Config-first routing and security:** Define routes, authentication (API keys, JWTs), access rules, request validation, rate limits, and caching in `bebox.toml` (powered by `unsworn`). Requests that fail a rule are rejected before your handler code ever runs.
- **Write handlers in multiple languages:** Write endpoints in TypeScript/JavaScript (runs built-in with no Node or Bun install needed), Rust, Go, Python, or C/Zig—and mix them freely in the same app.
- **Built-in databases and caching (no external DB or Redis):**
  - **`[state]` (`dimedb`):** Fast in-memory transactional storage for balances, ledgers, holds, counters, and strict state rules.
  - **`[sql]` (`rodedb`):** On-disk SQL tables, JSON documents, keyword (`BM25`) search, and vector search for datasets larger than RAM.
  - Rate limits, idempotency keys, transactional background queues (`[[job]]` + `tx.enqueue` atomic outbox), recurring UTC crons (`[[cron]]`), multi-step durable workflows (`[[workflow]]` with `journal`, `sleep`, and `waitEvent`), and response caching (automatically invalidated the moment underlying database rows change) all work out of the box.
- **Zero-downtime reloads and deploys:** `bebox dev` hot-swaps config and code changes in milliseconds without restarting your database or dropping connections. For production, deploy live `.cartridge` bundles or compile your entire backend into a single standalone executable with `bebox build`.
- **Easy to test and scale:** Replay and test whole-backend behavior deterministically from a single seed (`bebox sim`), turn on built-in HTTPS/TLS, or run a multi-node cluster when you need high availability.

## Quick start

Install the `bebox` CLI (Linux x86_64/arm64, macOS Apple Silicon/Intel):

```sh
curl -fsSL https://raw.githubusercontent.com/j4crev/bebox/main/install.sh | sh
```

Or build from source (requires Rust 1.85+):

```sh
cargo install --git https://github.com/j4crev/bebox bebox
```

**(Or try an included sample app right away: `cd examples/polyglot-wallet && bebox dev`, or run from anywhere with the optional `-C` flag: `bebox -C examples/polyglot-wallet dev`.)**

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
- **[Cloud Deployment](docs/cloud.md)** — Deploying to Railway, Fly.io, Render, Cloudflare, Vercel, and Docker.
- **[Architecture](docs/architecture.md)** — How the runtime, embedded databases, security model, clustering, and simulation work.
- **[Benchmarks](docs/benchmarks.md)** — Throughput and latency numbers across handler languages and clusters.
- **[Roadmap](docs/roadmap.md)** — Planned work and upcoming features.

## License

Licensed under the [MIT License](LICENSE).
