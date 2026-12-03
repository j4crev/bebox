# `bebox` Architecture & Design RFC

**`bebox`** (**B**ack**e**nd-in-a-**Box**) is a single-binary meta-backend that collapses HTTP/MCP routing, declarative security & validation ([`unsworn`](../../unsworn)), durable transactional in-memory state + Raft consensus ([`dimedb`](../../dimedb)), and polyglot endpoint handlers into one process—with **zero IPC boundary** between ingress, state, and business logic.

---

## 1. Core Thesis: Unbundling the OS Process

Traditional backends separate the API gateway, application servers, cache, message broker, and database across process and network boundaries for four reasons:

1. **Fault isolation** (a handler crash must not corrupt or abort the database).
2. **Secret & policy isolation** (handler code must not bypass auth/rate-limit rules or steal outbound API credentials).
3. **Polyglot runtimes** (TypeScript, Rust, Go, Python in one project).
4. **Independent deploys** (updating a handler must not restart a multi-gigabyte in-memory database).

`bebox` replaces the heavyweight OS process boundary with three orthogonal, composable layers inside one binary:

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  AXIS 2: LIFECYCLE & DISTRIBUTION                                         │
│    • Immutable Kernel Binary  → HTTP/TLS, unsworn-core, dimedb, Raft      │
│    • Versioned App Cartridge  → bebox.toml + dimedb schema + Tier 1 code  │
│      (hot-swapped atomically across the cluster as a Raft transaction)    │
├───────────────────────────────────────────────────────────────────────────┤
│  AXIS 1: PER-ROUTE EXECUTION TIERS (mixed freely in one project)          │
│    [Tier 0: Fused]   [Tier 1A: Wasm]  [Tier 1B: QuickJS]  [Tier 2/3]      │
│     0 ns dispatch      ~0.7 µs SFI      ~1-3 µs Isolate   Native/Workers  │
│          │                  │                  │                │         │
│          └──────────────────┴────────┬─────────┴────────────────┘         │
│                                      ▼                                    │
├───────────────────────────────────────────────────────────────────────────┤
│  AXIS 3: UNIFIED CAPABILITY ABI (`BoxHost` — Sans-I/O Effect Machine)     │
│    db.get / db.list / db.find / db.call / db.lookup / fetch / call /      │
│    now_ms / rand_u64 / journal_get / journal_put / log                    │
│    • Exact Read-Set HTTP Cache Invalidation (wired to dimedb change feed) │
│    • Built-In Durable Execution Journaling                                │
│    • Production Host (tokio/hyper/disk) ◄──swap──► SimHost (u64 seed)     │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Polyglot Execution Tiers

Every route in `bebox.toml` runs on the fastest tier that fits its language and ecosystem needs:

| Tier | Runtime | Languages | Isolation | Overhead | Hot-Swappable? | Deterministic? |
|---|---|---|---|---|---|---|
| **Tier 0** | Fused Declarative | TOML config (`respond`, `static`, direct `dimedb` commands/reads, `[[stream]]` SSE) | Sealed router | `~0 ns` | Yes | Yes |
| **Tier 1A** | In-process `wasmtime` (AOT `.cwasm`) | Rust, Go (TinyGo), Zig, C/C++, Python (`componentize-py`), TS (`ComponentizeJS`) | Wasm linear memory + fuel limits | `~0.7 µs` | Yes (Raft Cartridge) | Yes |
| **Tier 1B** | In-process Embedded JS (`rquickjs` / QuickJS-NG; optional V8) | JavaScript & TypeScript | Isolated JS runtime, controlled globals, interrupt & memory caps | `~1–3 µs` | Yes (Raft Cartridge) | Yes |
| **Tier 2** | Native Rust Fast-Path (`boxc`, planned) | Rust (`#![forbid(unsafe_code)]`) | Scoped `AbortGuard` in `dimedb` + optional Linux `pkey_mprotect` (PKU) | `~20–50 ns` | Kernel rebuild | With capability lints |
| **Tier 3** | Out-of-process Unsworn Worker / HTTP proxy (escape hatch) | Full CPython (PyTorch/CUDA), Node/Bun, full Go, existing apps | OS process / Unix socket | `~20–50 µs` | Worker reload | External |

---

## 3. Unified `bebox.toml` Configuration

One declarative manifest describes ingress, security policies, transactional database tables & rules, routes, internal functions, reactive streams, and MCP tools:

```toml
[app]
name = "wallet"
version = 1

[server]
listen = "127.0.0.1:8080"

[auth.api_key]
type = "api_key"
header = "x-api-key"
keys = ["dev-secret-key"]

[outbound.webhooks]
base = "https://hooks.example.com"
allow = ["POST /events/*"]
headers = { Authorization = "Bearer {env.WEBHOOK_TOKEN}" }

[db]
dir = "data/wallet"
preset = "ledger" # or inline [[db.tables]] / [[db.commands]] / rules = "..."

[[route]]
path = "/accounts/{id}"
method = "GET"
auth = "api_key"
params = { id = { type = "integer", min = 1 } }
cache = { ttl = "60s" } # automatically invalidated when accounts:{id} commits!
handler = "handlers/wallet.js#getAccount"

[[route]]
path = "/accounts/{id}/debit"
method = "POST"
auth = "api_key"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/wallet.js#debitAccount"

[[route]]
path = "/accounts/{id}/audit"
method = "GET"
auth = "api_key"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/audit.wasm#auditAccount"

[[stream]]
path = "/events/accounts"
auth = "api_key"
table = "accounts"
```

Under the hood, `bebox-core` compiles `bebox.toml` into:
1. A genuine `unsworn_core::Project` (preserving 100% of Unsworn's radix router, auth/JWKS, `require` claims, CORS, rate limits, JSON Schema validation, response caching, MCP, `plan`, and `diff`).
2. A genuine `dimedb_wasm::dynamic::DynamicSchema` with stable `bebox.lock` wire tags.

---

## 4. The `BoxHost` Capability ABI & Emergent Superpowers

Because all Tier 1 handlers interact with the outside world **exclusively** through `BoxHost`:

### 4.1 Exact Read-Set HTTP Cache Invalidation
Every call to `ctx.db.get(table, key)` or `ctx.db.find(table, index, val)` during a cacheable `GET` request records `(table, canonical_key)` in the request's `ReadSet`. When the response is cached in `ReadSetCache`, the cache indexes `cache_key` by every read dependency.

A background subscription to `DynamicEngine::subscribe_changes()` receives every committed `DynamicChangeEvent` directly from `dimedb`'s flusher thread and immediately evicts only the cached HTTP responses whose read-set intersects the committed writes—achieving **zero-stale, zero-TTL-guessing caching**.

### 4.2 Deterministic Simulation (`bebox-sim`)
Both `unsworn-core` (`pipeline::Host`) and `dimedb` (`disk::Dir` + `consensus::RaftCore`) are already sans-I/O. By placing Tier 1 handlers behind `BoxHost`, `bebox-sim` runs the **entire backend**—HTTP routing, auth, rate limits, JS/Wasm handlers, `dimedb` WAL/snapshots on an in-memory `SimDir`, and mocked `[outbound]` HTTP—under a single deterministic `u64` seed and virtual clock. Every run with the same seed produces a byte-for-byte identical execution transcript.

### 4.3 Built-In Durable Execution Journaling
Multi-step handlers (*"reserve in `dimedb` → call external webhook via `ctx.fetch` → finalize in `dimedb`"*) wrap side effects in `ctx.journal(step_key, fn)`. The host stores completed step results keyed by `(request_id, step_key)`. On retry after a crash or network failure, already-completed steps return their journaled result deterministically without re-firing external side effects.

### 4.4 Zero-Infra Reactive `[[stream]]` SSE
`[[stream]]` routes subscribe directly to `DynamicEngine::subscribe_changes()` in-process and push committed row deltas to HTTP Server-Sent Events clients (filtered by table/key and gated by `unsworn-core` auth rules) with zero external pub/sub infrastructure.

---

## 5. Workspace Layout & Roadmap

```text
bebox/
├── crates/
│   ├── bebox-abi/      # BoxHost trait, HandlerRequest/Response, ReadSet, Cartridge format, Wasm ABI constants
│   ├── bebox-core/     # Unified bebox.toml compiler (→ unsworn-core + dimedb), ReadSetCache, DurableJournal
│   ├── bebox-runtime/  # Tier 0 fused, Tier 1A Wasmtime, Tier 1B QuickJS-NG, BeboxHost (unsworn_core::pipeline::Host)
│   ├── bebox-sim/      # SimDir (dimedb::disk::Dir), SimBox, FlightRecorder, deterministic PRNG/clock
│   └── bebox/          # CLI & Hyper HTTP/SSE server (`serve`, `check`, `plan`, `sim`)
├── examples/
│   └── polyglot-wallet/ # Runnable JS + Rust-Wasm + dimedb + SSE + Read-Set Cache demo
└── docs/
    └── architecture.md
```

### Milestones
- **Milestone 1 (Done):** `BoxHost` ABI + unified `bebox.toml` compiler + embedded `dimedb` (with live change feed & generic `Dir`) + Tier 1A `wasmtime` & Tier 1B `rquickjs` polyglot in-process handlers + Exact Read-Set Cache Invalidation + Durable Journaling + `[[stream]]` SSE + `bebox-sim` deterministic simulator.
- **Milestone 2 (Done):** Native Rust `dimedb` `SystemDb` (zero-Redis durable rate limits, durable execution WAL journal, router-level `Idempotency-Key` short-circuiting, instant wait-free key/token revocation) + pure-Rust `oxc` TypeScript transpilation (`.ts`/`.mts`) + production `HyperOutbound` HTTP client + `bebox-sdk` (Rust) & `@bebox/sdk` (TypeScript).
- **Milestone 3 (Done):** Raft-replicated **App Cartridges** (`dimedb-consensus` atomic `RaftPayload::AppBlob` + `CartridgeOp` / `CartridgeSlot`) for zero-restart cluster deploys, partition catch-up, version-pinned durable workflows (`SystemDb::workflow_versions`), live in-process shadow testing, instant rollback, and `bebox pack` / `bebox deploy`.
- **Milestone 4 (Done):** `boxc` static Tier 2 native Rust handler fusion (`bebox build --target native` with `#![forbid(unsafe_code)]`), scoped `AbortOnPanic` in `dimedb` + `catch_unwind` panic containment, and Linux x86_64 hardware `pkey_mprotect` / `WRPKRU` (`PkuVault`) memory domains.

See [roadmap.md](roadmap.md) for upcoming work (including real multi-node TCP `ConsensusNode` clustering in `bebox serve`).
