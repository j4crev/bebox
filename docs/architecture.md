# `bebox` Architecture & Design RFC

**`bebox`** (**B**ack**e**nd-in-a-**Box**) is a single-binary meta-backend that collapses HTTP/MCP routing, declarative security & validation ([`unsworn`](../../unsworn)), durable transactional in-memory state + Raft consensus ([`dimedb`](../../dimedb)), a CoW-paged relational SQL + BM25 + vector database ([`rodedb`](../../rodedb)), and polyglot endpoint handlers into one process—with **zero IPC boundary** between ingress, state, and business logic.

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
│    • Immutable Kernel Binary  → HTTP/TLS, unsworn-core, dimedb, rodedb,   │
│      Raft (Single-Cluster Mode)                                           │
│    • Versioned App Cartridge  → bebox.toml + dimedb/rodedb schemas + code │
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
│    state.* / sql.* / blobs.* / ws.* / jobs.* / workflows.* / multi_commit │
│    fetch / fetch_all / stream.* / call / now_ms / rand_u64 / journal / log│
│    • Exact Read-Set HTTP Cache Invalidation (dimedb + rodedb change feed) │
│    • Declarative `[[sql.mirror]]` (`from` → `to`) + Backfill              │
│    • Built-In Durable Execution Journaling & CoW Shadow/Branch Overlays   │
│    • Production Host (tokio/hyper/disk/S3) ◄─swap─► SimHost (u64 seed)    │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Polyglot Execution Tiers

No single sandbox fits every workload: declarative config serves simple routes with zero overhead, in-process Wasm and QuickJS give microsecond isolated hot-swapping for everyday handlers, native Rust unlocks maximum throughput on hot paths, and out-of-process workers provide an escape hatch for ecosystems like PyTorch or existing servers that require a full OS process. Every route in `bebox.toml` runs on the fastest tier that fits its language and ecosystem needs:

| Tier | Runtime | Languages | Isolation | Overhead | Hot-Swappable? | Deterministic? |
|---|---|---|---|---|---|---|
| **Tier 0** | Fused Declarative | TOML config (`respond`, `static`, direct `dimedb` commands/reads, `[[stream]]` SSE) | Sealed router | `~0 ns` | Yes | Yes |
| **Tier 1A** | In-process `wasmtime` (AOT `.cwasm`) | Rust, Go (TinyGo), Zig, C/C++, Python (`componentize-py`), TS (`ComponentizeJS`) | Wasm linear memory + fuel + wall-clock epoch interruption | `~0.7 µs` | Yes (Raft Cartridge) | Yes |
| **Tier 1B** | In-process Embedded JS (`rquickjs` / QuickJS-NG; optional V8) | JavaScript & TypeScript | Isolated JS runtime, frozen intrinsics, interrupt & memory caps | `~1–3 µs` | Yes (Raft Cartridge) | Yes |
| **Tier 2** | Native Rust Fast-Path (`boxc`) | Rust (`#![forbid(unsafe_code)]`) | Scoped `AbortGuard` in `dimedb` + optional Linux `pkey_mprotect` (PKU) | `~20–50 ns` | Kernel rebuild | With capability lints |
| **Tier 3** | Out-of-process Supervised Worker / HTTP proxy (escape hatch) | Full CPython (PyTorch/CUDA), Node/Bun, full Go, existing apps | Isolated OS process group + wall-clock timeout watchdog | `~20–50 µs` | Worker reload | External |

---

## 3. Unified `bebox.toml` Configuration

One declarative manifest describes ingress, security policies, outbound API credentials, transactional database tables & rules, routes, internal functions, reactive streams, and MCP tools—giving teams a single reviewable contract instead of rules scattered across middleware, IAM policies, and migration scripts:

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

[state]
dir = "data/state"
preset = "ledger" # or inline [[state.tables]] / [[state.commands]] / rules = "..."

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
state_table = "accounts"
```

Under the hood, `bebox-core` compiles `bebox.toml` into:
1. A genuine `unsworn_core::Project` (preserving 100% of Unsworn's radix router, auth/JWKS, `require` claims, CORS, rate limits, JSON Schema validation, response caching, MCP, `plan`, and `diff`).
2. A genuine `dimedb_wasm::dynamic::DynamicSchema` with stable `bebox.lock` wire tags (when `[state]` is configured).
3. A statically verified `rodedb::Catalog` + offline-planned `[sql.queries]` (`rodedb::QueryCodegenSpec`, flagging `PlanWarning::UnindexedFullScan` / `UnindexedJoin` at compile time) and cross-validated `[[sql.mirror]]` / `[[stream]]` definitions (when `[sql]` is configured).

---

## 3.5 Dual-Engine Storage & Single-Cluster Mode (`[state]` + `[sql]`)

Most real backends have two different data shapes: hot, strictly validated state that fits in RAM (balances, holds, quotas, idempotent commands) and larger-than-RAM relational or searchable records (catalogs, orders, user profiles, documents, embeddings). Rather than forcing one engine to compromise on both, `bebox` pairs two sans-I/O embedded storage engines behind the same `BoxHost` ABI:

- **`[state]` (`dimedb`)** — In-memory transactional state machine for hot ledgers, holds, counters, and deterministic rules where every command validates invariants in microseconds and every write is deduplicated by `request_id` (at-most-once retries).
- **`[sql]` (`rodedb`)** — CoW-paged B+Tree SQL database backed by a bounded-RAM SIEVE buffer pool (datasets larger than RAM), non-blocking SSI OCC transactions with automatic 8-attempt conflict retry, composite secondary indexes, BM25 full-text indexes, Int8-quantized filtered vector indexes, and discardable CoW write overlays for write-capable shadow testing.
- **Declarative `[[sql.mirror]]` (`[state]` → `[sql]`):** Eliminates custom ETL/sync glue when you want to join or search hot `[state]` records in SQL. Subscribes to `dimedb`'s live change feed and transactionally mirrors committed rows (`from` → `to`) into `rodedb` tables alongside monotonic watermarks (`dimedb_applied_seq` and per-table `dimedb_mirror_seq:<table>`), automatically reconciling preexisting rows on startup/hot-deploy and recovering cleanly on `RecvError::Lagged`.
- **Single-Cluster Mode (`BeboxClusterNode`):** Avoids running separate Raft clusters or fragile two-phase commits across databases.
  - When both `[state]` and `[sql]` are present under `[cluster]`, `rodedb` attaches directly to `app_cluster` (`DynamicClusterNode`) via `on_app_blob` (`RODERP01` replication frames) and `on_export_app_snapshot` / `on_install_app_snapshot` (`@app_snapshot` bundled inside Raft `InstallSnapshot`). Both engines share one Raft group, one leader, one linearizable `ReadIndex` barrier, and atomic `ctx.multiCommit(...)` (`RaftPayload::MultiCommit`).
  - When only `[sql]` is configured, `rodedb` replicates over `sys_consensus` with zero extra Raft ports.
  - On live `CartridgeOp::Deploy`, `BeboxEngine::check_op_safety` enforces both `unsworn plan --diff` and `rodedb::diff_catalogs` (rejecting `DiffSeverity::Breaking` DDL unless explicitly overridden) before applying additive DDL (`schema_epoch` O(1) columns, new tables/indexes) and refreshing `[[sql.mirror]]` rules live.

---

## 4. The `BoxHost` Capability ABI & Emergent Superpowers

Because all Tier 1 handlers interact with the outside world **exclusively** through `BoxHost`:

### 4.1 Exact Read-Set HTTP Cache Invalidation
**Why:** Conventional HTTP caches force a trade-off between serving stale data (long TTLs) and wasting database load or writing fragile manual cache-invalidation code (short TTLs).

Every call to `ctx.state.get`/`find` or `ctx.sql.query`/`tx` during a cacheable `GET` request records exact point keys and index ranges in the request's `ReadSet` alongside the pre-request `(dimedb_seq, sql_seq)` watermarks. When the response is cached in `ReadSetCache`, any concurrent commit past either watermark rejects stale puts, and live change feeds from both `dimedb` and `rodedb` immediately evict only cached HTTP responses whose read-set intersects the committed writes—achieving **zero-stale, zero-TTL-guessing caching** (even for `BM25` search queries, which track queried term ranges rather than invalidating on unrelated rows).

### 4.2 Deterministic Simulation (`bebox-sim`)
**Why:** Bugs involving retries, race conditions, leader failover, or crash recovery are notoriously hard to reproduce against live servers and real clocks.

`unsworn-core` (`pipeline::Host`), `dimedb` (`disk::Dir` + `consensus::RaftCore`), and `rodedb` (`rodedb::SimDir` with torn-write `crash_snapshot`) are all sans-I/O. By placing Tier 1 handlers behind `BoxHost`, `bebox-sim` runs the **entire backend**—HTTP routing, auth, rate limits, JS/Wasm handlers, `dimedb` + `rodedb` WAL/snapshots on in-memory `SimDir`s, and mocked `[outbound]` HTTP—under a single deterministic `u64` seed and virtual clock. Every run with the same seed produces a byte-for-byte identical execution transcript.

### 4.3 Built-In Durable Execution Journaling & Write-Capable Shadow Overlays
**Why:** Multi-step endpoints that call external APIs risk double-charging or half-finished state after a crash, while testing a rewrite against live write traffic usually risks mutating production data.

Multi-step handlers (*"reserve in `dimedb` → call external webhook via `ctx.fetch` → finalize in `dimedb`/`rodedb`"*) wrap side effects in `ctx.journal(step_key, fn)`. The host stores completed step results keyed by `(request_id, step_key)`. On retry after a crash or network failure, already-completed steps return their journaled result deterministically without re-firing external side effects. For staged v2 Cartridges, `rodedb` pins a pre-request MVCC CoW overlay shared across `sql.query`, `sql.exec`, and `sql.tx` so shadow traffic can execute full read-modify-write SQL flows without touching live data.

### 4.4 Zero-Infra Reactive `[[stream]]` SSE, Native `[[ws]]` WebSockets & Automatic Compression
**Why:** Pushing real-time updates or serving compressed assets normally requires running a separate Redis pub/sub broker, WebSocket gateway, and reverse proxy while keeping auth rules synchronized across systems.

- **`[[stream]]` (SSE):** Subscribes directly to `[state]` (`state_table`) or `[sql]` (`sql_table`) live change feeds in-process and pushes JSON row deltas over Server-Sent Events with `unsworn-core` preflight auth.
- **`[[ws]]` (Native WebSockets):** Synthesizes a `GET` preflight route (`__bebox_ws.__ws#upgrade`) through `unsworn-core` (so auth, CORS, IP, rate-limit, revocation, and `plan --diff` apply before upgrading), then upgrades over `hyper::upgrade::on` + `tokio-tungstenite` into an in-process `BeboxWsHub` room pub/sub broker that survives Cartridge hot-swaps.
- **Automatic HTTP Compression (`compression.rs`):** Negotiates `zstd`, `br`, or `gzip` from `Accept-Encoding` on eligible buffered responses (`>= 1 KiB`), appends `Vary: Accept-Encoding`, and weakens strong `ETag` validators per RFC 9110.

### 4.5 Ephemeral Copy-on-Write Branches & Per-Branch Candidate Cartridges
**Why:** Running parallel AI agent swarms, speculative dry-runs, or PR previews against live data normally requires provisioning separate database clones and app containers—costing seconds to minutes and gigabytes of RAM per sandbox.

Because both `dimedb` (`CowBTreeMap::fork_overlay()`) and `rodedb` (`Branch` over pinned MVCC `StoreSnapshot` + `Arc<BTreeMap>` overlay) support `O(1)` immutable snapshot sharing with `O(Δ)` in-memory write overlays, `BeboxEngine` can bulk-fork 100+ isolated backend sandboxes in microseconds. Each `BeboxBranch` pins `[state]` and `[sql]`, updates `[[sql.mirror]]` synchronously inside its overlay, enforces outbound isolation (`block`/`mock`/`readonly`/`live`), records jobs/workflows in an inspectable `outbox`, supports virtual clock offsets (`advance_clock`), and can even mount a per-branch candidate `CartridgeSlot` (bundle or inline file patch + additive SQL DDL) without touching production traffic, cache, or secrets. See [docs/branches.md](branches.md).

---

## 5. Workspace Layout & Roadmap

```text
bebox/
├── crates/
│   ├── bebox-abi/      # BoxHost trait (state, sql, blobs, ws, jobs, workflows, fetch, stream), Cartridge format, Wasm ABI
│   ├── bebox-core/     # Modular config/ compiler (schema, source, js_graph, plan), ReadSetCache, DurableJournal, SystemDb, boxc
│   ├── bebox-runtime/  # Modular engine/ (state, deploy, branches, dispatch, cap_host, pipeline_host), Wasmtime, QuickJS, ws, compression, object_store, server
│   ├── bebox-sim/      # SimDir, SimBox, SimCluster, deterministic PRNG/clock, and `bebox test` JS/TS runner
│   └── bebox/          # CLI & single-binary HTTP/HTTPS/HTTP3/SSE/WS server (`init`, `test`, `dev`, `serve`, `check`, `plan`, `sim`, `pack`, `deploy`, `build`, `branch`)
├── sdk/                # First-party SDKs for TypeScript/JS (`@bebox/sdk`, `@bebox/test`), Rust (`bebox-sdk`), Python (`bebox`), Go, C, Zig
├── examples/
│   └── polyglot-wallet/ # Runnable JS + Rust-Wasm + dimedb + SSE + Read-Set Cache demo
└── docs/
    └── architecture.md
```
