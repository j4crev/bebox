# bebox — Backend-in-a-Box

> **One binary. Zero Redis. Zero NGINX. Zero distributed microservices.**
> Unifying declarative API security (`unsworn`), an embedded in-memory transactional ledger engine (`dimedb`), an embedded disk-paged relational/SQL + BM25 + vector database (`rodedb`), in-process polyglot handlers (**Rust, TypeScript/JS, Go, Python, C/C++/Zig**), and whole-backend deterministic simulation in a single executable.

---

## Why bebox?

Traditional backends scatter a single request across half a dozen moving parts: reverse proxy → API gateway → auth service → Redis (rate limits + cache + idempotency + revocations) → worker queue → app servers → primary DB + read replicas.

`bebox` collapses that entire stack into **one live stateful binary** driven by a single `bebox.toml`:

- **Declarative API Gateway & Security (`unsworn-core`)** — Auth, RBAC/policy `require` rules, JSON schema validation, rate limiting, response caching, and `unsworn plan --diff` security safety gates on every deploy.
- **Embedded Transactional Ledger Engine (`[db]` / `dimedb`)** — In-memory speed with WAL + sliced snapshots, deterministic command rules, secondary indexes, reactive `[[stream]]` SSE endpoints, and **Exact Read-Set HTTP Cache Invalidation** (cached responses are surgically evicted the microsecond a referenced row mutates—even across Raft followers).
- **Embedded Relational SQL, Full-Text & Vector Store (`[store]` / `rodedb`)** — CoW-paged B+Tree SQL engine (larger-than-RAM with SIEVE buffer pool), serializable SSI transactions with automatic conflict retry, composite B-Tree indexes, BM25 full-text search, Int8-quantized filtered vector search, declarative `[[store.projection]]` (`dimedb` → `rodedb` live projections with startup backfill & lag recovery), offline `[store.queries]` verification, write-capable shadow overlays, and surgical `ReadSetCache` invalidation.
- **Single-Cluster Mode (`dimedb` + `rodedb` on One Raft Group)** — When both `[db]` and `[store]` are configured under `[cluster]`, they share a single Raft consensus group, leader, `ReadIndex` barrier, bundled `InstallSnapshot`, and atomic `ctx.multiCommit(...)` (`RaftPayload::MultiCommit`) across both engines in one Raft log entry.
- **Zero-Redis `SystemDb`** — Rate limits, router-level `Idempotency-Key` short-circuiting, durable execution journals (`ctx.journal(...)`), instant API-key/token revocation, workflow version pinning, and Cartridge history all live inside an embedded native Rust `dimedb` instance.
- **First-Class Polyglot Execution Tiers**
  | Tier | Runtime | Languages | Best For |
  | :--- | :--- | :--- | :--- |
  | **Tier 0** | `boxc` Native `dimedb` + `[store.queries]` Fusion | Declarative TOML / SQL → Native Rust | Bare-metal zero-allocation reads, writes & typed SQL |
  | **Tier 1A** | In-Process Wasmtime (JIT / AOT `.cwasm`) + WASI P1 Reactors | **Rust**, **Go** (`GOOS=wasip1`), **C/C++**, **Zig** | Sandboxed high-throughput logic & deterministic sim |
  | **Tier 1B** | In-Process QuickJS-NG + `oxc` TS Transpiler | **TypeScript**, **JavaScript** | Instant-boot product endpoints (zero Node/Bun needed) |
  | **Tier 2** | Static `#![forbid(unsafe_code)]` Rust + x86_64 Hardware PKU Vault | **Rust** | Microsecond hot paths with hardware-protected outbound secrets |
  | **Tier 3** | Supervised Out-of-Process Workers (Stdio NDJSON RPC & HTTP) | **Python** (PyTorch/NumPy), **Go**, **Bun/Node**, legacy apps | Native C/CUDA ecosystems with full `ctx.db` / `ctx.store` / `ctx.journal` access |
- **Deploy-as-a-Raft-Transaction** — Pack `bebox.toml` + handlers into an immutable `.cartridge` and hot-swap it across a cluster with zero restarts, `unsworn plan --diff` + `rodedb::diff_catalogs` breaking-DDL safety gates, live additive schema evolution, write-capable shadow testing, version-pinned durable workflows, and 1 ms rollbacks.
- **Encrypted Multi-Host TCP Raft Clusters (Zero VPN)** — `SystemDb` + Cartridges, App `[db]`, and App `[store]` replicate `RPO = 0` over an ephemeral **X25519 + PSK + ChaCha20-Poly1305** encrypted peer transport derived directly from `[cluster].auth_token`, with transparent follower → leader HTTP forwarding.
- **Native TLS 1.3, ACME (Let's Encrypt) & HTTP/3 (QUIC)** — Zero external reverse proxy required.
- **Whole-Backend Deterministic Simulation (`bebox sim`)** — Virtual disk (`dimedb` + `rodedb::SimDir` crash snapshots), virtual clock, seeded PRNG, mocked outbound HTTP, and deterministic WASI shims reproduce bugs bit-for-bit from a single seed.
- **Slim Standalone Builds (`boxc`)** — `bebox build --target native --dist` strips TypeScript at build time, AOT-compiles Wasm to `.cwasm`, fuses Tier 0 `dimedb` structs and typed `[store.queries]` wrappers, links only the features your app uses (`js`, `wasm`, `store`, `cluster`, `tls`), and emits a single production executable.

---

## Quick Start

```bash
# 1. Validate the included polyglot example (TypeScript + Rust Wasm + Tier 2 Native Rust + dimedb)
cargo run -p bebox -- -C examples/polyglot-wallet check

# 2. Inspect the unified security & database plan
cargo run -p bebox -- -C examples/polyglot-wallet plan

# 3. Run in live-reload dev mode (hot-swaps Cartridges on save without restarting dimedb)
cargo run -p bebox -- -C examples/polyglot-wallet dev

# 4. Run a deterministic simulation from a fixed seed
cargo run -p bebox -- -C examples/polyglot-wallet sim --seed 42 --req "GET /health"

# 5. Compile a slim, self-contained production binary (`boxc`)
cargo run -p bebox -- -C examples/polyglot-wallet build --target native --dist
```

## Documentation

- **[Getting Started Guide](docs/getting-started.md)** — Step-by-step developer guide covering all 4 languages, `dimedb`, clustering, TLS/HTTP3, and deployment.
- **[Cloud Deployment Guide](docs/cloud.md)** — Deploying to Railway, Fly.io, Render, Cloudflare, and Vercel (`bebox build --target image`, remote JWKS, HTTPS outbound, and live Cartridge deploys).
- **[Benchmarks](docs/benchmarks.md)** — Release-mode throughput & latency percentiles across all tiers, live HTTP/1.1 TCP, and 3-node encrypted Raft.
- **[Architecture](docs/architecture.md)** — Deep dive into `BeboxEngine`, `SystemDb`, Hardware PKU, Raft Cartridges, and deterministic simulation.
- **[Roadmap](docs/roadmap.md)** — Completed milestones and capabilities.

## Workspace Layout

| Path | Description |
| :--- | :--- |
| `crates/bebox` | `bebox` CLI (`check`, `plan`, `dev`, `serve`, `build`, `pack`, `deploy`, `sim`) + Hyper/TLS/HTTP3 server |
| `crates/bebox-abi` | Pure `BoxHost` capability trait, `ReadSet`, `Cartridge`, and `CartridgeOp` wire formats |
| `crates/bebox-core` | `bebox.toml` compiler, `SystemDb`, `ReadSetCache`, `DurableJournal`, `boxc`, and Tier 0 codegen |
| `crates/bebox-runtime` | `BeboxEngine`, Wasmtime (Tier 1A + WASI P1), QuickJS-NG + `oxc` (Tier 1B), Tier 2 Native + PKU Vault, Tier 3 Workers, Raft Cluster, `DevReloader`, TLS/ACME/HTTP3 |
| `crates/bebox-sim` | Deterministic simulation harness (`SimBox`, `SimCluster`, `SimDir`, `SimClock`, `SimRng`) & full test suite |
| `sdk/rust` | `bebox-sdk` crate for Tier 1A Wasm & Tier 2 Native Rust handlers |
| `sdk/js` | `@bebox/sdk` TypeScript/JS SDK for Tier 1B QuickJS-NG handlers |
| `sdk/go` | `bebox-go` SDK for Tier 1A `GOOS=wasip1` Wasm reactors & Tier 3 Go workers |
| `sdk/python` | `bebox` Python SDK for Tier 3 supervised workers & Tier 1A Wasm |
| `sdk/c` / `sdk/zig` | Lightweight `bebox.h` & `bebox.zig` Tier 1A Wasm bindings |
| `examples/polyglot-wallet` | Multi-tier reference application (TypeScript + Rust Wasm + Tier 2 Native Rust + `dimedb`) |
| `examples/commerce-store` | Combined `dimedb` + `rodedb` (`[store]`) reference app with `[[store.projection]]`, BM25/vector search, `[store.queries]`, `multiCommit`, and `[[stream]]` SSE |

## License

Licensed under the **[MIT License](LICENSE)**.
