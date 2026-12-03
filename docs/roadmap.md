# `bebox` Roadmap & TODO

Tracks completed milestones and upcoming engineering items for `bebox`.

---

## Completed Milestones

- [x] **Milestone 1 — Core Single-Binary Polyglot Engine & Simulator**
  - Unified `BoxHost` capability ABI (`bebox-abi`)
  - Unified `bebox.toml` compiler (`bebox-core` → `unsworn-core` + `dimedb-wasm`)
  - Tier 1A `wasmtime` Wasm handlers & Tier 1B `rquickjs` embedded JS handlers
  - Exact Read-Set HTTP Cache Invalidation wired to `DynamicEngine::subscribe_changes()`
  - Reactive `[[stream]]` SSE endpoints
  - Whole-backend deterministic simulator (`bebox-sim` with `SimDir`, `SimClock`, `SimRng`, `MockOutbound`)

- [x] **Milestone 2 — Zero-Redis Durable System State, TypeScript & SDKs**
  - Native Rust `dimedb` `SystemDb` (durable token-bucket rate limits, durable execution WAL journal, router-level `Idempotency-Key` short-circuiting, instant wait-free API-key/token revocation)
  - Built-in pure-Rust TypeScript transpilation via `oxc` (`.ts`/`.mts`)
  - Production `HyperOutbound` HTTP client with host-injected secrets
  - First-class handler SDKs: `bebox-sdk` (Rust) and `@bebox/sdk` (TypeScript)

- [x] **Milestone 3 — Deploy-as-a-Raft-Transaction (Live Stateful Binary)**
  - Generic `RaftPayload::AppBlob` + `AppBlobHandler` + `ConsensusNode::propose_app_blob` in `dimedb-consensus`
  - Self-contained `Cartridge` & `CartridgeOp` (`Deploy`, `Stage`, `Activate`, `SetShadow`)
  - Versioned `CartridgeSlot` kernel with zero-restart hot-swap, instant rollback, and live in-process shadow testing
  - Version-pinned durable workflows (`SystemDb::workflow_versions`)
  - Deterministic 3-node Raft cluster simulator (`SimCluster`) with partition/heal catch-up
  - `bebox pack`, `bebox deploy`, and live `/_bebox/{status,deploy,rollback}` endpoints

- [x] **Milestone 4 — `boxc` Static Tier 2 Native Rust Fusion & Hardware PKU**
  - Scoped `AbortOnPanic` guard in `dimedb` writer/flusher critical sections
  - Tier 2 `NativeHandlerRuntime` with `catch_unwind` panic containment
  - Linux x86_64 Hardware Protection Keys (`pkey_mprotect` / `WRPKRU`) secret vault & domain gating (`PkuVault`)
  - `boxc` static whole-backend compiler (`bebox build --target native`) producing a single standalone executable with embedded Cartridge + `#![forbid(unsafe_code)]` Tier 2 native Rust handlers

---

## Upcoming TODOs

### High Priority — Production Clustering & Ops (Done!)
- [x] **Real multi-host TCP Raft clustering in `bebox serve` (`SystemDb` + App `[db]` + Cartridges)**
  - Wired `[cluster]` config (`node_id`, `listen`, `db_listen`, `auth_token`, `peers` with `addr`/`db_addr`, `read_consistency`, `forward_to_leader`) in `bebox.toml` to `BeboxClusterNode`.
  - **SystemDb + Cartridges Raft (`ConsensusNode<SystemProgram>`)**: replicates rate limits, idempotency, durable journals, API-key revocations, workflow pins, and atomic `CartridgeOp` deploys (`RaftPayload::AppBlob`) with `RPO = 0`.
  - **App `[db]` Raft (`DynamicClusterNode`)**: replicates all application `[db]` tables, transactional commands, and Wasm rule hot-swaps with `RPO = 0` and transparent follower → leader HTTP forwarding.
  - Persisted deployed `Cartridge` history inside `SystemDb` (`cartridges` + `active_cartridge` tables) so restarted nodes automatically restore the active & pinned Cartridge versions on startup.
- [x] **Authenticated admin plane (`/_bebox/*`)**
  - Added `[admin]` (`token` with `{env.*}` interpolation, optional dedicated `listen` socket) with constant-time Bearer verification and automatic `403` rejection of unauthenticated non-loopback control-plane access, plus `/_bebox/revoke` and `/_bebox/unrevoke`.
- [x] **`unsworn plan --diff` safety gate on `bebox deploy`**
  - Runs `unsworn_core::plan::diff` against the active Cartridge before committing or proposing a Raft deploy; rejects deploys that loosen auth/policies or open unauthenticated routes unless `--allow-looser` is explicitly passed.
- [x] **Cargo feature-gating & slim production `boxc` binaries**
  - Feature-gated `bebox-runtime` (`js`, `ts-compiler`, `wasm`, `wasm-jit`, `cluster`) and `bebox-core` (`cluster`) so `boxc` links only the runtimes a project uses and omits `bebox-sim`.
  - Build-time `oxc` TS → JS transpilation (drops `oxc` from runtime binary) and build-time `wasmtime` AOT `.cwasm` compilation (drops `cranelift` JIT from runtime binary).
  - Added `[profile.dist]` (`lto = "thin"`, `strip = true`, `opt-level = "s"`, `codegen-units = 1`) via `bebox build --target native --dist`.

### Next Up — Zero-VPN Cluster Security & Language Depth (Done!)
- [x] **Encrypted Raft peer transport (X25519 + PSK + ChaCha20-Poly1305)** in `dimedb-consensus`
  - Upgrades inter-node Raft TCP links automatically whenever `[cluster].auth_token` is set using an ephemeral X25519 + PSK mutual handshake and ChaCha20-Poly1305 AEAD framing with monotonic sequence nonces (forward secrecy, anti-replay, zero certs/VPN required).
- [x] **Tier 3 out-of-process worker bridge (Unsworn workers & HTTP runtimes)**
  - Added `[workers.<name>]` in `bebox.toml` and `WorkerRuntime` supporting both supervised stdio NDJSON bidirectional RPC (full `BoxHost` access including `ctx.db`, `ctx.fetch`, `ctx.journal`, exact ReadSet tracking, and automatic crash restart) and supervised HTTP workers.
- [x] **Tier 0 zero-allocation route-to-`dimedb` fusion in `boxc`**
  - Added `bebox-core::tier0` code generator synthesizing `#![forbid(unsafe_code)]` native Rust `#[derive(Tables)]` + `Program` + `Tier0Engine` (`src/tier0_db.rs`) inside `boxc` builds for declarative `[db]` schemas/presets.
- [x] **Go SDK (`sdk/go`) & WASI Preview 1 Reactor support**
  - Added deterministic `wasi_snapshot_preview1` host shims (wired to `BoxHost` clock/RNG/logging) + `_initialize` reactor boot in `bebox-runtime/src/wasm.rs`, plus `sdk/go` supporting both Tier 1A `GOOS=wasip1 -buildmode=c-shared` Wasm reactors and Tier 3 native Go workers.
- [x] **Python SDK (`sdk/python`)**
  - Added typed `bebox` Python package (`sdk/python`) supporting Tier 3 supervised native workers (PyTorch/NumPy/AI ready) with bidirectional `ctx.db` / `ctx.journal` / `ctx.fetch` / `ctx.call` access.
- [x] **Lightweight C / C++ / Zig Tier 1A Wasm bindings (`sdk/c/bebox.h` & `sdk/zig/bebox.zig`)**
  - Published single-header C/C++ `bebox.h` and idiomatic Zig `bebox.zig` bindings over the `bebox::host_call` Wasm C-ABI.
- [x] **`bebox dev` live reload**
  - Added `DevReloader` and `bebox dev` watching `bebox.toml` and handlers, hot-swapping Cartridges in milliseconds without restarting `dimedb`, losing state, or dropping active `[[stream]]` SSE connections (and safely keeping the previous healthy Cartridge on syntax errors).
- [x] **Automatic TLS (ACME) & HTTP/3**
  - Added feature-gated `TlsRuntime` (`rustls` TLS 1.3 ALPN `h2`/`http/1.1`, `AcmeChallengeStore` serving `/.well-known/acme-challenge/{token}`, zero-downtime `DynamicCertResolver` certificate hot-swapping, self-signed dev certs, and live `quinn` + `h3` HTTP/3 QUIC UDP server with `Alt-Svc: h3`).
- [x] **Turnkey Cloud Deployment, HTTPS Outbound/JWKS, Static/Proxy Routes & Full `boxc` Server Parity**
  - Pooled `hyper-rustls` + `webpki-roots` HTTPS client (`HyperOutbound`, `bebox deploy --url https://...`, Raft follower-to-leader HTTPS forwarding, and `BEBOX_CA_CERT` / `--ca-cert` / `--insecure`).
  - Live remote JWKS & verifier fetching (`[auth.jwt] url = "https://..."` for Clerk, Auth0, Supabase, WorkOS) plus `SimBox` deterministic HTTP/JWKS mocks.
  - Full `static` asset serving (disk + bundled inside `.cartridge` and `boxc` binaries with SHA-256 `ETag`, `304`, `Range`, and `spa_fallback`) and HTTP/HTTPS reverse `proxy` routes.
  - Unified `bebox_runtime::server` giving `boxc` (`bebox build --target native`) full parity with `bebox serve` (`[[stream]]` SSE, `/_bebox/health`, `/_bebox/*` admin hot-deploy, `[cluster]` Raft, `[tls]` ACME/HTTP3, `trusted_proxies`, and cloud `PORT` binding).
  - Multi-stage container generator (`bebox build --target image`) for Railway, Fly.io, Render, Cloudflare Containers, Cloud Run, and Docker.
