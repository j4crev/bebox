# `bebox` Benchmarks

Reproducible release-mode throughput and latency percentiles across all `bebox` execution tiers, live HTTP/1.1 TCP networking, durable `dimedb` (`[state]`) and `rodedb` (`[sql]`) commits, Ephemeral CoW Branches, and a live 3-node encrypted TCP Raft cluster.

## Hardware & Environment

- **CPU:** 4 vCPUs — AMD EPYC 9354P (Linux `6.12.118+deb13-amd64 x86_64`)
- **Hardware PKU:** Enabled (`pku_hw = true`, `pkey = Some(1)`, real `WRPKRU` domain locking on Tier 2 native Rust)
- **Storage Engines:** `dimedb v0.6.0` + `rodedb v0.2.0`
- **Build:** `cargo run --release -p bebox-bench`

## Reproducing

```bash
cargo run --release -p bebox-bench
# Or run the quick hot-path + CoW branch subset:
cargo run --release -p bebox-bench -- --quick
# Or export machine-readable JSON:
cargo run --release -p bebox-bench -- --json /tmp/bebox-bench-results.json
```

---

## Results

### Core Execution Tiers, Networking, Writes & Raft

| Scenario | Category | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `static_route_c1` | Router | 1 | 20,000 | **250,426** | 3.2 | 4.6 | 7.0 | `GET /health` (static JSON, `auth=none`) |
| `static_route_c16` | Router | 16 | 40,000 | **835,735** | 3.2 | 6.3 | 7.9 | `GET /health` @ 16 concurrent tasks |
| `read_set_cache_hit_c16` | Cache | 16 | 40,000 | **570,033** | 5.7 | 8.9 | 15.0 | `GET /accounts/1001` (`api_key` + 64-shard `ReadSetCache` hit) |
| `tier2_native_pku_read_c1` | Tier 2 Native | 1 | 20,000 | **101,180** | 7.6 | 12.2 | 19.8 | Uncached native Rust + hardware `WRPKRU` + live `dimedb` |
| `tier2_native_pku_read_c16` | Tier 2 Native | 16 | 40,000 | **272,042** | 13.1 | 16.1 | 23.6 | Uncached native Rust + hardware `WRPKRU` + `dimedb` @ 16 tasks |
| `http_tcp_cache_hit_c16` | HTTP/TCP | 16 | 16,000 | **66,610** | 231.1 | 355.4 | 427.4 | Live Hyper HTTP/1.1 TCP (`TCP_NODELAY`) → `ReadSetCache` hit |
| `http_tcp_tier2_native_c16` | HTTP/TCP | 16 | 16,000 | **52,618** | 292.7 | 453.5 | 529.6 | Live Hyper HTTP/1.1 TCP (`TCP_NODELAY`) → uncached Tier 2 native + `dimedb` |
| `tier1a_rust_wasm_read_c1` | Tier 1A Wasm | 1 | 10,000 | **36,585** | 22.1 | 38.3 | 50.7 | Rust Wasmtime (`InstancePre` + warm instance pool) + `dimedb` |
| `tier1a_rust_wasm_read_c16` | Tier 1A Wasm | 16 | 32,000 | **111,272** | 28.4 | 52.4 | 83.5 | Rust Wasmtime warm instance pool + `dimedb` @ 16 tasks |
| `tier1b_ts_quickjs_read_c1` | Tier 1B JS/TS | 1 | 10,000 | **34,766** | 23.3 | 47.3 | 58.3 | TypeScript QuickJS-NG (warm pre-evaluated isolate pool) + `dimedb` |
| `tier1b_ts_quickjs_read_c16` | Tier 1B JS/TS | 16 | 32,000 | **84,738** | 38.5 | 70.7 | 223.7 | TypeScript QuickJS-NG warm isolate pool + `dimedb` @ 16 tasks |
| `tier1a_go_wasip1_read_c1` | Tier 1A Go Wasm | 1 | 5,000 | **13,556** | 68.3 | 118.6 | 144.1 | Go `wasip1` reactor pool (`_initialize` once per instance) + `dimedb` |
| `tier1a_go_wasip1_read_c16` | Tier 1A Go Wasm | 16 | 16,000 | **52,549** | 62.3 | 128.4 | 8,116.9 | Go `wasip1` warm reactor pool + `dimedb` @ 16 tasks |
| `tier3_python_worker_read_c1` | Tier 3 Python | 1 | 2,000 | **5,069** | 184.9 | 305.3 | 472.8 | Supervised `python3` stdio RPC → `ctx.state.get` (`c=1`) |
| `tier3_python_worker_read_c16` | Tier 3 Python | 16 | 6,400 | **23,327** | 470.9 | 1,612.5 | 2,807.2 | Supervised `python3` worker pool (`4` processes) → `ctx.state.get` @ 16 tasks |
| `durable_ts_write_c1` | Durable Write | 1 | 400 | **2,189** | 423.9 | 672.4 | 857.6 | `POST /accounts` (pooled QuickJS → `dimedb` fsync WAL) |
| `durable_ts_write_c16` | Durable Write | 16 | 1,600 | **17,943** | 788.1 | 1,473.3 | 2,251.0 | `POST /accounts` @ 16 tasks (group-commit WAL) |
| `encrypted_raft3_write_c1` | 3-Node Raft (AEAD) | 1 | 150 | **499** | 1,869.5 | 3,040.6 | 3,658.0 | 3-node X25519+PSK+ChaCha20-Poly1305 RPO=0 quorum write |
| `encrypted_raft3_write_c16` | 3-Node Raft (AEAD) | 16 | 640 | **3,017** | 4,900.9 | 7,438.2 | 10,234.3 | 3-node encrypted TCP Raft RPO=0 write @ 16 tasks |

### Ephemeral CoW Branches (`[branches]`)

| Scenario | Category | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `cow_branch_ts_write_c16` | CoW Branches | 16 | 1,600 | **34,631** | 96.1 | 1,826.3 | 6,593.5 | `POST /accounts` across 100 isolated CoW branches (QuickJS, zero fsync) |

- **Bulk-fork 100 live `BeboxBranch`es (shared snapshot + tokens):** **332 µs total (`3.32 µs` / branch)**
- **Structured `diff_json()` across 100 mutated branches:** **3.76 ms total (`37.59 µs` / branch)**

### Embedded SQL, Full-Text & Vector Search (`[sql]` / `rodedb`)

| Scenario | Category | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `rodedb_readset_cache_hit_c16` | `rodedb [sql]` | 16 | 32,000 | **428,038** | 5.3 | 7.4 | 12.0 | `GET /products-cached/1` @ 16 tasks (exact `ReadSetCache` hit) |
| `rodedb_pk_read_c1` | `rodedb [sql]` | 1 | 5,000 | **28,729** | 26.4 | 57.7 | 70.1 | `GET /products/1` (QuickJS + `rodedb` PK point lookup, uncached) |
| `rodedb_pk_read_c16` | `rodedb [sql]` | 16 | 16,000 | **74,140** | 43.2 | 79.4 | 4,054.0 | `GET /products/1` @ 16 tasks (QuickJS + `rodedb` PK lookup, uncached) |
| `rodedb_vector_search_c1` | `rodedb [sql]` | 1 | 1,500 | **7,652** | 134.4 | 162.6 | 180.4 | `POST /search/vector` (filtered Int8 cosine vector top-5) |
| `rodedb_bm25_search_c1` | `rodedb [sql]` | 1 | 1,500 | **6,671** | 139.5 | 201.1 | 223.3 | `POST /search/bm25` (CoW-paged BM25 full-text top-5) |
| `rodedb_sql_insert_c1` | `rodedb [sql]` | 1 | 300 | **1,339** | 704.7 | 1,002.1 | 1,678.8 | `POST /orders` (durable `rodedb` WAL `INSERT` + secondary index) |
| `rodedb_multicommit_c1` | `rodedb [sql]` | 1 | 300 | **754** | 1,203.5 | 2,198.7 | 2,794.2 | `POST /checkout` (atomic `dimedb` `Debit` + `rodedb` `INSERT`) |

- **Cartridge v1 → v2 live hot-swap (compile + activate):** **146.17 ms** (`146,168 µs`)

---

## Key Takeaways

1. **Clear tier performance hierarchy from Router → Cache → Native → Wasm → QuickJS → Subprocess:**
   - Static router: **`836k req/s`** (`3.2 µs` p50)
   - 64-shard `ReadSetCache`: **`570k req/s`** (`5.7 µs` p50) in-process for `[state]` and **`428k req/s`** (`5.3 µs` p50) for `[sql]`; **`66.6k req/s`** over real loopback HTTP/1.1 TCP (`27%` faster than uncached Tier 2 native over TCP at `52.6k req/s`)
   - Uncached Tier 2 Native Rust + hardware `WRPKRU` + `dimedb`: **`272k req/s`** (`13.1 µs` p50)
   - Tier 1A Rust Wasm (`InstancePre` + warm instance pool): **`111.3k req/s`** (`28.4 µs` p50, `83.5 µs` p99)
   - Tier 1B TypeScript / QuickJS-NG (warm pre-evaluated isolate pool): **`84.7k req/s`** (`38.5 µs` p50)
   - Tier 1A Go `wasip1` Wasm (warm reactor pool): **`52.5k req/s`** (`62.3 µs` p50)
   - Tier 3 Python supervised worker pool: **`23.3k req/s`** (`4.6×` scaling across 4 vCPUs from `5.1k req/s` at `c=1`)
2. **Microsecond Ephemeral CoW Branches:** Forking **100 isolated branches** takes **`332 µs` total (`3.32 µs`/branch)**, isolated QuickJS CoW writes hit **`34,631 req/s`** (`96.1 µs` p50 — **`1.9×` faster throughput and `8.2×` lower p50 latency** than fsynced prod writes), and structured `diff_json()` averages **`37.6 µs`/branch**.
3. **Sub-millisecond embedded SQL, BM25 & vector search:** Uncached TypeScript + `rodedb` PK reads reach **`74.1k req/s`** (`43.2 µs` p50), while CoW-paged **BM25 full-text** (`139.5 µs` p50) and **filtered Int8 vector search** (`134.4 µs` p50) run at **6.7k–7.7k req/s** single-threaded.
4. **Group-commit scales durable writes ~8.2× under concurrency:** Single-node fsynced TypeScript writes scale from **`2,189 → 17,943 req/s`** (`424 µs` p50 at `c=1`), and **3-node encrypted TCP Raft quorum writes** reach **`3,017 req/s`** (`1.87 ms` p50 at `c=1`) with full X25519 + ChaCha20-Poly1305 encryption.
