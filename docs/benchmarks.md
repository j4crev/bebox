# `bebox` Benchmarks

Reproducible release-mode throughput and latency percentiles across all `bebox` execution tiers, live HTTP/1.1 TCP networking, durable `dimedb` WAL commits, and a live 3-node encrypted TCP Raft cluster.

## Hardware & Environment

- **CPU:** 4 vCPUs — AMD EPYC 9354P (Linux `6.12.118+deb13-amd64 x86_64`)
- **Hardware PKU:** Enabled (`pku_hw = true`, `pkey = Some(1)`, real `WRPKRU` domain locking on Tier 2 native Rust)
- **Build:** `cargo run --release -p bebox-bench`

## Reproducing

```bash
cargo run --release -p bebox-bench
# Or export machine-readable JSON:
cargo run --release -p bebox-bench -- --json /tmp/bebox-bench-results.json
```

---

## Results

| Scenario | Category | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `static_route_c1` | Router | 1 | 20,000 | **331,230** | 2.7 | 3.4 | 4.9 | `GET /health` (static JSON, `auth=none`) |
| `static_route_c16` | Router | 16 | 40,000 | **1,077,986** | 2.7 | 4.1 | 6.4 | `GET /health` @ 16 concurrent tasks |
| `read_set_cache_hit_c16` | Cache | 16 | 40,000 | **538,973** | 6.2 | 8.6 | 14.1 | `GET /accounts/1001` (`api_key` + 64-shard `ReadSetCache` hit) |
| `tier2_native_pku_read_c1` | Tier 2 Native | 1 | 20,000 | **130,638** | 7.2 | 8.9 | 15.8 | Uncached native Rust + hardware `WRPKRU` + live `dimedb` |
| `tier2_native_pku_read_c16` | Tier 2 Native | 16 | 40,000 | **394,650** | 8.8 | 10.5 | 18.2 | Uncached native Rust + hardware `WRPKRU` + `dimedb` @ 16 tasks |
| `http_tcp_cache_hit_c16` | HTTP/TCP | 16 | 16,000 | **63,350** | 239.1 | 377.8 | 483.2 | Live Hyper HTTP/1.1 TCP (`TCP_NODELAY`) → `ReadSetCache` hit |
| `http_tcp_tier2_native_c16` | HTTP/TCP | 16 | 16,000 | **50,235** | 304.1 | 471.9 | 611.3 | Live Hyper HTTP/1.1 TCP (`TCP_NODELAY`) → uncached Tier 2 native + `dimedb` |
| `tier1a_rust_wasm_read_c1` | Tier 1A Wasm | 1 | 10,000 | **33,578** | 30.2 | 37.5 | 49.0 | Rust Wasmtime (`InstancePre` + warm instance pool) + `dimedb` |
| `tier1a_rust_wasm_read_c16` | Tier 1A Wasm | 16 | 32,000 | **113,366** | 33.4 | 49.0 | 61.4 | Rust Wasmtime warm instance pool + `dimedb` @ 16 tasks |
| `tier1b_ts_quickjs_read_c1` | Tier 1B JS/TS | 1 | 10,000 | **31,527** | 30.5 | 42.7 | 69.7 | TypeScript QuickJS-NG (warm pre-evaluated isolate pool) + `dimedb` |
| `tier1b_ts_quickjs_read_c16` | Tier 1B JS/TS | 16 | 32,000 | **90,397** | 39.4 | 58.2 | 77.9 | TypeScript QuickJS-NG warm isolate pool + `dimedb` @ 16 tasks |
| `tier1a_go_wasip1_read_c1` | Tier 1A Go Wasm | 1 | 5,000 | **14,675** | 60.3 | 117.6 | 143.8 | Go `wasip1` reactor pool (`_initialize` once per instance) + `dimedb` |
| `tier1a_go_wasip1_read_c16` | Tier 1A Go Wasm | 16 | 16,000 | **42,717** | 79.5 | 134.7 | 172.8 | Go `wasip1` warm reactor pool + `dimedb` @ 16 tasks |
| `tier3_python_worker_read_c1` | Tier 3 Python | 1 | 2,000 | **5,105** | 168.0 | 383.4 | 646.0 | Supervised `python3` stdio RPC → `ctx.state.get` (`c=1`) |
| `tier3_python_worker_read_c16` | Tier 3 Python | 16 | 6,400 | **20,279** | 595.5 | 1,926.7 | 3,572.2 | Supervised `python3` worker pool (`4` processes) → `ctx.state.get` @ 16 tasks |
| `durable_ts_write_c1` | Durable Write | 1 | 400 | **2,125** | 442.9 | 664.9 | 933.7 | `POST /accounts` (pooled QuickJS → `dimedb` fsync WAL) |
| `durable_ts_write_c16` | Durable Write | 16 | 1,600 | **13,816** | 1,006.9 | 1,694.1 | 2,543.9 | `POST /accounts` @ 16 tasks (group-commit WAL) |
| `encrypted_raft3_write_c1` | 3-Node Raft (AEAD) | 1 | 150 | **483** | 1,958.4 | 3,123.4 | 3,512.9 | 3-node X25519+PSK+ChaCha20-Poly1305 RPO=0 quorum write |
| `encrypted_raft3_write_c16` | 3-Node Raft (AEAD) | 16 | 640 | **2,922** | 4,937.9 | 8,376.8 | 9,357.2 | 3-node encrypted TCP Raft RPO=0 write @ 16 tasks |

- **Cartridge v1 → v2 live hot-swap (compile + activate):** **154.01 ms** (`154,015 µs`)

---

## Key Takeaways

1. **Clear tier performance hierarchy from Router → Cache → Native → Wasm → QuickJS → Subprocess:**
   - Static router: **`1.08M req/s`** (`2.7 µs` p50)
   - 64-shard `ReadSetCache`: **`539k req/s`** (`6.2 µs` p50) in-process; **`63.4k req/s`** over real loopback HTTP/1.1 TCP (`26%` faster than uncached Tier 2 native over TCP at `50.2k req/s`)
   - Uncached Tier 2 Native Rust + hardware `WRPKRU` + `dimedb`: **`395k req/s`** (`8.8 µs` p50)
   - Tier 1A Rust Wasm (`InstancePre` + warm instance pool): **`113.4k req/s`** (`33.4 µs` p50, `61.4 µs` p99)
   - Tier 1B TypeScript / QuickJS-NG (warm pre-evaluated isolate pool): **`90.4k req/s`** (`39.4 µs` p50, `77.9 µs` p99)
   - Tier 1A Go `wasip1` Wasm (warm reactor pool): **`42.7k req/s`** (`79.5 µs` p50)
   - Tier 3 Python supervised worker pool: **`20.3k req/s`** (`4.0×` linear scaling across 4 vCPUs from `5.1k req/s` at `c=1`)
2. **Group-commit scales durable writes ~6.5× under concurrency:** Single-node fsynced TypeScript writes scale from **`2,125 → 13,816 req/s`** (`443 µs` p50 at `c=1`), and **3-node encrypted TCP Raft quorum writes** reach **`2,922 req/s`** (`1.96 ms` p50 at `c=1`) with full X25519 + ChaCha20-Poly1305 encryption.
