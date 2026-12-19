# bebox Review & Follow-up Work

Comprehensive audit findings from `main` (`dee7668`, `v0.9.0`).

---

## Section 1 — Critical Fixes (Correctness, Data Loss & Broken Builds)

- [x] **Generated Dockerfile `HEALTHCHECK` always fails on Debian slim**
  - **Location:** `crates/bebox-core/src/image.rs:491-507`, `crates/bebox-core/src/boxc.rs:599-628`, `crates/bebox/src/main.rs`
  - **Issue:** Emits `CMD ["sh", "-c", "exec 3<>/dev/tcp/127.0.0.1/${PORT:-8080} && ..."]`, but `/bin/sh` is `dash` on `debian:bookworm-slim` / `python:*-slim-bookworm` (no `/dev/tcp`). Every generated container permanently fails its healthcheck.
  - **Fix:** Added a built-in `bebox healthcheck` subcommand and `--healthcheck` handling in `boxc`-generated standalone binaries using stdlib `TcpStream` (HTTP/1.0 GET checking for status `200`). Updated `image.rs` to invoke those directly instead of `sh -c /dev/tcp`.

- [x] **`ReadSetCache::put_entry_at_seqs` TOCTOU race & seq history overflow wipe**
  - **Location:** `crates/bebox-core/src/cache.rs`
  - **Issue:** Checks/records dependencies under `self.deps.lock()`, drops the lock, then inserts into `shard.write()` (and drops/re-acquires during eviction). An invalidation in that gap removes nothing from the shard, leaving a stale entry with zero tracked dependencies. Also `invalidate_change` wipes all of `row_last_seq`/`table_last_seq` when hitting `MAX_SEQ_HISTORY` instead of maintaining a conservative floor like `sql_min_history_seq`.
  - **Fix:** Enforced strict `self.deps -> self.shards[idx].entries` lock order across `put_entry_at_seqs`, `invalidate_change`, `invalidate_sql_change_at_seq`, `invalidate_row`, and `clear` (keeping `get_entry` completely free of `self.deps`). Added `row_min_history_seq` / `table_min_history_seq` conservative floors on `MAX_SEQ_HISTORY` overflow.

- [x] **Multi-segment HTTP/3 request bodies are silently truncated**
  - **Location:** `crates/bebox-runtime/src/tls.rs:253-257`
  - **Issue:** Copies only `chunk.chunk()` and calls `chunk.advance(chunk.remaining())`. Non-contiguous `h3` `Buf` chunks lose bytes after the first segment.
  - **Fix:** Replaced single-chunk copy with `while chunk.has_remaining() { let seg = chunk.chunk(); body_buf.extend_from_slice(seg); chunk.advance(seg.len()); }`.

- [x] **Backup concurrency race, silent manifest reset & destructive restore**
  - **Location:** `crates/bebox-runtime/src/backup.rs`
  - **Issue:** Unserialized `take_snapshot_now`/`flush_wal_now`, `BackupManager::new` swallowing manifest load/parse errors, shrinking `snap_seq`, `sync_manifest_from_store` missing equal-timestamp updates, swallowed `flush_wal_now()` error during snapshot rotation, predictable leaking `/tmp` dirs, non-atomic destructive `replace_dir`, and missing cross-segment WAL seq deduplication.
  - **Fix:** Added `op_lock: Mutex<()>` with `take_snapshot_locked`/`flush_wal_locked`; failed `BackupManager::new` on transient store errors or corrupt manifest JSON (only `Ok(None)` is empty); derived `snap_seq` monotonically from `snap_id` suffixes via `max_snap_seq`; checked equal-timestamp changes in `sync_manifest_from_store`; propagated `flush_wal_locked()?` in `take_snapshot_locked`; added `0700` RAII `TempDirGuard` temp dirs; rewrote `replace_dir` to stage on the destination filesystem and atomically rename (preserving nested `__bebox_system` and rolling back on error); deduplicated WAL replay via running `last_seq` in both `restore_to_fs` and `restore_to_sim`.

- [x] **Deploy/Rollback (`Activate`) ordering races & missing `state.hot_swap`**
  - **Location:** `crates/bebox-runtime/src/engine/deploy.rs`
  - **Issue:** `CartridgeOp::Deploy` mutated `state`, `sql`, `active_mirrors`, blobs, and `system_db` *before* taking `gen_write_lock` (allowing concurrent deploys to interleave and leaving partial swaps on failure). `CartridgeOp::Activate` (rollback/switch) never called `state.hot_swap`, leaving the old version's `state_rules_wasm` active.
  - **Fix:** Compiled outside `gen_write_lock`, then serialized SQL DDL, blob store sync, `state.hot_swap`, `active_mirrors`, `system_db` persistence, generation swap, and cache clear under `gen_write_lock` (running `reconcile_mirrors_now()` after releasing the lock), and added `state.hot_swap` to `CartridgeOp::Activate`.
  - *Note:* clustered `AppState::Cluster::hot_swap_with_mode` now dispatches `hot_swap_async` off the `sys_consensus` Raft apply thread (`off_apply_thread = !persist_to_system_db`) in `engine/state.rs` / `engine/deploy.rs`.

- [x] **Mirror backfill advances global watermark prematurely**
  - **Location:** `crates/bebox-runtime/src/sql_bridge.rs`
  - **Issue:** `reconcile_mirror_table` advanced shared `"dimedb_applied_seq"` after reconciling a single mirror, and `apply_state_mirror` gated on only the global watermark.
  - **Fix:** Stopped `reconcile_mirror_table` from advancing `"dimedb_applied_seq"` (advancing only `dimedb_mirror_seq:{mirror.to}`), and updated `apply_state_mirror` to check and advance per-mirror `dimedb_mirror_seq:{mirror.to}` watermarks alongside the monotonic `"dimedb_applied_seq"` summary watermark.

- [x] **`SystemDb` job/workflow transitions lack terminal guards; orphan `workflow_events`**
  - **Location:** `crates/bebox-core/src/system_db.rs`
  - **Issue:** `CompleteJob`/`FailJob` and `CompleteWorkflow`/`FailWorkflow` only guarded against `Cancelled`, not already-terminal `Done`/`Dead`/`Completed`/`Failed`. `SignalWorkflow` unconditionally wrote `workflow_events` even for unknown/completed workflows.
  - **Fix:** Guarded `CompleteJob`/`FailJob` against `Done | Dead | Cancelled` and `CompleteWorkflow`/`FailWorkflow` against `Completed | Failed | Cancelled`; rejected `SignalWorkflow` for unknown or terminal workflows while keeping non-terminal pre-buffering intact.
  - *Note:* added backwards-compatible `CompleteJobFenced` (`tag = 26`) / `FailJobFenced` (`tag = 27`) with `expected_attempts: u32` in `crates/bebox-core/src/system_db.rs` and wired `scheduler.rs` to pass `job.attempts` (leaving legacy `tag = 11`/`12` untouched for WAL compatibility).

- [x] **Non-`sql` feature build is broken (`stub::AppSql` signature mismatches)**
  - **Location:** `crates/bebox-runtime/src/sql_bridge.rs`
  - **Issue:** `stub::AppSql::install_snapshot_bytes` returned `Result<(), String>` (real: `Result<u64, String>`) and `stub::AppSql::start_change_feed` returned `Result<JoinHandle<()>, String>` (real: `Result<(), String>`).
  - **Fix:** Aligned both `stub::AppSql` return types with `imp::AppSql`; verified `cargo check -p bebox-runtime --no-default-features --features state` and `cargo check -p bebox-runtime --no-default-features`.

---

## Section 2 — Security & Isolation Hardening

- [x] **Branch isolation: `from_branch` does not verify `branch_token`**
  - **Location:** `crates/bebox-runtime/src/engine/branches.rs`, `engine/pipeline_host.rs`, `branch.rs`, `crates/bebox-core/src/config/plan.rs`, `crates/bebox/src/main.rs`
  - **Fix:** Added `from_branch_token` to `CreateBranchRequest` (plus MCP schema and `--from-branch-token` CLI flag), verified `parent.verify_token(tok)` on nested forks, and blocked forking a parent with a candidate Cartridge over MCP when `!cfg.mcp.allow_cartridge`. Updated `blobs_and_multipart.rs` and `branches.rs` tests.

- [x] **Branch & shadow isolation: `blob_presign` mints live production presigned URLs**
  - **Location:** `crates/bebox-runtime/src/engine/cap_host.rs`
  - **Fix:** Rejected `blob_presign` when `self.shadow_mode` (marking `shadow_blocked_by_state`) or `self.branch.is_some()`.

- [x] **Branch isolation: `ws_send` / `ws_broadcast` / `ws_join` / `ws_leave` / `ws_close` touch live `ws_hub`**
  - **Location:** `crates/bebox-runtime/src/engine/cap_host.rs`
  - **Fix:** Rejected all 5 `ws_*` host calls when `self.branch.is_some()`.

- [x] **Branch isolation: `get_job` and `get_workflow` fall through to production `SystemDb`**
  - **Location:** `crates/bebox-runtime/src/engine/cap_host.rs`
  - **Fix:** Returned `Ok(None)` on branch outbox misses instead of reading production `SystemDb`.

- [x] **Branch rate-limit cap reset & ignored CSPRNG errors**
  - **Location:** `crates/bebox-runtime/src/branch.rs`, `engine/branches.rs`
  - **Fix:** Evicted expired buckets (or single oldest bucket) instead of calling `buckets.clear()` at 1,024 keys, updating `rate_limit_bytes` with saturating CAS; made `generate_branch_id`/`generate_branch_token` return `Result<String, String>` and fail closed on CSPRNG failure.

- [x] **Branch overlay budget gaps & non-atomic checks**
  - **Location:** `crates/bebox-runtime/src/engine/cap_host.rs`, `engine/branches.rs`, `branch.rs`, `engine/dispatch.rs`
  - **Fix:** Checked overlay budget delta for new `blob_delete` tombstones; checked initial `state + sql` (post-`exec_ddl`) overlay bytes against per-branch and node-wide caps during `create_branches`; serialized `check_overlay_budget_for_delta` under `BranchManager::budget_lock`; logged a warning if a branch idempotency entry is skipped due to budget overflow.

- [x] **Warm JS isolate poisoning (`jobsApi`, `workflowsApi`, `workflowApi`, prototypes not frozen)**
  - **Location:** `crates/bebox-runtime/src/js.rs`
  - **Fix:** Froze `jobsApi`, `workflowsApi`, `workflowApi`, `Number.prototype`, `Uint8Array.prototype`, `Error.prototype`, `Map.prototype`, and `Set.prototype`, and locked globals via `Object.defineProperty(..., { writable: false, configurable: false })`.

- [x] **JS `crypto.getRandomValues` / `randomUUID` / `Math.random` lose 11 bits of entropy per 8 bytes**
  - **Location:** `crates/bebox-abi/src/lib.rs`, `crates/bebox-runtime/src/js.rs`
  - **Fix:** Added a `rand_bytes` host op in `dispatch_host_op` (base64-encoded full 64-bit chunks, capped at 65,536 bytes per call) and switched `fillRandomBytes` and `Math.random` (full 53-bit uniform mantissa) to use it.

- [x] **`parseRequestFormData` & `URLSearchParams` prototype/parsing bugs**
  - **Location:** `crates/bebox-runtime/src/js.rs`
  - **Fix:** Used `Object.create(null)` for `fields` and `partHeaders`; added a quote-aware `parseHeaderParams` scanner; verified RFC 2046 boundary terminator bytes in `findBoundary`; added `safeDecodeURIComponent` for malformed `%` sequences in `URLSearchParams`.

- [x] **PKU vault hardware isolation & 64 KiB versioned-secret leak**
  - **Location:** `crates/bebox-runtime/src/pku.rs`, `engine/state.rs`, `engine/cap_host.rs`, `engine/deploy.rs`, `crates/bebox-sim/tests/tier2_native_and_pku.rs`
  - **Fix:** Allocated Linux PKU keys with `PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE` (`0x1 | 0x2`) so pages default-deny across threads; added `resolve_service_headers` so `cap_host.rs` only unlocks PKU while copying needed header keys, immediately re-locks before network I/O, and zeroizes copied header strings afterward; propagated JSON errors in `read_locked`; added `try_remove_prefix` and error logging in `remove_prefix`; handled poisoned mutexes safely in `Drop`; enabled `pku_rollback`/`pku_cleanup` for all slots with versioned secrets (preventing the 64 KiB leak on pruned/failed prod slots); set `seal_unversioned = false` for `CartridgeOp::Stage`. Updated `tier2_native_and_pku.rs` expectations to reflect default-deny PKRU.

- [x] **Admin forward signatures omit request body & lack replay protection**
  - **Location:** `crates/bebox-runtime/src/cluster.rs`, `server.rs`
  - **Fix:** Added `sign_admin_forward` / `verify_admin_forward` binding the request body SHA-256 digest and a 128-bit CSPRNG `x-bebox-forwarded-nonce` checked against a bounded TTL-pruned replay cache; wired across all 5 admin/branch/promote forward sites in `server.rs`; stripped `x-bebox-forwarded-nonce` on untrusted ingress; warned on non-loopback plaintext `http://` cluster peer URLs.

- [x] **Follower `serve_admin` forwards node-local `/_bebox/tls/*` to leader**
  - **Location:** `crates/bebox-runtime/src/server.rs`
  - **Fix:** Kept `/_bebox/tls/*` strictly node-local on followers.
  - *Follow-up (kept separate):* deciding whether read-only `GET /_bebox/jobs`, `/crons`, `/workflows`, `/backup/status` should stay node-local or forward to leader.

- [x] **`bebox upgrade` pipes unverified floating `main/install.sh` into `sh`**
  - **Location:** `crates/bebox/src/main.rs`
  - **Fix:** Validated `resolved_tag` format and pinned the `install.sh` fetch URL to `https://raw.githubusercontent.com/j4crev/bebox/{resolved_tag}/install.sh` instead of floating `main`.
  - *Follow-up (kept separate):* replacing the `sh -s` installer pipe with native Rust download + SHA-256 + `gh attestation verify`.

- [x] **`validate_static_route_dirs` misses `[[ws]]` handlers and `[blobs.<name>].dir`**
  - **Location:** `crates/bebox-core/src/config/plan.rs`, `config/mod.rs`
  - **Fix:** Added `ws_routes` handler files and local `[blobs.<name>].dir` paths (including default `data/blobs/<name>`) to `protected`, and skipped `.__ws` / `.__br` virtual files alongside `.__sse`.

- [x] **Wasm `StoreLimitsBuilder` omits table/element limits**
  - **Location:** `crates/bebox-runtime/src/wasm.rs`
  - **Fix:** Added `.tables(16).table_elements(100_000).instances(16)` caps to `StoreLimitsBuilder`.

- [x] **Companion HTTP redirect open-redirect when `[tls].domains` is empty**
  - **Location:** `crates/bebox-runtime/src/server.rs`
  - **Fix:** Restricted empty-`allowed_domains` redirects to loopback hosts (`localhost`, `127.0.0.1`, `::1`, `[::1]`) returning `421` otherwise, aligned the main-port ACME handler with the companion listener (`GET`/`HEAD` + `Cache-Control: no-store`), and centralized HSTS/`Alt-Svc` header attachment once in `serve_one` across all TLS responses (buffered, stream, SSE, WS, admin, early errors).

---

## Section 3 — Reliability, Concurrency & DoS Hardening

- [x] **`current_thread` Tokio deadlock in synchronous bridges**
  - **Location:** `crates/bebox-runtime/src/outbound.rs`, `object_store.rs`, `engine/state.rs`, `worker.rs`
  - **Fix:** Added `run_on_handle` in `outbound.rs` (erroring instead of deadlocking when `CurrentThread` would wait on itself), switched `run_s3_fut`, `run_cluster_fut`, and `SupervisedWorker::invoke_http` to build a fresh `current_thread` runtime on a scoped thread when called from a `CurrentThread` runtime.

- [x] **Unbounded timeouts / body sizes / connection caps**
  - **Location:** `crates/bebox-runtime/src/object_store.rs`, `server.rs`, `outbound.rs`, `tls.rs`
  - **Fix:** Added 10s `HttpConnector` connect timeout (`outbound.rs`); 30s request + 60s body timeouts and 64 MiB `Limited` cap on `S3ObjectStore::send_signed`; 30s request + 60s body timeouts on `forward_http_to_leader`; `MAX_CONCURRENT_CONNS = 8_192` semaphore + 10s TLS handshake timeout on main accept loop, `MAX_COMPANION_CONNS = 1_024` on companion HTTP listener, and `MAX_ADMIN_CONNS = 256` on dedicated admin listener; 30s overall body deadline on HTTP/3 `stream.recv_data()`; tuned `quinn::TransportConfig` caps (`max_concurrent_bidi_streams = 256`, `max_concurrent_uni_streams = 64`, `max_idle_timeout = 30s`).

- [x] **Blocking work on Tokio async threads (compression & `DevReloader`)**
  - **Location:** `crates/bebox-runtime/src/server.rs`, `compression.rs`, `dev.rs`
  - **Fix:** Added `MAX_COMPRESS_BYTES = 16 MiB` cap and offloaded `maybe_compress_response` onto `spawn_blocking`; moved `DevReloader::check_once()` onto `spawn_blocking` behind a `Mutex`.
  - *Note:* `static_files.rs` disk reads now run via `tokio::task::spawn_blocking` inside `RequestHost::serve_static` (bundled assets stay zero-overhead in memory).
  - *Follow-up (kept separate):* moving `acme.rs` FS I/O onto `spawn_blocking`/`tokio::fs` and deciding retry behavior for `DevReloader::last_snapshot` on transient errors.

- [x] **Cluster Raft `on_app_blob` apply failures now surface on health/status**
  - **Location:** `crates/bebox-runtime/src/cluster.rs`, `server.rs`
  - **Fix:** Added `apply_failed: Arc<AtomicBool>` on `BeboxClusterNode`, set on all `on_app_blob` apply errors (`sys_consensus` SQL/Cartridge and Single-Cluster `app_cluster` SQL), surfaced `apply_failed` in `/_bebox/status`, and made `/_bebox/health` return `503 Service Unavailable` (`ok: false, status: "degraded"`) when set.
  - *Wired in `bebox` (`dimedb 0.7.0`):* `crates/bebox-runtime/src/cluster.rs` now uses `on_app_blob_fallible` on both `sys_consensus` and Single-Cluster `app_cluster`, returning `Err` on apply failure (halting Raft apply and failing pending waiters) while also setting `apply_failed` for `/_bebox/health` (`503`) and `/_bebox/status`.

- [x] **Change-feed disconnect handling**
  - **Location:** `crates/bebox-runtime/src/engine/state.rs`, `sql_bridge.rs`
  - **Fix:** Added exponential backoff (5ms → 250ms) when Embedded `AppState::start_change_feed` disconnects while running; wrapped `AppSql::start_change_feed` in a reconnect loop that flushes stale cache entries and backs off instead of exiting permanently.

- [x] **HTTP-mode Tier 3 workers & stdio pool timeout**
  - **Location:** `crates/bebox-runtime/src/worker.rs`
  - **Fix:** Appended percent-encoded `req.query` in `invoke_http`, sent `raw_body_base64` when present, checked `content-type` case-insensitively, capped HTTP worker response body at `MAX_WORKER_LINE_BYTES` (with timeout), preserved binary bodies via `body_base64`, fixed `CurrentThread` deadlock, and passed caller `timeout_ms` to `checkout_stdio`.
  - *Done:* reused unchanged HTTP `SupervisedWorker` instances across hot-swaps via `WorkerRuntime::from_configs_reusing` (keyed by `(name, WorkerConfig)` when `url` is set) and added bounded TCP readiness polling with early-exit detection in `ensure_http_child`. *(Also replaced per-request stdio watchdog OS threads with one global shared `bebox-worker-watchdog` timer thread in `worker.rs`.)*

- [x] **Scheduler edge cases**
  - **Location:** `crates/bebox-runtime/src/scheduler.rs`, `crates/bebox-core/src/system_db.rs`
  - **Fix:** Passed `cron_avail` budget into `evaluate_due_crons` so direct crons are not claimed while `cron_sem` is saturated; made `AdvanceCron` (`fire == false`) `next_run_ms` updates monotonic; pruned removed queue names from `queue_sems`.
  - *Note:* replaced `queue_sems` with exact per-queue `queue_in_flight` atomic counters + RAII guards so hot-swaps that raise or lower `jcfg.concurrency` preserve exact in-flight permit accounting.

- [x] **Expired route deadline grants full `js_cap`**
  - **Location:** `crates/bebox-runtime/src/engine/pipeline_host.rs`
  - **Fix:** Returned `504` immediately when `rem.is_zero()` instead of granting `Some(js_cap)`.

- [x] **`LocalFsObjectStore` races, symlink escape, unsigned presign, encryption downgrade & S3 XML**
  - **Location:** `crates/bebox-runtime/src/object_store.rs`
  - **Fix:** Used unique `.bebox_tmp_<pid>_<ns>_<seq>` temp files with `create_new(true)` + `sync_all()`; canonicalized target/ancestor/parent paths inside `canon_root`; HMAC-signed local presigned URLs; rejected unencrypted `BBXBK01` envelopes when `key.is_some()`; scoped S3 XML `<Key>` extraction to `<Contents>` blocks and unescaped `&amp;` last; replaced TOCTOU in `SimObjectStore::put` with CAS loop.

- [x] **Single-node `sql_query` SSI conflict retry on `apply_replication_frame`**
  - **Location:** `crates/bebox-runtime/src/sql_bridge.rs`
  - **Fix:** Retried `apply_replication_frame(0, &frame)` on `is_ssi_conflict_err` in `run_sql_json_with_wal` when `capture_wal = true`.
  - *Note:* single-node `multi_commit` now atomically stages prepared SQL frames to `<project_root>/.bebox/pending_sql/{request_id}.frame` before executing `[state]`, removes them once applied/rejected, and replays any committed (`state == "applied"`) leftover frame on startup in `BeboxEngine::recover_pending_sql_frames`.

- [x] **Branch `sql_tx_commit` `dedupe_key` check & per-branch `inflight_idem`**
  - **Location:** `crates/bebox-runtime/src/engine/cap_host.rs`, `branch.rs`, `engine/dispatch.rs`, `engine/pipeline_host.rs`
  - **Fix:** Deduplicated `staged_jobs` against `br.outbox.jobs` by `(queue, dedupe_key)` on branch `sql_tx_commit`, and added per-branch `inflight_idem: Mutex<HashSet<String>>` wired into `InflightIdemGuard` to reject concurrent duplicate branch `Idempotency-Key` requests with `409`.
  - *Wired in `bebox` (`rodedb 0.3.0`):* `crates/bebox-runtime/src/sql_bridge.rs` wraps `rodedb::TxCheckpoint` as `AppTxCheckpoint`, and `RequestCapHost` tracks `shadow_tx_checkpoints` so `sql_tx_rollback` in shadow mode restores only that transaction's savepoint without discarding unrelated shadow writes.

- [x] **`stream_write` can block handler thread past `exec_timeout_ms`**
  - **Location:** `crates/bebox-runtime/src/engine/cap_host.rs`
  - **Fix:** Replaced unbounded `blocking_send` with a 10s timed `tx.send` on multi-thread Tokio (and non-blocking `try_send` on `CurrentThread`).

- [x] **ACME persistence, domain check, wildcard SANs, URL scheme, `Retry-After` & X.509 validation**
  - **Location:** `crates/bebox-runtime/src/acme.rs`
  - **Fix:** Added RFC 6125 single-label wildcard matching to `covers_domains`, validated `covers_domains` on newly issued certs before persisting/swapping, persisted atomically *before* swapping live, propagated `swap_pem` errors on cached reload, enforced `https://` (allowing loopback `http://` for local test servers) via `validate_acme_url` across directory/order/authz/challenge/finalize/cert URLs, honored `Retry-After` during order polling, rejected non-ASCII X.509 times before slicing, and validated exact calendar days-in-month (including leap years) in `days_from_civil`.

- [x] **`SystemDb` concurrency, eviction & validation gaps**
  - **Location:** `crates/bebox-core/src/system_db.rs`
  - **Fix:** Inserted `wal_buffer` frames ordered by `meta_seq`; serialized `revoke_key`/`unrevoke_key` fast-path updates under `revocation_lock`; validated `state.cartridges.contains_key(version)` in `ActivateCartridge` (propagating `Bool(false)` as `Err` from `set_active_cartridge`); skipped active (non-terminal) workflow entries when evicting `journal` and `wf:*` `workflow_versions` rows at `MAX_SYSTEM_ROWS`.
  - *Note on `SystemDb` clock:* every domain command already accepts `now_ms: u64` explicitly; the single `SystemTime::now()` call (`current_unix_ms()`) is strictly for `dimedb`'s wall-clock UUIDv7 `retry_window_ms` comparison and cannot be replaced with a backdated `SimClock` without changing `dimedb` (`0.6.0`).

- [x] **`DynamicCertResolver` torn reads (HTTP/3 parity refactor tracked separately)**
  - **Location:** `crates/bebox-runtime/src/tls.rs`
  - **Fix:** Combined `CertifiedKey` and `cert_pem` under a single `RwLock<(Arc<CertifiedKey>, String)>` (poison-safe), and stripped `x-bebox-forwarded-nonce` in HTTP/3.
  - *Note:* TCP (HTTP/1.1, HTTP/2) and HTTP/3 (QUIC) now share the single `server::serve_buffered_unified` pipeline (metrics, access logs, HSTS/`Alt-Svc`, compression, disk streaming, ACME HTTP-01, admin `/_bebox/*`, `X-Bebox-Branch` CoW routing & SSE/WS rejection, Raft follower→leader forwarding, and graceful shutdown), while `TlsRuntime::start_http3` stays backwards-compatible via `new_minimal_server_state`.

- [x] **`X-Bebox-Branch` ignored on SSE/WS; silent SSE lag drop**
  - **Location:** `crates/bebox-runtime/src/server.rs`
  - **Fix:** Explicitly rejected `X-Bebox-Branch` with `400 Bad Request` on `[[stream]]` SSE and `[[ws]]` WebSocket endpoints, and logged + emitted `event: lagged` (`{"dropped":N}`) on `RecvError::Lagged` in both SQL and `[state]` SSE loops.

---

## Section 4 — Protocol, Parser & SDK Parity Fixes

- [x] **`Accept-Encoding` `q=NaN` & `Vary` header truncation** — `crates/bebox-runtime/src/compression.rs`
  - **Fix:** Rejected non-finite / out-of-range qvalues (`parsed.is_finite() && (0.0..=1.0).contains(&parsed)`) and merged across all `headers.get_all(header::VARY)` header lines.
- [x] **RFC 9110 `If-None-Match` / `If-Range` bugs & disk ETag caching** — `crates/bebox-runtime/src/static_files.rs`
  - **Fix:** Made `if_none_match_matches` compare opaque tags bidirectionally across weak/strong validators, rejected weak ETags in `If-Range` per RFC 9110 §13.1.5, and cached computed SHA-256 ETags for disk-backed files (`<= 2 MiB`) by `(path, len, mtime_ns)` in a bounded 4,096-entry cache.
- [x] **WebSocket RFC 6455 handshake validation, query decoding, `Pong` timeout, random IDs, room caps, zero-copy fanout & poison-safe hub** — `crates/bebox-runtime/src/server.rs`, `ws.rs`, `engine/cap_host.rs`
  - **Fix:** Validated `Connection: upgrade`, `Sec-WebSocket-Version: 13`, and 16-byte decoded `Sec-WebSocket-Key`; reused `decode_query_pairs` for WS query params; tracked `awaiting_pong` to close half-open connections; generated CSPRNG connection IDs; switched `BeboxWsHub` locks to poison-safe `.unwrap_or_else(|e| e.into_inner())`; enforced room caps (`MAX_WS_ROOMS = 16_384`, `MAX_WS_ROOMS_PER_CONN = 128`, `MAX_WS_ROOM_MEMBERS = 4_096`); converted `WsOutboundCommand` to `Arc<str>`/`Bytes` for zero-copy broadcast fanout; warned on `TrySendError::Full` lag drops.
- [x] **UTF-8 slice panics & calendar date validation in `parse_x509_time` and `parse_pitr_timestamp_ms`** — `crates/bebox-runtime/src/acme.rs`, `backup.rs`
  - **Fix:** Added `is_ascii()` checks before byte slicing and validated exact calendar days-in-month (including leap years) in both parsers.
- [x] **Outbound mixed percent-encoded traversal** — `crates/bebox-runtime/src/outbound.rs`
  - **Fix:** Rejected encoded path separators (`%2f`, `%5c`) and decoded `%2e`/`%2E` before checking `..` segments.
  - *Done:* preserved multi-value duplicate HTTP headers (`Set-Cookie`, `Link`) via `multi_headers: Vec<(String, String)>` on `HandlerResponse` and `OutboundResponse` (wired through `outbound.rs`, `worker.rs`, `pipeline_host.rs`, and Rust/Python/Go SDKs) while keeping `headers: BTreeMap<String, String>` backwards-compatible.
- [x] **`sql.tx` retries on any `"conflict"` substring across runtimes/SDKs** — `crates/bebox-runtime/src/engine/cap_host.rs`, `js.rs`, `sql_bridge.rs`, `sdk/rust/src/lib.rs`, `sdk/python/bebox/__init__.py`, `sdk/go/bebox.go`, `sdk/python/tests/test_bebox.py`
  - **Fix:** Prefixed host SSI conflict errors with `[SSI_CONFLICT]` in `sql_tx_query`/`sql_tx_commit` and updated JS, Rust, Python, and Go `sql.tx` retry loops to match `[SSI_CONFLICT]` rather than any substring containing `"conflict"`.
- [x] **SDK correctness & parity updates:**
  - Go (`sdk/go/host_wasm.go`, `bebox.go`): called `clear(pinnedBuffers)` in `beboxReset()`; added `RawBodyBase64` (`RawBodyBytes`/`RawBodyText`), `BodyBase64` (`Bytes`/`BytesWithContentType` & `OutboundResponse.Bytes`), `BodyText`/`BodyBase64` on `OutboundRequest`, `BlobsClient`, `WsClient`, `JobsClient`, `WorkflowsClient`, `WorkflowRunContext`, `SQLTx.Enqueue`, `Context.FetchAll`, `MultiHeaders`/`AppendHeader`, and streaming (`FetchStreamOpen`, `OutboundStream`, `StreamStart`, `StreamWrite`, `StreamWriteBytes`, `StreamClose`).
  - Python (`sdk/python/bebox/__init__.py`): recognized `"body_base64" in res` in `dispatch()`, exported all clients + `bytes_response` + `OutboundStream` + `WorkflowRunContext` in `__all__`, and added `WorkflowRunContext` (`ctx.workflow.sleep`/`wait_event`), `SqlTx.enqueue()`, `body_text`/`body_base64` on `fetch()`, `multi_headers`/`append_header`, and streaming (`fetch_stream_open`, `OutboundStream`, `stream_start`, `stream_write`, `stream_close`).
  - Rust (`sdk/rust/src/lib.rs`): added `HandlerResponse::bytes_with_content_type`, `HandlerResponse::append_header`/`multi_headers`, `BeboxContext::fetch_with_options` (`headers`/`body_text`/`body_base64`), `WsClient::broadcast_bytes`, and streaming (`OutboundStreamMeta`, `OutboundByteStream`, `ResponseStream`, `fetch_stream_open`, `stream`).
  - C (`sdk/c/bebox.h`) & Zig (`sdk/zig/bebox.zig`): fixed `bebox_alloc(0)` past-the-end pointer, added `bebox_reset()` stub under `BEBOX_USE_MALLOC`, and added `--export=bebox_reset` to Zig doc comment.
  - JS/TS (`sdk/js/index.d.ts`, `test.d.ts`, `crates/bebox-sim/src/runner.rs`): added missing `StateCallResult.outcome` variants and `next_cursor` on `StateClient.list`; added `toBeUndefined()` to `@bebox/test` types and runner.
- [x] **`tier0.rs` arithmetic associativity, `sanitize_ident` keywords & `boxc.rs` module collisions** — `crates/bebox-core/src/tier0.rs`, `boxc.rs`
  - **Fix:** Made `split_top_level` return the rightmost top-level match (left-associative ops); expanded `sanitize_ident` keyword list; disambiguated colliding `boxc` module idents with numeric suffixes; skipped `tier0_state.rs` when `cluster.is_some()`; logged `Tier0Engine::open` fallback errors.
- [x] **`SimCluster` `MultiCommit` ignores rejected `[state]` outcome** — `crates/bebox-sim/src/cluster.rs`
  - **Fix:** Only applied `app_blob` when `state.call_json` returned `outcome == "done"`.
- [x] **`SimBox::restart` resets `SimRng`, `SimClock::advance_ms` overflow & `json: null` drop** — `crates/bebox-sim/src/runner.rs`, `lib.rs`
  - **Fix:** Derived distinct deterministic restart seeds from `(seed, restarts)` in `sim.restart`; preserved explicit `json: null` bodies in `sim.fetch`; made `SimClock::advance_ms` saturating via CAS loop.
- [x] **`js_graph.rs` `import async` & `package.json` subpath `exports`** — `crates/bebox-core/src/config/js_graph.rs`
  - **Fix:** Guarded `export`-only keyword break with `!is_import` and consulted `package.json` `exports["./<subpath>"]` for bare subpath imports.
  - *Done:* added optional `bebox-core/js-ast` (`oxc_allocator`, `oxc_ast`, `oxc_parser`, `oxc_span` `0.161.0`, enabled by `bebox-runtime/js`) for exact AST-based import/re-export extraction (keeping the lightweight lexer fallback for slim builds without `js-ast`).
- [x] **`FsSource::list` symlink cycle stack overflow** — `crates/bebox-core/src/config/source.rs`
  - **Fix:** Tracked visited canonical directories in a `HashSet<PathBuf>` inside `collect_dir`.

---

## Section 5 — Cleanups, Performance & DX Wins

- [x] **Include `compiled.ws_routes` (and jobs/crons/workflows) via shared `CompiledBebox::all_handler_refs()` & print in CLI**
  - **Location:** `crates/bebox-core/src/config/schema.rs`, `boxc.rs`, `image.rs`, `crates/bebox-runtime/src/engine/mod.rs`, `crates/bebox/src/main.rs`
  - **Fix:** Added `CompiledBebox::all_handler_refs()` and reused it across `boxc.rs`, `image.rs`, and `initial_memory_files`. Removed the now-unused `Action` imports. Printed `[[ws]]` route counts/summaries in `bebox check` and `bebox plan`.

- [x] **Add `ObjectStore::head()`**
  - **Location:** `crates/bebox-runtime/src/object_store.rs`, `engine/cap_host.rs`
  - **Fix:** Added `ObjectStore::head(&self, key) -> Result<Option<u64>, String>` with fast implementations in `LocalFsObjectStore` (`metadata`), `SimObjectStore` (map lookup), and `S3ObjectStore` (real HTTP `HEAD`), and switched `blob_head` to use it.

- [x] **Targeted perf/lock wins**
  - **Location:** `crates/bebox-runtime/src/engine/branches.rs`, `branch.rs`, `sql_bridge.rs`, `engine/cap_host.rs`
  - **Fix:** Used `system_db.load_active_cartridge()` in `compile_branch_cartridge`; avoided acquiring a write lock in `BranchManager::reap_expired` (hit by `list`/`active_count`/metrics scrapes) when no branch is expired; bundled `BeboxBranch` cartridge fields (`slot`, `label`, `candidate`) under one `RwLock<BranchCartridgeState>`; removed dead SQL frame clones when `sql_replicator` is active.
  - *Note:* bounded aggregate per-slot QuickJS isolate pool memory (`MAX_SLOT_POOL_BYTES = 256 MiB` via `pooled_bytes`), compiled Cartridges once on `Deploy`/`Stage` via `CartridgeSlot::build_from_compiled`, shared one `HttpsClient` across all `S3ObjectStore` instances, and replaced per-runtime `bebox-wasm-epoch` threads with one global `Weak<Engine>` ticker thread.

- [x] **Add root `.dockerignore`, align `Dockerfile` / `release.yml` / `image.rs`, and pin CI tools**
  - **Location:** `.dockerignore`, `Dockerfile`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`
  - **Fix:** Added root `.dockerignore`; aligned `VOLUME ["/data"]`, `HEALTHCHECK CMD ["bebox", "healthcheck"]`, and `750` `/data` perms across `Dockerfile` and `release.yml`; pinned `typescript@5.8.3` and `build==1.2.2.post1` in `ci.yml`.

- [x] **Deduplicate `encode_base64`, `decode_base64` and `hmac_sha256`**
  - **Location:** `crates/bebox/src/main.rs`, `crates/bebox-runtime/src/server.rs`, `cluster.rs`, `branch.rs`
  - **Fix:** Reused `bebox_abi::encode_base64` in `main.rs` and `server.rs`, re-exported `bebox_abi::decode_base64` in `branch.rs`, and replaced manual `hmac_sha256` in `cluster.rs` with `ring::hmac`.
  - *Note:* `DirArchive` now writes compact little-endian binary framing (`BBXDIR01`) with backwards-compatible legacy JSON decoding (`backup.rs`), and `server.rs` (3,311 lines) has been split into `server/{mod,companion,admin,streams,ws}.rs`.
  - *Done:* extracted shared `build_admin_https_client` helper (`crates/bebox/src/main.rs`) and shared `synthesize_preflight_route` helper for `[[stream]]`/`[[ws]]` (`crates/bebox-core/src/config/mod.rs`); replaced the `sh -s` installer pipe in `bebox upgrade` with native Rust download, `sha2` SHA-256 verification, optional `gh attestation verify`, pure-Rust `.tar.gz` extraction (`flate2`), and atomic `0o755` + `rename` install; moved `acme.rs` FS I/O onto `tokio::task::spawn_blocking`.

- [x] **Small UX/correctness polish**
  - Rejected empty `state_table = ""` / `sql_table = ""` and required `path.starts_with('/')` on `[[stream]]` (`config/mod.rs`).
  - Rejected empty `{}` param names in `WsRoute::match_path` (`config/schema.rs`).
  - Used `usize::try_from` in `SimDisk::zero_range` (`sim_dir.rs`).
  - Sanitized/lowercased `tag` in `docker build -t` hint, added `promote` to `bebox branch` help/error text, explained 0-match `--filter` in `bebox test`, and added `--ca-cert`/`--insecure` to `backup now` reusing `send_admin_branch_req` (`main.rs`).
  - Fixed `scaffold.rs` `onAuditJob` PK reuse by computing `MAX(id) + 1` inside `ctx.sql.tx`.
  - Fixed `WorkerRuntime::worker_for_file` to match longest extension suffix (`worker.rs`).
  - Fixed redundant `sink.started` check (`dispatch.rs:769`) and logged `write_guest_allocated` errors (`wasm.rs:592`).
  - Fixed Go worker build stage command hardcoding (`image.rs`), batched `delete_outbox` into a single `DELETE ... WHERE id IN (...)` transaction/proposal (`sql_bridge.rs`), preserved `u64 > i64::MAX` losslessly as string in `json_to_rode_json` (`sql_bridge.rs`), recorded live/readonly `fetch_stream_open` calls in `br.outbox.outbound_calls` (`cap_host.rs`), handled `workflow_wait_event` `Some(0)` as immediate timeout (`cap_host.rs`), capped `open_outbound_streams` at 32 per request (`cap_host.rs`), bounded `state_wal_history` at 50,000 entries (`deploy.rs`), and retained unknown-queue outbox entries instead of deleting them (`dispatch.rs`).
  - *Note on `docs/reference.md:69`:* that table is strictly the `{env.VAR}` expansion allowlist (integer `max_object_bytes` and bool `force_path_style` are already documented in the detailed `[blobs.<name>]` table at line 714).
  - *Done:* persisted custom `content_type` for `blob_put`/`blob_get`/`blob_head` across `LocalFsObjectStore` (`.bebox_meta/` sidecars hidden from `list()` and deleted on `delete()`), `SimObjectStore`, `S3ObjectStore` (SigV4-signed `content-type` header), and `BeboxBranch` (`blob_content_types` CoW overlay).
  - *Deferred until user demand:* follower forwarding vs node-local for read-only `GET /_bebox/jobs`, `/crons`, `/workflows`, `/backup/status`; `DevReloader::last_snapshot` retry behavior on transient errors; `shadow_pair` MVCC pin timing (`dispatch.rs`); `RequestHost::background` inline await (`pipeline_host.rs`); optional `SystemDb` `request_id` clock (low value).
