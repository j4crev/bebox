# `bebox` Roadmap & TODO

Tracks upcoming engineering initiatives for `bebox`.

---

## Milestone 5: Transactional Queues, Crons, and Durable Workflows

Brings background execution, recurring schedules, atomic transactional outbox, and multi-step durable workflows directly into the single `bebox` binary—eliminating external Redis/BullMQ, SQS, Cron daemons, Inngest, and Temporal while preserving full `bebox-sim` determinism and Raft RPO=0 replication.

### Goals & Design

1. **Unified `bebox.toml` Configuration (`bebox-core`)**
   - `[[job]]` — background queue consumer (`name`, `handler`, `max_retries`, `backoff_ms`, `max_backoff_ms`, `timeout_ms`, `concurrency`, `dedupe_ttl_ms`).
   - `[[cron]]` — recurring UTC schedule (`name`, `schedule` supporting 5-field UTC cron + `@hourly`/`@daily`/`@weekly`/`@every <dur>`, targeting `handler`, `job`, or `workflow`, `misfire = "skip" | "catch_up"`, `enabled`).
   - `[[workflow]]` — multi-step replay-based durable workflow (`name`, `handler`, `max_retries`, `backoff_ms`, `max_backoff_ms`, `timeout_ms`), version-pinned to the `CartridgeSlot` generation that started it.
   - Static validation in `bebox check`, plan display in `bebox plan`, Cartridge bundling in `bebox pack`, and `boxc` native handler support.

2. **Durable State Machine in `SystemDb` (`bebox-core`)**
   - Replicates over the existing `SystemDb` WAL / multi-node TCP Raft `ConsensusNode<SystemProgram>` (RPO=0):
     - `jobs` & `job_dedupe`: durable job records (`Pending`, `Running`, `Done`, `Dead` DLQ), delayed `run_at_ms`, idempotent deduplication keys, lease expiration (`lease_until_ms`), exponential backoff, and pinned `cartridge_version`.
     - `crons`: durable watermarks (`last_fired_ms`, `next_run_ms`, run counts, last error) so restarts and Raft leader failovers never double-fire.
     - `workflows` & `workflow_events`: durable workflow runs (`Running`, `Sleeping`, `WaitingEvent`, `Completed`, `Failed`, `Cancelled`), wake deadlines, and buffered external event payloads (eliminating signal-vs-suspend races inside `SystemProgram::check`).

3. **Native Atomic Transactional Outbox (`bebox-runtime` + `rodedb`)**
   - `tx.enqueue(queue, payload, opts)` inside `ctx.sql.tx(...)` writes to an internal `__bebox_outbox` table inside the exact same `rodedb` SSI transaction (excluded from user `diff_catalogs` and `[[stream]]` wildcards).
   - Rollbacks and SSI conflict retries automatically discard uncommitted jobs; commits atomically persist the SQL writes and outbox record together, then flush idempotently into `SystemDb` (with automatic startup/failover crash-recovery drain).

4. **Unified `BoxHost` ABI & Polyglot SDKs (`bebox-abi`, `bebox-runtime`, `sdk/*`)**
   - `ctx.jobs`: `enqueue(queue, payload, opts)`, `get(jobId)`, `cancel(jobId)`.
   - `tx.enqueue(queue, payload, opts)` inside `ctx.sql.tx(...)`.
   - `ctx.workflows`: `start(name, input, opts)`, `get(workflowId)`, `signal(workflowId, event, payload)`, `cancel(workflowId)`.
   - `ctx.workflow` (inside a workflow handler): `sleep(step, durationMs)`, `waitEvent(event, opts)` layered on `ctx.journal(step, fn)` for crash-safe deterministic replay across JS/TS, Wasm (Rust/Go/Zig/C), and native Rust.

5. **Leader-Guarded Scheduler Loop & Admin Control Plane (`bebox-runtime`)**
   - Single-node and Raft cluster-safe scheduler: in `[cluster]` mode, only the `SystemDb` Raft leader ticks crons, claims due jobs/workflows, and drains outbox entries; failover transfers ownership cleanly with RPO=0.
   - Admin endpoints under `/_bebox/`: inspect jobs/crons/workflows, retry dead-letter jobs, trigger/signal workflows.

6. **Deterministic Simulation (`bebox-sim`) & End-to-End Verification**
   - `SimBox::tick()` and `SimBox::advance_and_drain(ms)` advance virtual time (`SimClock`) and drive crons, backoff retries, workflow sleeps, event timeouts, outbox crash recovery, and Cartridge v1→v2 version-pinned workflows deterministically from a single `u64` seed.

### Implementation Checklist

- [x] `bebox-core`: `[[job]]`, `[[cron]]`, `[[workflow]]` config structs, 5-field UTC cron parser, `bebox check` / `bebox plan` / `pack_cartridge` wiring.
- [x] `bebox-abi`: `BoxHost` methods and `dispatch_host_op` handlers for `jobs.*`, `sql.tx.enqueue`, and `workflows.*` / `workflow.*`.
- [x] `bebox-core`: `SystemDb` durable tables & commands for jobs, dedupe, leases, crons, workflows, and buffered workflow events.
- [x] `bebox-runtime`: `AppSql` `__bebox_outbox` transactional outbox + crash-recovery drain + `RequestCapHost` wiring.
- [x] `bebox-runtime`: Scheduler tick engine, background Tokio loop, Raft leader guard, and `/_bebox/*` admin endpoints.
- [x] `bebox-runtime` + `sdk/*` + `boxc`: QuickJS `ctx.jobs` / `ctx.workflows` / `ctx.workflow` / `tx.enqueue`, `@bebox/sdk` TypeScript types, `bebox-sdk` Rust helpers, `boxc` native handler fusion.
- [x] `bebox-sim`: Virtual-clock scheduler drivers and comprehensive end-to-end + crash-restart + Raft failover test suite.

---

## Next Up (Milestone 6): Built-In S3/R2 Continuous WAL & Snapshot Streaming + Point-in-Time Recovery (PITR)

> **Footnote — Planned Follow-Up:** Once Milestone 5 lands, the next milestone will add Litestream-style continuous backup and Point-in-Time Recovery (PITR) directly into `bebox` for `[state]` (`dimedb`), `[sql]` (`rodedb`), and `SystemDb` (including queued jobs, cron watermarks, and in-flight workflows):
> - Declarative `[backup]` config targeting any S3-compatible object store (Cloudflare R2, AWS S3, Tigris, MinIO).
> - Continuous async streaming of `dimedb` WAL/sliced snapshots, `rodedb` `RODERP01` replication frames/CoW snapshots, and `SystemDb` WAL segments with configurable retention & encryption.
> - CLI recovery and branching workflows: `bebox restore --to <timestamp>` for Point-in-Time Recovery onto a fresh container/host (automatically resuming in-flight workflows and pending jobs) and instant CoW snapshot branching for preview/staging environments and `bebox sim` replay.
