# Ephemeral Copy-on-Write Branches

`bebox` lets you fork a live running backend—its `[state]` (`dimedb`) ledger, its `[sql]` (`rodedb`) relational/full-text/vector database, its `[[sql.mirror]]` projections, its virtual clock, and even a per-branch candidate Cartridge (code + schema changes)—in **microseconds** with **O(Δ) memory**, completely isolated from production traffic and from other branches.

This unlocks workflows that are impractical or prohibitively expensive with separate containers or cloud database forks:

- **AI Agent Swarms & Parallel Eval Sandboxes:** Bulk-fork 100+ isolated copies of your live backend in under a millisecond against one shared immutable snapshot. Each agent runs full read-modify-write HTTP or `/mcp` flows against real data with zero fsync overhead and zero risk to production, then inspects the exact structured `diff` and tears the branch down.
- **Per-Branch Candidate Cartridges (PR Previews & Agent Code Verification):** Attach a modified `.cartridge` bundle or inline file patch (e.g., an edited TypeScript handler + additive `schema.sql` column/index) to a single branch, run tests against forked live data, and hot-swap patches on that branch without touching production or sibling branches.
- **Branch-of-a-Branch Checkpoints & Virtual Clocks:** Fork a child branch from an existing branch to explore alternative decision trees, and advance a branch's virtual clock (`advance-clock`) to test expirations or time-dependent rules instantaneously.

---

## How It Works

Each ephemeral branch (`BeboxBranch`) is a lightweight in-memory handle pinned to immutable point-in-time snapshots:

| Subsystem | Isolation Mechanism |
| :--- | :--- |
| **`[state]` (`dimedb`)** | `CowBTreeMap::fork_overlay()` pins the live B-tree root strictly read-only without copying pages or stealing `writer_id`, layering a tiny mutable `overlay` B-tree (`O(Δ)` memory) for all branch puts/deletes and secondary index updates. Zero WAL fsyncs. |
| **`[sql]` (`rodedb`)** | Pins a refcounted `StoreSnapshot` + per-branch `Arc<BTreeMap<Vec<u8>, Option<Vec<u8>>>>` overlay and branch-local `Catalog`. Supports multi-request ACID transactions, B-tree/BM25/vector index queries, and additive branch-local DDL (`CREATE TABLE`, `ALTER TABLE ADD COLUMN`, `CREATE INDEX`). Zero WAL fsyncs. |
| **`[[sql.mirror]]`** | Branch `[state]` writes synchronously update matching mirrored `[sql]` tables inside the same branch overlay, keeping `[state]` and `[sql]` consistent inside every branch. |
| **`[blobs.<name>]`** | Per-branch in-memory Copy-on-Write blob overlay (`(bucket, key) -> Some(bytes) | None` tombstone) tracked against `max_overlay_mb` and inherited automatically by nested branch forks (`from_branch`), so branch uploads and deletes never touch production disk or S3/R2 buckets. |
| **Candidate Cartridge** | Optional per-branch `CartridgeSlot` compiled from a `.cartridge` bundle and/or inline file overrides, assigned an isolated high version slot (`>= 1_000_000`) so PKU secrets, routes, handlers, and schemas never collide with production. |
| **HTTP Cache & Idempotency** | Branch requests bypass the live `ReadSetCache` and store `Idempotency-Key` replays in a branch-local map instead of production `SystemDb`. |
| **Side Effects (`[outbound.*]`, Jobs, Workflows)** | Governed by per-branch outbound policy (`block` by default, `mock`, `readonly`, or `live`). `ctx.jobs.enqueue` and `ctx.workflows.start` never touch production `SystemDb`—they are recorded in the branch's inspectable `outbox`. Tier 3 `[workers.*]` subprocesses are blocked by default unless opted in (`allow_workers = true`). |
| **Cluster Mode (`[cluster]`)** | Branches are **node-local**, allowing followers and leaders alike to host branches horizontally. Cluster branch IDs carry an owner prefix (`n{node_id}_{hex}`), so requests to any node targeting a branch on another peer are transparently forwarded to the owning node. |

---

## Configuration (`[branches]`)

Ephemeral branches are enabled by default with conservative memory, TTL, and outbound guardrails. Customize them in `bebox.toml`:

```toml
[branches]
enabled                   = true
max_active                = 128      # maximum simultaneous branches on this node
default_ttl_secs          = 900      # default TTL (15m) if omitted by caller
max_ttl_secs              = 3600     # upper bound on caller-requested TTL (1h)
max_overlay_mb            = 32       # per-branch CoW overlay cap (MiB)
max_total_overlay_mb      = 512      # node-wide aggregate overlay cap (MiB)
allow_candidate_cartridge = true     # allow per-branch .cartridge / inline file patches
default_outbound          = "block"  # "block" | "mock" | "readonly" | "live"
```

Because pinned `rodedb` snapshots hold CoW pages until released, expired branches are automatically reaped by the background scheduler on every node (both leaders and followers) as well as lazily on access.

---

## Security & Authentication

- **Control Plane (`/_bebox/branches*`):** Protected by your `[admin]` credentials (`Authorization: Bearer <token>`), matching all other `/_bebox/*` endpoints.
- **Data Plane (`X-Bebox-Branch`):** Every branch receives a high-entropy capability token (`bbx_br_...`) returned once at creation time. Any HTTP or `/mcp` request carrying `X-Bebox-Branch: <id>` **must** present either:
  1. `X-Bebox-Branch-Token: <token>` matching that branch's token, **or**
  2. Valid `[admin]` credentials.
  Public unauthenticated callers cannot target or probe branches (`401 Unauthorized`).
- **Route Auth Still Enforced:** Branch requests still run through the full `unsworn` gateway pipeline (route `[auth.*]`, validation, CORS, policies, revocation checks).
- **Safe Defaults:** Outbound HTTP defaults to `block` and Tier 3 subprocess workers are disabled unless `allow_workers: true` is explicitly passed. Candidate Cartridges cannot add or modify `[workers.*]` unless `[admin].allow_dynamic_workers = true`.

---

## HTTP Control-Plane API

All endpoints below require `[admin]` authorization.

### 1. Create One or Bulk-Fork Many Branches (`POST /_bebox/branches`)

```bash
curl -s -X POST http://127.0.0.1:8080/_bebox/branches \
  -H "Authorization: Bearer $BEBOX_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "count": 10,
    "ttl_secs": 300,
    "outbound": "block"
  }'
```

Request fields (all optional):

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `count` | integer | `1` | Bulk-fork `N` sibling branches sharing one base `[state]` + `[sql]` snapshot. |
| `from_branch` | string | none | Fork a child branch from an existing active branch (branch-of-a-branch). |
| `ttl_secs` | integer | `default_ttl_secs` | Lifetime in seconds (clamped to `max_ttl_secs`). |
| `max_overlay_mb` | integer | `max_overlay_mb` | Per-branch CoW overlay cap in MiB. |
| `outbound` | string | `default_outbound` | `"block"`, `"mock"`, `"readonly"` (`GET`/`HEAD` only), or `"live"`. |
| `mocks` | array | `[]` | Mock rules when `outbound == "mock"`: `{ service, method?, path_prefix?, status?, headers?, body? }`. |
| `allow_workers` | bool | `false` | Opt-in to allow Tier 3 `[workers.*]` subprocess execution inside the branch. |
| `cartridge_version` | integer | none | Pin an already-loaded Cartridge version (e.g. a staged shadow version). |
| `cartridge_base64` | string | none | Base64-encoded `.cartridge` bundle to run exclusively on the new branch(es). |
| `files` | object | `{}` | Map of relative project paths to file contents (e.g. `{ "handlers/wallet.ts": "..." }`) layered over the active project/cartridge. |
| `allow_breaking_ddl` | bool | `false` | Allow breaking `[sql]` schema changes in a candidate Cartridge on this branch. |

Response (`201 Created`): returns `branches` (array of `BranchSummary`, each including its one-time `token`), plus top-level `branch` when `count == 1`.

### 2. Route Requests to a Branch (`X-Bebox-Branch`)

Send normal HTTP or `/mcp` requests with `X-Bebox-Branch` and `X-Bebox-Branch-Token`:

```bash
curl -s -X POST http://127.0.0.1:8080/orders \
  -H "X-Bebox-Branch: br_0123456789abcdef" \
  -H "X-Bebox-Branch-Token: bbx_br_..." \
  -H "X-Api-Key: user-key" \
  -H "Content-Type: application/json" \
  -d '{"order_id": 1, "amount": 50}'
```

Every branch response is stamped with `X-Bebox-Branch: <id>`.

### 3. Inspect Diff & Side-Effect Outbox (`GET /_bebox/branches/{id}/diff`)

Returns every net `[state]` put/delete, every net `[sql]` row put/delete (with previous values), and every recorded job, workflow, and outbound call in `O(Δ)` time:

```json
{
  "id": "br_0123456789abcdef",
  "cartridge": "candidate:patch-b1000000",
  "overlay_bytes": 4120,
  "state": { "base_seq": 42, "seq": 43, "tables": { "accounts": { "puts": [...], "deletes": [] } } },
  "sql": { "base_seq": 10, "seq": 11, "tables": { "orders": { "puts": [...], "deletes": [] } } },
  "outbox": { "jobs": [...], "workflows": [...], "outbound_calls": [...] }
}
```

### 4. Hot-Swap a Candidate Cartridge on an Existing Branch (`POST /_bebox/branches/{id}/cartridge`)

Update code or schema on a single branch while preserving all `[state]` and `[sql]` mutations accumulated in that branch so far:

```bash
curl -s -X POST http://127.0.0.1:8080/_bebox/branches/$BRANCH_ID/cartridge \
  -H "Authorization: Bearer $BEBOX_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "files": { "handlers/wallet.ts": "export function ..." } }'
```

You can also `POST` raw `.cartridge` bytes directly with `Content-Type: application/octet-stream`.

### 5. Advance Virtual Clock, List, Inspect, & Delete

- `POST /_bebox/branches/{id}/advance-clock` — body `{ "delta_ms": 3600000 }` shifts `ctx.nowMs()` and `dimedb` timestamps for this branch only.
- `GET /_bebox/branches` — list active branches and aggregate `total_overlay_bytes`.
- `GET /_bebox/branches/{id}` — inspect one branch's metadata and overlay size.
- `DELETE /_bebox/branches/{id}` — destroy the branch and release its snapshot pins immediately.

---

## CLI Usage (`bebox branch`)

```bash
# Fork 1 branch (or bulk-fork 100 sibling branches)
bebox branch create --url http://127.0.0.1:8080 --count 10 --ttl 300

# Fork a branch with a local file override (candidate Cartridge)
bebox branch create --url http://127.0.0.1:8080 \
  --file handlers/wallet.ts=./handlers/wallet.ts \
  --file schema.sql=./schema.sql

# Or attach a pre-packed .cartridge bundle
bebox branch create --url http://127.0.0.1:8080 --cartridge ./candidate.cartridge

# List, inspect, diff, hot-swap code, promote candidate Cartridge, shift virtual clock, and delete
bebox branch ls --url http://127.0.0.1:8080
bebox branch inspect $BRANCH_ID --url http://127.0.0.1:8080
bebox branch diff $BRANCH_ID --url http://127.0.0.1:8080
bebox branch cartridge $BRANCH_ID --file handlers/wallet.ts=./handlers/wallet.ts --url http://127.0.0.1:8080
bebox branch promote $BRANCH_ID --shadow --url http://127.0.0.1:8080
bebox branch promote $BRANCH_ID --delete-branch --url http://127.0.0.1:8080
bebox branch advance-clock $BRANCH_ID 60000 --url http://127.0.0.1:8080
bebox branch rm $BRANCH_ID --url http://127.0.0.1:8080
```

---

## Promoting a Verified Candidate Cartridge

Once a per-branch candidate Cartridge (attached at branch creation or via `POST /_bebox/branches/{id}/cartridge`) passes verification, promote it directly to production or live shadow via `POST /_bebox/branches/{id}/promote` (or `bebox branch promote <id>`):

```bash
# Stage and enable as live shadow traffic first (active version stays unchanged)
curl -X POST http://127.0.0.1:8080/_bebox/branches/$BRANCH_ID/promote \
  -H "Authorization: Bearer $BEBOX_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "target": "shadow" }'

# Or activate live immediately and clean up the ephemeral branch
curl -X POST http://127.0.0.1:8080/_bebox/branches/$BRANCH_ID/promote \
  -H "Authorization: Bearer $BEBOX_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "target": "live", "allow_looser": false, "delete_branch": true }'
```

Promotion deploys **code and schema only** (`CartridgeOp::Deploy` or `CartridgeOp::Stage` + `CartridgeOp::SetShadow`), runs the exact same `unsworn` policy diff and SQL schema safety checks as `/_bebox/deploy`, replicates via Raft when clustered, and **never** merges the branch's isolated data overlay into production.

---

## Opt-in MCP-Native Branch Tools (`[branches.mcp]`)

When `[mcp]` is enabled in `bebox.toml`, you can opt into exposing ephemeral CoW branch lifecycle tools directly on `/mcp` so AI agents can fork, run isolated tool passes, diff, and tear down sandboxes autonomously:

```toml
[branches]
enabled = true

[branches.mcp]
enabled         = true
auth            = { scheme = "oauth", scopes = ["branches:write"] } # optional per-tool override
allow_cartridge = false   # keep false unless agents should test code/schema patches over MCP
max_batch_calls = 64      # max sequential calls per batched `branch_call`
```

Synthesized MCP tools (discovered via `tools/list` when permitted by caller scopes):

| Tool | Description |
| :--- | :--- |
| `branch_create` | Fork 1 or `count` isolated CoW branches (`from_branch`, `ttl_secs`, `outbound`, `mocks`; plus `cartridge_base64`/`files` when `allow_cartridge = true`). |
| `branch_call` | Invoke either a single inner MCP tool (`{ branch_id, branch_token, tool, arguments }`) **or** an ordered sequential batch (`{ branch_id, branch_token, calls: [{ tool, arguments }, ...], stop_on_error?: bool }`) inside the branch in one round-trip. Caller auth headers and inner tool scopes are preserved on every call. |
| `branch_diff` | Return the structured `[state]`, `[sql]`, and outbox diff for the branch (`read_only = true`). |
| `branch_rm` | Destroy the branch immediately and release its snapshot pins (`destructive = true`). |
| `branch_cartridge` | *(Only when `allow_cartridge = true`)* Hot-swap a candidate `.cartridge` or `files` override onto the branch. |

### Batched `branch_call` Example

Multi-step agent passes (such as running 13 `learn` + 5 `codify` + 2 `recall` calls to test a workflow against live data) execute sequentially inside one isolated branch in a single LLM tool-call round-trip:

```json
{
  "branch_id": "br_01...",
  "branch_token": "bbx_br_...",
  "stop_on_error": false,
  "calls": [
    { "tool": "learn", "arguments": { "id": 1, "topic": "retro", "fact": "..." } },
    { "tool": "codify", "arguments": { "id": 1, "name": "rule_1", "body": "..." } },
    { "tool": "recall", "arguments": {} }
  ]
}
```

> **Note:** Offline PITR backup materialization (`bebox branch <name> --to <timestamp>`) continues to work unchanged for restoring S3/R2 snapshots into `.bebox/branches/<name>`.
