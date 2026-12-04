# `order-workflows` — Transactional Queues, Crons & Durable Workflows Example

Demonstrates `bebox`'s built-in background execution primitives with zero external Redis, SQS, Cron daemon, or Temporal server:

- **Atomic SQL Transactional Outbox (`tx.enqueue`):** `POST /orders` inserts an order in `[sql]` (`rodedb`) and stages a `send_receipt` job inside the same SSI transaction.
- **Durable Background Queue (`[[job]]`):** `send_receipt` processes queued jobs with deduplication, retries, exponential backoff, and dead-letter recovery.
- **Recurring UTC Schedule (`[[cron]]`):** `order_digest` (`@every 30s`) snapshots order counts into `[sql]` (leader-only in `[cluster]` mode).
- **Multi-Step Durable Workflow (`[[workflow]]`):** `order_approval` combines `ctx.journal(...)`, `ctx.workflow.sleep("grace_period", "5s")`, and `ctx.workflow.waitEvent("approved", { timeout: "5m" })` with version-pinned Cartridge replay.

## Try It

```bash
cd examples/order-workflows

# Validate config, SQL schema, jobs, crons, and workflows
bebox check

# Inspect unified security, SQL, job, cron, and workflow plan
bebox plan

# Start in live-reload dev mode
bebox dev
```

In another terminal:

```bash
# 1. Create an order (atomically commits SQL row + enqueues `send_receipt` job!)
curl -s -X POST http://127.0.0.1:8080/orders \
  -H "x-api-key: dev-key" -H "content-type: application/json" \
  -d '{"id": 1, "customer": "alice", "total_cents": 15000}'

# 2. Check orders (receipt_sent flips to 1 as soon as the job runs)
curl -s http://127.0.0.1:8080/orders -H "x-api-key: dev-key"

# 3. Start the durable approval workflow (runs risk check -> sleeps 5s -> waits for signal)
curl -s -X POST http://127.0.0.1:8080/orders/1/approval -H "x-api-key: dev-key"

# 4. Deliver the external approval signal (works before or after the 5s sleep!)
curl -s -X POST http://127.0.0.1:8080/workflows/approval-order-1/approve \
  -H "x-api-key: dev-key" -H "content-type: application/json" \
  -d '{"approver": "bob"}'

# 5. Inspect workflow status & admin control plane
curl -s http://127.0.0.1:8080/workflows/approval-order-1 -H "x-api-key: dev-key"
curl -s http://127.0.0.1:8080/_bebox/jobs -H "authorization: Bearer dev-admin-token"
curl -s http://127.0.0.1:8080/_bebox/crons -H "authorization: Bearer dev-admin-token"
curl -s http://127.0.0.1:8080/_bebox/workflows -H "authorization: Bearer dev-admin-token"
```

*(You can also run any command from another directory by passing `-C examples/order-workflows`.)*
