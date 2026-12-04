// Order creation with Atomic SQL Transactional Outbox (`tx.enqueue`),
// durable background receipt job, recurring digest cron, and multi-step approval workflow.

export function createOrder(req, ctx) {
  const id = Number(req.body.id);
  const customer = String(req.body.customer ?? "guest");
  const totalCents = Number(req.body.total_cents ?? 0);

  // Atomically insert the order AND stage `send_receipt` in the same SQL transaction.
  // If the transaction fails or rolls back, the receipt job is never enqueued!
  const job = ctx.sql.tx((tx) => {
    tx.exec(
      "INSERT INTO orders (id, customer, total_cents, status, receipt_sent) VALUES ($1, $2, $3, 'pending', 0)",
      [id, customer, totalCents],
    );
    return tx.enqueue(
      "send_receipt",
      { orderId: id, customer, totalCents },
      { dedupeKey: "receipt-" + id },
    );
  });

  return { status: 201, json: { id, customer, total_cents: totalCents, receipt_job: job } };
}

export function listOrders(_req, ctx) {
  const res = ctx.sql.query(
    "SELECT id, customer, total_cents, status, receipt_sent FROM orders ORDER BY id",
  );
  return { status: 200, json: { orders: res.rows } };
}

// Background `[[job]]` consumer for `send_receipt`.
export function sendReceipt(req, ctx) {
  const { orderId, customer } = req.body;
  ctx.log("info", "sending receipt for order " + orderId + " to " + customer);
  ctx.sql.exec("UPDATE orders SET receipt_sent = 1 WHERE id = $1", [orderId]);
  return { status: 200, json: { orderId, sent: true } };
}

// Recurring `[[cron]]` handler for `order_digest`.
export function recordDigest(_req, ctx) {
  const rows = ctx.sql.query("SELECT id FROM orders").rows;
  const now = ctx.nowMs();
  const id = Math.floor(ctx.rand() % 1000000000);
  ctx.sql.exec(
    "INSERT INTO digests (id, order_count, recorded_at_ms) VALUES ($1, $2, $3)",
    [id, rows.length, now],
  );
  return { status: 200, json: { order_count: rows.length, recorded_at_ms: now } };
}

export function listDigests(_req, ctx) {
  const res = ctx.sql.query(
    "SELECT id, order_count, recorded_at_ms FROM digests ORDER BY recorded_at_ms",
  );
  return { status: 200, json: { digests: res.rows } };
}

// Start an idempotent `order_approval` durable workflow for an order.
export function startApproval(req, ctx) {
  const orderId = Number(req.params.id);
  const wf = ctx.workflows.start(
    "order_approval",
    { orderId },
    { id: "approval-order-" + orderId },
  );
  return { status: 202, json: wf };
}

export function getWorkflow(req, ctx) {
  const wf = ctx.workflows.get(req.params.id);
  if (!wf) return { status: 404, json: { error: "workflow not found" } };
  return { status: 200, json: wf };
}

export function approveWorkflow(req, ctx) {
  const approver = String(req.body?.approver ?? "manager");
  const res = ctx.workflows.signal(req.params.id, "approved", { approver });
  return { status: 200, json: res };
}

// Multi-step durable `[[workflow]]`: journaled check -> durable sleep -> external approval signal.
export function orderApprovalFlow(req, ctx) {
  const orderId = Number(req.body.orderId);

  // Step 1: Journaled check (executes once; replayed from SystemDb WAL after sleep/restart).
  const check = ctx.journal("risk_check", () => {
    const rows = ctx.sql.query("SELECT total_cents FROM orders WHERE id = $1", [orderId]).rows;
    const total = rows.length > 0 ? Number(rows[0].total_cents) : 0;
    return { orderId, totalCents: total, highValue: total >= 10000 };
  });

  // Step 2: Durable sleep (survives process restarts and Raft leader failovers).
  ctx.workflow.sleep("grace_period", "5s");

  // Step 3: Wait for an external approval signal (with a 5-minute timeout).
  const sig = ctx.workflow.waitEvent("approved", { timeout: "5m" });
  if (sig.timedOut) {
    ctx.sql.exec("UPDATE orders SET status = 'expired' WHERE id = $1", [orderId]);
    return { status: 200, json: { orderId, outcome: "expired", check } };
  }

  ctx.sql.exec("UPDATE orders SET status = 'approved' WHERE id = $1", [orderId]);
  return {
    status: 200,
    json: {
      orderId,
      outcome: "approved",
      approver: sig.payload?.approver ?? "unknown",
      check,
    },
  };
}
