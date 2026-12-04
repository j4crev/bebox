// Combined `dimedb` ([db]) + `rodedb` ([store]) reference handlers for `commerce-store`.

export function createAccount(req: any, ctx: any) {
  const account = Number(req.body.account);
  const balance = Number(req.body.balance ?? 0);
  const res = ctx.db.call("CreateAccount", ctx.requestId, { account, balance });
  return { status: res.outcome === "done" ? 201 : 409, json: { account, res } };
}

export function getAccountView(req: any, ctx: any) {
  const id = Number(req.params.id);
  const rows = ctx.store.query(
    "SELECT id, data FROM account_views WHERE id = $1",
    [id]
  ).rows;
  if (rows.length === 0) {
    return { status: 404, json: { error: "account view not yet projected" } };
  }
  return { status: 200, json: rows[0] };
}

export function createProduct(req: any, ctx: any) {
  const b = req.body;
  ctx.store.exec(
    "INSERT INTO products (id, category, title, description, price_cents, embedding) VALUES ($1, $2, $3, $4, $5, $6)",
    [b.id, b.category, b.title, b.description, b.price_cents, b.embedding ?? null]
  );
  return { status: 201, json: { id: b.id, title: b.title } };
}

export function getProduct(req: any, ctx: any) {
  const id = Number(req.params.id);
  const rows = ctx.store.query(
    "SELECT id, category, title, description, price_cents FROM products WHERE id = $1",
    [id]
  ).rows;
  if (rows.length === 0) {
    return { status: 404, json: { error: "product not found" } };
  }
  return { status: 200, json: rows[0] };
}

export function searchBm25(req: any, ctx: any) {
  const rows = ctx.store.query(
    "SELECT id, title, price_cents, BM25(description, $1) AS score FROM products WHERE description MATCH $1 ORDER BY score DESC LIMIT 10",
    [req.body.q]
  ).rows;
  return { status: 200, json: { rows } };
}

export function searchVector(req: any, ctx: any) {
  const rows = ctx.store.query(
    "SELECT id, title, price_cents, DISTANCE(embedding, $1) AS dist FROM products WHERE category = $2 AND embedding NEAR $1 LIMIT 5",
    [req.body.vec, req.body.category]
  ).rows;
  return { status: 200, json: { rows } };
}

export function checkout(req: any, ctx: any) {
  const b = req.body;
  const prod = ctx.store.query(
    "SELECT price_cents FROM products WHERE id = $1",
    [b.product_id]
  ).rows[0];
  if (!prod) {
    return { status: 404, json: { error: "product not found" } };
  }
  // Atomic Single-Cluster commit: debit `dimedb` ledger AND insert `rodedb` order together!
  const res = ctx.multiCommit(
    "Debit",
    ctx.requestId,
    { account: b.account_id, amount: prod.price_cents },
    "INSERT INTO orders (id, account_id, product_id, total_cents) VALUES ($1, $2, $3, $4)",
    [b.order_id, b.account_id, b.product_id, prod.price_cents]
  );
  return { status: 201, json: { order_id: b.order_id, total_cents: prod.price_cents, res } };
}

export function listOrders(req: any, ctx: any) {
  const accountId = Number(req.params.id);
  const rows = ctx.store.query(
    "SELECT id, product_id, total_cents FROM orders WHERE account_id = $1 ORDER BY id",
    [accountId]
  ).rows;
  return { status: 200, json: { account_id: accountId, orders: rows } };
}
