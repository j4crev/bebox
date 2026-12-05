import {
  defineHandler,
  type BeboxContext,
  type HandlerRequest,
  type HandlerResponse,
} from "../index.js";

interface CreateOrderBody {
  account: number;
  amount: number;
}

interface OrderParams {
  id: string;
}

export const createOrder = defineHandler<CreateOrderBody, OrderParams>(
  (req: HandlerRequest<CreateOrderBody, OrderParams>, ctx: BeboxContext): HandlerResponse => {
    const account = ctx.state.get<{ balance: number }>("accounts", req.body.account);
    if (!account) {
      return { status: 404, json: { error: "missing" } };
    }

    const q = ctx.sql.query<{ id: number }>("SELECT id FROM orders WHERE id = $1", [
      Number(req.params.id),
    ]);
    const txRes = ctx.sql.tx((tx) => {
      tx.exec("INSERT INTO audit (msg) VALUES ($1)", ["ok"]);
      return tx.query<{ id: number }>("SELECT id FROM audit");
    });

    const mc = ctx.multiCommit(
      "Debit",
      ctx.requestId,
      { account: req.body.account, amount: req.body.amount },
      "INSERT INTO orders (id) VALUES ($1)",
      [Number(req.params.id)],
    );

    const ext = ctx.fetch<{ ok: boolean }>("billing", "POST", "/charge", {
      headers: { "x-trace": ctx.requestId },
      body: { amount: req.body.amount },
    });
    const fnOut = ctx.call<{ risk: number }>("score", { account: req.body.account });
    const stepVal = ctx.journal("notify", () => ({ sent: true }));
    ctx.log("info", `v=${ctx.version} now=${ctx.nowMs()} rand=${ctx.rand()}`);

    return {
      status: mc.committed && ext.body.ok ? 201 : 409,
      json: {
        rows: q.rows.length,
        txRows: txRes.rows.length,
        risk: fnOut.risk,
        stepVal,
      },
    };
  },
);
