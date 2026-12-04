// Tier 1B in-process TypeScript handlers (transpiled once by pure-Rust `oxc`
// and executed inside embedded QuickJS-NG with zero Node/Bun required).

import { defineHandler, type BeboxContext, type HandlerRequest, type HandlerResponse } from "@bebox/sdk";

interface AccountRow {
  balance: number;
  credited: number;
  debited: number;
}

interface CreateAccountBody {
  account: number;
  balance?: number;
}

interface DebitBody {
  amount: number;
}

interface RiskVerdict {
  engine: string;
  allowed: boolean;
  checked_balance: number;
  requested_amount: number;
}

export const createAccount = defineHandler<CreateAccountBody>(
  (req: HandlerRequest<CreateAccountBody>, ctx: BeboxContext): HandlerResponse => {
    const account = Number(req.body.account);
    const balance = Number(req.body.balance ?? 0);
    const res = ctx.state.call("CreateAccount", ctx.requestId, { account, balance });
    return {
      status: res.outcome === "done" ? 201 : 409,
      json: {
        account,
        result: res,
        at_ms: ctx.nowMs(),
        trace_rand: ctx.rand(),
      },
    };
  },
);

export function getAccount(
  req: HandlerRequest<unknown, { id: number }>,
  ctx: BeboxContext,
): HandlerResponse {
  const id = Number(req.params.id);
  const account = ctx.state.get<AccountRow>("accounts", id);
  if (!account) {
    return { status: 404, json: { error: "account not found", id } };
  }
  return {
    status: 200,
    json: {
      id,
      balance: account.balance,
      credited: account.credited,
      debited: account.debited,
      served_at_ms: ctx.nowMs(),
    },
  };
}

export function debitAccount(
  req: HandlerRequest<DebitBody, { id: number }>,
  ctx: BeboxContext,
): HandlerResponse {
  const id = Number(req.params.id);
  const amount = Number(req.body.amount);

  // 1. Cross-language in-process call: TypeScript (QuickJS) -> Rust Wasm (zero IPC!)
  const risk = ctx.call<RiskVerdict>("audit_risk", { account: id, amount });
  if (!risk.allowed) {
    return { status: 403, json: { error: "blocked by wasm risk engine", risk } };
  }

  // 2. At-most-once transactional debit in embedded `[state]` (`dimedb`)
  const debit = ctx.state.call<{ balance: number }>("Debit", ctx.requestId, { account: id, amount });
  if (debit.outcome !== "done") {
    return { status: 409, json: { error: "debit rejected", debit } };
  }

  // 3. Durable execution step backed by SystemDb WAL (survives crashes & restarts!)
  const webhook = ctx.journal("notify-webhook", () => {
    return ctx.fetch("webhooks", "POST", "/events/debit", {
      body: { account: id, amount, balance: debit.reply?.balance ?? 0 },
    });
  });

  // Optional fault-injection hook for simulation tests: fail AFTER webhook journaled
  if (req.headers["x-fail-after-webhook"] === "1") {
    return { status: 500, json: { error: "simulated crash after webhook" } };
  }

  return {
    status: 200,
    json: {
      account: id,
      amount,
      debit,
      risk,
      webhook_status: webhook.status,
      at_ms: ctx.nowMs(),
    },
  };
}
