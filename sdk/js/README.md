# `@bebox/sdk`

TypeScript and JavaScript SDK for writing in-process `bebox` Tier 1B handlers (executed directly inside `bebox`'s embedded QuickJS-NG engine with zero Node or Bun runtime required).

## Install

```sh
npm install -D @bebox/sdk
```

## Example

```ts
import { defineHandler } from "@bebox/sdk";

export const getAccount = defineHandler<{ id: string }>((req, ctx) => {
  const row = ctx.state.get("accounts", Number(req.params.id));
  if (!row) return { status: 404, json: { error: "not found" } };
  return { status: 200, json: row };
});
```
