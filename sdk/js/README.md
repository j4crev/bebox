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

export const uploadAvatar = defineHandler((req, ctx) => {
  const form = req.formData(); // binary-safe multipart/form-data & form-urlencoded
  const file = form.getFile("avatar");
  if (!file) return { status: 400, json: { error: "missing file" } };
  ctx.blobs.put("uploads", file.filename, file.bytes, { contentType: file.contentType });
  return { status: 201, json: ctx.blobs.presignGet("uploads", file.filename, 300) };
});
```

## Capabilities

- `ctx.state` / `ctx.sql` / `ctx.multiCommit` — embedded `dimedb` and `rodedb` databases
- `ctx.blobs` — `[blobs.<name>]` object storage (`put`, `get`, `head`, `delete`, `list`, `presignGet`, `presignPut`)
- `ctx.ws` — native `[[ws]]` WebSocket rooms & direct messaging (`send`, `sendTo`, `broadcast`, `join`, `leave`, `close`)
- `req.formData()` / `req.rawBody` / `req.rawBodyText()` — binary-safe uploads and webhook verification
- `ctx.fetch` / `ctx.fetchAll` / `ctx.fetchStream` / `ctx.stream` — outbound HTTP, parallel fan-out, and live SSE streaming
- `ctx.jobs` / `ctx.workflows` / `ctx.workflow` / `ctx.journal` — durable background work
- `@bebox/test` (`test.d.ts`) — deterministic in-process tests executed via `bebox test`
