import assert from "node:assert/strict";
import test from "node:test";
import { defineHandler } from "../index.js";

test("defineHandler returns the exact handler function unchanged", () => {
  const fn = (req, ctx) => ({
    status: 200,
    json: { id: req.params.id, reqId: ctx.requestId },
  });
  const wrapped = defineHandler(fn);
  assert.equal(wrapped, fn);
  assert.deepEqual(wrapped({ params: { id: "42" } }, { requestId: "req-1" }), {
    status: 200,
    json: { id: "42", reqId: "req-1" },
  });
});
