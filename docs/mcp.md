# MCP Servers for AI Agents

A remote [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server lets AI agents discover and call your backend's tools over HTTP. Running one in production requires most of what `bebox` already handles for your HTTP API: OAuth token and scope checks, `Origin` validation, rate limits, JSON Schema input validation, safe outbound credentials, and durable state.

Because `bebox` compiles `bebox.toml` through `unsworn`, you get first-class remote MCP support over Streamable HTTP—native MCP **2026-07-28** plus stateless compatibility for **2025-11-25**, **2025-06-18**, and **2025-03-26** clients—with zero extra MCP SDK boilerplate, and your tool handlers get full access to `[state]`, `[sql]`, `[outbound.*]`, and `[[workflow]]`.

---

## Why build MCP tools in `bebox`?

- **One security contract for humans and agents:** Declare OAuth scopes, `Origin` allowlists, rate limits, and input schemas in `bebox.toml` instead of scattering checks across tool code. `bebox plan` prints every tool's effective rules alongside your routes for PR review.
- **No duplicate handlers:** Turn existing REST routes into MCP tools with one config line—`bebox` maps tool arguments back into `params`, `query`, and `body` automatically and shares the route's auth and rate limit.
- **Safer against prompt injection and retries:** Keep third-party API keys in `[outbound.*]` so tool handlers never hold secrets in memory, and pair `[state]` (`dimedb`) with `ctx.requestId` so retried agent actions execute at most once.
- **Least-privilege tool discovery:** By default, `tools/list` only shows tools the caller's token scopes permit—keeping unauthorized capabilities hidden and avoiding wasted model context.
- **Opt-in Ephemeral CoW Sandboxes (`[branches.mcp]`):** Enable `[branches.mcp].enabled = true` to expose `branch_create`, `branch_call` (single or batched multi-call passes in one round-trip), `branch_diff`, and `branch_rm` directly on `/mcp` so agents can test mutations against live data without touching production. See [Ephemeral CoW Branches](branches.md#opt-in-mcp-native-branch-tools-branchesmcp).

---

## Choose Your Setup Mode

`bebox` supports three ways to expose MCP, and you can combine routes and standalone tools on the same `/mcp` endpoint:

| Mode | Best For |
| :--- | :--- |
| **[1. Routes as tools](#1-expose-existing-rest-routes-as-mcp-tools)** | Reusing existing REST endpoints as MCP tools without touching handler code |
| **[2. Standalone tool handlers](#2-write-standalone-mcp-tool-handlers)** | Dedicated agent tools in TypeScript, Python, Go, or Rust with explicit JSON Schemas |
| **[3. Fronting an existing MCP server](#3-put-bebox-in-front-of-an-existing-mcp-server)** | Adding OAuth, `Origin` checks, rate limits, and per-tool policies in front of an existing MCP server |

---

## 1. Expose Existing REST Routes as MCP Tools

Add an `[mcp]` section and attach `mcp = { tool = "...", description = "..." }` to any `[[route]]` with a handler:

```toml
[auth.oauth]
type     = "jwt"
issuer   = "https://auth.example.com/"
url      = "https://auth.example.com/.well-known/jwks.json"
audience = "https://api.example.com/mcp"

[auth.oauth.protected_resource]
resource              = "https://api.example.com/mcp"
authorization_servers = ["https://auth.example.com/"]
scopes_supported      = ["accounts:read", "accounts:write"]

[mcp]
path         = "/mcp"
name         = "wallet-tools"
instructions = "Tools for inspecting and updating wallet accounts."
auth         = { scheme = "oauth", scopes = ["accounts:read"] }
origin       = { allow = ["https://claude.ai", "https://app.example.com"] }
rate_limit   = { requests = 120, per = "1m", key = "auth.sub" }

[[route]]
path    = "/accounts/{id}"
method  = "GET"
auth    = { scheme = "oauth", scopes = ["accounts:read"] }
params  = { id = { type = "integer", min = 1 } }
handler = "handlers/wallet.ts#getAccount"
mcp     = { tool = "get_account", description = "Look up an account balance by numeric ID", annotations = { read_only = true } }
```

**What happens automatically:**
- **No handler changes needed:** `bebox` builds the tool's input schema from the route's `params`, `query`, and `body` schemas, then maps incoming tool calls back into a normal handler request (`req.params`, `req.query`, `req.body`) with `req.context.mcp` set.
- **Shared limits and auth:** A tool call passes `[mcp]`'s endpoint checks first, then the route's own `auth`, `rate_limit`, and `before` hooks. REST and MCP callers share the route's rate limit.

---

## 2. Write Standalone MCP Tool Handlers

When an agent tool doesn't map neatly to a REST endpoint—or you want a tailored input/output schema—declare `[[mcp.tool]]` entries directly under `[mcp]`:

```toml
[mcp]
path         = "/mcp"
name         = "store-tools"
instructions = "Search products and manage draft orders."
auth         = { scheme = "oauth", scopes = ["tools:read"] }
origin       = { allow = ["https://claude.ai"] }
rate_limit   = { requests = 120, per = "1m", key = "auth.sub" }

[[mcp.tool]]
name        = "search_products"
description = "Search the product catalog by keyword"
handler     = "handlers/tools.ts#searchProducts"
annotations = { read_only = true }
input       = { type = "object", required = ["q"], properties = { q = { type = "string", minLength = 1 }, limit = { type = "integer", minimum = 1, maximum = 20 } } }

[[mcp.tool]]
name        = "refund_order"
description = "Issue a refund for an order"
handler     = "handlers/tools.ts#refundOrder"
auth        = { scheme = "oauth", scopes = ["billing:write"] }
rate_limit  = { requests = 10, per = "1m", key = "auth.sub" }
timeout     = "20s"
annotations = { destructive = true }
input       = { type = "object", required = ["order_id"], properties = { order_id = { type = "integer", minimum = 1 } } }
```

*(Inline JSON Schema tables inside `bebox.toml` work everywhere, including `.cartridge` deploys and `boxc` binaries. You can also reference `.json` schema files when running from disk.)*

### Writing the Tool Handler

Tool handlers use the exact same signature as HTTP route handlers. Validated tool arguments arrive in `req.body`, and `req.context.mcp` contains the tool name and client info:

```ts
// handlers/tools.ts
export function searchProducts(req, ctx) {
  const { q, limit = 5 } = req.body;
  const rows = ctx.sql.query(
    "SELECT id, title, price_cents, BM25(description, $1) AS score FROM products WHERE description MATCH $1 ORDER BY score DESC LIMIT $2",
    [q, limit],
  ).rows;
  return { status: 200, json: { results: rows } };
}

export function refundOrder(req, ctx) {
  const { order_id } = req.body;
  const order = ctx.sql.query("SELECT id, status FROM orders WHERE id = $1", [order_id]).rows[0];
  if (!order) {
    // 4xx JSON { error: "..." } becomes an MCP tool result with isError: true so the model can recover
    return { status: 404, json: { error: `Order ${order_id} was not found` } };
  }
  const res = ctx.fetch("stripe", "/v1/refunds", { method: "POST", json: { order_id } });
  return { status: res.ok ? 200 : 502, json: res.json() };
}
```

How handler responses map to MCP results:
- **`2xx` with `json`:** Returned as `structuredContent` plus a text copy for the model.
- **`2xx` with `text`:** Returned as a text content block.
- **`4xx` / `5xx`:** Returned as a tool result with `isError: true` and the `error`, `message`, or `detail` field (or response text) so the agent can correct its call and retry.

---

## 3. Put `bebox` in Front of an Existing MCP Server

Already have an MCP server built with an external SDK? `bebox` can sit in front of it so your upstream server needs no auth or rate-limit code of its own.

**Per-tool policies (upstream speaks Streamable HTTP `2026-07-28`, `2025-11-25`, `2025-06-18`, or `2025-03-26`):** Use `[mcp]` with `proxy` and policy-only `[[mcp.tool]]` entries (no `handler`):

```toml
[mcp]
path   = "/mcp"
proxy  = "http://127.0.0.1:4000"
auth   = { scheme = "oauth", scopes = ["tools:read"] }
origin = { allow = ["https://claude.ai"] }

[[mcp.tool]]
name       = "create_invoice"
auth       = { scheme = "oauth", scopes = ["billing:write"] }
rate_limit = { requests = 10, per = "1m", key = "auth.sub" }
```

`bebox` validates protocol headers against the JSON-RPC body (requiring `Mcp-Method`/`Mcp-Name`/`_meta` on `2026-07-28`, and cross-checking any mirrored headers sent by `2025-*` Streamable HTTP clients), enforces per-tool scopes, rate limits, and optional `input` validation, and forwards valid calls with verified caller claims.

**Older SSE-only MCP transports (such as `2024-11-05`) or server-wide policies:** Use a plain `[[route]]` proxy instead:

```toml
[[route]]
path       = "/mcp"
proxy      = "http://127.0.0.1:4000"
auth       = { scheme = "oauth", scopes = ["tools:read"] }
origin     = { allow = ["https://claude.ai"] }
rate_limit = { requests = 60, per = "1m", key = "auth.sub" }
```

---

## Protocol Compatibility (Streamable HTTP)

`[mcp]` endpoints speak MCP **2026-07-28** natively and accept legacy Streamable HTTP clients (**2025-11-25**, **2025-06-18**, and **2025-03-26**) statelessly:

- **Strict `2026-07-28`:** Requests sending `MCP-Protocol-Version: 2026-07-28` (or `_meta["io.modelcontextprotocol/protocolVersion"]`) get full `2026-07-28` header-vs-body matching (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`) and `_meta` validation.
- **Stateless `2025-11-25` / `2025-06-18` / `2025-03-26`:** Existing Streamable HTTP MCP clients that open with `initialize` (and omit `Mcp-Method`, `Mcp-Name`, and `_meta`) work out of the box with no sessions—`bebox` answers `initialize`, `notifications/initialized` (`202 Accepted`), and `ping` (`{}`), while enforcing the exact same OAuth scopes, `Origin` checks, rate limits, and input schemas on every call. Any mirrored headers a legacy client *does* send are still verified against the JSON-RPC body.

---

## Opt-in Ephemeral CoW Branch Tools (`[branches.mcp]`)

Enable `[branches.mcp]` to let AI agents fork isolated Copy-on-Write sandboxes over live `[state]` and `[sql]` data directly through `/mcp`:

```toml
[branches]
enabled = true

[branches.mcp]
enabled         = true
auth            = { scheme = "oauth", scopes = ["branches:write"] } # optional per-tool override
allow_cartridge = false   # keep false unless agents should test candidate code/schema patches
max_batch_calls = 64      # max sequential calls per batched `branch_call`
```

This synthesizes `branch_create`, `branch_call` (single tool invocation or an ordered `calls: [...]` batch in one round-trip), `branch_diff`, and `branch_rm` (plus `branch_cartridge` when `allow_cartridge = true`) directly in `tools/list`, preserving caller auth headers and inner tool scopes on every call. See **[Ephemeral CoW Branches](branches.md#opt-in-mcp-native-branch-tools-branchesmcp)** for full schemas, batch examples, and Cartridge promotion.

---

## Production Security Essentials

- **OAuth Protected Resource Metadata (`[auth.<name>.protected_resource]`):** Automatically serves `/.well-known/oauth-protected-resource`, returns `401` with `WWW-Authenticate` on missing/invalid tokens, and returns `403 insufficient_scope` when a caller lacks a tool's required scopes. Always set `audience`—`bebox check` warns if it's missing so tokens minted for other services can't be replayed against your MCP server.
- **Scope-Filtered Tool Discovery (`list_tools`):** Defaults to `list_tools = "permitted"`, hiding tools the caller's token cannot invoke (and still enforcing scopes on direct calls). Set `list_tools = "all"` under `[mcp]` if you want clients to see every tool and prompt users for incremental scopes.
- **Origin Allowlist (`origin`):** Set `origin = { allow = [...] }` on `[mcp]` to reject browser DNS-rebinding requests from untrusted pages while allowing non-browser MCP clients that omit `Origin`.
- **Host-Vaulted Outbound Credentials (`[outbound.*]`):** Tool arguments come from models that may be reading untrusted external text. Put Stripe, GitHub, or internal API keys in `[outbound.<name>]` with explicit `methods` and `paths` allowlists and call them via `ctx.fetch(...)`—a tricked handler cannot read or exfiltrate a secret it never holds.

---

## Validate and Inspect

```bash
bebox check   # validates tool schemas, auth audience, and warns on missing descriptions
bebox plan    # prints every MCP endpoint, tool schema, and effective policy for review
bebox dev     # serves /mcp locally with millisecond hot-reload on config or code edits
```

Because `bebox` handles both MCP `2026-07-28` and legacy Streamable HTTP (`2025-11-25`, `2025-06-18`, `2025-03-26`) statelessly with no sticky sessions, `/mcp` works identically on a single node, behind cloud load balancers, or across a multi-node `[cluster]`.
