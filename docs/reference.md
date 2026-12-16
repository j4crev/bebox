# `bebox.toml` Configuration Reference

Everything in a `bebox` backend—routing, security rules, authentication, embedded databases, reactive streams, background jobs, crons, durable workflows, MCP tools, TLS, clustering, and backups—is declared in a single `bebox.toml` file.

Routing, auth, policies, validation, functions, outbound services, and MCP come from `unsworn`; storage, streams, background execution, workers, TLS, clustering, and backups are native to `bebox`.

Run `bebox check` to validate your file offline and `bebox plan` to print the merged security rules, schemas, and query plans.

---

## Table of Contents

- [Conventions (paths, durations, sizes)](#conventions)
- [Environment Variables (`{env.VAR}`)](#environment-variables-envvar)
- **App, Server, TLS & Admin**
  - [`[app]`](#app)
  - [`[server]`](#server)
  - [`[tls]`](#tls)
  - [`[admin]`](#admin)
  - [`[branches]`](#branches)
- **Routing, Security & Policies**
  - [`[auth.<name>]`](#authname)
  - [`[defaults]` & `[policies.<name>]`](#defaults--policiesname)
  - [`[[route]]`](#route)
  - [`[routes]` & `[openapi]`](#routes--openapi)
  - [`[[function]]`](#function)
  - [`[outbound.<name>]`](#outboundname)
  - [`[mcp]` & `[[mcp.tool]]`](#mcp--mcptool)
  - [`[telemetry]`](#telemetry)
- **Embedded Databases, Blobs & Realtime**
  - [`[state]` (`dimedb`)](#state-dimedb)
  - [`[sql]`, `[[sql.mirror]]` & `[sql.queries]` (`rodedb`)](#sql-sqlmirror--sqlqueries-rodedb)
  - [`[blobs.<name>]`](#blobsname)
  - [`[[stream]]`](#stream)
  - [`[[ws]]`](#ws)
- **Background Execution & Workers**
  - [`[[job]]`](#job)
  - [`[[cron]]`](#cron)
  - [`[[workflow]]`](#workflow)
  - [`[workers.<name>]`](#workersname)
- **Clustering & Backups**
  - [`[cluster]` & `[[cluster.peers]]`](#cluster--clusterpeers)
  - [`[backup]`](#backup)

---

## Conventions

- **Environment variables (`{env.VAR}`):** Supported in designated string fields with optional defaults (`{env.VAR:-default}`; see [Environment Variables (`{env.VAR}`)](#environment-variables-envvar) below). `bebox dev` auto-loads `.env` when present; production commands read from the process environment only.
- **Relative paths:** Paths like `[state].dir`, `[sql].dir`, `[tls].cache_dir`, handler files, and `[workers.*].cwd` resolve relative to the directory containing `bebox.toml` (so `cd my-app && bebox dev` and `bebox -C my-app dev` behave identically). Absolute paths are used as-is.
- **Durations:** Strings such as `"500ms"`, `"5s"`, `"1m"`, `"1h"`, `"1d"`.
- **Byte sizes:** 1024-based strings such as `"256KB"`, `"1MB"`, `"10MB"`.
- **Handler references:** Written as `"path/to/file.ext#exportName"` (or `"path/to/file.ext"` for a file's default export). `.ts`/`.js`/`.mjs`/`.mts` (QuickJS-NG), `.wasm` (Wasmtime), and `.rs` (Tier 2 native) are registered automatically—no `[runtimes.*]` needed. Use `[workers.<name>]` for Python or other subprocess workers.

---

## Environment Variables (`{env.VAR}`)

`bebox.toml` supports substituting environment variables with `{env.VAR}` (required) or `{env.VAR:-default}` (falls back to `default` when `VAR` is unset or empty). Substitution runs after TOML parsing on the supported string fields below; referencing an unset variable without `:-default` fails config validation.

### Supported fields

| Section | Fields that expand `{env.VAR}` / `{env.VAR:-default}` |
| :--- | :--- |
| `[admin]` | `token`, `listen` |
| `[cluster]` | `listen`, `state_listen`, `auth_token`, `peers[].addr`, `peers[].state_addr`, `peers[].url` |
| `[tls]` | `cert`, `key`, `domains`, `acme_email`, `acme_directory`, `cache_dir`, `http_listen` |
| `[backup]` | `endpoint`, `bucket`, `region`, `prefix`, `access_key_id`, `secret_access_key`, `session_token`, `encryption_key` |
| `[blobs.<name>]` | `dir`, `bucket`, `endpoint`, `region`, `prefix`, `access_key_id`, `secret_access_key`, `session_token`, `public_url` |
| `[state]` & `[sql]` | `dir` |
| `[workers.<name>]` | `url`, `cwd`, `env.*` values |
| `[server]` *(via `unsworn`)* | `listen`, `admin_listen`, `trusted_proxies` |
| `[auth.<name>]` | JWT: `url`/`jwks_url`, `secret`, `public_key`, `issuer`, `audience`, `protected_resource.*`<br>API key: `keys`, `url`, `headers.*`<br>Webhook: `secret` |
| `[outbound.<name>]` | `url`, `headers.*` |
| `[store]` & `[telemetry]` | `[store]` `url`, `token`, `prefix`; `[telemetry]` `service_name` |
| `[defaults]`, `[policies.*]`, `[[route]]`, `[mcp]` | `cors.origins`, `origin.allow`, `ip.allow`/`deny`, `response_headers.set`, `proxy`/`proxy.upstreams`, `host`, `redirect.to`, `respond.text`/`headers`, `static.dir` |

> **Syntax & validation:** Use `{env.VAR}` or `{env.VAR:-default}` (not `$VAR` or `${VAR}`). Non-string fields (integers, booleans, durations) cannot use `{env.*}`, and placing `{env.*}` in an unsupported string field fails config validation rather than silently treating it as a literal.

### Supplying variables (`.env` in `dev` vs. production)

In production (`bebox serve`, containers, and cloud deploys), `bebox` reads variables from the process environment (`std::env::var`) and never loads `.env` files (and excludes `.env` / `.env.*` from Docker images, `.cartridge` bundles, and static routes).

- **Local development (`bebox dev`):** Automatically loads `.env` from the project directory when present and hot-reloads when `.env` changes. Real process environment variables always take precedence over `.env`. Pass `--env-file <path>` to load a custom file, or `--no-env-file` to disable `.env` loading.
- **Shell / `serve` / `check`:** Export variables in your shell, pass them inline, or source a local `.env` file before running `bebox`:

  ```bash
  # Inline
  BEBOX_ADMIN_TOKEN=dev-secret bebox serve

  # From a local .env file (bash/zsh)
  set -a && source .env && set +a
  bebox serve
  ```

- **Containers / VPS / Cloud:** Pass variables at runtime via `docker run --env-file .env ...` (or `-e VAR=...`), systemd `EnvironmentFile=`, or your host's secrets manager (Railway, Fly.io, Render, etc.).
- **CLI behavior:** `bebox plan`, `bebox check --symbolic`, `bebox pack`, and `bebox build` (`--target image` / `--target native`) compile symbolically and do **not** require runtime `{env.VAR}` secrets on the build machine. `bebox check` (without `--symbolic`), `bebox dev`, and `bebox serve` resolve `{env.VAR}` eagerly.

### Secret isolation & built-in runtime env vars

- **Handler isolation:** In-process handlers (JS/TS, Wasm, Tier 2 Rust) cannot read host environment variables. Tier 3 `[workers.<name>]` subprocesses start with a cleared environment containing only safe OS defaults (`PATH`, `HOME`, `TMPDIR`, `TZ`, `LANG`, etc.) plus variables explicitly declared in `[workers.<name>].env`.
- **Built-in runtime env vars (outside `bebox.toml`):** `BEBOX_LISTEN`, `PORT` (when `BEBOX_CONTAINER=1` or `[server].listen` is omitted / `0.0.0.0:*`), `BEBOX_HTTP_LISTEN` (`"off"`/`"none"` disables the companion HTTP listener), `BEBOX_ADMIN_TOKEN` (default for `deploy`/`rollback` `--token`), `BEBOX_CA_CERT` / `SSL_CERT_FILE` (custom CA PEM for outbound HTTPS).

---

## `[app]`

Identifies your application and version. Used in `bebox plan`, `/_bebox/health`, Cartridge manifests, and default `[backup].prefix`.

```toml
[app]
name    = "my-wallet"
version = 1
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | `"bebox-app"` | Application name. |
| `version` | integer | `1` | Schema/application version number. |

---

## `[server]`

Controls the main HTTP/HTTPS listener, request limits, proxy IP trust, and HTTP behavior.

```toml
[server]
listen              = "127.0.0.1:8080"
max_body            = "1MB"
timeout             = "30s"
trailing_slash      = "redirect"
compression         = true
trusted_proxies     = ["10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10"]
response_validation = "log"
shutdown_timeout    = "10s"
max_connections     = 10000
idle_timeout        = "5m"
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `listen` | string | `"0.0.0.0:8080"` (`127.0.0.1:8080` in `dev`) | Bind address (`host:port`). Overridden by `--listen`, `BEBOX_LISTEN`, or cloud `PORT` (when `BEBOX_CONTAINER=1` or `listen` is omitted). |
| `max_body` | size | `"1MB"` | Default maximum request body size across routes (`413` if exceeded). |
| `timeout` | duration | `"30s"` | Default per-request handler timeout (`504` if exceeded). |
| `trailing_slash` | string | `"redirect"` | `"redirect"`, `"strict"`, or `"ignore"`. |
| `compression` | bool | `true` | Automatically negotiate and compress eligible buffered HTTP responses (`>= 1 KiB`, compressible text/JSON/JS/CSS/SVG/XML/Wasm MIME types) using `zstd`, `br`, or `gzip` per `Accept-Encoding`, setting `Vary: Accept-Encoding` and weakening strong `ETag` validators to `W/"..."`. |
| `trusted_proxies` | list / `"all"` | `[]` | CIDRs/IPs whose `X-Forwarded-For` / `Forwarded` headers are trusted for `ip` policies, `rate_limit`, and proxy forwarding. |
| `response_validation` | string | `"log"` | How `response` schemas on routes/tools are checked: `"off"`, `"log"`, or `"enforce"`. |
| `shutdown_timeout` | duration | `"10s"` | Grace period for in-flight requests during shutdown. |
| `max_connections` | integer | `10000` | Maximum concurrent open connections. |
| `idle_timeout` | duration | `"5m"` | Maximum idle keep-alive duration between requests on a connection. |

*(Note: For TLS and the admin control plane, use top-level `[tls]` and `[admin]` rather than `[server.tls]` or `[server].admin_listen`.)*

---

## `[tls]`

Enables native TLS 1.3 (HTTP/1.1 + HTTP/2), HTTP/3 (QUIC), automatic Let's Encrypt ACME HTTP-01 certificate issuance/renewal, and `308` HTTP-to-HTTPS redirection—eliminating the need for NGINX, Caddy, or Certbot on a VPS.

TLS activates automatically whenever `enabled = true`, `self_signed = true`, `cert` is set, or `domains` is non-empty.

```toml
[tls]
enabled           = true
domains           = ["example.com", "www.example.com"]
acme_email        = "ops@example.com"
cache_dir         = "data/acme"
renew_before_days = 30
http3             = true
http_redirect     = true
hsts              = true
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `false` | Explicitly enable TLS termination. |
| `domains` | list of strings | `[]` | Explicit hostnames for automatic ACME HTTP-01 certs (wildcards are rejected; supports `{env.VAR}`). |
| `acme_email` | string | none | Contact email for ACME account registration (supports `{env.VAR}`). |
| `acme_directory` | string | Let's Encrypt prod | Custom ACME v2 directory URL (supports `{env.VAR}`). |
| `acme_staging` | bool | `false` | Use Let's Encrypt staging directory when `acme_directory` is omitted. |
| `cache_dir` | string | `"data/acme"` | Directory storing ACME account keys and issued PEM certs (supports `{env.VAR}`). |
| `renew_before_days` | integer | `30` | Renew certificates this many days before expiry (must be `>= 1`). |
| `cert` | string | none | Path to static PEM certificate chain (must be paired with `key`; supports `{env.VAR}`). |
| `key` | string | none | Path to static PEM private key (must be paired with `cert`; supports `{env.VAR}`). |
| `self_signed` | bool | `false` | Generate an ephemeral self-signed certificate for local HTTPS/HTTP3 testing. |
| `http3` | bool | `true` | Serve HTTP/3 over QUIC on the same UDP port as HTTPS. |
| `http_listen` | string | `<https-ip>:80` on `:443` | Companion plaintext HTTP address for `/.well-known/acme-challenge/*` and redirects (supports `{env.VAR}`). Overridden by `BEBOX_HTTP_LISTEN` (`"off"` disables it). |
| `http_redirect` | bool | `true` | Redirect plaintext HTTP requests (other than ACME challenges) to `https://` with `308 Permanent Redirect`. |
| `https_port` | integer | listener port | External HTTPS port to include in redirect `Location` headers (omitted when `443`). |
| `hsts` | bool | `true` (except `self_signed`) | Emit `Strict-Transport-Security: max-age=31536000` on HTTPS responses. |

---

## `[admin]`

Configures the `/_bebox/*` control-plane endpoints (`deploy`, `rollback`, `status`, `branches`, `jobs`, `crons`, `workflows`, `tls`, `backup`).

```toml
[admin]
token                 = "{env.BEBOX_ADMIN_TOKEN}"
listen                = "127.0.0.1:9090"   # optional dedicated admin listener
allow_dynamic_workers = false
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `token` | string | none | Bearer token required on `/_bebox/*` (supports `{env.VAR}`). Required for any non-loopback client or non-loopback `admin.listen`. |
| `listen` | string | main listener | Optional dedicated bind address for `/_bebox/*` (supports `{env.VAR}`). |
| `allow_dynamic_workers` | bool | `false` | Allow hot-deployed Cartridges (or per-branch candidate Cartridges) to add or modify `[workers.*]` OS commands. Keep `false` unless intentionally needed. |

---

## `[branches]`

Configures in-process **Ephemeral Copy-on-Write Branches** (`/_bebox/branches*` and `X-Bebox-Branch` routing). See [Ephemeral CoW Branches](branches.md) for API and CLI details.

```toml
[branches]
enabled                   = true
max_active                = 128
default_ttl_secs          = 900
max_ttl_secs              = 3600
max_overlay_mb            = 32
max_total_overlay_mb      = 512
allow_candidate_cartridge = true
default_outbound          = "block"

[branches.mcp]
enabled         = false   # opt-in: expose branch_create/call/diff/rm on [mcp]
allow_cartridge = false   # opt-in: also expose branch_cartridge & candidate files over MCP
max_batch_calls = 64      # max inner calls per batched branch_call
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Enable or disable `POST /_bebox/branches` and ephemeral branch creation. |
| `max_active` | integer | `128` | Maximum simultaneous active branches hosted on this node. |
| `default_ttl_secs` | integer | `900` | Default branch TTL in seconds when omitted by the caller. |
| `max_ttl_secs` | integer | `3600` | Upper bound on caller-requested `ttl_secs`. |
| `max_overlay_mb` | integer | `32` | Maximum CoW overlay memory per branch in MiB. |
| `max_total_overlay_mb` | integer | `512` | Aggregate CoW overlay cap across all active branches on this node in MiB. |
| `allow_candidate_cartridge` | bool | `true` | Allow callers to attach a per-branch `.cartridge` bundle or inline `files` override. |
| `default_outbound` | string | `"block"` | Default outbound HTTP policy (`"block"`, `"mock"`, `"readonly"`, or `"live"`). |
| `mcp.enabled` | bool | `false` | Opt-in: synthesize `branch_create`, `branch_call` (single & batched), `branch_diff`, and `branch_rm` on `[mcp]`. |
| `mcp.auth` | string / table | inherits `[mcp].auth` | Optional per-tool `unsworn` auth policy override (e.g. `{ scheme = "oauth", scopes = ["branches:write"] }`). |
| `mcp.allow_cartridge` | bool | `false` | Opt-in: also synthesize `branch_cartridge` and allow `cartridge_base64`/`files` in `branch_create` over MCP. |
| `mcp.max_batch_calls` | integer | `64` | Maximum number of sequential tool calls permitted inside one batched `branch_call`. |

---

## `[auth.<name>]`

Declares named authentication schemes referenced by routes, streams, and MCP endpoints. **Once any `[auth.*]` scheme exists, every route must specify `auth` (or inherit it from `[defaults]`)**—use `auth = "none"` for public routes so nothing is left open by accident.

Verified claims are available to handlers in `req.auth` (including `scheme`, the matched scheme name).

### JWT (`type = "jwt"`)

Verifies Bearer tokens locally using a JWKS endpoint, PEM public key, or shared HMAC secret. Set **exactly one** of `url`, `secret`, or `public_key`.

```toml
[auth.users]
type       = "jwt"
url        = "https://auth.example.com/.well-known/jwks.json"
issuer     = "https://auth.example.com/"
audience   = "https://api.example.com"
algorithms = ["RS256"]
header     = "Authorization"
leeway     = "30s"

# Optional: OAuth 2.0 Protected Resource Metadata (used by remote MCP clients)
[auth.users.protected_resource]
resource              = "https://api.example.com/mcp"
authorization_servers = ["https://auth.example.com/"]
scopes_supported      = ["tools:read", "billing:write"]
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `type` | string | required | `"jwt"`. |
| `url` | string | — | Remote JWKS URL (`https://...`; supports `{env.VAR}`). Fetched on first use and refreshed automatically. |
| `secret` | string | — | Shared HMAC secret (supports `{env.VAR}`; warns if under 32 bytes). |
| `public_key` | string | — | Path to a PEM public key file. |
| `issuer` | string | none | Expected `iss` claim (recommended with `url`; supports `{env.VAR}`). |
| `audience` | string / list | none | Expected `aud` claim (required with `protected_resource`; supports `{env.VAR}`). |
| `algorithms` | list | `["HS256"]` for `secret`, else asymmetric | Allowed JWT signing algorithms (`HS256`, `RS256`, `PS256`, `ES256`, `EdDSA`, etc.). |
| `header` | string | `"Authorization"` | Request header carrying the token (`Bearer <tok>` for `Authorization`, bare token for custom headers). |
| `leeway` | duration | `"30s"` | Clock skew tolerance for `exp` and `nbf`. |
| `protected_resource` | table | none | Publishes `/.well-known/oauth-protected-resource` (`resource`, `authorization_servers`, `scopes_supported`) and returns OAuth `WWW-Authenticate` challenges. |

### API Key (`type = "api_key"`)

Checks keys against a static list (`keys`) or a remote OAuth 2.0 Token Introspection endpoint (`url`, RFC 7662). Set **exactly one** of `keys` or `url`.

```toml
[auth.service]
type   = "api_key"
header = "x-api-key"
query  = "api_key"                  # optional
keys   = "{env.SERVICE_KEYS}"       # list or comma-separated string

# Or remote RFC 7662 introspection:
[auth.customers]
type    = "api_key"
header  = "x-api-key"
url     = "https://auth.example.com/oauth/introspect"
timeout = "500ms"
cache   = "30s"
headers = { Authorization = "Bearer {env.AUTH_SERVICE_TOKEN}" }
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `type` | string | required | `"api_key"`. |
| `header` | string | `"X-API-Key"` | Request header carrying the client's API key (default if `query` is omitted). |
| `query` | string | none | Optional query parameter name to also accept the key from. |
| `keys` | list / string | — | Allowed static keys (supports `{env.VAR}` comma-separated list). |
| `url` | string | — | Remote RFC 7662 introspection endpoint receiving `token=<key>` and returning `{"active": true, ...}` (supports `{env.VAR}`). |
| `timeout` | duration | `"2s"` | Timeout for remote introspection calls. |
| `cache` | duration | none | Cache introspection verdicts for this duration (capped by token `exp`). |
| `headers` | table | `{}` | Headers sent to the introspection `url` (supports `{env.VAR}`). |

### Signed Webhook (`type = "webhook"`)

Verifies HMAC-SHA256 signatures over raw request bytes (and timestamp replay windows where supported) before your handler runs.

```toml
[auth.stripe]
type      = "webhook"
provider  = "stripe"                       # "stripe" | "github" | "slack" | "standard" | "svix"
secret    = "{env.STRIPE_WEBHOOK_SECRET}"
tolerance = "5m"

# Or custom header-based HMAC over the raw body:
[auth.shop]
type     = "webhook"
secret   = "{env.SHOPIFY_WEBHOOK_SECRET}"
header   = "X-Shopify-Hmac-Sha256"
encoding = "base64"                        # "hex" (default) | "base64"
prefix   = ""                              # e.g. "sha256="
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `type` | string | required | `"webhook"`. |
| `secret` | string | required | Shared HMAC secret (supports `{env.VAR}`). |
| `provider` | string | none | Built-in signature format: `"stripe"`, `"github"`, `"slack"`, `"standard"`, or `"svix"`. |
| `tolerance` | duration | `"5m"` | Maximum allowed timestamp age for providers that sign timestamps. |
| `header` | string | none | Signature header name when not using a named `provider`. |
| `encoding` | string | `"hex"` | Digest encoding: `"hex"` or `"base64"`. |
| `prefix` | string | `""` | Optional prefix before the digest (e.g. `"sha256="`). |

---

## `[defaults]` & `[policies.<name>]`

Apply reusable policy sets across routes without repeating yourself.

```toml
[defaults]
auth    = "users"
timeout = "10s"
cors    = { origins = ["https://app.example.com"], credentials = true }

[policies.public_cached]
auth  = "none"
cache = { ttl = "5m" }

[policies.strict_write]
auth       = { scheme = "users", scopes = ["write"] }
rate_limit = { requests = 20, per = "1m", key = "auth.sub" }
```

- **`[defaults]`** accepts any route policy key (`auth`, `cors`, `origin`, `ip`, `rate_limit`, `cache`, `timeout`, `max_body`, `response_headers`, `before`, `use`) and applies to every route unless overridden.
- **`[policies.<name>]`** defines a named policy bundle that routes activate with `use = ["public_cached"]`. Policy sets cannot nest `use`.
- **Policy precedence:** `[defaults]` → `[openapi]` → wider `[[route]]` prefix entries (e.g. `/api/{*rest}`) → narrower path/method `[[route]]` entries → the route's own keys. Within one table, `use` sets apply in listed order, then the table's own keys. Most keys override; `before` and `require` accumulate unless cleared with `"off"`.

---

## `[[route]]`

Defines an HTTP endpoint—or an action-less policy entry applying rules to a path or prefix (such as `/api/{*rest}`).

```toml
[[route]]
path             = "/orgs/{org}/accounts/{id}"
method           = "GET"
auth             = { scheme = "users", scopes = ["accounts:read"] }
require          = { "params.org" = "auth.org" }
params           = { id = { type = "integer", min = 1 } }
query            = { verbose = { type = "boolean", default = false } }
rate_limit       = { requests = 100, per = "1m", key = "auth.sub" }
cache            = { ttl = "60s", key = "auth.sub" }
timeout          = "5s"
handler          = "handlers/wallet.ts#getAccount"
mcp              = { tool = "get_account", description = "Fetch an account", annotations = { read_only = true } }
```

### Matcher Keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `path` | string | required | URL pattern. `{name}` matches one segment; `{*rest}` matches the remainder of the path. |
| `method` | string / list | all methods | HTTP method(s), e.g. `"GET"` or `["GET", "HEAD"]`. |
| `host` | string | any | Optional `Host` header matcher. |

### Action Keys (pick at most one; omit for a policy-only entry)

| Key | Example | Description |
| :--- | :--- | :--- |
| `handler` | `"handlers/wallet.ts#getAccount"` | Runs an in-process TS/JS, Wasm, native Rust, or Tier 3 worker handler. |
| `runtime` | `"python"` | Optional explicit runtime override when a handler extension is ambiguous. |
| `respond` | `{ status = 200, json = { ok = true } }` | Returns a static JSON/text response with zero handler overhead. |
| `redirect` | `{ to = "/v2/{id}", status = 308 }` | Redirects the client directly from the router. |
| `static` | `{ dir = "public", spa_fallback = "index.html" }` | Serves static files (bundled into `.cartridge` and `boxc` binaries; dotfiles blocked except `.well-known`). |
| `proxy` | `"http://127.0.0.1:3000"` or `{ upstreams = [...], strip_prefix = "/legacy", sticky = "header:x-tenant", context = false }` | Reverse-proxies to an HTTP/HTTPS or `unix:/path` upstream (upstream URLs support `{env.VAR}`), sending verified claims in `Unsworn-Context` unless `context = false`. |

### Input / Output Validation Keys

Invalid requests return `400` (or `422` for bodies) before the handler runs.

| Key | Example | Description |
| :--- | :--- | :--- |
| `params` | `{ id = { type = "integer", min = 1 } }` | Path parameter schemas (converted to declared types). |
| `query` | `{ limit = { type = "integer", default = 20, max = 100 } }` | Query parameter schemas. |
| `headers` | `{ "X-Tenant" = { type = "string", required = true } }` | Request header validation rules. |
| `body` | `"schemas/order.json"` or inline JSON Schema table | Request JSON body schema. |
| `response` | `"schemas/order-res.json"` or inline table | Optional response schema checked per `[server].response_validation`. |

### Policy & Feature Keys

Any inherited policy except `auth` can be disabled with `"off"` (use `auth = "none"` for auth).

| Key | Example | Description |
| :--- | :--- | :--- |
| `auth` | `"api_key"`, `["jwt", "api_key"]`, `{ scheme = "users", scopes = ["write"] }`, `"none"` | Authentication scheme(s) and optional required scopes. |
| `require` | `{ "params.org" = "auth.org" }` | Enforces equality between caller/request fields (`auth.<claim>`, `params.<name>`, `query.<name>`, `header.<name>`). Fails with `403`. Accumulates across prefixes. |
| `cors` | `{ origins = ["https://app.example.com"], credentials = true }` | CORS headers (`credentials = true` requires explicit origins, not `"*"`). |
| `origin` | `{ allow = ["https://app.example.com"] }` | Rejects requests carrying an unlisted `Origin` header with `403`. |
| `ip` | `{ allow = ["10.0.0.0/8"], deny = ["10.0.0.5"] }` | IP/CIDR allowlist and denylist (`deny` wins). |
| `rate_limit` | `{ requests = 60, per = "1m", key = "auth.sub" }` | Token-bucket rate limit keyed by `"ip"`, `"auth.<claim>"`, or `"header.<name>"`. Returns `429` with `Retry-After`. |
| `cache` | `{ ttl = "60s", vary = ["x-api-key"], key = "auth.sub" }` | Exact read-set HTTP cache for `GET` responses. Automatically invalidated when underlying `[state]` or `[sql]` rows change. Authenticated routes require `vary` or `key` to prevent cross-user leaks. |
| `invalidates` | `["/users/{id}", "/users"]` | Additional explicit cache paths to invalidate after a successful write (`< 400`)—useful for external/non-DB state. |
| `timeout` | `"5s"` | Per-route timeout overriding `[server].timeout`. |
| `max_body` | `"10MB"` | Per-route max body size overriding `[server].max_body`. |
| `stream_body` | `true` | Streams large request bodies directly instead of buffering first (incompatible with `body` validation and webhook auth). |
| `response_headers` | `{ set = { "Cache-Control" = "no-store" }, remove = ["Server"] }` | Adds or removes response headers. |
| `before` | `["handlers/guard.ts#checkTenant"]` | Handler(s) that run before the main action and before cache lookup. Accumulates across prefixes. |
| `shadow` | `"handlers/new.wasm#get"` or `{ handler = "...", sample = 0.1 }` | Mirrors requests to a second handler and logs response diffs without affecting the live response. |
| `mcp` | `{ tool = "get_account", description = "...", annotations = { read_only = true } }` | Exposes this route as an MCP tool on `[mcp].path`. See [docs/mcp.md](mcp.md). |
| `use` | `["public_cached"]` | Applies one or more `[policies.<name>]` sets in order. |

---

## `[routes]` & `[openapi]`

Optional additional route sources that merge into the same route table as `[[route]]`.

```toml
# File-based routing (nested or flat, e.g. routes/users/[id]/get.ts -> GET /users/{id})
[routes]
dir = "routes"

# OpenAPI 3.0 / 3.1 contract-first routing
[openapi]
spec      = "openapi.yaml"
handler   = "handlers/{tag}.ts#{operationId}"   # optional default template
mcp_tools = { tags = ["public"] }               # optional: "all" or { tags = [...] }
```

Attach policies (`auth`, `cache`, `rate_limit`, `mcp`, `shadow`) to file-based or OpenAPI routes using action-less `[[route]]` entries matching their path or prefix.

---

## `[[function]]`

Declares internal cross-language functions callable from any handler via `ctx.call("name", args)`—never exposed as public HTTP routes.

```toml
[[function]]
name    = "score_risk"
handler = "workers/ml.py#score"
input   = { type = "object", required = ["amount"], properties = { amount = { type = "integer" } } }
output  = { type = "object", properties = { risk = { type = "string" } } }
timeout = "10s"
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Unique function name passed to `ctx.call(...)`. |
| `handler` | string | required | Handler reference (`file#export`). |
| `runtime` | string | auto | Optional explicit runtime name. |
| `input` | table / path | none | Optional JSON Schema validated before execution. |
| `output` | table / path | none | Optional JSON Schema for the return value. |
| `timeout` | duration | `[server].timeout` | Execution timeout. |

---

## `[outbound.<name>]`

Declares external HTTP APIs that handlers call with `ctx.fetch("<name>", "/path", ...)`. Credentials stay in the host vault and are injected on egress—handler code and third-party dependencies never see or hold the API keys.

```toml
[outbound.stripe]
url          = "https://api.stripe.com"
headers      = { Authorization = "Bearer {env.STRIPE_KEY}" }
methods      = ["GET", "POST"]
paths        = ["/v1/charges", "/v1/charges/{id}", "/v1/refunds"]
timeout      = "10s"
max_response = "10MB"
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `url` | string | required | Base URL of the external service (supports `{env.VAR}`). |
| `headers` | table | `{}` | Headers injected by `bebox` on every outbound request (supports `{env.VAR}`; overrides any handler-supplied header of the same name). |
| `methods` | list | any | Allowed HTTP methods (`403` if disallowed). |
| `paths` | list | any | Allowed path patterns (`403` if disallowed; path traversal segments like `..` are always blocked). |
| `timeout` | duration | `[server].timeout` | Outbound request timeout (`504` on timeout). |
| `max_response` | size | `"10MB"` | Maximum response body size accepted from the upstream (`502` if exceeded). |

---

## `[mcp]` & `[[mcp.tool]]`

Exposes a remote Model Context Protocol endpoint over stateless Streamable HTTP—native MCP **2026-07-28** plus compatibility for **2025-11-25**, **2025-06-18**, and **2025-03-26** clients. See **[MCP Servers for AI Agents](mcp.md)** for full examples.

```toml
[mcp]
path         = "/mcp"
name         = "store-tools"
title        = "Store Tools"
instructions = "Search products and manage orders."
auth         = { scheme = "users", scopes = ["tools:read"] }
origin       = { allow = ["https://claude.ai"] }
rate_limit   = { requests = 120, per = "1m", key = "auth.sub" }
list_tools   = "permitted"
list_ttl     = "5m"

[[mcp.tool]]
name        = "search_products"
description = "Search the catalog by keyword"
handler     = "handlers/tools.ts#searchProducts"
annotations = { read_only = true }
input       = { type = "object", required = ["q"], properties = { q = { type = "string" } } }
```

### `[mcp]` Keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `path` | string | `"/mcp"` | Static endpoint path (cannot contain `{params}`). |
| `name` | string | `"unsworn"` | Server name returned in `server/discover` and `_meta`. |
| `version` | string | runtime version | Server version reported to MCP clients. |
| `title` | string | none | Human-readable server display title. |
| `instructions` | string | none | Usage instructions shown to the AI model. |
| `proxy` | string | none | Forward to an existing MCP Streamable HTTP server (`2026-07-28`, `2025-11-25`, `2025-06-18`, or `2025-03-26`), paired with handler-less `[[mcp.tool]]` entries for per-tool policies. |
| `list_tools` | string | `"permitted"` | `"permitted"` (hide tools the caller's scopes don't allow) or `"all"`. |
| `list_ttl` | duration | `"5m"` | Cache hint returned to clients for `tools/list` and `server/discover`. |
| Policies | — | — | Supports `auth`, `origin`, `ip`, `cors`, `response_headers`, `rate_limit`, `timeout`, `max_body`, `before`, `use`. |

### `[[mcp.tool]]` Keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Unique tool name (1–128 chars: letters, digits, `_`, `-`, `.`). |
| `description` | string | none | Explanation models use to pick the tool (`bebox check` warns if omitted). |
| `title` | string | none | Display name. |
| `handler` | string | required (unless proxied) | Handler reference (`file#export`). Validated args arrive in `req.body`. |
| `runtime` | string | auto | Optional explicit runtime name. |
| `input` | table / path | no arguments | JSON Schema (`"type": "object"`) validated before the handler runs. |
| `output` | table / path | none | Optional JSON Schema for `structuredContent`. |
| `annotations` | table | none | Client hints: `read_only`, `destructive`, `idempotent`, `open_world`. |
| Policies | — | — | Supports `auth` (adds to `[mcp].auth`; `"none"` is invalid), `rate_limit`, `timeout`, `before`, `use`. |

---

## `[telemetry]`

Configures OpenTelemetry OTLP/HTTP export for traces, metrics, and logs via a declared `[outbound.<name>]` service (so collector credentials stay out of handler memory).

```toml
[outbound.otel]
url     = "https://otlp.example.com"
headers = { Authorization = "Bearer {env.OTLP_TOKEN}" }
methods = ["POST"]
paths   = ["/v1/traces", "/v1/metrics", "/v1/logs"]

[telemetry]
outbound     = "otel"
service_name = "my-wallet"
sample       = 0.1
metrics      = true
logs         = true
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `outbound` | string | required | Name of an `[outbound.<name>]` service that receives OTLP `POST` requests. |
| `service_name` | string | env / default | Reported `service.name` resource attribute. |
| `sample` | float (`0.0`–`1.0`) | `0.0` | Sampling ratio for requests without a trusted proxy `traceparent`. |
| `metrics` | bool | `false` | Periodically export OTLP metrics (`POST /v1/metrics`). |
| `logs` | bool | `false` | Export OTLP logs (`POST /v1/logs`). |

---

## `[state]` (`dimedb`)

Configures the embedded `dimedb` in-memory transactional state machine—durable via local WAL + snapshots, with strict command invariants and built-in `request_id` at-most-once deduplication.

You can use built-in presets (`"ledger"`, `"holds"`), point `schema` at an external `dimedb.toml`, or declare `[[state.tables]]`, `[[state.commands]]`, and `[[state.replies]]` inline.

```toml
[state]
dir              = "data/state"
preset           = "ledger"            # or presets = ["ledger", "holds"]
# schema         = "dimedb.toml"       # optional external dimedb schema file
# rules          = "rules/custom.wasm" # optional custom Wasm rules module
retry_window_ms  = 600000              # 10 minutes
lookup_window_ms = 3600000             # 1 hour
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `dir` | string | `"data/state"` | Directory storing `dimedb` WAL segments and sliced snapshots. |
| `preset` | string | none | Single built-in schema preset (`"ledger"` or `"holds"`). |
| `presets` | list | `[]` | Multiple built-in presets combined. |
| `schema` | string | none | Path to an external `dimedb.toml` file (when omitted, inline `preset`/`presets`/`tables`/`commands`/`replies` are synthesized using `[app].name` and `[app].version`). |
| `rules` | string | none | Optional path to a `.wasm` rules module for custom command logic. |
| `retry_window_ms` | integer | `600000` (10m) | Window during which `request_id` retries are deduplicated in memory. |
| `lookup_window_ms` | integer | `3600000` (1h) | Window during which expired `request_id`s remain searchable on disk. |
| `tables` / `commands` / `replies` | TOML tables/arrays | none | Inline `dimedb` table, declarative rule command, and reply definitions (same syntax as `dimedb.toml`). Wire tags are pinned in `bebox.lock`. |

---

## `[sql]`, `[[sql.mirror]]` & `[sql.queries]` (`rodedb`)

Configures the embedded `rodedb` on-disk SQL, `JSONB`, `FULLTEXT` (`BM25`), and `VECTOR` (`NEAR`) database for datasets larger than RAM.

```toml
[sql]
dir             = "data/sql"
memory_limit_mb = 64
schema          = "schema.sql"    # or inline `schema_sql = """CREATE TABLE ..."""`

[[sql.mirror]]
from       = "accounts"           # [state] table
to         = "account_views"      # [sql] table
key_column = "id"
row_column = "data"

[sql.queries]
get_product = "SELECT id, title, price_cents FROM products WHERE id = $1"
```

### `[sql]` Keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `dir` | string | `"data/sql"` | Directory storing `rodedb` paged data and WAL files. |
| `schema` | string | none | Path to a `.sql` DDL file (`CREATE TABLE`, `CREATE INDEX`, `CREATE FULLTEXT INDEX`, `CREATE VECTOR INDEX`). |
| `schema_sql` | string | none | Inline SQL DDL string (takes precedence over `schema` if both are set). |
| `memory_limit_mb` | integer | `64` | SIEVE page buffer pool RAM budget in MiB. |

### `[[sql.mirror]]` Keys

Live transactional mirror that projects committed `[state]` (`dimedb`) rows into a `[sql]` (`rodedb`) table with startup backfill and lag recovery, so hot state can be joined, filtered, or searched in SQL. Requires `[state]`.

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `from` | string | required | Source `[state]` table name. |
| `to` | string | required | Target `[sql]` table name. |
| `key_column` | string | `"id"` | Primary-key column in `to` receiving the `[state]` row key. |
| `row_column` | string | `"data"` | `JSON`/`JSONB` column in `to` receiving the full `[state]` row document. |

### `[sql.queries]`

A map of `query_name = "SELECT ... $1 ..."` entries validated offline against your `[sql]` schema by `bebox check` and `bebox plan` (flagging unindexed full-table scans or unindexed joins) and compiled into typed Rust wrappers by `bebox build --target native`.

---

## `[blobs.<name>]`

Declares a named object/blob storage bucket accessible to handlers across TypeScript, Rust, and Python via `ctx.blobs` (`put`, `get`, `head`, `delete`, `list`, `presign`, `presignGet`, `presignPut`).

- **Local disk mode** (default when `bucket` is omitted or `endpoint` starts with `file://`): stores objects safely under `dir` (default `data/blobs/<name>`).
- **S3 / Cloudflare R2 / MinIO / Tigris mode** (when `bucket` is set): uses `bebox`'s pure-Rust AWS SigV4 client and supports query-string SigV4 presigned URLs (`UNSIGNED-PAYLOAD`).
- **Simulation & CoW branches:** Uses an in-memory `SimObjectStore` under `bebox test` / `bebox-sim`, and isolates branch writes/deletes in a per-branch Copy-on-Write overlay (including nested branch forks and overlay memory budgets).

```toml
[blobs.uploads]
dir              = "data/uploads"               # local disk fallback (supports {env.VAR})
bucket           = "{env.UPLOADS_BUCKET:-}"     # set for S3 / R2 / MinIO
endpoint         = "{env.S3_ENDPOINT:-}"        # e.g. https://<acct>.r2.cloudflarestorage.com
region           = "auto"
prefix           = "prod"
access_key_id     = "{env.S3_ACCESS_KEY_ID:-}"
secret_access_key = "{env.S3_SECRET_ACCESS_KEY:-}"
public_url       = "https://cdn.example.com"    # optional base URL for local/CDN presigning
max_object_bytes = 67108864                     # 64 MiB default
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `dir` | string | `"data/blobs/<name>"` | Local filesystem directory for disk-backed buckets (supports `{env.VAR}`). |
| `bucket` | string | none | S3/R2 bucket name; enables the SigV4 S3 backend unless `endpoint` uses `file://` (supports `{env.VAR}`). |
| `endpoint` | string | `https://s3.<region>.amazonaws.com` | Custom S3-compatible endpoint URL or `file:///path` (supports `{env.VAR}`). |
| `region` | string | `"auto"` | AWS/S3 signing region (supports `{env.VAR}`). |
| `prefix` | string | none | Optional key prefix transparently prepended to all keys in this bucket (supports `{env.VAR}`). |
| `access_key_id` | string | none | S3/R2 access key ID (supports `{env.VAR}`). |
| `secret_access_key` | string | none | S3/R2 secret access key (supports `{env.VAR}`). |
| `session_token` | string | none | Optional STS session token (supports `{env.VAR}`). |
| `force_path_style` | bool | `true` if `endpoint` set, else `false` | Use path-style `<endpoint>/<bucket>/<key>` URLs. |
| `public_url` | string | none | Optional base URL used when presigning local/CDN buckets (supports `{env.VAR}`). |
| `max_object_bytes` | integer | `67108864` (64 MiB) | Maximum allowed single object size in bytes. |

---

## `[[stream]]`

Exposes a zero-infrastructure Server-Sent Events (SSE) `GET` endpoint fed directly by `[state]` (`dimedb`) or `[sql]` (`rodedb`) live change feeds. Streams pass through the same `unsworn` auth, IP, CORS, and rate-limit pipeline as HTTP routes and cannot collide with an existing `GET [[route]]` on the same path or use the reserved `/_bebox` prefix.

```toml
[[stream]]
path        = "/events/orders"
sql_table   = "orders"
auth        = "users"
key_query   = "key"                # e.g. GET /events/orders?key=42
key_claim   = "sub"                # optional: bind filter to an auth claim
require     = { "query.org" = "auth.org" }
ip          = { allow = ["10.0.0.0/8"] }
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `path` | string | required | HTTP `GET` SSE path. |
| `state_table` | string | — | `[state]` table to stream (or `"*"` for all tables). Set **exactly one** of `state_table` or `sql_table`. |
| `sql_table` | string | — | `[sql]` table to stream (or `"*"` for all tables). Set **exactly one** of `state_table` or `sql_table`. |
| `auth` | string | `[defaults].auth` or sole scheme | Auth scheme name (or `"none"`). Required when multiple `[auth.*]` schemes exist and `[defaults].auth` is unset. |
| `key_query` | string | none | Query parameter name used to filter emitted events to a single primary key. |
| `key_claim` | string | none | Authenticated claim path (e.g. `"sub"` or `"claims.org_id"`) used to scope streamed rows to the caller. |
| `require` | table / string | none | Optional `unsworn` `require` policy enforced before opening the stream. |
| `ip` | table / list | none | Optional IP allow/deny policy enforced before opening the stream. |
| `max_connections_per_ip` | integer | `32` | Maximum concurrent open SSE connections permitted from a single resolved client IP (clamped to the global cap of `1024`; excess requests receive `429 Too Many Requests`). |

---

## `[[ws]]`

Declares a native RFC 6455 WebSocket endpoint with an in-process room pub/sub hub (`BeboxWsHub`) that survives Cartridge hot-swaps.

Every upgrade handshake first runs through `unsworn-core`'s preflight policy pipeline (`auth`, `require`, `ip`, `cors`, `rate_limit`, credential revocation, and `bebox plan --diff` safety gates) before returning `101 Switching Protocols`. Non-upgrade requests to a `[[ws]]` path receive `426 Upgrade Required`.

```toml
[[ws]]
path                   = "/ws/rooms/{room}"
auth                   = "users"
handler                = "handlers/chat.ts"     # exports onConnect, onMessage, onClose (or file#fn)
cors                   = { origins = ["https://app.example.com"] }
rate_limit             = { requests = 30, per = "1m", key = "ip" }
max_message_bytes      = 1048576                # 1 MiB default
max_connections_per_ip = 64
ping_interval_secs     = 30                     # 0 disables server keepalive pings
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `path` | string | required | Route path supporting `{param}` parameters (cannot collide with a `GET [[route]]` or `[[stream]]`, or use `/_bebox`). |
| `handler` | string | required | Handler module path (`handlers/chat.ts` exporting optional `onConnect`/`onClose` and `onMessage`, or `file#export` for a single unified handler). |
| `auth` | string | `[defaults].auth` or sole scheme | Auth scheme name (or `"none"`). Required when multiple `[auth.*]` schemes exist and `[defaults].auth` is unset. |
| `require` | table / string | none | Optional `unsworn` claim/role policy enforced before upgrading. |
| `ip` | table / list | none | Optional IP allow/deny policy enforced before upgrading. |
| `cors` | table / string | none | Optional CORS policy applied to the upgrade handshake. |
| `rate_limit` | table | none | Optional rate limit applied to upgrade handshakes. |
| `max_message_bytes` | integer | `1048576` (1 MiB) | Maximum incoming WebSocket frame/message size in bytes. |
| `max_connections_per_ip` | integer | `64` | Maximum concurrent WebSocket connections per resolved client IP (global cap `8192`). |
| `ping_interval_secs` | integer | `30` | Keepalive WebSocket Ping interval in seconds (`0` disables server pings). |

Handlers interact with sockets via `ctx.ws` (`send`, `sendTo`, `broadcast`, `join`, `leave`, `close`). `ctx.ws.broadcast(room, data)` and `ctx.ws.sendTo(connId, data)` can also be called from regular HTTP routes and `[[job]]`/`[[workflow]]` handlers.

---

## `[[job]]`

Declares durable background job queue consumers backed by `SystemDb` WAL/Raft. Enqueue jobs directly or atomically inside SQL transactions via `tx.enqueue("send_receipt", payload, { dedupeKey })`.

```toml
[[job]]
name           = "send_receipt"
handler        = "handlers/orders.ts#sendReceipt"
max_retries    = 3
backoff_ms     = 1000
max_backoff_ms = 60000
timeout_ms     = 30000
concurrency    = 4
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Unique job queue name. |
| `handler` | string | required | Handler reference (`file#export`). |
| `max_retries` | integer | `3` | Retry attempts before moving a failing job to the dead-letter state. |
| `backoff_ms` | integer | `1000` | Initial retry backoff delay in milliseconds. |
| `max_backoff_ms` | integer | `60000` | Upper cap on exponential retry backoff in milliseconds. |
| `timeout_ms` | integer | `30000` | Per-attempt execution timeout in milliseconds. |
| `concurrency` | integer | `4` | Maximum concurrent workers for this job (must be `>= 1`). |

---

## `[[cron]]`

Declares recurring UTC schedules backed by `SystemDb`. In `[cluster]` mode, only the `SystemDb` Raft leader fires schedules so crons never double-run.

Each `[[cron]]` must set **exactly one** of `handler`, `job`, or `workflow`.

```toml
[[cron]]
name       = "nightly_digest"
schedule   = "0 0 * * *"          # 5-field UTC cron, @hourly/@daily/@weekly, or @every 30s
job        = "send_digest"        # or handler = "..." / workflow = "..."
misfire    = "skip"               # "skip" | "catch_up"
enabled    = true
timeout_ms = 30000
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Unique cron name. |
| `schedule` | string | required | 5-field UTC cron (`min hour dom mon dow`), `@hourly`, `@daily`, `@weekly`, or `@every <duration>` (e.g. `"@every 30s"`). |
| `handler` | string | — | Direct handler (`file#export`) to run on tick. |
| `job` | string | — | Name of a declared `[[job]]` to enqueue on tick. |
| `workflow` | string | — | Name of a declared `[[workflow]]` to start on tick. |
| `misfire` | string | `"skip"` | What to do after downtime: `"skip"` missed ticks or `"catch_up"` with one immediate run. |
| `enabled` | bool | `true` | Set `false` to pause the schedule without removing it. |
| `timeout_ms` | integer | `30000` | Execution timeout in milliseconds when targeting a `handler`. |

---

## `[[workflow]]`

Declares replay-based multi-step durable workflows supporting `ctx.journal(...)`, `ctx.workflow.sleep(...)`, and `ctx.workflow.waitEvent(...)`. Each run is version-pinned to the Cartridge that started it and survives restarts, live deploys, and Raft failovers.

```toml
[[workflow]]
name           = "order_approval"
handler        = "handlers/orders.ts#orderApprovalFlow"
max_retries    = 5
backoff_ms     = 1000
max_backoff_ms = 60000
timeout_ms     = 30000
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Unique workflow name. |
| `handler` | string | required | Handler reference (`file#export`). |
| `max_retries` | integer | `5` | Maximum step retries before failing the workflow run. |
| `backoff_ms` | integer | `1000` | Initial retry backoff delay in milliseconds. |
| `max_backoff_ms` | integer | `60000` | Maximum exponential retry backoff in milliseconds. |
| `timeout_ms` | integer | `30000` | Per-turn execution timeout in milliseconds. |

---

## `[workers.<name>]`

Configures Tier 3 supervised out-of-process workers—ideal for Python (PyTorch, NumPy, AI libraries), Node/Bun packages, full `cgo` Go binaries, or legacy HTTP servers.

Operates in two modes:
1. **Stdio NDJSON RPC pool** (when `url` is omitted): spawns `command` in its own process group and bridges full `BoxHost` (`state`, `sql`, `blobs`, `ws`, `jobs`, `workflows`, `fetch`, `fetch_all`, `journal`, `call`) over stdin/stdout with automatic restart on crash and a wall-clock timeout watchdog that cleanly terminates hung subprocess trees.
2. **Supervised HTTP backend** (when `url` is set): optionally spawns `command` and forwards matching requests to `url` with per-request timeouts.

```toml
[workers.python]
command    = ["python3", "workers/ml.py"]
extensions = [".py"]
cwd        = "."
env        = { PYTHONPATH = "../sdk/python", MODEL_DIR = "{env.MODEL_DIR}" }
pool_size  = 4
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `command` | list of strings | `[]` | Executable and arguments to spawn. |
| `extensions` | list of strings | `[]` | File extensions routed to this worker (e.g. `[".py"]`). |
| `cwd` | string | project root | Working directory for the subprocess. |
| `env` | table | `{}` | Extra environment variables passed to the worker (supports `{env.VAR}`). |
| `url` | string | none | HTTP base URL if the worker serves HTTP directly instead of stdio RPC. |
| `pool_size` | integer | CPU core count | Maximum warm stdio worker subprocesses in the pool. |

---

## `[cluster]` & `[[cluster.peers]]`

Enables multi-node Raft consensus (3–5 nodes) with `RPO = 0` replication for `[state]`, `[sql]` (Single-Cluster Mode), `SystemDb`, and live Cartridge deploys. Whenever `auth_token` is set, inter-node Raft traffic is encrypted with ephemeral X25519 + PSK + ChaCha20-Poly1305 (no VPN or certificates needed).

```toml
[cluster]
node_id           = 1
listen            = "10.0.0.1:9101"
state_listen      = "10.0.0.1:10101"      # defaults to listen port + 1000
auth_token        = "{env.BEBOX_CLUSTER_TOKEN}"
read_consistency  = "linearizable"        # "linearizable" | "local"
forward_to_leader = true
compact_threshold = 1024

[[cluster.peers]]
id         = 1
addr       = "10.0.0.1:9101"
state_addr = "10.0.0.1:10101"             # defaults to addr port + 1000
url        = "https://node1.example.com"

[[cluster.peers]]
id   = 2
addr = "10.0.0.2:9101"
url  = "https://node2.example.com"

[[cluster.peers]]
id   = 3
addr = "10.0.0.3:9101"
url  = "https://node3.example.com"
```

### `[cluster]` Keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `node_id` | integer | required | Unique numeric ID of this node (must match its entry in `peers`). |
| `listen` | string | required | Local Raft TCP bind address for `SystemDb` / Cartridges (and `[sql]` when `[state]` is absent). |
| `state_listen` | string | `listen` port + 1000 | Local Raft TCP bind address for `[state]` (and `[sql]` in Single-Cluster Mode). |
| `auth_token` | string | none | Pre-shared cluster secret (supports `{env.VAR}`). **Required** whenever `listen` or `state_listen` is non-loopback; enables encrypted Raft transport. |
| `read_consistency` | string | `"linearizable"` | `"linearizable"` (quorum `ReadIndex` barrier; followers forward reads to leader) or `"local"` (zero-hop local replica reads). |
| `forward_to_leader` | bool | `true` | Automatically forward writes and admin deploys received by followers to the current Raft leader. |
| `compact_threshold` | integer | `1024` | Number of committed Raft log entries before triggering log compaction. |

### `[[cluster.peers]]` Keys

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `id` | integer | required | Peer's `node_id`. |
| `addr` | string | required | Peer's `SystemDb` Raft TCP address. |
| `state_addr` | string | `addr` port + 1000 | Peer's App `[state]` Raft TCP address. |
| `url` | string | required | Peer's HTTP/HTTPS server URL used for follower-to-leader request forwarding. |

---

## `[backup]`

Streams consistent base snapshots and incremental WAL frames for `[state]`, `[sql]`, and `SystemDb` to AWS S3, Cloudflare R2, Tigris, MinIO, or a local `file://` directory for Point-in-Time Recovery (`bebox restore --to ...`) and local data branching (`bebox branch`). In `[cluster]` mode, only the `SystemDb` leader streams backups.

```toml
[backup]
enabled               = true
endpoint              = "https://<account-id>.r2.cloudflarestorage.com"  # omit for AWS S3, or use file:///path
bucket                = "my-bebox-backups"
region                = "auto"
prefix                = "prod/my-app"
access_key_id         = "{env.BACKUP_ACCESS_KEY_ID}"
secret_access_key     = "{env.BACKUP_SECRET_ACCESS_KEY}"
wal_interval          = "5s"
snapshot_interval     = "1h"
retention_days        = 14
encryption_key        = "{env.BACKUP_ENCRYPTION_KEY}"
auto_restore_if_empty = true
```

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Enable continuous backup streaming when `[backup]` is present. |
| `endpoint` | string | `https://s3.<region>.amazonaws.com` | Custom S3-compatible URL (R2, MinIO, Tigris) or `file:///abs/path` for local backups (supports `{env.VAR}`). |
| `bucket` | string | required (except `file://`) | Target S3 bucket name (or subdirectory for `file://`). |
| `region` | string | `"auto"` | S3 region (`"auto"` for R2, `"us-east-1"` for AWS S3, etc.). |
| `prefix` | string | `[app].name` | Key prefix inside the bucket. |
| `access_key_id` | string | required (S3/R2) | S3 access key ID (supports `{env.VAR}`). |
| `secret_access_key` | string | required (S3/R2) | S3 secret access key (supports `{env.VAR}`). |
| `session_token` | string | none | Optional STS session token (supports `{env.VAR}`). |
| `force_path_style` | bool | `true` if `endpoint` set, else `false` | Use `<endpoint>/<bucket>/<key>` URLs instead of virtual-hosted bucket subdomains. |
| `wal_interval` | duration | `"5s"` | How often incremental WAL segments are flushed to object storage. |
| `snapshot_interval` | duration | `"1h"` | How often full consistent base snapshots are uploaded. |
| `retention_days` | integer | `14` | Days to retain older snapshots and WAL segments before pruning. |
| `encryption_key` | string | none | Optional client-side ChaCha20-Poly1305 key (64 hex chars or passphrase hashed via SHA-256; supports `{env.VAR}`). Zero plaintext leaves the box when set. |
| `auto_restore_if_empty` | bool | `false` | Automatically restore the latest backup on boot when local data directories are empty. |
