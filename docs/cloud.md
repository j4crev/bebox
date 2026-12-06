# Deploying `bebox` in the Cloud

`bebox` collapses your API gateway, auth, rate limiting, exact read-set HTTP cache, durable workflows, SSE streams, transactional `dimedb` (`[state]`) ledger state, and CoW-paged `rodedb` (`[sql]`) SQL + BM25 + vector database into **one stateful binary** — eliminating external Redis, Postgres, search clusters, NGINX, and microservice glue.

---

## 1. Where `bebox` Runs

| Platform | Fit | Recommended Setup |
| :--- | :--- | :--- |
| **Railway, Fly.io, Render, DigitalOcean, VPS, K8s** | **First-class** | `bebox build --target image` + one persistent volume at `/data` (`[state] dir = "/data/state"` and/or `[sql] dir = "/data/sql"`). Zero Redis or external DB add-ons required. |
| **Multi-Node Cloud HA** (Fly.io `6pn`, Railway private networking) | **First-class (`RPO = 0`)** | 3–5 `bebox` instances with `[cluster]` and `auth_token = "{env.BEBOX_CLUSTER_TOKEN}"` (automatic X25519 + PSK + ChaCha20-Poly1305 encryption, Single-Cluster Mode replicating both `[state]` and `[sql]` atomically with `InstallSnapshot`, plus follower-to-leader HTTP/HTTPS forwarding). |
| **Cloudflare** (Pages / Workers / CDN / Containers) | **Hybrid or Containers** | Deploy frontend/edge logic on Cloudflare Pages/Workers talking to `bebox`, place Cloudflare CDN/WAF in front of `bebox`, or run the container on **Cloudflare Containers**. |
| **Vercel / Netlify** (Next.js, Astro, SvelteKit, SPAs) | **Frontend / SSR Tier** | Deploy SSR/static frontends on Vercel/Netlify (or bundle static SPAs directly inside `bebox` via `static` routes!) and point API/SSE/MCP calls at `bebox`. |

> **Why not run `bebox` itself inside a stateless Vercel Function or Cloudflare Worker?**
> `bebox` keeps `dimedb`, `rodedb` (with its SIEVE page cache), and `SystemDb` hot in-process backed by local NVMe storage (`FileDir`) and runs Wasmtime + QuickJS-NG + native Rust in-process for sub-millisecond reads, surgical read-set cache invalidation, and live SSE streams. Host `bebox` on a stateful container PaaS (Railway, Fly.io, Render) and connect any serverless/edge frontend to it over HTTPS.

---

## 2. Generate a Container Image (`bebox build --target image`)

Instead of hand-writing multi-stage Dockerfiles for each language runtime, let `bebox` inspect your `bebox.toml` and generate an image containing only what your handlers actually need. From your project directory:

```bash
bebox build --target image
```

This writes `dist/image/Dockerfile` and `dist/image/Dockerfile.dockerignore` tailored to your `bebox.toml`:

- **In-process Tier 0 / Tier 1A (`.wasm`) / Tier 1B (`.ts`, `.js`)**: ships only the `bebox` binary on `debian:bookworm-slim` with `ca-certificates` — zero Node/Bun bloat.
- **Tier 2 Native Rust (`.rs`)**: automatically adds a multi-stage `boxc` build (`bebox build --target native --dist`) fusing `#![forbid(unsafe_code)]` Rust handlers, Tier 0 `dimedb` structs, and typed `[sql.queries]` wrappers into a single stripped executable (linking `rodedb` only when `[sql]` is configured).
- **Tier 3 Workers (`[workers.*]`)**: automatically adds Python (`requirements.txt` / `uv.lock`), Bun, Node, or Go stages **only** when configured.
- **Cloud `PORT` & Healthchecks**: sets `BEBOX_CONTAINER=1` so `bebox` binds `0.0.0.0:${PORT:-8080}` automatically on Railway, Render, Cloud Run, and Fly.io, and exposes `GET /_bebox/health` (`200 OK`, returning minimal `{"ok": true, "status": "ok"}` to public probes, and full `app` / `active_version` / `bebox_version` metadata to authenticated admins).
- **Hardened Permissions**: `/app` is owned by `root` while the server runs as unprivileged user `bebox` (`uid 10001`), with `/data`, `[state].dir`, and `[sql].dir` automatically created, `chown bebox:bebox`'d, and excluded from `Dockerfile.dockerignore`.

Build and run locally with Docker:

```bash
docker build -f dist/image/Dockerfile -t my-app .
docker run -p 8080:8080 -v my-app-data:/data -e BEBOX_ADMIN_TOKEN=secret my-app
```

---

## 3. Cloud Auth (JWKS), Outbound HTTPS, Static SPAs & Proxies

- **Remote Cloud Auth (`[auth.jwt]`):** Point `url` directly at Clerk, Auth0, Supabase Auth, WorkOS, or Cognito JWKS endpoints over `https://` so `bebox` verifies tokens at the edge before handler code ever runs:
  ```toml
  [auth.clerk]
  type = "jwt"
  url  = "https://your-instance.clerk.accounts.dev/.well-known/jwks.json"
  ```
- **Outbound Cloud APIs (`[outbound.*]`):** Call Stripe, Resend, OpenAI, or webhooks over `https://` via `ctx.fetch(...)` without exposing API keys in handler environment variables. Credentials stay locked in the host's PKU vault and are injected on egress—so a compromised dependency or tricked handler cannot read or leak the key, and can only call the methods and paths `bebox.toml` allows.
- **Trusted Cloud Load Balancers:** Set `[server] trusted_proxies = ["10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10"]` so `ip` policies and per-IP `rate_limit`s see the real client IP from `X-Forwarded-For` behind Railway/Fly.io/Cloudflare proxies.
- **Bundled Static SPAs & Reverse Proxying:** Bundle a frontend SPA directly inside `bebox` (`static = { dir = "public", spa_fallback = "index.html" }` — included in `.cartridge` deploys and `boxc` binaries) for a single-service deploy, or use `proxy = "https://my-ui.vercel.app"` to sit `bebox` in front of an existing app and adopt it incrementally.
- **Remote MCP Endpoints (`[mcp]`):** Expose routes or standalone handlers to AI agents over stateless Streamable HTTP MCP with OAuth protected-resource metadata (`/.well-known/oauth-protected-resource`), `Origin` checks, and per-tool scopes and rate limits—no sticky sessions needed behind cloud load balancers. See **[MCP Servers for AI Agents](mcp.md)**.

---

## 4. Zero-Downtime Cloud Cartridge Deploys

Rebuilding and restarting a container on every code change drops active connections (including SSE streams) and forces in-memory state to reload from disk. With `[admin] token = "{env.BEBOX_ADMIN_TOKEN}"` configured on your Railway or Fly.io service, CI can push route, handler, and additive schema updates in milliseconds without restarting the container—with safety gates that block accidental auth loosening or breaking DDL, plus instant `bebox rollback <version>` if needed:

```bash
bebox pack --version 2 -o v2.cartridge
bebox deploy v2.cartridge --url https://my-app.up.railway.app --token "$BEBOX_ADMIN_TOKEN"
```

---

## 5. Continuous S3 / Cloudflare R2 Backups & Point-in-Time Recovery (PITR)

Even in a multi-node `[cluster]`, Raft only protects against hardware failure—an accidental `DELETE` or bad migration is faithfully replicated to every node. Adding `[backup]` streams consistent base snapshots and incremental WAL frames for `[state]` (`dimedb`), `[sql]` (`rodedb`), and `SystemDb` (Cartridges, pending `[[job]]` records, `[[cron]]` watermarks, and sleeping `[[workflow]]` runs) to Cloudflare R2, AWS S3, Tigris, or MinIO—with optional client-side `ChaCha20-Poly1305` encryption—so you can rewind to any UTC timestamp before a mistake, cold-boot onto a brand-new volume automatically, or branch production data locally to test migrations safely:

```toml
[backup]
enabled = true
endpoint = "https://<account-id>.r2.cloudflarestorage.com"  # omit for AWS S3
bucket = "my-bebox-backups"
region = "auto"                                             # e.g. "us-east-1" for AWS S3
prefix = "prod/my-app"
access_key_id = "{env.BACKUP_ACCESS_KEY_ID}"
secret_access_key = "{env.BACKUP_SECRET_ACCESS_KEY}"
wal_interval = "5s"
snapshot_interval = "1h"
retention_days = 14
encryption_key = "{env.BACKUP_ENCRYPTION_KEY}"              # optional 32-byte key (zero plaintext leaves the box)
auto_restore_if_empty = true                                # cold-boot recovery on freshly provisioned volumes
```

- **Cluster-safe:** In `[cluster]` mode, only the `SystemDb` Raft leader streams snapshots and WAL segments; failover hands off seamlessly with zero duplicate manifests.
- **Inspect, restore, or branch locally:**
  ```bash
  bebox backup status
  bebox backup list
  bebox backup now --url https://my-app.up.railway.app --token "$BEBOX_ADMIN_TOKEN"

  # Point-in-Time Recovery to an exact UTC timestamp (or omit --to for latest)
  bebox restore --to 2026-12-04T23:55:00Z --force

  # Materialize an isolated local branch copy for staging, migration dry-runs, or debugging
  bebox branch prod-debug --to 2026-12-04T23:55:00Z
  ```
