# `commerce-store` — Combined `[state]` (`dimedb`) + `[sql]` (`rodedb`) Example

Demonstrates `bebox`'s dual-engine architecture in a single `bebox.toml`:

- **`[state]` (`dimedb`):** In-memory ledger (`preset = "ledger"`) holding account balances with deterministic debit invariants.
- **`[sql]` (`rodedb`):** CoW-paged SQL database (`schema.sql`) storing `products` (with `FULLTEXT` BM25 and `VECTOR` Int8 cosine indexes), `orders`, and `account_views`.
- **`[[sql.mirror]]`:** Live transactional mirror from `[state]` `accounts` → `[sql]` `account_views`.
- **`[sql.queries]`:** Offline-checked static SQL queries with physical plans surfaced in `bebox check` / `bebox plan`.
- **`ctx.multiCommit`:** Atomic checkout debiting `[state]` and inserting a `[sql]` order together (one `RaftPayload::MultiCommit` entry when clustered).
- **`[[stream]]` SSE:** Live `[sql]` change stream at `GET /events/orders?key=<id>`.

## Try It

```bash
cd examples/commerce-store

# Validate config, SQL schema, mirrors, streams, and static query plans
bebox check

# Inspect unified security, [state], and [sql] schema + physical query plans
bebox plan

# Run a deterministic simulation check
bebox sim --seed 42 --req "GET /health"

# Run in live-reload dev mode
bebox dev
```

*(You can also run any command from another directory by passing `-C examples/commerce-store`.)*
