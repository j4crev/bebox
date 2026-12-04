# `commerce-store` — Combined `dimedb` (`[db]`) + `rodedb` (`[store]`) Example

Demonstrates `bebox`'s dual-engine architecture in a single `bebox.toml`:

- **`[db]` (`dimedb`):** In-memory ledger (`preset = "ledger"`) holding account balances with deterministic debit invariants.
- **`[store]` (`rodedb`):** CoW-paged SQL database (`schema.sql`) storing `products` (with `FULLTEXT` BM25 and `VECTOR` Int8 cosine indexes), `orders`, and `account_views`.
- **`[[store.projection]]`:** Live transactional projection from `dimedb.accounts` → `rodedb.account_views`.
- **`[store.queries]`:** Offline-checked static SQL queries with physical plans surfaced in `bebox check` / `bebox plan`.
- **`ctx.multiCommit`:** Atomic checkout debiting `dimedb` and inserting a `rodedb` order together (one `RaftPayload::MultiCommit` entry when clustered).
- **`[[stream]]` SSE:** Live `rodedb` change stream at `GET /events/orders?key=<id>`.

## Try It

```bash
# Validate config, SQL schema, projections, streams, and static query plans
cargo run -p bebox -- -C examples/commerce-store check

# Inspect unified security, dimedb, and rodedb schema + physical query plans
cargo run -p bebox -- -C examples/commerce-store plan

# Run a deterministic simulation check
cargo run -p bebox -- -C examples/commerce-store sim --seed 42 --req "GET /health"

# Run in live-reload dev mode
cargo run -p bebox -- -C examples/commerce-store dev
```
