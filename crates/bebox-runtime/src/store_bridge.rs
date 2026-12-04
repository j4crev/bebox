//! Bridge wiring `rodedb` (`[store]`) into `BeboxEngine`, `BoxHost`, `ReadSetCache`,
//! reactive `[[stream]]` SSE, declarative `[[store.projection]]` (`dimedb` → `rodedb`),
//! and Single-Cluster Raft replication.

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonVal;

/// Live committed `[store]` (`rodedb`) change notification emitted to `[[stream]]` SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStreamEvent {
    pub seq: u64,
    pub table: String,
    pub kind: String,
    /// Primary key value (single JSON scalar for 1-column PK, JSON array for composite PK).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<JsonVal>,
    /// Column-named JSON object for the row (or `None` on delete).
    pub row: Option<JsonVal>,
}

/// Pluggable Raft replication bridge for `[store]` (`rodedb`) in clustered mode.
///
/// Implemented by `BeboxClusterNode` so live `store_query`, `store_exec`,
/// `store_tx_commit`, and `multi_commit` replicate deterministically through
/// the owning Raft group (`app_cluster` when `[db]` is configured, or
/// `sys_consensus` when only `[store]` is configured).
pub trait StoreReplicator: Send + Sync {
    /// Runs a Raft `ReadIndex` barrier when `read_consistency == Linearizable`.
    fn read_barrier(&self) -> Result<(), String>;
    /// Proposes a deterministic `RODERP01` `ReplicationFrame` through Raft, blocking
    /// until quorum commits and local `on_app_blob` has applied it.
    fn propose_store_frame(&self, frame: Vec<u8>) -> Result<u64, String>;
    /// Single-Cluster Mode: commits a `dimedb` command AND a `rodedb` `ReplicationFrame`
    /// atomically inside one `RaftPayload::MultiCommit` entry.
    /// Returns `(raft_index, dimedb_outcome_json)`.
    fn propose_multi_commit(
        &self,
        command: &str,
        request_id: u128,
        args: &JsonVal,
        store_frame: Vec<u8>,
    ) -> Result<(u64, JsonVal), String>;
}

#[cfg(feature = "store")]
mod imp {
    use super::{StoreReplicator, StoreStreamEvent};
    use std::collections::BTreeMap;
    use std::ops::Bound;
    use std::path::Path;
    use std::sync::Arc;

    use bebox_abi::{KeyBound, ReadSet as AbiReadSet, StoreRangeDep};
    use bebox_core::ReadSetCache;
    use bebox_core::config::StoreProjectionConfig;
    use dimedb_wasm::dynamic::DynamicChangeEvent;
    use rodedb::{
        EngineOptions, FileDir, JsonValue as RodeJson, QueryResult, ReadSet as RodeReadSet,
        RowChangeKind, SimDir, Store, Tx, Value as RodeValue,
    };
    use serde_json::{Map as JsonMap, Value as JsonVal, json};
    use tokio::sync::broadcast;

    /// Embedded `rodedb` store backing `[store]` in `bebox.toml` (real NVMe `FileDir` or
    /// deterministic `SimDir` in `bebox-sim`).
    pub enum AppStore {
        File(Store<FileDir>),
        Sim(Store<SimDir>),
    }

    /// An open interactive `rodedb` transaction handle owned by a request's `BoxHost`.
    pub enum AppTx {
        File(Tx<FileDir>),
        Sim(Tx<SimDir>),
    }

    impl AppStore {
        /// Opens a filesystem-backed `rodedb` store and applies any declarative `schema_sql`.
        pub fn open_file(
            dir: impl AsRef<Path>,
            memory_limit_mb: usize,
            schema_sql: Option<&str>,
        ) -> Result<Self, String> {
            let opts = EngineOptions {
                memory_limit_bytes: memory_limit_mb.max(1) * 1024 * 1024,
                ..Default::default()
            };
            let store = Store::open(dir, opts).map_err(|e| format!("rodedb open failed: {e}"))?;
            if let Some(sql) = schema_sql {
                let _ = apply_idempotent_schema(&store, sql)?;
            }
            Ok(Self::File(store))
        }

        /// Opens a deterministic in-memory `rodedb` store (`SimDir`) for `bebox-sim`.
        pub fn open_sim(
            seed: u64,
            memory_limit_mb: usize,
            schema_sql: Option<&str>,
        ) -> Result<Self, String> {
            Self::open_sim_dir(SimDir::new(seed), memory_limit_mb, schema_sql)
        }

        /// Opens a deterministic in-memory `rodedb` store over an existing [`rodedb::SimDir`]
        /// so `bebox-sim` can verify crash-restart durability and torn-write recovery.
        pub fn open_sim_dir(
            dir: SimDir,
            memory_limit_mb: usize,
            schema_sql: Option<&str>,
        ) -> Result<Self, String> {
            let opts = EngineOptions {
                memory_limit_bytes: memory_limit_mb.max(1) * 1024 * 1024,
                ..Default::default()
            };
            let store =
                Store::open_dir(dir, opts).map_err(|e| format!("rodedb sim open failed: {e}"))?;
            if let Some(sql) = schema_sql {
                let _ = apply_idempotent_schema(&store, sql)?;
            }
            Ok(Self::Sim(store))
        }

        /// Returns the latest published `rodedb` commit sequence number (wait-free).
        #[inline]
        pub fn published_seq(&self) -> u64 {
            match self {
                AppStore::File(s) => s.engine().snapshot().seq(),
                AppStore::Sim(s) => s.engine().snapshot().seq(),
            }
        }

        /// Returns a snapshot of the current `rodedb` schema `Catalog`.
        pub fn catalog(&self) -> rodedb::Catalog {
            match self {
                AppStore::File(s) => s.catalog(),
                AppStore::Sim(s) => s.catalog(),
            }
        }

        /// Executes a SQL query or DML statement (using a discardable CoW shadow overlay
        /// when `shadow_mode == true`!), returning `(json_result, read_set, touched_write_keys)`.
        pub fn run_sql_json(
            &self,
            sql: &str,
            params: &[JsonVal],
            shadow_mode: bool,
        ) -> Result<(JsonVal, RodeReadSet, Vec<Vec<u8>>), String> {
            self.run_sql_json_replicated(sql, params, shadow_mode, None)
        }

        /// Executes a SQL query or DML statement with automatic SSI OCC conflict retry
        /// (up to 8 attempts), routing mutating writes through `replicator` (`RODERP01`
        /// `ReplicationFrame` over Raft) when clustered and enforcing the configured
        /// `ReadIndex` barrier before reading.
        pub fn run_sql_json_replicated(
            &self,
            sql: &str,
            params: &[JsonVal],
            shadow_mode: bool,
            replicator: Option<&dyn StoreReplicator>,
        ) -> Result<(JsonVal, RodeReadSet, Vec<Vec<u8>>), String> {
            let rode_params: Vec<RodeValue> = params.iter().map(json_to_rode_value).collect();
            if shadow_mode {
                let mut tx = self.begin_tx(true);
                let res = tx.query_sql(sql, &rode_params)?;
                let rs = tx.finish_shadow();
                return Ok((query_result_to_json(&res), rs, Vec::new()));
            }
            const MAX_SSI_RETRIES: usize = 8;
            for attempt in 0..MAX_SSI_RETRIES {
                if let Some(rep) = replicator {
                    rep.read_barrier()?;
                }
                let mut tx = self.begin_tx(false);
                let res = tx.query_sql(sql, &rode_params)?;
                let touched = tx.pending_write_keys();
                if touched.is_empty() {
                    let rs = tx.read_set();
                    return Ok((query_result_to_json(&res), rs, Vec::new()));
                }
                if let Some(rep) = replicator {
                    match tx.prepare_replication_frame() {
                        Ok((frame, rs)) => {
                            if !frame.is_empty() {
                                rep.propose_store_frame(frame)?;
                            }
                            return Ok((query_result_to_json(&res), rs, touched));
                        }
                        Err(e) if is_ssi_conflict_err(&e) && attempt + 1 < MAX_SSI_RETRIES => {
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                match tx.commit() {
                    Ok((_seq, rs)) => return Ok((query_result_to_json(&res), rs, touched)),
                    Err(e) if is_ssi_conflict_err(&e) && attempt + 1 < MAX_SSI_RETRIES => continue,
                    Err(e) => return Err(e),
                }
            }
            unreachable!()
        }

        /// Starts an interactive `Tx` (or shadow overlay `Tx` when `shadow_mode == true`).
        pub fn begin_tx(&self, shadow_mode: bool) -> AppTx {
            match (self, shadow_mode) {
                (AppStore::File(s), false) => AppTx::File(s.begin()),
                (AppStore::File(s), true) => AppTx::File(s.begin_shadow()),
                (AppStore::Sim(s), false) => AppTx::Sim(s.begin()),
                (AppStore::Sim(s), true) => AppTx::Sim(s.begin_shadow()),
            }
        }

        /// Prepares a deterministic `ReplicationFrame` for a SQL mutation without committing locally.
        pub fn prepare_sql_frame(
            &self,
            sql: &str,
            params: &[JsonVal],
        ) -> Result<(JsonVal, Vec<u8>), String> {
            let rode_params: Vec<RodeValue> = params.iter().map(json_to_rode_value).collect();
            match self {
                AppStore::File(s) => {
                    let mut tx = s.begin();
                    let res = tx
                        .query_sql(sql, &rode_params)
                        .map_err(|e| format!("rodedb prepare sql error: {e}"))?;
                    let (frame, _) = tx
                        .prepare_replication_frame()
                        .map_err(|e| format!("rodedb prepare frame error: {e}"))?;
                    Ok((query_result_to_json(&res), frame))
                }
                AppStore::Sim(s) => {
                    let mut tx = s.begin();
                    let res = tx
                        .query_sql(sql, &rode_params)
                        .map_err(|e| format!("rodedb prepare sql error: {e}"))?;
                    let (frame, _) = tx
                        .prepare_replication_frame()
                        .map_err(|e| format!("rodedb prepare frame error: {e}"))?;
                    Ok((query_result_to_json(&res), frame))
                }
            }
        }

        /// Applies a Raft-committed `ReplicationFrame` idempotently at `raft_index`.
        pub fn apply_replication_frame(
            &self,
            raft_index: u64,
            frame: &[u8],
        ) -> Result<u64, String> {
            match self {
                AppStore::File(s) => s
                    .apply_replication_frame(raft_index, frame)
                    .map_err(|e| format!("rodedb apply frame error: {e}")),
                AppStore::Sim(s) => s
                    .apply_replication_frame(raft_index, frame)
                    .map_err(|e| format!("rodedb apply frame error: {e}")),
            }
        }

        /// Exports a full CoW snapshot for Raft `InstallSnapshot`.
        pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
            match self {
                AppStore::File(s) => s.export_snapshot_bytes().map_err(|e| e.to_string()),
                AppStore::Sim(s) => s.export_snapshot_bytes().map_err(|e| e.to_string()),
            }
        }

        /// Installs a full CoW snapshot received from a Raft leader.
        pub fn install_snapshot_bytes(&self, bytes: &[u8]) -> Result<u64, String> {
            match self {
                AppStore::File(s) => s.install_snapshot_bytes(bytes).map_err(|e| e.to_string()),
                AppStore::Sim(s) => s.install_snapshot_bytes(bytes).map_err(|e| e.to_string()),
            }
        }

        /// Applies additive schema DDL (`CREATE TABLE`, declaratively added columns,
        /// `ALTER TABLE ADD COLUMN`, and `CREATE [UNIQUE|FULLTEXT|VECTOR] INDEX`) online
        /// and idempotently (used on startup, `bebox deploy`, and `bebox dev` live reload).
        /// Returns `true` if any new table, column, or index was added.
        pub fn apply_schema_sql(&self, sql: &str) -> Result<bool, String> {
            match self {
                AppStore::File(s) => apply_idempotent_schema(s, sql),
                AppStore::Sim(s) => apply_idempotent_schema(s, sql),
            }
        }

        /// Reads a named durable watermark (e.g. `"dimedb_applied_seq"`).
        pub fn get_watermark(&self, name: &str) -> Result<u64, String> {
            match self {
                AppStore::File(s) => s.get_watermark(name).map_err(|e| e.to_string()),
                AppStore::Sim(s) => s.get_watermark(name).map_err(|e| e.to_string()),
            }
        }

        /// Wires `rodedb`'s live committed change feed directly into `ReadSetCache`
        /// surgical range invalidation (with seq-stamped stale-put guard) AND `[[stream]]`
        /// SSE broadcast (with column-named JSON rows and extracted primary keys).
        pub fn start_change_feed(
            self: &Arc<Self>,
            cache: Arc<ReadSetCache>,
            tx: broadcast::Sender<StoreStreamEvent>,
        ) -> Result<(), String> {
            let sub = match self.as_ref() {
                AppStore::File(s) => s.subscribe_changes(),
                AppStore::Sim(s) => s.subscribe_changes(),
            };
            let store_weak = Arc::downgrade(self);
            std::thread::Builder::new()
                .name("bebox-store-feed".into())
                .spawn(move || {
                    while let Some(ev) = sub.recv() {
                        cache.invalidate_store_change_at_seq(ev.seq, &ev.touched_raw_keys);
                        let cat_opt = store_weak.upgrade().map(|s| s.catalog());
                        for ch in &ev.changes {
                            let kind = match ch.kind {
                                RowChangeKind::Put => "put",
                                RowChangeKind::Delete => "delete",
                            };
                            let table_schema =
                                cat_opt.as_ref().and_then(|c| c.table(&ch.table).ok());
                            let key_json = table_schema.and_then(|ts| {
                                ch.new_row
                                    .as_ref()
                                    .or(ch.old_row.as_ref())
                                    .and_then(|r| extract_pk_json(ts, r))
                            });
                            let row_json = ch.new_row.as_ref().map(|r| match table_schema {
                                Some(ts) => row_to_named_json(ts, r),
                                None => JsonVal::Array(
                                    r.values.iter().map(rode_value_to_json).collect(),
                                ),
                            });
                            let _ = tx.send(StoreStreamEvent {
                                seq: ev.seq,
                                table: ch.table.clone(),
                                kind: kind.to_string(),
                                key: key_json,
                                row: row_json,
                            });
                        }
                    }
                })
                .map(|_| ())
                .map_err(|e| format!("failed to spawn rodedb change-feed thread: {e}"))
        }

        /// Reconciles one declarative `[[store.projection]]` target table against a full
        /// snapshot of live `(key, row)` pairs from `dimedb` (used for startup backfill,
        /// newly hot-deployed projections, and `RecvError::Lagged` recovery).
        ///
        /// Atomically upserts all live rows, deletes stale rows no longer present in `dimedb`,
        /// and advances both `"dimedb_applied_seq"` and the per-projection watermark inside
        /// one auto-retrying SSI transaction.
        pub fn reconcile_projection_table(
            &self,
            proj: &StoreProjectionConfig,
            live_rows: &[(JsonVal, JsonVal)],
            target_seq: u64,
        ) -> Result<usize, String> {
            let global_wm = "dimedb_applied_seq";
            let proj_wm = format!("dimedb_proj_seq:{}", proj.into_table);

            let live_key_canon: std::collections::HashSet<String> = live_rows
                .iter()
                .map(|(k, _)| bebox_abi::canonical_key(k))
                .collect();

            let upsert_sql = format!(
                "INSERT INTO {} ({}, {}) VALUES ($1, $2) \
             ON CONFLICT ({}) DO UPDATE SET {} = excluded.{}",
                proj.into_table,
                proj.key_column,
                proj.row_column,
                proj.key_column,
                proj.row_column,
                proj.row_column
            );
            let select_keys_sql = format!("SELECT {} FROM {}", proj.key_column, proj.into_table);
            let delete_sql = format!(
                "DELETE FROM {} WHERE {} = $1",
                proj.into_table, proj.key_column
            );

            for attempt in 0..8 {
                let mut tx = self.begin_tx(false);
                // Delete any projected rows that no longer exist in `dimedb`.
                let existing = tx.query_sql(&select_keys_sql, &[])?;
                for row in &existing.rows {
                    if let Some(k_rode) = row.first() {
                        let k_json = rode_value_to_json(k_rode);
                        if !live_key_canon.contains(&bebox_abi::canonical_key(&k_json)) {
                            tx.query_sql(&delete_sql, std::slice::from_ref(k_rode))?;
                        }
                    }
                }
                for (k_json, r_json) in live_rows {
                    let k_val = json_to_rode_value(k_json);
                    let r_val = RodeValue::Json(json_to_rode_json(r_json));
                    tx.query_sql(&upsert_sql, &[k_val, r_val])?;
                }
                let cur_global = tx.get_watermark(global_wm)?;
                let cur_proj = tx.get_watermark(&proj_wm)?;
                if target_seq > cur_global {
                    tx.set_watermark(global_wm, target_seq);
                }
                if target_seq > cur_proj {
                    tx.set_watermark(&proj_wm, target_seq);
                }
                match tx.commit() {
                    Ok(_) => return Ok(live_rows.len()),
                    Err(e) if is_ssi_conflict_err(&e) && attempt < 7 => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(live_rows.len())
        }

        /// Applies one committed `dimedb` `DynamicChangeEvent` to all matching
        /// declarative `[[store.projection]]` tables in ONE atomic `rodedb` transaction
        /// alongside updating the `"dimedb_applied_seq"` watermark.
        pub fn apply_dimedb_projection(
            &self,
            projections: &[StoreProjectionConfig],
            ev: &DynamicChangeEvent,
        ) -> Result<(), String> {
            if projections.is_empty() {
                return Ok(());
            }
            let wm_name = "dimedb_applied_seq";
            if self.get_watermark(wm_name)? >= ev.seq {
                return Ok(());
            }

            let mut matching = Vec::new();
            for ch in &ev.changes {
                for proj in projections {
                    if proj.from_db_table == ch.table {
                        matching.push((proj, ch));
                    }
                }
            }
            if matching.is_empty() {
                return Ok(());
            }

            let apply_fn = |tx: &mut AppTx| -> Result<(), String> {
                let cur_wm = tx.get_watermark(wm_name)?;
                if cur_wm >= ev.seq {
                    return Ok(());
                }
                for (proj, ch) in &matching {
                    let key_val = json_to_rode_value(&ch.key);
                    match &ch.row {
                        Some(row_json) => {
                            let row_val = RodeValue::Json(json_to_rode_json(row_json));
                            let sql = format!(
                                "INSERT INTO {} ({}, {}) VALUES ($1, $2) \
                             ON CONFLICT ({}) DO UPDATE SET {} = excluded.{}",
                                proj.into_table,
                                proj.key_column,
                                proj.row_column,
                                proj.key_column,
                                proj.row_column,
                                proj.row_column
                            );
                            tx.query_sql(&sql, &[key_val, row_val])?;
                        }
                        None => {
                            let sql = format!(
                                "DELETE FROM {} WHERE {} = $1",
                                proj.into_table, proj.key_column
                            );
                            tx.query_sql(&sql, &[key_val])?;
                        }
                    }
                }
                tx.set_watermark(wm_name, ev.seq);
                Ok(())
            };

            for attempt in 0..8 {
                let mut tx = self.begin_tx(false);
                apply_fn(&mut tx)?;
                match tx.commit() {
                    Ok(_) => return Ok(()),
                    Err(e) if is_ssi_conflict_err(&e) && attempt < 7 => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
    }

    #[inline]
    pub(crate) fn is_ssi_conflict_err(err: &str) -> bool {
        let lower = err.to_ascii_lowercase();
        lower.contains("conflict")
    }

    fn row_to_named_json(table: &rodedb::TableSchema, row: &rodedb::Row) -> JsonVal {
        let mut obj = JsonMap::with_capacity(table.columns.len());
        for (idx, col) in table.columns.iter().enumerate() {
            let val = row
                .values
                .get(idx)
                .map(rode_value_to_json)
                .unwrap_or(JsonVal::Null);
            obj.insert(col.name.clone(), val);
        }
        JsonVal::Object(obj)
    }

    fn extract_pk_json(table: &rodedb::TableSchema, row: &rodedb::Row) -> Option<JsonVal> {
        if table.primary_key.is_empty() {
            return None;
        }
        if table.primary_key.len() == 1 {
            let col_idx = table.primary_key[0].col_idx;
            return row.values.get(col_idx).map(rode_value_to_json);
        }
        let mut parts = Vec::with_capacity(table.primary_key.len());
        for pk in &table.primary_key {
            parts.push(
                row.values
                    .get(pk.col_idx)
                    .map(rode_value_to_json)
                    .unwrap_or(JsonVal::Null),
            );
        }
        Some(JsonVal::Array(parts))
    }

    impl AppTx {
        pub fn query_sql(
            &mut self,
            sql: &str,
            params: &[RodeValue],
        ) -> Result<QueryResult, String> {
            match self {
                AppTx::File(tx) => tx
                    .query_sql(sql, params)
                    .map_err(|e| format!("rodedb tx sql error: {e}")),
                AppTx::Sim(tx) => tx
                    .query_sql(sql, params)
                    .map_err(|e| format!("rodedb tx sql error: {e}")),
            }
        }

        pub fn query_sql_json(&mut self, sql: &str, params: &[JsonVal]) -> Result<JsonVal, String> {
            let rode_params: Vec<RodeValue> = params.iter().map(json_to_rode_value).collect();
            let res = self.query_sql(sql, &rode_params)?;
            Ok(query_result_to_json(&res))
        }

        pub fn get_watermark(&mut self, name: &str) -> Result<u64, String> {
            match self {
                AppTx::File(tx) => tx.get_watermark(name).map_err(|e| e.to_string()),
                AppTx::Sim(tx) => tx.get_watermark(name).map_err(|e| e.to_string()),
            }
        }

        pub fn set_watermark(&mut self, name: &str, seq: u64) {
            match self {
                AppTx::File(tx) => tx.set_watermark(name, seq),
                AppTx::Sim(tx) => tx.set_watermark(name, seq),
            }
        }

        pub fn pending_write_keys(&self) -> Vec<Vec<u8>> {
            match self {
                AppTx::File(tx) => tx.pending_write_keys(),
                AppTx::Sim(tx) => tx.pending_write_keys(),
            }
        }

        pub fn read_set(&self) -> RodeReadSet {
            match self {
                AppTx::File(tx) => tx.read_set().clone(),
                AppTx::Sim(tx) => tx.read_set().clone(),
            }
        }

        pub fn commit(self) -> Result<(u64, RodeReadSet), String> {
            match self {
                AppTx::File(tx) => tx
                    .commit()
                    .map_err(|e| format!("rodedb tx commit error: {e}")),
                AppTx::Sim(tx) => tx
                    .commit()
                    .map_err(|e| format!("rodedb tx commit error: {e}")),
            }
        }

        pub fn prepare_replication_frame(self) -> Result<(Vec<u8>, RodeReadSet), String> {
            match self {
                AppTx::File(tx) => tx
                    .prepare_replication_frame()
                    .map_err(|e| format!("rodedb tx prepare frame error: {e}")),
                AppTx::Sim(tx) => tx
                    .prepare_replication_frame()
                    .map_err(|e| format!("rodedb tx prepare frame error: {e}")),
            }
        }

        pub fn finish_shadow(self) -> RodeReadSet {
            match self {
                AppTx::File(tx) => tx.finish_shadow(),
                AppTx::Sim(tx) => tx.finish_shadow(),
            }
        }

        pub fn clear_shadow_writes(&mut self) {
            match self {
                AppTx::File(tx) => tx.clear_shadow_writes(),
                AppTx::Sim(tx) => tx.clear_shadow_writes(),
            }
        }
    }

    /// Applies schema DDL idempotently (tolerates `already exists` on reopen, and applies
    /// declaratively added columns inside `CREATE TABLE` via `O(1)` online `schema_epoch`).
    fn apply_idempotent_schema<D: rodedb::Dir>(
        store: &Store<D>,
        sql: &str,
    ) -> Result<bool, String> {
        let stmts =
            rodedb::sql::parse_sql_script(sql).map_err(|e| format!("invalid schema SQL: {e}"))?;
        let mut changed = false;
        for stmt in stmts {
            match stmt {
                rodedb::sql::Statement::CreateTable(mut ct) => {
                    ct.if_not_exists = true;
                    if let Ok(existing) = store.catalog().table(&ct.name) {
                        // Declarative schema evolution: add any new columns declared in `CREATE TABLE`.
                        for col_ast in &ct.columns {
                            if existing.column_index(&col_ast.name).is_none() {
                                let col = rodedb::sql::planner::sql_col_to_col_def(col_ast)
                                    .map_err(|e| format!("rodedb declarative column error: {e}"))?;
                                store
                                    .add_column(&ct.name, col)
                                    .map_err(|e| format!("rodedb add_column error: {e}"))?;
                                changed = true;
                            }
                        }
                        continue;
                    }
                    let builder = rodedb::sql::planner::table_builder_from_ast(&ct)
                        .map_err(|e| format!("rodedb table DDL error: {e}"))?;
                    store
                        .create_table(builder)
                        .map_err(|e| format!("rodedb create_table error: {e}"))?;
                    changed = true;
                }
                rodedb::sql::Statement::AlterTableAddColumn(al) => {
                    let already_has = store
                        .catalog()
                        .table(&al.table)
                        .ok()
                        .and_then(|t| t.column_index(&al.column.name))
                        .is_some();
                    if already_has {
                        continue;
                    }
                    let col = rodedb::sql::planner::sql_col_to_col_def(&al.column)
                        .map_err(|e| format!("rodedb alter column error: {e}"))?;
                    store
                        .add_column(&al.table, col)
                        .map_err(|e| format!("rodedb add_column error: {e}"))?;
                    changed = true;
                }
                rodedb::sql::Statement::CreateIndex(ci) => {
                    let already_has = store
                        .catalog()
                        .table(&ci.table)
                        .ok()
                        .and_then(|t| t.index_by_name(&ci.name))
                        .is_some();
                    if already_has {
                        continue;
                    }
                    let cols: Vec<(&str, rodedb::SortDir)> =
                        ci.columns.iter().map(|(c, d)| (c.as_str(), *d)).collect();
                    store
                        .create_typed_index(&ci.table, &ci.name, &cols, ci.kind)
                        .map_err(|e| format!("rodedb create_index error: {e}"))?;
                    changed = true;
                }
                other => {
                    return Err(format!("non-DDL statement in [store].schema: {other:?}"));
                }
            }
        }
        Ok(changed)
    }

    /// Merges a `rodedb::ReadSet` into `bebox_abi::ReadSet` for surgical HTTP cache invalidation.
    pub fn merge_rode_read_set(target: &mut AbiReadSet, src: &RodeReadSet) {
        for k in &src.keys {
            target.record_store_key(k.clone());
        }
        for r in &src.ranges {
            target.record_store_range(StoreRangeDep {
                table: r.table.clone(),
                index: r.index.clone(),
                start: match &r.start {
                    Bound::Unbounded => KeyBound::Unbounded,
                    Bound::Included(v) => KeyBound::Included(v.clone()),
                    Bound::Excluded(v) => KeyBound::Excluded(v.clone()),
                },
                end: match &r.end {
                    Bound::Unbounded => KeyBound::Unbounded,
                    Bound::Included(v) => KeyBound::Included(v.clone()),
                    Bound::Excluded(v) => KeyBound::Excluded(v.clone()),
                },
            });
        }
    }

    pub fn query_result_to_json(res: &QueryResult) -> JsonVal {
        let mut rows_out = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            let mut obj = JsonMap::new();
            for (col, val) in res.columns.iter().zip(row.iter()) {
                obj.insert(col.clone(), rode_value_to_json(val));
            }
            rows_out.push(JsonVal::Object(obj));
        }
        json!({
            "columns": res.columns,
            "rows": rows_out,
            "rows_affected": res.rows_affected,
            "plan": res.plan_summary,
        })
    }

    pub fn json_to_rode_value(v: &JsonVal) -> RodeValue {
        match v {
            JsonVal::Null => RodeValue::Null,
            JsonVal::Bool(b) => RodeValue::Bool(*b),
            JsonVal::Number(n) => {
                if let Some(i) = n.as_i64() {
                    RodeValue::Int(i)
                } else if let Some(u) = n.as_u64() {
                    RodeValue::UInt(u)
                } else {
                    RodeValue::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            JsonVal::String(s) => RodeValue::Text(s.clone()),
            JsonVal::Array(_) | JsonVal::Object(_) => RodeValue::Json(json_to_rode_json(v)),
        }
    }

    pub fn json_to_rode_json(v: &JsonVal) -> RodeJson {
        match v {
            JsonVal::Null => RodeJson::Null,
            JsonVal::Bool(b) => RodeJson::Bool(*b),
            JsonVal::Number(n) => {
                if let Some(i) = n.as_i64() {
                    RodeJson::Int(i)
                } else {
                    RodeJson::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            JsonVal::String(s) => RodeJson::String(s.clone()),
            JsonVal::Array(arr) => RodeJson::Array(arr.iter().map(json_to_rode_json).collect()),
            JsonVal::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, val) in map {
                    out.insert(k.clone(), json_to_rode_json(val));
                }
                RodeJson::Object(out)
            }
        }
    }

    pub fn rode_value_to_json(v: &RodeValue) -> JsonVal {
        match v {
            RodeValue::Null => JsonVal::Null,
            RodeValue::Bool(b) => JsonVal::Bool(*b),
            RodeValue::Int(i) => json!(*i),
            RodeValue::UInt(u) => json!(*u),
            RodeValue::Float(f) => json!(*f),
            RodeValue::Timestamp(t) => json!(*t),
            RodeValue::Text(s) => JsonVal::String(s.clone()),
            RodeValue::Bytes(b) => JsonVal::Array(b.iter().map(|&x| json!(x)).collect()),
            RodeValue::Json(j) => rode_json_to_json(j),
        }
    }

    fn rode_json_to_json(j: &RodeJson) -> JsonVal {
        match j {
            RodeJson::Null => JsonVal::Null,
            RodeJson::Bool(b) => JsonVal::Bool(*b),
            RodeJson::Int(i) => json!(*i),
            RodeJson::Float(f) => json!(*f),
            RodeJson::String(s) => JsonVal::String(s.clone()),
            RodeJson::Array(arr) => JsonVal::Array(arr.iter().map(rode_json_to_json).collect()),
            RodeJson::Object(map) => {
                let mut out = JsonMap::new();
                for (k, val) in map {
                    out.insert(k.clone(), rode_json_to_json(val));
                }
                JsonVal::Object(out)
            }
        }
    }
}

#[cfg(feature = "store")]
pub use imp::{AppStore, AppTx, merge_rode_read_set, rode_value_to_json};

#[cfg(not(feature = "store"))]
mod stub {
    use super::{StoreReplicator, StoreStreamEvent};
    use std::path::Path;
    use std::sync::Arc;

    use bebox_abi::ReadSet as AbiReadSet;
    use bebox_core::ReadSetCache;
    use bebox_core::config::StoreProjectionConfig;
    use dimedb_wasm::dynamic::DynamicChangeEvent;
    use serde_json::Value as JsonVal;
    use tokio::sync::broadcast;

    const STORE_DISABLED_ERR: &str =
        "rodedb `[store]` is disabled in this slim build (compile with feature `store`)";

    /// Zero-sized stub used when `bebox-runtime` is compiled without the `store` feature.
    pub struct AppStore;

    /// Zero-sized stub transaction used when `bebox-runtime` is compiled without the `store` feature.
    pub struct AppTx;

    impl AppStore {
        pub fn open_file(
            _dir: impl AsRef<Path>,
            _memory_limit_mb: usize,
            _schema_sql: Option<&str>,
        ) -> Result<Self, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        #[inline]
        pub fn published_seq(&self) -> u64 {
            0
        }

        pub fn begin_tx(&self, _shadow_mode: bool) -> AppTx {
            AppTx
        }

        pub fn run_sql_json(
            &self,
            _sql: &str,
            _params: &[JsonVal],
            _shadow_mode: bool,
        ) -> Result<(JsonVal, (), Vec<Vec<u8>>), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn run_sql_json_replicated(
            &self,
            _sql: &str,
            _params: &[JsonVal],
            _shadow_mode: bool,
            _replicator: Option<&dyn StoreReplicator>,
        ) -> Result<(JsonVal, (), Vec<Vec<u8>>), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn prepare_sql_frame(
            &self,
            _sql: &str,
            _params: &[JsonVal],
        ) -> Result<(JsonVal, Vec<u8>), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn apply_replication_frame(
            &self,
            _raft_index: u64,
            _frame: &[u8],
        ) -> Result<u64, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn install_snapshot_bytes(&self, _bytes: &[u8]) -> Result<(), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn apply_schema_sql(&self, _sql: &str) -> Result<bool, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn get_watermark(&self, _name: &str) -> Result<u64, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn start_change_feed(
            self: &Arc<Self>,
            _cache: Arc<ReadSetCache>,
            _tx: broadcast::Sender<StoreStreamEvent>,
        ) -> Result<std::thread::JoinHandle<()>, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn apply_dimedb_projection(
            &self,
            _projections: &[StoreProjectionConfig],
            _ev: &DynamicChangeEvent,
        ) -> Result<(), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn reconcile_projection_table(
            &self,
            _proj: &StoreProjectionConfig,
            _rows: &[(JsonVal, JsonVal)],
            _dimedb_seq: u64,
        ) -> Result<usize, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }
    }

    impl AppTx {
        pub fn query_sql_json(
            &mut self,
            _sql: &str,
            _params: &[JsonVal],
        ) -> Result<JsonVal, String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn pending_write_keys(&self) -> Vec<Vec<u8>> {
            Vec::new()
        }

        pub fn read_set(&self) {}

        pub fn commit(self) -> Result<(u64, ()), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn prepare_replication_frame(self) -> Result<(Vec<u8>, ()), String> {
            Err(STORE_DISABLED_ERR.to_string())
        }

        pub fn finish_shadow(self) -> () {}

        pub fn clear_shadow_writes(&mut self) {}
    }

    pub fn merge_rode_read_set(_dst: &mut AbiReadSet, _src: &()) {}
}

#[cfg(not(feature = "store"))]
pub use stub::{AppStore, AppTx, merge_rode_read_set};
