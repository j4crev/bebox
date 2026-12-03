//! Bridge wiring `rodedb` (`[store]`) into `BeboxEngine`, `BoxHost`, `ReadSetCache`,
//! reactive `[[stream]]` SSE, declarative `[[store.projection]]` (`dimedb` → `rodedb`),
//! and Single-Cluster Raft replication.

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
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonVal, json};
use tokio::sync::broadcast;

/// Live committed `[store]` (`rodedb`) change notification emitted to `[[stream]]` SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStreamEvent {
    pub seq: u64,
    pub table: String,
    pub kind: String,
    pub row: Option<JsonVal>,
}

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
            apply_idempotent_schema(&store, sql)?;
        }
        Ok(Self::File(store))
    }

    /// Opens a deterministic in-memory `rodedb` store (`SimDir`) for `bebox-sim`.
    pub fn open_sim(
        seed: u64,
        memory_limit_mb: usize,
        schema_sql: Option<&str>,
    ) -> Result<Self, String> {
        let opts = EngineOptions {
            memory_limit_bytes: memory_limit_mb.max(1) * 1024 * 1024,
            ..Default::default()
        };
        let store = Store::open_dir(SimDir::new(seed), opts)
            .map_err(|e| format!("rodedb sim open failed: {e}"))?;
        if let Some(sql) = schema_sql {
            apply_idempotent_schema(&store, sql)?;
        }
        Ok(Self::Sim(store))
    }

    /// Executes a SQL query or DML statement (using a discardable CoW shadow overlay
    /// when `shadow_mode == true`!), returning `(json_result, read_set, touched_write_keys)`.
    pub fn run_sql_json(
        &self,
        sql: &str,
        params: &[JsonVal],
        shadow_mode: bool,
    ) -> Result<(JsonVal, RodeReadSet, Vec<Vec<u8>>), String> {
        let rode_params: Vec<RodeValue> = params.iter().map(json_to_rode_value).collect();
        if shadow_mode {
            let mut tx = self.begin_tx(true);
            let res = tx.query_sql(sql, &rode_params)?;
            let rs = tx.finish_shadow();
            return Ok((query_result_to_json(&res), rs, Vec::new()));
        }
        let mut tx = self.begin_tx(false);
        let res = tx.query_sql(sql, &rode_params)?;
        let touched = tx.pending_write_keys();
        let (_seq, rs) = tx.commit()?;
        Ok((query_result_to_json(&res), rs, touched))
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
    pub fn apply_replication_frame(&self, raft_index: u64, frame: &[u8]) -> Result<u64, String> {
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

    /// Reads a named durable watermark (e.g. `"dimedb_applied_seq"`).
    pub fn get_watermark(&self, name: &str) -> Result<u64, String> {
        match self {
            AppStore::File(s) => s.get_watermark(name).map_err(|e| e.to_string()),
            AppStore::Sim(s) => s.get_watermark(name).map_err(|e| e.to_string()),
        }
    }

    /// Wires `rodedb`'s live committed change feed directly into `ReadSetCache`
    /// surgical range invalidation AND `[[stream]]` SSE broadcast.
    pub fn start_change_feed(
        &self,
        cache: Arc<ReadSetCache>,
        tx: broadcast::Sender<StoreStreamEvent>,
    ) -> Result<(), String> {
        let sub = match self {
            AppStore::File(s) => s.subscribe_changes(),
            AppStore::Sim(s) => s.subscribe_changes(),
        };
        std::thread::Builder::new()
            .name("bebox-store-feed".into())
            .spawn(move || {
                while let Some(ev) = sub.recv() {
                    cache.invalidate_store_change(&ev.touched_raw_keys);
                    for ch in &ev.changes {
                        let kind = match ch.kind {
                            RowChangeKind::Put => "put",
                            RowChangeKind::Delete => "delete",
                        };
                        let row_json = ch.new_row.as_ref().map(|r| {
                            JsonVal::Array(r.values.iter().map(rode_value_to_json).collect())
                        });
                        let _ = tx.send(StoreStreamEvent {
                            seq: ev.seq,
                            table: ch.table.clone(),
                            kind: kind.to_string(),
                            row: row_json,
                        });
                    }
                }
            })
            .map(|_| ())
            .map_err(|e| format!("failed to spawn rodedb change-feed thread: {e}"))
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
                Err(e) if e.contains("conflict") && attempt < 7 => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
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

    pub fn query_sql_json(
        &mut self,
        sql: &str,
        params: &[JsonVal],
    ) -> Result<JsonVal, String> {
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

    pub fn finish_shadow(self) -> RodeReadSet {
        match self {
            AppTx::File(tx) => tx.finish_shadow(),
            AppTx::Sim(tx) => tx.finish_shadow(),
        }
    }
}

/// Applies schema DDL idempotently (tolerates `already exists` on reopen).
fn apply_idempotent_schema<D: rodedb::Dir>(store: &Store<D>, sql: &str) -> Result<(), String> {
    let stmts = rodedb::sql::parse_sql_script(sql).map_err(|e| format!("invalid schema SQL: {e}"))?;
    for stmt in stmts {
        match stmt {
            rodedb::sql::Statement::CreateTable(mut ct) => {
                ct.if_not_exists = true;
                if store.catalog().tables.contains_key(&ct.name) {
                    continue;
                }
                let builder = rodedb::sql::planner::table_builder_from_ast(&ct)
                    .map_err(|e| format!("rodedb table DDL error: {e}"))?;
                store
                    .create_table(builder)
                    .map_err(|e| format!("rodedb create_table error: {e}"))?;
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
            }
            other => {
                return Err(format!("non-DDL statement in [store].schema: {other:?}"));
            }
        }
    }
    Ok(())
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
