//! Bridge wiring `rodedb` (`[sql]`) into `BeboxEngine`, `BoxHost`, `ReadSetCache`,
//! reactive `[[stream]]` SSE, declarative `[[sql.mirror]]` (`[state]` → `[sql]`),
//! and Single-Cluster Raft replication.

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonVal;

/// Internal `rodedb` table used for atomic transactional outbox job staging (`tx.enqueue`).
pub const OUTBOX_TABLE: &str = "__bebox_outbox";

/// One incremental timestamped `[sql]` (`rodedb`) `RODERP01` WAL frame for S3/R2 PITR streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlWalFrame {
    pub seq: u64,
    pub time_ms: u64,
    pub frame: Vec<u8>,
}

/// One job staged atomically inside a `[sql]` (`rodedb`) transaction awaiting flush to `SystemDb`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub id: String,
    pub queue: String,
    pub payload: JsonVal,
    pub run_at_ms: u64,
    pub dedupe_key: Option<String>,
    pub cartridge_version: u64,
    pub created_at_ms: u64,
}

/// Live committed `[sql]` (`rodedb`) change notification emitted to `[[stream]]` SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlStreamEvent {
    pub seq: u64,
    pub table: String,
    pub kind: String,
    /// Primary key value (single JSON scalar for 1-column PK, JSON array for composite PK).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<JsonVal>,
    /// Column-named JSON object for the row (or `None` on delete).
    pub row: Option<JsonVal>,
}

/// Pluggable Raft replication bridge for `[sql]` (`rodedb`) in clustered mode.
///
/// Implemented by `BeboxClusterNode` so live `sql_query`, `sql_exec`,
/// `sql_tx_commit`, and `multi_commit` replicate deterministically through
/// the owning Raft group (`app_cluster` when `[state]` is configured, or
/// `sys_consensus` when only `[sql]` is configured).
pub trait SqlReplicator: Send + Sync {
    /// Runs a Raft `ReadIndex` barrier when `read_consistency == Linearizable`.
    fn read_barrier(&self) -> Result<(), String>;
    /// Proposes a deterministic `RODERP01` `ReplicationFrame` through Raft, blocking
    /// until quorum commits and local `on_app_blob` has applied it.
    fn propose_sql_frame(&self, frame: Vec<u8>) -> Result<u64, String>;
    /// Single-Cluster Mode: commits a `[state]` (`dimedb`) command AND a `[sql]` (`rodedb`)
    /// `ReplicationFrame` atomically inside one `RaftPayload::MultiCommit` entry.
    /// Returns `(raft_index, state_outcome_json)`.
    fn propose_multi_commit(
        &self,
        command: &str,
        request_id: u128,
        args: &JsonVal,
        sql_frame: Vec<u8>,
    ) -> Result<(u64, JsonVal), String>;
}

#[cfg(feature = "sql")]
mod imp {
    use super::{OUTBOX_TABLE, OutboxEntry, SqlReplicator, SqlStreamEvent};
    use std::collections::BTreeMap;
    use std::ops::Bound;
    use std::path::Path;
    use std::sync::Arc;

    use bebox_abi::{KeyBound, ReadSet as AbiReadSet, SqlRangeDep};
    use bebox_core::ReadSetCache;
    #[cfg(feature = "state")]
    use bebox_core::config::SqlMirrorConfig;
    #[cfg(feature = "state")]
    use dimedb_wasm::dynamic::{DynamicChangeEvent, DynamicRowChange};
    use rodedb::{
        Branch as RodeBranch, BranchSnapshot as RodeBranchSnapshot, EngineOptions, FileDir,
        JsonValue as RodeJson, QueryResult, ReadSet as RodeReadSet, RowChangeKind, SimDir, Store,
        Tx, Value as RodeValue,
    };
    use serde_json::{Map as JsonMap, Value as JsonVal, json};
    use tokio::sync::broadcast;

    /// Embedded `rodedb` database backing `[sql]` in `bebox.toml` (real NVMe `FileDir` or
    /// deterministic `SimDir` in `bebox-sim`).
    pub enum AppSql {
        File(Store<FileDir>),
        Sim(Store<SimDir>),
    }

    /// An open interactive `rodedb` transaction handle owned by a request's `BoxHost`.
    pub enum AppTx {
        File(Tx<FileDir>),
        Sim(Tx<SimDir>),
    }

    /// Consistent `(Catalog, StoreSnapshot)` handle for bulk-forking `[sql]` branches.
    #[derive(Clone)]
    pub enum AppSqlBranchSnapshot {
        File(RodeBranchSnapshot<FileDir>),
        Sim(RodeBranchSnapshot<SimDir>),
    }

    /// Persistent multi-request ephemeral CoW branch over `[sql]` (`rodedb`).
    pub enum AppSqlBranch {
        File(RodeBranch<FileDir>),
        Sim(RodeBranch<SimDir>),
    }

    const OUTBOX_DDL: &str = "CREATE TABLE IF NOT EXISTS __bebox_outbox (\
        id TEXT PRIMARY KEY, \
        queue TEXT NOT NULL, \
        payload JSON NOT NULL, \
        run_at_ms INT NOT NULL, \
        dedupe_key TEXT NOT NULL, \
        cartridge_version INT NOT NULL, \
        created_at_ms INT NOT NULL\
    )";

    impl AppSql {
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
            let _ = apply_idempotent_schema(&store, OUTBOX_DDL)?;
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
            let _ = apply_idempotent_schema(&store, OUTBOX_DDL)?;
            if let Some(sql) = schema_sql {
                let _ = apply_idempotent_schema(&store, sql)?;
            }
            Ok(Self::Sim(store))
        }

        /// Returns the latest published `rodedb` commit sequence number (wait-free).
        #[inline]
        pub fn published_seq(&self) -> u64 {
            match self {
                AppSql::File(s) => s.engine().snapshot().seq(),
                AppSql::Sim(s) => s.engine().snapshot().seq(),
            }
        }

        /// Captures a wait-free consistent snapshot handle for bulk-forking `[sql]` branches.
        pub fn snapshot_for_branch(&self) -> AppSqlBranchSnapshot {
            match self {
                AppSql::File(s) => AppSqlBranchSnapshot::File(s.snapshot_for_branch()),
                AppSql::Sim(s) => AppSqlBranchSnapshot::Sim(s.snapshot_for_branch()),
            }
        }

        /// Forks a persistent multi-request ephemeral CoW branch over `[sql]`.
        pub fn fork_branch(&self) -> AppSqlBranch {
            match self {
                AppSql::File(s) => AppSqlBranch::File(s.fork_branch()),
                AppSql::Sim(s) => AppSqlBranch::Sim(s.fork_branch()),
            }
        }

        /// Forks a persistent ephemeral CoW branch from a shared [`AppSqlBranchSnapshot`].
        pub fn fork_branch_from_snapshot(
            &self,
            snap: &AppSqlBranchSnapshot,
        ) -> Result<AppSqlBranch, String> {
            match (self, snap) {
                (AppSql::File(s), AppSqlBranchSnapshot::File(bs)) => {
                    Ok(AppSqlBranch::File(s.fork_branch_from_snapshot(bs)))
                }
                (AppSql::Sim(s), AppSqlBranchSnapshot::Sim(bs)) => {
                    Ok(AppSqlBranch::Sim(s.fork_branch_from_snapshot(bs)))
                }
                _ => Err("mismatched AppSql / AppSqlBranchSnapshot storage backend".to_string()),
            }
        }

        /// Returns a snapshot of the current `rodedb` schema `Catalog`.
        pub fn catalog(&self) -> rodedb::Catalog {
            match self {
                AppSql::File(s) => s.catalog(),
                AppSql::Sim(s) => s.catalog(),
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
            replicator: Option<&dyn SqlReplicator>,
        ) -> Result<(JsonVal, RodeReadSet, Vec<Vec<u8>>), String> {
            let (res, rs, touched, _) =
                self.run_sql_json_with_wal(sql, params, shadow_mode, replicator, false)?;
            Ok((res, rs, touched))
        }

        /// Executes a SQL query or DML statement, optionally capturing the deterministic
        /// `RODERP01` replication frame (`Some((seq, frame_bytes))`) for continuous PITR backups.
        /// Return type for [`AppSql::run_sql_json_with_wal`].
        #[allow(clippy::type_complexity)]
        pub fn run_sql_json_with_wal(
            &self,
            sql: &str,
            params: &[JsonVal],
            shadow_mode: bool,
            replicator: Option<&dyn SqlReplicator>,
            capture_wal: bool,
        ) -> Result<(JsonVal, RodeReadSet, Vec<Vec<u8>>, Option<(u64, Vec<u8>)>), String> {
            let rode_params: Vec<RodeValue> = params.iter().map(json_to_rode_value).collect();
            if shadow_mode {
                let mut tx = self.begin_tx(true);
                let res = tx.query_sql(sql, &rode_params)?;
                let rs = tx.finish_shadow();
                return Ok((query_result_to_json(&res), rs, Vec::new(), None));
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
                    return Ok((query_result_to_json(&res), rs, Vec::new(), None));
                }
                if let Some(rep) = replicator {
                    match tx.prepare_replication_frame() {
                        Ok((frame, rs)) => {
                            if !frame.is_empty() {
                                rep.propose_sql_frame(frame)?;
                            }
                            return Ok((query_result_to_json(&res), rs, touched, None));
                        }
                        Err(e) if is_ssi_conflict_err(&e) && attempt + 1 < MAX_SSI_RETRIES => {
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                if capture_wal {
                    match tx.prepare_replication_frame() {
                        Ok((frame, rs)) => {
                            if frame.is_empty() {
                                return Ok((query_result_to_json(&res), rs, touched, None));
                            }
                            match self.apply_replication_frame(0, &frame) {
                                Ok(seq) => {
                                    return Ok((
                                        query_result_to_json(&res),
                                        rs,
                                        touched,
                                        Some((seq, frame)),
                                    ));
                                }
                                Err(e)
                                    if is_ssi_conflict_err(&e) && attempt + 1 < MAX_SSI_RETRIES =>
                                {
                                    continue;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        Err(e) if is_ssi_conflict_err(&e) && attempt + 1 < MAX_SSI_RETRIES => {
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                match tx.commit() {
                    Ok((_seq, rs)) => return Ok((query_result_to_json(&res), rs, touched, None)),
                    Err(e) if is_ssi_conflict_err(&e) && attempt + 1 < MAX_SSI_RETRIES => continue,
                    Err(e) => return Err(e),
                }
            }
            unreachable!()
        }

        /// Starts an interactive `Tx` (or shadow overlay `Tx` when `shadow_mode == true`).
        pub fn begin_tx(&self, shadow_mode: bool) -> AppTx {
            match (self, shadow_mode) {
                (AppSql::File(s), false) => AppTx::File(s.begin()),
                (AppSql::File(s), true) => AppTx::File(s.begin_shadow()),
                (AppSql::Sim(s), false) => AppTx::Sim(s.begin()),
                (AppSql::Sim(s), true) => AppTx::Sim(s.begin_shadow()),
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
                AppSql::File(s) => {
                    let mut tx = s.begin();
                    let res = tx
                        .query_sql(sql, &rode_params)
                        .map_err(|e| format!("rodedb prepare sql error: {e}"))?;
                    let (frame, _) = tx
                        .prepare_replication_frame()
                        .map_err(|e| format!("rodedb prepare frame error: {e}"))?;
                    Ok((query_result_to_json(&res), frame))
                }
                AppSql::Sim(s) => {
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
                AppSql::File(s) => s
                    .apply_replication_frame(raft_index, frame)
                    .map_err(|e| format!("rodedb apply frame error: {e}")),
                AppSql::Sim(s) => s
                    .apply_replication_frame(raft_index, frame)
                    .map_err(|e| format!("rodedb apply frame error: {e}")),
            }
        }

        /// Exports a full CoW snapshot for Raft `InstallSnapshot`.
        pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
            match self {
                AppSql::File(s) => s.export_snapshot_bytes().map_err(|e| e.to_string()),
                AppSql::Sim(s) => s.export_snapshot_bytes().map_err(|e| e.to_string()),
            }
        }

        /// Installs a full CoW snapshot received from a Raft leader.
        pub fn install_snapshot_bytes(&self, bytes: &[u8]) -> Result<u64, String> {
            match self {
                AppSql::File(s) => s.install_snapshot_bytes(bytes).map_err(|e| e.to_string()),
                AppSql::Sim(s) => s.install_snapshot_bytes(bytes).map_err(|e| e.to_string()),
            }
        }

        /// Applies additive schema DDL (`CREATE TABLE`, declaratively added columns,
        /// `ALTER TABLE ADD COLUMN`, and `CREATE [UNIQUE|FULLTEXT|VECTOR] INDEX`) online
        /// and idempotently (used on startup, `bebox deploy`, and `bebox dev` live reload).
        /// Returns `true` if any new table, column, or index was added.
        pub fn apply_schema_sql(&self, sql: &str) -> Result<bool, String> {
            match self {
                AppSql::File(s) => apply_idempotent_schema(s, sql),
                AppSql::Sim(s) => apply_idempotent_schema(s, sql),
            }
        }

        /// Reads a named durable watermark (e.g. `"dimedb_applied_seq"`).
        pub fn get_watermark(&self, name: &str) -> Result<u64, String> {
            match self {
                AppSql::File(s) => s.get_watermark(name).map_err(|e| e.to_string()),
                AppSql::Sim(s) => s.get_watermark(name).map_err(|e| e.to_string()),
            }
        }

        /// Wires `rodedb`'s live committed change feed directly into `ReadSetCache`
        /// surgical range invalidation (with seq-stamped stale-put guard) AND `[[stream]]`
        /// SSE broadcast (with column-named JSON rows and extracted primary keys).
        pub fn start_change_feed(
            self: &Arc<Self>,
            cache: Arc<ReadSetCache>,
            tx: broadcast::Sender<SqlStreamEvent>,
        ) -> Result<(), String> {
            let mut sub = match self.as_ref() {
                AppSql::File(s) => s.subscribe_changes(),
                AppSql::Sim(s) => s.subscribe_changes(),
            };
            let sql_weak = Arc::downgrade(self);
            let cache_weak = Arc::downgrade(&cache);
            std::thread::Builder::new()
                .name("bebox-sql-feed".into())
                .spawn(move || {
                    let mut backoff_ms = 5u64;
                    loop {
                        let mut saw_event = false;
                        while let Some(ev) = sub.recv() {
                            saw_event = true;
                            let Some(cache) = cache_weak.upgrade() else {
                                return;
                            };
                            cache.invalidate_sql_change_at_seq(ev.seq, &ev.touched_raw_keys);
                            let cat_opt = sql_weak.upgrade().map(|s| s.catalog());
                            for ch in &ev.changes {
                                if ch.table == OUTBOX_TABLE {
                                    continue;
                                }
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
                                let _ = tx.send(SqlStreamEvent {
                                    seq: ev.seq,
                                    table: ch.table.clone(),
                                    kind: kind.to_string(),
                                    key: key_json,
                                    row: row_json,
                                });
                            }
                        }
                        if saw_event {
                            backoff_ms = 5;
                        }
                        let (Some(sql), Some(cache)) = (sql_weak.upgrade(), cache_weak.upgrade())
                        else {
                            break;
                        };
                        // Subscriber closed or lagged: drop stale SQL cache entries and reconnect.
                        cache.clear();
                        if !saw_event {
                            std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                            backoff_ms = (backoff_ms * 2).min(250);
                        }
                        sub = match sql.as_ref() {
                            AppSql::File(s) => s.subscribe_changes(),
                            AppSql::Sim(s) => s.subscribe_changes(),
                        };
                    }
                })
                .map(|_| ())
                .map_err(|e| format!("failed to spawn rodedb change-feed thread: {e}"))
        }

        /// Reconciles one declarative `[[sql.mirror]]` target table against a full
        /// snapshot of live `(key, row)` pairs from `[state]` (`dimedb`) (used for startup
        /// backfill, newly hot-deployed mirrors, and `RecvError::Lagged` recovery).
        ///
        /// Atomically upserts all live rows, deletes stale rows no longer present in `[state]`,
        /// and advances that mirror's per-table watermark (`dimedb_mirror_seq:<table>`) inside
        /// one auto-retrying SSI transaction (without advancing the shared `"dimedb_applied_seq"`
        /// ahead of other mirrors that may not have reconciled yet).
        #[cfg(feature = "state")]
        pub fn reconcile_mirror_table(
            &self,
            mirror: &SqlMirrorConfig,
            live_rows: &[(JsonVal, JsonVal)],
            target_seq: u64,
        ) -> Result<usize, String> {
            let mirror_wm = format!("dimedb_mirror_seq:{}", mirror.to);

            let live_key_canon: std::collections::HashSet<String> = live_rows
                .iter()
                .map(|(k, _)| bebox_abi::canonical_key(k))
                .collect();

            let upsert_sql = format!(
                "INSERT INTO {} ({}, {}) VALUES ($1, $2) \
             ON CONFLICT ({}) DO UPDATE SET {} = excluded.{}",
                mirror.to,
                mirror.key_column,
                mirror.row_column,
                mirror.key_column,
                mirror.row_column,
                mirror.row_column
            );
            let select_keys_sql = format!("SELECT {} FROM {}", mirror.key_column, mirror.to);
            let delete_sql = format!("DELETE FROM {} WHERE {} = $1", mirror.to, mirror.key_column);

            for attempt in 0..8 {
                let mut tx = self.begin_tx(false);
                // Delete any mirrored rows that no longer exist in `[state]`.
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
                let cur_mirror = tx.get_watermark(&mirror_wm)?;
                if target_seq > cur_mirror {
                    tx.set_watermark(&mirror_wm, target_seq);
                }
                match tx.commit() {
                    Ok(_) => return Ok(live_rows.len()),
                    Err(e) if is_ssi_conflict_err(&e) && attempt < 7 => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(live_rows.len())
        }

        /// Applies one committed `[state]` (`dimedb`) `DynamicChangeEvent` to all matching
        /// declarative `[[sql.mirror]]` tables in ONE atomic `rodedb` transaction, checking
        /// and advancing each mirror's per-table watermark (`dimedb_mirror_seq:<table>`)
        /// alongside the monotonic `"dimedb_applied_seq"` summary watermark.
        #[cfg(feature = "state")]
        pub fn apply_state_mirror(
            &self,
            mirrors: &[SqlMirrorConfig],
            ev: &DynamicChangeEvent,
        ) -> Result<(), String> {
            if mirrors.is_empty() {
                return Ok(());
            }
            let global_wm = "dimedb_applied_seq";

            let mut matching = Vec::new();
            for ch in &ev.changes {
                for mirror in mirrors {
                    if mirror.from == ch.table {
                        matching.push((mirror, ch));
                    }
                }
            }
            if matching.is_empty() {
                return Ok(());
            }

            // Fast pre-check: skip only if every matching mirror already applied >= ev.seq.
            let mut needs_any = false;
            let mut seen_targets = std::collections::HashSet::new();
            for (mirror, _) in &matching {
                if seen_targets.insert(mirror.to.as_str()) {
                    let wm_key = format!("dimedb_mirror_seq:{}", mirror.to);
                    if self.get_watermark(&wm_key)? < ev.seq {
                        needs_any = true;
                        break;
                    }
                }
            }
            if !needs_any {
                return Ok(());
            }

            let apply_fn = |tx: &mut AppTx| -> Result<(), String> {
                let mut target_wms = std::collections::HashMap::<&str, u64>::new();
                let mut updated_targets = std::collections::HashSet::<&str>::new();
                for (mirror, ch) in &matching {
                    let mirror_wm_key = format!("dimedb_mirror_seq:{}", mirror.to);
                    let cur_wm = match target_wms.get(mirror.to.as_str()) {
                        Some(&v) => v,
                        None => {
                            let v = tx.get_watermark(&mirror_wm_key)?;
                            target_wms.insert(mirror.to.as_str(), v);
                            v
                        }
                    };
                    if cur_wm >= ev.seq {
                        continue;
                    }
                    let key_val = json_to_rode_value(&ch.key);
                    match &ch.row {
                        Some(row_json) => {
                            let row_val = RodeValue::Json(json_to_rode_json(row_json));
                            let sql = format!(
                                "INSERT INTO {} ({}, {}) VALUES ($1, $2) \
                             ON CONFLICT ({}) DO UPDATE SET {} = excluded.{}",
                                mirror.to,
                                mirror.key_column,
                                mirror.row_column,
                                mirror.key_column,
                                mirror.row_column,
                                mirror.row_column
                            );
                            tx.query_sql(&sql, &[key_val, row_val])?;
                        }
                        None => {
                            let sql = format!(
                                "DELETE FROM {} WHERE {} = $1",
                                mirror.to, mirror.key_column
                            );
                            tx.query_sql(&sql, &[key_val])?;
                        }
                    }
                    updated_targets.insert(mirror.to.as_str());
                }
                if updated_targets.is_empty() {
                    return Ok(());
                }
                for target in updated_targets {
                    tx.set_watermark(&format!("dimedb_mirror_seq:{target}"), ev.seq);
                }
                let cur_global = tx.get_watermark(global_wm)?;
                if ev.seq > cur_global {
                    tx.set_watermark(global_wm, ev.seq);
                }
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

        /// Reads pending transactional outbox rows from `__bebox_outbox` for crash-recovery draining.
        pub fn list_outbox(&self, limit: usize) -> Result<Vec<OutboxEntry>, String> {
            if self.catalog().table(OUTBOX_TABLE).is_err() {
                return Ok(Vec::new());
            }
            let sql = format!(
                "SELECT id, queue, payload, run_at_ms, dedupe_key, cartridge_version, created_at_ms \
                 FROM {OUTBOX_TABLE} ORDER BY created_at_ms, id LIMIT {}",
                limit.max(1)
            );
            let (res, _, _) = self.run_sql_json(&sql, &[], false)?;
            let mut entries = Vec::new();
            if let Some(rows) = res.get("rows").and_then(JsonVal::as_array) {
                for row in rows {
                    let id = row
                        .get("id")
                        .and_then(JsonVal::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let queue = row
                        .get("queue")
                        .and_then(JsonVal::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if id.is_empty() || queue.is_empty() {
                        continue;
                    }
                    let payload = row.get("payload").cloned().unwrap_or(JsonVal::Null);
                    let run_at_ms = row
                        .get("run_at_ms")
                        .and_then(JsonVal::as_i64)
                        .unwrap_or(0)
                        .max(0) as u64;
                    let dedupe_raw = row
                        .get("dedupe_key")
                        .and_then(JsonVal::as_str)
                        .unwrap_or_default();
                    let dedupe_key = if dedupe_raw.is_empty() {
                        None
                    } else {
                        Some(dedupe_raw.to_string())
                    };
                    let cartridge_version = row
                        .get("cartridge_version")
                        .and_then(JsonVal::as_i64)
                        .unwrap_or(1)
                        .max(1) as u64;
                    let created_at_ms = row
                        .get("created_at_ms")
                        .and_then(JsonVal::as_i64)
                        .unwrap_or(0)
                        .max(0) as u64;
                    entries.push(OutboxEntry {
                        id,
                        queue,
                        payload,
                        run_at_ms,
                        dedupe_key,
                        cartridge_version,
                        created_at_ms,
                    });
                }
            }
            Ok(entries)
        }

        /// Removes flushed outbox entries from `__bebox_outbox` in a single transaction/proposal
        /// (replicated via Raft when clustered).
        pub fn delete_outbox(
            &self,
            ids: &[String],
            replicator: Option<&dyn SqlReplicator>,
        ) -> Result<(), String> {
            if ids.is_empty() || self.catalog().table(OUTBOX_TABLE).is_err() {
                return Ok(());
            }
            let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "DELETE FROM {OUTBOX_TABLE} WHERE id IN ({})",
                placeholders.join(", ")
            );
            let params: Vec<JsonVal> = ids.iter().map(|id| JsonVal::String(id.clone())).collect();
            let _ = self.run_sql_json_replicated(&sql, &params, false, replicator)?;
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

        /// Stages a job inside the open `rodedb` transaction via `__bebox_outbox`.
        pub fn insert_outbox(&mut self, entry: &OutboxEntry) -> Result<(), String> {
            let sql = format!(
                "INSERT INTO {OUTBOX_TABLE} (id, queue, payload, run_at_ms, dedupe_key, cartridge_version, created_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)"
            );
            let params = [
                RodeValue::Text(entry.id.clone()),
                RodeValue::Text(entry.queue.clone()),
                RodeValue::Json(json_to_rode_json(&entry.payload)),
                RodeValue::Int(entry.run_at_ms.min(i64::MAX as u64) as i64),
                RodeValue::Text(entry.dedupe_key.clone().unwrap_or_default()),
                RodeValue::Int(entry.cartridge_version.min(i64::MAX as u64) as i64),
                RodeValue::Int(entry.created_at_ms.min(i64::MAX as u64) as i64),
            ];
            let _ = self.query_sql(&sql, &params)?;
            Ok(())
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

        pub fn checkpoint(&self) -> AppTxCheckpoint {
            match self {
                AppTx::File(tx) => AppTxCheckpoint(tx.checkpoint()),
                AppTx::Sim(tx) => AppTxCheckpoint(tx.checkpoint()),
            }
        }

        pub fn rollback_to(&mut self, checkpoint: AppTxCheckpoint) {
            match self {
                AppTx::File(tx) => tx.rollback_to(checkpoint.0),
                AppTx::Sim(tx) => tx.rollback_to(checkpoint.0),
            }
        }
    }

    /// Opaque savepoint wrapping `rodedb::TxCheckpoint` for non-destructive shadow rollbacks.
    #[derive(Debug, Clone)]
    pub struct AppTxCheckpoint(rodedb::TxCheckpoint);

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
                    return Err(format!("non-DDL statement in [sql].schema: {other:?}"));
                }
            }
        }
        Ok(changed)
    }

    /// Merges a `rodedb::ReadSet` into `bebox_abi::ReadSet` for surgical HTTP cache invalidation.
    pub fn merge_rode_read_set(target: &mut AbiReadSet, src: &RodeReadSet) {
        for k in &src.keys {
            target.record_sql_key(k.clone());
        }
        for r in &src.ranges {
            target.record_sql_range(SqlRangeDep {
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
                } else if let Some(u) = n.as_u64() {
                    // `RodeJson` has no unsigned integer variant; store > i64::MAX losslessly as string.
                    RodeJson::String(u.to_string())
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

    impl AppSqlBranch {
        #[inline]
        pub fn base_seq(&self) -> u64 {
            match self {
                AppSqlBranch::File(b) => b.base_seq(),
                AppSqlBranch::Sim(b) => b.base_seq(),
            }
        }

        #[inline]
        pub fn seq(&self) -> u64 {
            match self {
                AppSqlBranch::File(b) => b.seq(),
                AppSqlBranch::Sim(b) => b.seq(),
            }
        }

        #[inline]
        pub fn overlay_bytes(&self) -> usize {
            match self {
                AppSqlBranch::File(b) => b.overlay_bytes(),
                AppSqlBranch::Sim(b) => b.overlay_bytes(),
            }
        }

        #[inline]
        pub fn overlay_keys(&self) -> usize {
            match self {
                AppSqlBranch::File(b) => b.overlay_keys(),
                AppSqlBranch::Sim(b) => b.overlay_keys(),
            }
        }

        #[inline]
        pub fn row_change_count(&self) -> usize {
            match self {
                AppSqlBranch::File(b) => b.row_change_count(),
                AppSqlBranch::Sim(b) => b.row_change_count(),
            }
        }

        pub fn fork(&self) -> AppSqlBranch {
            match self {
                AppSqlBranch::File(b) => AppSqlBranch::File(b.fork()),
                AppSqlBranch::Sim(b) => AppSqlBranch::Sim(b.fork()),
            }
        }

        pub fn begin_tx(&self) -> AppTx {
            match self {
                AppSqlBranch::File(b) => AppTx::File(b.begin_tx()),
                AppSqlBranch::Sim(b) => AppTx::Sim(b.begin_tx()),
            }
        }

        pub fn commit_tx(&mut self, tx: AppTx) -> Result<u64, String> {
            match (self, tx) {
                (AppSqlBranch::File(b), AppTx::File(t)) => b
                    .commit_tx(t)
                    .map(|(seq, _)| seq)
                    .map_err(|e| e.to_string()),
                (AppSqlBranch::Sim(b), AppTx::Sim(t)) => b
                    .commit_tx(t)
                    .map(|(seq, _)| seq)
                    .map_err(|e| e.to_string()),
                _ => Err("mismatched AppSqlBranch / AppTx backend".to_string()),
            }
        }

        pub fn query_sql_json(&mut self, sql: &str, params: &[JsonVal]) -> Result<JsonVal, String> {
            let rode_params: Vec<RodeValue> = params.iter().map(json_to_rode_value).collect();
            let res = match self {
                AppSqlBranch::File(b) => b.query_sql(sql, &rode_params).map(|(r, _, _)| r),
                AppSqlBranch::Sim(b) => b.query_sql(sql, &rode_params).map(|(r, _, _)| r),
            }
            .map_err(|e| e.to_string())?;
            Ok(query_result_to_json(&res))
        }

        pub fn exec_ddl(&mut self, sql: &str) -> Result<(), String> {
            match self {
                AppSqlBranch::File(b) => b.apply_schema_sql(sql).map(|_| ()),
                AppSqlBranch::Sim(b) => b.apply_schema_sql(sql).map(|_| ()),
            }
            .map_err(|e| e.to_string())
        }

        /// Synchronously applies `[state]` (`dimedb`) `DynamicRowChange`s to any
        /// matching `[[sql.mirror]]` target tables inside this branch's SQL overlay.
        #[cfg(feature = "state")]
        pub fn apply_mirror_changes(
            &mut self,
            mirrors: &[SqlMirrorConfig],
            changes: &[DynamicRowChange],
        ) -> Result<(), String> {
            if mirrors.is_empty() || changes.is_empty() {
                return Ok(());
            }
            let mut matching = Vec::new();
            for ch in changes {
                for mirror in mirrors {
                    if mirror.from == ch.table {
                        matching.push((mirror, ch));
                    }
                }
            }
            if matching.is_empty() {
                return Ok(());
            }
            let mut tx = self.begin_tx();
            for (mirror, ch) in matching {
                let key_val = json_to_rode_value(&ch.key);
                match &ch.row {
                    Some(row_json) => {
                        let row_val = RodeValue::Json(json_to_rode_json(row_json));
                        let sql = format!(
                            "INSERT INTO {} ({}, {}) VALUES ($1, $2) \
                             ON CONFLICT ({}) DO UPDATE SET {} = excluded.{}",
                            mirror.to,
                            mirror.key_column,
                            mirror.row_column,
                            mirror.key_column,
                            mirror.row_column,
                            mirror.row_column
                        );
                        tx.query_sql(&sql, &[key_val, row_val])?;
                    }
                    None => {
                        let sql =
                            format!("DELETE FROM {} WHERE {} = $1", mirror.to, mirror.key_column);
                        tx.query_sql(&sql, &[key_val])?;
                    }
                }
            }
            let _ = self.commit_tx(tx)?;
            Ok(())
        }

        /// Returns a structured JSON diff of all logical row mutations in this `[sql]` branch.
        pub fn diff_json(&self) -> JsonVal {
            let (changes, catalog) = match self {
                AppSqlBranch::File(b) => (b.diff(), b.catalog().clone()),
                AppSqlBranch::Sim(b) => (b.diff(), b.catalog().clone()),
            };
            let mut by_table: BTreeMap<String, (Vec<JsonVal>, Vec<JsonVal>)> = BTreeMap::new();
            for ch in changes {
                if ch.table == OUTBOX_TABLE {
                    continue;
                }
                let table_schema = catalog.table(&ch.table).ok();
                let decode_row_obj = |row: &rodedb::Row| -> JsonVal {
                    let mut m = JsonMap::new();
                    if let Some(ts) = table_schema {
                        for (col, val) in ts.columns.iter().zip(row.values.iter()) {
                            m.insert(col.name.clone(), rode_value_to_json(val));
                        }
                    } else {
                        for (idx, val) in row.values.iter().enumerate() {
                            m.insert(format!("col_{idx}"), rode_value_to_json(val));
                        }
                    }
                    JsonVal::Object(m)
                };
                let entry = by_table.entry(ch.table.clone()).or_default();
                match ch.kind {
                    RowChangeKind::Put => {
                        let new_obj = ch
                            .new_row
                            .as_ref()
                            .map(decode_row_obj)
                            .unwrap_or(JsonVal::Null);
                        let old_obj = ch.old_row.as_ref().map(decode_row_obj);
                        entry.0.push(json!({
                            "row": new_obj,
                            "previous": old_obj,
                        }));
                    }
                    RowChangeKind::Delete => {
                        let old_obj = ch
                            .old_row
                            .as_ref()
                            .map(decode_row_obj)
                            .unwrap_or(JsonVal::Null);
                        entry.1.push(old_obj);
                    }
                }
            }
            let mut tables_obj = JsonMap::new();
            for (tname, (puts, deletes)) in by_table {
                tables_obj.insert(tname, json!({ "puts": puts, "deletes": deletes }));
            }
            json!({
                "base_seq": self.base_seq(),
                "seq": self.seq(),
                "overlay_keys": self.overlay_keys(),
                "overlay_bytes": self.overlay_bytes(),
                "tables": JsonVal::Object(tables_obj),
            })
        }
    }
}

#[cfg(feature = "sql")]
pub(crate) use imp::is_ssi_conflict_err;
#[cfg(not(feature = "sql"))]
pub(crate) fn is_ssi_conflict_err(_err: &str) -> bool {
    false
}

#[cfg(feature = "sql")]
pub use imp::{
    AppSql, AppSqlBranch, AppSqlBranchSnapshot, AppTx, AppTxCheckpoint, merge_rode_read_set,
    rode_value_to_json,
};

#[cfg(not(feature = "sql"))]
mod stub {
    use super::{SqlReplicator, SqlStreamEvent};
    use std::path::Path;
    use std::sync::Arc;

    use bebox_abi::ReadSet as AbiReadSet;
    use bebox_core::ReadSetCache;
    #[cfg(feature = "state")]
    use bebox_core::config::SqlMirrorConfig;
    #[cfg(feature = "state")]
    use dimedb_wasm::dynamic::{DynamicChangeEvent, DynamicRowChange};
    use serde_json::{Value as JsonVal, json};
    use tokio::sync::broadcast;

    const SQL_DISABLED_ERR: &str =
        "rodedb `[sql]` is disabled in this slim build (compile with feature `sql`)";

    /// Zero-sized stub used when `bebox-runtime` is compiled without the `sql` feature.
    pub struct AppSql;

    /// Zero-sized stub transaction used when `bebox-runtime` is compiled without the `sql` feature.
    pub struct AppTx;

    #[derive(Clone)]
    pub struct AppSqlBranchSnapshot;

    pub struct AppSqlBranch;

    impl AppSqlBranch {
        pub fn base_seq(&self) -> u64 {
            0
        }
        pub fn seq(&self) -> u64 {
            0
        }
        pub fn overlay_bytes(&self) -> usize {
            0
        }
        pub fn overlay_keys(&self) -> usize {
            0
        }
        pub fn row_change_count(&self) -> usize {
            0
        }
        pub fn fork(&self) -> Self {
            AppSqlBranch
        }
        pub fn begin_tx(&self) -> AppTx {
            AppTx
        }
        pub fn commit_tx(&mut self, _tx: AppTx) -> Result<u64, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }
        pub fn query_sql_json(
            &mut self,
            _sql: &str,
            _params: &[JsonVal],
        ) -> Result<JsonVal, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }
        pub fn exec_ddl(&mut self, _sql: &str) -> Result<(), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }
        #[cfg(feature = "state")]
        pub fn apply_mirror_changes(
            &mut self,
            _mirrors: &[SqlMirrorConfig],
            _changes: &[DynamicRowChange],
        ) -> Result<(), String> {
            Ok(())
        }
        pub fn diff_json(&self) -> JsonVal {
            json!({ "base_seq": 0, "seq": 0, "overlay_keys": 0, "overlay_bytes": 0, "tables": {} })
        }
    }

    impl AppSql {
        pub fn open_file(
            _dir: impl AsRef<Path>,
            _memory_limit_mb: usize,
            _schema_sql: Option<&str>,
        ) -> Result<Self, String> {
            Err(SQL_DISABLED_ERR.to_string())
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
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn run_sql_json_replicated(
            &self,
            _sql: &str,
            _params: &[JsonVal],
            _shadow_mode: bool,
            _replicator: Option<&dyn SqlReplicator>,
        ) -> Result<(JsonVal, (), Vec<Vec<u8>>), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        #[allow(clippy::type_complexity)]
        pub fn run_sql_json_with_wal(
            &self,
            _sql: &str,
            _params: &[JsonVal],
            _shadow_mode: bool,
            _replicator: Option<&dyn SqlReplicator>,
            _capture_wal: bool,
        ) -> Result<(JsonVal, (), Vec<Vec<u8>>, Option<(u64, Vec<u8>)>), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn prepare_sql_frame(
            &self,
            _sql: &str,
            _params: &[JsonVal],
        ) -> Result<(JsonVal, Vec<u8>), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn apply_replication_frame(
            &self,
            _raft_index: u64,
            _frame: &[u8],
        ) -> Result<u64, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn install_snapshot_bytes(&self, _bytes: &[u8]) -> Result<u64, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn apply_schema_sql(&self, _sql: &str) -> Result<bool, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn get_watermark(&self, _name: &str) -> Result<u64, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn start_change_feed(
            self: &Arc<Self>,
            _cache: Arc<ReadSetCache>,
            _tx: broadcast::Sender<SqlStreamEvent>,
        ) -> Result<(), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        #[cfg(feature = "state")]
        pub fn apply_state_mirror(
            &self,
            _mirrors: &[SqlMirrorConfig],
            _ev: &DynamicChangeEvent,
        ) -> Result<(), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        #[cfg(feature = "state")]
        pub fn reconcile_mirror_table(
            &self,
            _mirror: &SqlMirrorConfig,
            _rows: &[(JsonVal, JsonVal)],
            _dimedb_seq: u64,
        ) -> Result<usize, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn list_outbox(&self, _limit: usize) -> Result<Vec<super::OutboxEntry>, String> {
            Ok(Vec::new())
        }

        pub fn delete_outbox(
            &self,
            _ids: &[String],
            _replicator: Option<&dyn SqlReplicator>,
        ) -> Result<(), String> {
            Ok(())
        }

        pub fn snapshot_for_branch(&self) -> AppSqlBranchSnapshot {
            AppSqlBranchSnapshot
        }

        pub fn fork_branch(&self) -> AppSqlBranch {
            AppSqlBranch
        }

        pub fn fork_branch_from_snapshot(
            &self,
            _snap: &AppSqlBranchSnapshot,
        ) -> Result<AppSqlBranch, String> {
            Ok(AppSqlBranch)
        }
    }

    impl AppTx {
        pub fn query_sql_json(
            &mut self,
            _sql: &str,
            _params: &[JsonVal],
        ) -> Result<JsonVal, String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn insert_outbox(&mut self, _entry: &super::OutboxEntry) -> Result<(), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn pending_write_keys(&self) -> Vec<Vec<u8>> {
            Vec::new()
        }

        pub fn read_set(&self) {}

        pub fn commit(self) -> Result<(u64, ()), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn prepare_replication_frame(self) -> Result<(Vec<u8>, ()), String> {
            Err(SQL_DISABLED_ERR.to_string())
        }

        pub fn finish_shadow(self) -> () {}

        pub fn clear_shadow_writes(&mut self) {}

        pub fn checkpoint(&self) -> AppTxCheckpoint {
            AppTxCheckpoint
        }

        pub fn rollback_to(&mut self, _checkpoint: AppTxCheckpoint) {}
    }

    #[derive(Debug, Clone)]
    pub struct AppTxCheckpoint;

    pub fn merge_rode_read_set(_dst: &mut AbiReadSet, _src: &()) {}
}

#[cfg(not(feature = "sql"))]
pub use stub::{
    AppSql, AppSqlBranch, AppSqlBranchSnapshot, AppTx, AppTxCheckpoint, merge_rode_read_set,
};
