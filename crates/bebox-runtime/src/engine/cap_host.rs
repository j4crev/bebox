//! Per-request `BoxHost` capability implementation (`RequestCapHost`) injected into Tier 1/2/3 handlers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bebox_abi::{
    BoxHost, HandlerRequest, OutboundRequest, OutboundResponse, OutboundStreamMeta, ReadSet,
    WORKFLOW_SUSPEND_MARKER, decode_base64, encode_base64,
};
use bytes::Bytes;
use serde_json::{Map, Value, json};

use crate::branch::{
    BeboxBranch, BranchOutboundPolicy, BranchRecordedJob, BranchRecordedOutbound,
    BranchRecordedWorkflow,
};
use crate::sql_bridge::{AppTx, AppTxCheckpoint, OutboxEntry, merge_rode_read_set};

use super::BeboxEngine;
use super::dispatch::WorkflowSuspend;
use super::state::{
    BufferedByteStream, CartridgeSlot, MAX_CALL_DEPTH, OutboundByteStream, StreamSinkState,
    run_blocking_io,
};

/// Per-request capability host passed into Tier 1/2/3 handlers.
pub(super) struct RequestCapHost {
    pub(super) engine: Arc<BeboxEngine>,
    pub(super) slot: Arc<CartridgeSlot>,
    pub(super) request_id: String,
    pub(super) journal_scope: Option<String>,
    pub(super) ephemeral_journal: Arc<Mutex<BTreeMap<String, Value>>>,
    pub(super) call_depth: u32,
    pub(super) read_set: Arc<Mutex<ReadSet>>,
    pub(super) logs: Arc<Mutex<Vec<(String, String)>>>,
    pub(super) shadow_mode: bool,
    pub(super) shadow_blocked_by_state: Arc<AtomicBool>,
    pub(super) open_txs: Mutex<BTreeMap<u64, AppTx>>,
    pub(super) staged_outbox: Mutex<BTreeMap<u64, Vec<OutboxEntry>>>,
    pub(super) shadow_tx: Arc<Mutex<Option<AppTx>>>,
    pub(super) shadow_tx_checkpoints: Mutex<BTreeMap<u64, AppTxCheckpoint>>,
    pub(super) next_tx_id: AtomicU64,
    pub(super) branch: Option<Arc<BeboxBranch>>,
    pub(super) workflow_id: Option<String>,
    pub(super) workflow_suspend: Arc<Mutex<Option<WorkflowSuspend>>>,
    pub(super) open_outbound_streams: Mutex<BTreeMap<u64, Box<dyn OutboundByteStream>>>,
    pub(super) next_outbound_stream_id: AtomicU64,
    pub(super) stream_sink: Option<Arc<Mutex<StreamSinkState>>>,
    pub(super) ws_conn_id: Option<String>,
    pub(super) exec_timeout_ms: Option<u64>,
}

impl RequestCapHost {
    fn check_branch_budget(&self, br: &BeboxBranch) -> Result<(), String> {
        self.engine
            .branches
            .check_overlay_budget(br, &self.engine.branches_config())
    }

    fn check_branch_budget_delta(
        &self,
        br: &BeboxBranch,
        delta_bytes: usize,
    ) -> Result<(), String> {
        self.engine.branches.check_overlay_budget_for_delta(
            br,
            &self.engine.branches_config(),
            delta_bytes,
        )
    }

    #[cfg(feature = "state")]
    fn has_branch_mirrors(&self, br: &BeboxBranch) -> bool {
        br.sql.is_some()
            && self
                .slot
                .compiled
                .sql_config
                .as_ref()
                .is_some_and(|c| !c.mirrors.is_empty())
    }

    #[cfg(feature = "state")]
    fn apply_branch_mirrors_locked(
        &self,
        sql_guard: &mut crate::sql_bridge::AppSqlBranch,
        changes: &[dimedb_wasm::dynamic::DynamicRowChange],
    ) -> Result<(), String> {
        if changes.is_empty() {
            return Ok(());
        }
        let Some(ref sql_cfg) = self.slot.compiled.sql_config else {
            return Ok(());
        };
        if sql_cfg.mirrors.is_empty() {
            return Ok(());
        }
        sql_guard.apply_mirror_changes(&sql_cfg.mirrors, changes)?;
        Ok(())
    }

    fn execute_live_outbound(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout: Duration,
        max_response: u64,
        req: &OutboundRequest,
    ) -> Result<OutboundResponse, String> {
        // Unlock the PKU domain ONLY long enough to copy the needed headers, then
        // immediately re-lock before performing network I/O and zeroize copies afterward.
        let mut injected =
            self.engine
                .pku
                .resolve_service_headers(self.slot.version, &req.service, headers)?;
        let res = self.engine.outbound.execute_with_limits(
            url,
            &injected,
            req,
            timeout,
            usize::try_from(max_response).unwrap_or(16 * 1024 * 1024),
        );
        for v in injected.values_mut() {
            crate::pku::zeroize_vault_string(v);
        }
        res
    }

    fn resolve_blob_bucket(
        &self,
        bucket: &str,
    ) -> Result<
        (
            bebox_core::BlobBucketConfig,
            Arc<dyn crate::object_store::ObjectStore>,
        ),
        String,
    > {
        let declared_cfg = self.slot.compiled.blobs.get(bucket).ok_or_else(|| {
            format!("blob bucket `{bucket}` is not declared under `[blobs.{bucket}]` in bebox.toml")
        })?;
        {
            let map = self.engine.blobs.read().unwrap();
            if let Some((cfg, store)) = map.get(bucket)
                && cfg == declared_cfg
            {
                return Ok((cfg.clone(), Arc::clone(store)));
            }
        }
        let sim_mode = self.engine.project_root.is_none();
        let store = crate::object_store::build_blob_store(
            bucket,
            declared_cfg,
            self.engine.project_root.as_deref(),
            sim_mode,
        )?;
        self.engine.blobs.write().unwrap().insert(
            bucket.to_string(),
            (declared_cfg.clone(), Arc::clone(&store)),
        );
        Ok((declared_cfg.clone(), store))
    }
}

fn sanitize_blob_key(key: &str) -> Result<String, String> {
    let trimmed = key.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Err("blob key cannot be empty".to_string());
    }
    if trimmed.len() > 1024 {
        return Err("blob key exceeds 1024 bytes".to_string());
    }
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(format!("unsafe blob key `{key}`"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("unsafe blob key `{key}`"));
        }
    }
    Ok(trimmed.to_string())
}

fn apply_blob_prefix(prefix: Option<&str>, key: &str) -> String {
    match prefix
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
    {
        Some(p) => format!("{p}/{key}"),
        None => key.to_string(),
    }
}

fn guess_blob_mime(key: &str) -> Option<String> {
    let ext = key.rsplit('.').next()?.to_ascii_lowercase();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "json" => "application/json",
        "txt" | "log" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "wasm" => "application/wasm",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    };
    Some(mime.to_string())
}

fn ws_value_to_command(
    data: &Value,
    is_binary: bool,
) -> Result<crate::ws::WsOutboundCommand, String> {
    if is_binary {
        let b64 = data
            .as_str()
            .ok_or_else(|| "binary WebSocket payload must be base64 string".to_string())?;
        let bytes = decode_base64(b64)?;
        Ok(crate::ws::WsOutboundCommand::Binary(Bytes::from(bytes)))
    } else {
        let text = match data {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).map_err(|e| e.to_string())?,
        };
        Ok(crate::ws::WsOutboundCommand::Text(Arc::from(text)))
    }
}

impl BoxHost for RequestCapHost {
    fn state_get(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        #[cfg(feature = "state")]
        {
            if let Some(ref br) = self.branch {
                let st = br
                    .state
                    .as_ref()
                    .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
                return st.lock().unwrap().get_json(table, key);
            }
            let state = self
                .engine
                .state
                .as_ref()
                .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
            self.read_set.lock().unwrap().record_row(table, key);
            state.get_json(table, key)
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (table, key);
            Err("bebox-runtime was built without the `state` feature".to_string())
        }
    }

    fn state_list(
        &self,
        table: &str,
        after: Option<&Value>,
        limit: usize,
    ) -> Result<Value, String> {
        #[cfg(feature = "state")]
        {
            if let Some(ref br) = self.branch {
                let st = br
                    .state
                    .as_ref()
                    .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
                return st.lock().unwrap().list_json(table, after, limit);
            }
            let state = self
                .engine
                .state
                .as_ref()
                .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
            self.read_set.lock().unwrap().record_table_scan(table);
            state.list_json(table, after, limit)
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (table, after, limit);
            Err("bebox-runtime was built without the `state` feature".to_string())
        }
    }

    fn state_find(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String> {
        #[cfg(feature = "state")]
        {
            if let Some(ref br) = self.branch {
                let st = br
                    .state
                    .as_ref()
                    .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
                return st.lock().unwrap().find_json(table, index, value, limit);
            }
            let state = self
                .engine
                .state
                .as_ref()
                .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
            self.read_set.lock().unwrap().record_table_scan(table);
            state.find_json(table, index, value, limit)
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (table, index, value, limit);
            Err("bebox-runtime was built without the `state` feature".to_string())
        }
    }

    fn state_call(&self, command: &str, request_id: u128, args: &Value) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not mutate dimedb state".to_string());
        }
        #[cfg(feature = "state")]
        {
            if let Some(ref br) = self.branch {
                self.check_branch_budget(br)?;
                let st_mtx = br
                    .state
                    .as_ref()
                    .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
                let now_ms = br.now_ms(self.engine.clock.as_ref());
                let use_mirrors = self.has_branch_mirrors(br);
                // Always lock `state` before `sql` to maintain a strict global lock order.
                let mut st_guard = st_mtx.lock().unwrap();
                let mut sql_guard_opt = if use_mirrors {
                    br.sql.as_ref().map(|m| m.lock().unwrap())
                } else {
                    None
                };
                let old_state_b = br.state_overlay_bytes.load(Ordering::Relaxed);
                let old_sql_b = br.sql_overlay_bytes.load(Ordering::Relaxed);
                let state_ckpt = st_guard.fork()?;
                let sql_ckpt = sql_guard_opt.as_ref().map(|g| g.fork());

                let (res, changes) = match st_guard.call_json_with_changes(
                    command,
                    request_id,
                    args,
                    Some(now_ms),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        *st_guard = state_ckpt;
                        return Err(e);
                    }
                };
                if let Some(ref mut sql_guard) = sql_guard_opt
                    && let Err(e) = self.apply_branch_mirrors_locked(sql_guard, &changes)
                {
                    *st_guard = state_ckpt;
                    if let Some(ckpt) = sql_ckpt {
                        **sql_guard = ckpt;
                    }
                    return Err(e);
                }

                let new_state_b = st_guard.overlay_bytes();
                let new_sql_b = sql_guard_opt
                    .as_ref()
                    .map_or(old_sql_b, |g| g.overlay_bytes());
                let delta = new_state_b
                    .saturating_add(new_sql_b)
                    .saturating_sub(old_state_b.saturating_add(old_sql_b));
                if let Err(e) = self.check_branch_budget_delta(br, delta) {
                    *st_guard = state_ckpt;
                    if let (Some(sql_guard), Some(ckpt)) = (sql_guard_opt.as_mut(), sql_ckpt) {
                        **sql_guard = ckpt;
                    }
                    return Err(e);
                }
                br.set_state_overlay_bytes(new_state_b);
                if sql_guard_opt.is_some() {
                    br.set_sql_overlay_bytes(new_sql_b);
                }
                return Ok(res);
            }
            let state = self
                .engine
                .state
                .as_ref()
                .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
            let res = state.call_json(command, request_id, args)?;
            let committed = res.get("outcome").and_then(Value::as_str) == Some("done");
            if committed {
                self.engine
                    .record_state_wal(state.published_seq(), command, request_id, args);
            }
            if self.engine.cache.has_tracked_deps()
                && committed
                && let Some(obj) = args.as_object()
            {
                for table in &state.schema().tables {
                    for val in obj.values() {
                        if val.is_number() || val.is_string() {
                            self.engine.cache.invalidate_row(&table.name, val);
                        }
                    }
                }
            }
            Ok(res)
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (command, request_id, args);
            Err("bebox-runtime was built without the `state` feature".to_string())
        }
    }

    fn state_lookup(&self, request_id: u128) -> Result<Value, String> {
        #[cfg(feature = "state")]
        {
            if let Some(ref br) = self.branch {
                let st = br
                    .state
                    .as_ref()
                    .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
                return st.lock().unwrap().lookup_json(request_id);
            }
            let state = self
                .engine
                .state
                .as_ref()
                .ok_or_else(|| "no [state] configured in bebox.toml".to_string())?;
            state.lookup_json(request_id)
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = request_id;
            Err("bebox-runtime was built without the `state` feature".to_string())
        }
    }

    fn sql_query(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        if let Some(ref br) = self.branch {
            let sql_mtx = br
                .sql
                .as_ref()
                .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
            let mut sql_guard = sql_mtx.lock().unwrap();
            let mut tx = sql_guard.begin_tx();
            let res = tx.query_sql_json(sql, params)?;
            if tx.pending_write_keys().is_empty() {
                return Ok(res);
            }
            self.check_branch_budget(br)?;
            let old_sql_b = br.sql_overlay_bytes.load(Ordering::Relaxed);
            let sql_ckpt = sql_guard.fork();
            if let Err(e) = sql_guard.commit_tx(tx) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            let new_sql_b = sql_guard.overlay_bytes();
            let delta = new_sql_b.saturating_sub(old_sql_b);
            if let Err(e) = self.check_branch_budget_delta(br, delta) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            br.set_sql_overlay_bytes(new_sql_b);
            return Ok(res);
        }
        let app_sql = self
            .engine
            .sql
            .as_ref()
            .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
        if self.shadow_mode {
            let mut guard = self.shadow_tx.lock().unwrap();
            let tx = guard.get_or_insert_with(|| app_sql.begin_tx(true));
            let res = run_blocking_io(|| tx.query_sql_json(sql, params))?;
            let rode_rs = tx.read_set();
            merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rode_rs);
            return Ok(res);
        }
        let rep = self.engine.sql_replicator().map(|r| r.as_ref());
        let capture_wal = self.engine.backup_wal_capture_enabled();
        let (res, rode_rs, touched, wal_opt) = run_blocking_io(|| {
            app_sql.run_sql_json_with_wal(sql, params, false, rep, capture_wal)
        })?;
        if let Some((seq, frame)) = wal_opt {
            self.engine.record_sql_wal(seq, frame);
        }
        merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rode_rs);
        if !touched.is_empty() && self.engine.cache.has_tracked_deps() {
            self.engine.cache.invalidate_sql_change(&touched);
        }
        Ok(res)
    }

    fn sql_exec(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        self.sql_query(sql, params)
    }

    fn sql_tx_begin(&self) -> Result<u64, String> {
        let id = self.next_tx_id.fetch_add(1, Ordering::Relaxed);
        if let Some(ref br) = self.branch {
            let sql_mtx = br
                .sql
                .as_ref()
                .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
            let tx = sql_mtx.lock().unwrap().begin_tx();
            self.open_txs.lock().unwrap().insert(id, tx);
            return Ok(id);
        }
        let app_sql = self
            .engine
            .sql
            .as_ref()
            .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
        if self.shadow_mode {
            // Share one CoW shadow overlay across all `sql.query`, `sql.exec`,
            // and `sql.tx` operations within the same shadow request so writes
            // inside `tx` remain visible to subsequent reads in that shadow request.
            let mut guard = self.shadow_tx.lock().unwrap();
            let tx = guard.get_or_insert_with(|| app_sql.begin_tx(true));
            let cp = tx.checkpoint();
            self.shadow_tx_checkpoints.lock().unwrap().insert(id, cp);
            return Ok(id);
        }
        if let Some(rep) = self.engine.sql_replicator() {
            run_blocking_io(|| rep.read_barrier())?;
        }
        let tx = app_sql.begin_tx(false);
        self.open_txs.lock().unwrap().insert(id, tx);
        Ok(id)
    }

    fn sql_tx_query(&self, tx_id: u64, sql: &str, params: &[Value]) -> Result<Value, String> {
        if self.shadow_mode {
            if !self
                .shadow_tx_checkpoints
                .lock()
                .unwrap()
                .contains_key(&tx_id)
            {
                return Err(format!("unknown or closed sql tx `{tx_id}`"));
            }
            let mut guard = self.shadow_tx.lock().unwrap();
            let tx = guard
                .as_mut()
                .ok_or_else(|| format!("unknown or closed sql tx `{tx_id}`"))?;
            return run_blocking_io(|| tx.query_sql_json(sql, params));
        }
        let mut guard = self.open_txs.lock().unwrap();
        let tx = guard
            .get_mut(&tx_id)
            .ok_or_else(|| format!("unknown or closed sql tx `{tx_id}`"))?;
        run_blocking_io(|| tx.query_sql_json(sql, params)).map_err(|e| {
            if crate::sql_bridge::is_ssi_conflict_err(&e) {
                format!("[SSI_CONFLICT] {e}")
            } else {
                e
            }
        })
    }

    fn sql_tx_commit(&self, tx_id: u64) -> Result<Value, String> {
        if let Some(ref br) = self.branch {
            let tx = self
                .open_txs
                .lock()
                .unwrap()
                .remove(&tx_id)
                .ok_or_else(|| format!("unknown or closed sql tx `{tx_id}`"))?;
            let staged = self
                .staged_outbox
                .lock()
                .unwrap()
                .remove(&tx_id)
                .unwrap_or_default();
            let staged_jobs: Vec<BranchRecordedJob> = staged
                .into_iter()
                .map(|entry| BranchRecordedJob {
                    id: entry.id,
                    queue: entry.queue,
                    payload: entry.payload,
                    run_at_ms: entry.run_at_ms,
                    dedupe_key: entry.dedupe_key,
                    recorded_at_ms: entry.created_at_ms,
                })
                .collect();
            let staged_bytes = staged_jobs
                .iter()
                .fold(0usize, |acc, j| acc.saturating_add(j.approx_bytes()));
            if tx.pending_write_keys().is_empty() && staged_jobs.is_empty() {
                return Ok(json!({ "committed": true, "seq": 0, "branch": br.id }));
            }
            self.check_branch_budget_delta(br, staged_bytes)?;
            let sql_mtx = br
                .sql
                .as_ref()
                .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
            let mut sql_guard = sql_mtx.lock().unwrap();
            let old_sql_b = br.sql_overlay_bytes.load(Ordering::Relaxed);
            let sql_ckpt = sql_guard.fork();
            let seq = match sql_guard.commit_tx(tx) {
                Ok(s) => s,
                Err(e) => {
                    *sql_guard = sql_ckpt;
                    return Err(e);
                }
            };
            let new_sql_b = sql_guard.overlay_bytes();
            let sql_delta = new_sql_b.saturating_sub(old_sql_b);
            let total_delta = sql_delta.saturating_add(staged_bytes);
            if let Err(e) = self.check_branch_budget_delta(br, total_delta) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            br.set_sql_overlay_bytes(new_sql_b);
            drop(sql_guard);
            if !staged_jobs.is_empty() {
                let mut outbox = br.outbox.lock().unwrap();
                for job in staged_jobs {
                    let is_dup = job.dedupe_key.as_ref().is_some_and(|dk| {
                        outbox.jobs.iter().any(|existing| {
                            existing.queue == job.queue
                                && existing.dedupe_key.as_deref() == Some(dk.as_str())
                        })
                    });
                    if !is_dup {
                        outbox.jobs.push(job);
                    }
                }
                br.set_outbox_bytes(outbox.approx_bytes());
            }
            return Ok(json!({ "committed": true, "seq": seq, "branch": br.id }));
        }
        if self.shadow_mode {
            if self
                .shadow_tx_checkpoints
                .lock()
                .unwrap()
                .remove(&tx_id)
                .is_none()
            {
                return Err(format!("unknown or closed sql tx `{tx_id}`"));
            }
            if let Some(tx) = self.shadow_tx.lock().unwrap().as_ref() {
                let rs = tx.read_set();
                merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
            }
            return Ok(json!({ "committed": false, "shadow": true }));
        }
        let tx = self
            .open_txs
            .lock()
            .unwrap()
            .remove(&tx_id)
            .ok_or_else(|| format!("unknown or closed sql tx `{tx_id}`"))?;
        let staged = self
            .staged_outbox
            .lock()
            .unwrap()
            .remove(&tx_id)
            .unwrap_or_default();
        let touched = tx.pending_write_keys();
        if touched.is_empty() && staged.is_empty() {
            let rs = tx.read_set();
            merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
            return Ok(json!({ "committed": true, "seq": 0 }));
        }
        let capture_wal = self.engine.backup_wal_capture_enabled();
        if let Some(rep) = self.engine.sql_replicator() {
            let (frame, rs) = run_blocking_io(|| tx.prepare_replication_frame())?;
            let raft_index = if frame.is_empty() {
                0
            } else {
                run_blocking_io(|| rep.propose_sql_frame(frame))?
            };
            merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
            if self.engine.cache.has_tracked_deps() {
                self.engine.cache.invalidate_sql_change(&touched);
            }
            if !staged.is_empty() {
                let _ = self.engine.flush_outbox_entries(&staged);
            }
            return Ok(json!({ "committed": true, "raft_index": raft_index }));
        }
        let (seq, rs) = if capture_wal {
            let (frame, rs) = run_blocking_io(|| tx.prepare_replication_frame()).map_err(|e| {
                if crate::sql_bridge::is_ssi_conflict_err(&e) {
                    format!("[SSI_CONFLICT] {e}")
                } else {
                    e
                }
            })?;
            let seq = if frame.is_empty() {
                0
            } else {
                let app_sql = self.engine.sql.as_ref().unwrap();
                let s = run_blocking_io(|| app_sql.apply_replication_frame(0, &frame)).map_err(
                    |e| {
                        if crate::sql_bridge::is_ssi_conflict_err(&e) {
                            format!("[SSI_CONFLICT] {e}")
                        } else {
                            e
                        }
                    },
                )?;
                self.engine.record_sql_wal(s, frame);
                s
            };
            (seq, rs)
        } else {
            run_blocking_io(|| tx.commit()).map_err(|e| {
                if crate::sql_bridge::is_ssi_conflict_err(&e) {
                    format!("[SSI_CONFLICT] {e}")
                } else {
                    e
                }
            })?
        };
        merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
        if self.engine.cache.has_tracked_deps() {
            self.engine
                .cache
                .invalidate_sql_change_at_seq(seq, &touched);
        }
        if !staged.is_empty() {
            let _ = self.engine.flush_outbox_entries(&staged);
        }
        Ok(json!({ "committed": true, "seq": seq }))
    }

    fn sql_tx_rollback(&self, tx_id: u64) -> Result<(), String> {
        if self.shadow_mode {
            let cp = self.shadow_tx_checkpoints.lock().unwrap().remove(&tx_id);
            if let (Some(cp), Some(tx)) = (cp, self.shadow_tx.lock().unwrap().as_mut()) {
                tx.rollback_to(cp);
            }
            return Ok(());
        }
        let _ = self.open_txs.lock().unwrap().remove(&tx_id);
        let _ = self.staged_outbox.lock().unwrap().remove(&tx_id);
        Ok(())
    }

    fn sql_tx_enqueue(
        &self,
        tx_id: u64,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        if !self.slot.compiled.jobs.iter().any(|j| j.name == queue) {
            return Err(format!("unknown `[[job]]` queue `{queue}`"));
        }
        let now_ms = self.now_ms();
        let run_at_ms = now_ms.saturating_add(delay_ms);
        let id = self.engine.next_unique_id("job");
        if self.shadow_mode {
            if !self
                .shadow_tx_checkpoints
                .lock()
                .unwrap()
                .contains_key(&tx_id)
            {
                return Err(format!("unknown or closed sql tx `{tx_id}`"));
            }
            return Ok(json!({
                "id": id,
                "queue": queue,
                "run_at_ms": run_at_ms,
                "staged": true,
                "shadow": true,
            }));
        }
        let entry = OutboxEntry {
            id: id.clone(),
            queue: queue.to_string(),
            payload: payload.clone(),
            run_at_ms,
            dedupe_key: dedupe_key.map(str::to_string).or_else(|| Some(id.clone())),
            cartridge_version: self.slot.version,
            created_at_ms: now_ms,
        };
        if let Some(ref br) = self.branch {
            if !self.open_txs.lock().unwrap().contains_key(&tx_id) {
                return Err(format!("unknown or closed sql tx `{tx_id}`"));
            }
            self.staged_outbox
                .lock()
                .unwrap()
                .entry(tx_id)
                .or_default()
                .push(entry);
            return Ok(json!({
                "id": id,
                "queue": queue,
                "run_at_ms": run_at_ms,
                "staged": true,
                "branch": br.id,
            }));
        }
        {
            let mut guard = self.open_txs.lock().unwrap();
            let tx = guard
                .get_mut(&tx_id)
                .ok_or_else(|| format!("unknown or closed sql tx `{tx_id}`"))?;
            run_blocking_io(|| tx.insert_outbox(&entry))?;
        }
        self.staged_outbox
            .lock()
            .unwrap()
            .entry(tx_id)
            .or_default()
            .push(entry);
        Ok(json!({
            "id": id,
            "queue": queue,
            "run_at_ms": run_at_ms,
            "staged": true,
        }))
    }

    fn multi_commit(
        &self,
        state_command: &str,
        request_id: u128,
        state_args: &Value,
        sql_stmt: &str,
        sql_params: &[Value],
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not invoke multi_commit".to_string());
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (state_command, request_id, state_args, sql_stmt, sql_params);
            Err(
                "multi_commit requires the `state` Cargo feature and `[state]` configured in bebox.toml"
                    .to_string(),
            )
        }
        #[cfg(feature = "state")]
        {
            if let Some(ref br) = self.branch {
                self.check_branch_budget(br)?;
                let state_mtx = br.state.as_ref().ok_or_else(|| {
                    "multi_commit requires [state] configured in bebox.toml".to_string()
                })?;
                let sql_mtx = br.sql.as_ref().ok_or_else(|| {
                    "multi_commit requires [sql] configured in bebox.toml".to_string()
                })?;
                // Acquire `state` before `sql` to maintain a strict global lock order.
                let mut state_guard = state_mtx.lock().unwrap();
                let mut sql_guard = sql_mtx.lock().unwrap();
                let mut tx = sql_guard.begin_tx();
                let sql_res = tx.query_sql_json(sql_stmt, sql_params)?;
                let old_state_b = br.state_overlay_bytes.load(Ordering::Relaxed);
                let old_sql_b = br.sql_overlay_bytes.load(Ordering::Relaxed);
                let state_ckpt = state_guard.fork()?;
                let sql_ckpt = sql_guard.fork();
                let now_ms = br.now_ms(self.engine.clock.as_ref());
                let (state_res, changes) = match state_guard.call_json_with_changes(
                    state_command,
                    request_id,
                    state_args,
                    Some(now_ms),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        *state_guard = state_ckpt;
                        return Err(e);
                    }
                };
                let committed = state_res.get("outcome").and_then(Value::as_str) == Some("done");
                if committed {
                    if let Err(e) = sql_guard.commit_tx(tx) {
                        *state_guard = state_ckpt;
                        *sql_guard = sql_ckpt;
                        return Err(e);
                    }
                    if let Err(e) = self.apply_branch_mirrors_locked(&mut sql_guard, &changes) {
                        *state_guard = state_ckpt;
                        *sql_guard = sql_ckpt;
                        return Err(e);
                    }
                }
                let new_state_b = state_guard.overlay_bytes();
                let new_sql_b = sql_guard.overlay_bytes();
                let delta = new_state_b
                    .saturating_add(new_sql_b)
                    .saturating_sub(old_state_b.saturating_add(old_sql_b));
                if let Err(e) = self.check_branch_budget_delta(br, delta) {
                    *state_guard = state_ckpt;
                    *sql_guard = sql_ckpt;
                    return Err(e);
                }
                br.set_state_overlay_bytes(new_state_b);
                br.set_sql_overlay_bytes(new_sql_b);
                return Ok(json!({
                    "committed": committed,
                    "raft_index": 0,
                    "state": state_res,
                    "sql": if committed { sql_res } else { Value::Null },
                }));
            }
            let state = self.engine.state.as_ref().ok_or_else(|| {
                "multi_commit requires [state] configured in bebox.toml".to_string()
            })?;
            let app_sql = self.engine.sql.as_ref().ok_or_else(|| {
                "multi_commit requires [sql] configured in bebox.toml".to_string()
            })?;

            let capture_wal = self.engine.backup_wal_capture_enabled();
            if let Some(rep) = self.engine.sql_replicator() {
                // Ensure local `[sql]` snapshot reflects latest Raft commits before preparing frame.
                run_blocking_io(|| rep.read_barrier())?;
                let (sql_res, frame) =
                    run_blocking_io(|| app_sql.prepare_sql_frame(sql_stmt, sql_params))?;
                let (raft_index, state_res) = run_blocking_io(|| {
                    rep.propose_multi_commit(state_command, request_id, state_args, frame)
                })?;
                let committed = state_res.get("outcome").and_then(Value::as_str) == Some("done");
                if committed {
                    self.engine.record_state_wal(
                        state.published_seq(),
                        state_command,
                        request_id,
                        state_args,
                    );
                }
                if committed
                    && self.engine.cache.has_tracked_deps()
                    && let Some(obj) = state_args.as_object()
                {
                    for table in &state.schema().tables {
                        for val in obj.values() {
                            if val.is_number() || val.is_string() {
                                self.engine.cache.invalidate_row(&table.name, val);
                            }
                        }
                    }
                }
                return Ok(json!({
                    "committed": committed,
                    "raft_index": raft_index,
                    "state": state_res,
                    "sql": if committed { sql_res } else { Value::Null },
                }));
            }

            // Single-node atomic orchestration: validate/prepare `[sql]` frame first, stage it
            // durably on disk for crash recovery, execute `[state]` command, and apply `[sql]`
            // frame only if `[state]` accepted the command.
            let (sql_res, frame) =
                run_blocking_io(|| app_sql.prepare_sql_frame(sql_stmt, sql_params))?;
            let staged_path = self.engine.stage_pending_sql_frame(request_id, &frame);
            let state_res = state.call_json(state_command, request_id, state_args)?;
            let committed = state_res.get("outcome").and_then(Value::as_str) == Some("done");
            if committed {
                self.engine.record_state_wal(
                    state.published_seq(),
                    state_command,
                    request_id,
                    state_args,
                );
                if !frame.is_empty() {
                    let seq = run_blocking_io(|| app_sql.apply_replication_frame(0, &frame))?;
                    BeboxEngine::remove_pending_sql_frame(staged_path.as_deref());
                    if capture_wal {
                        self.engine.record_sql_wal(seq, frame);
                    }
                } else {
                    BeboxEngine::remove_pending_sql_frame(staged_path.as_deref());
                }
                if self.engine.cache.has_tracked_deps()
                    && let Some(obj) = state_args.as_object()
                {
                    for table in &state.schema().tables {
                        for val in obj.values() {
                            if val.is_number() || val.is_string() {
                                self.engine.cache.invalidate_row(&table.name, val);
                            }
                        }
                    }
                }
            } else {
                BeboxEngine::remove_pending_sql_frame(staged_path.as_deref());
            }
            Ok(json!({
                "committed": committed,
                "raft_index": 0,
                "state": state_res,
                "sql": if committed { sql_res } else { Value::Null },
            }))
        }
    }

    fn fetch(&self, req: OutboundRequest) -> Result<OutboundResponse, String> {
        if self.shadow_mode {
            return Err("shadow execution may not fire live outbound calls".to_string());
        }
        let svc = self
            .slot
            .compiled
            .unsworn_project
            .outbound
            .get(&req.service)
            .ok_or_else(|| format!("outbound service `{}` is not declared", req.service))?;

        let method = req.method.to_ascii_uppercase();
        svc.allows(&method, &req.path)?;

        if let Some(ref br) = self.branch {
            let now_ms = br.now_ms(self.engine.clock.as_ref());
            match &br.outbound {
                BranchOutboundPolicy::Block => {
                    return Err(format!(
                        "ephemeral branch `{}` blocked outbound call `{} {} {}` (outbound policy = block)",
                        br.id, method, req.service, req.path
                    ));
                }
                BranchOutboundPolicy::Mock(rules) => {
                    let rule = rules.iter().find(|r| r.matches(&req)).ok_or_else(|| {
                        format!(
                            "ephemeral branch `{}` has no mock rule matching `{} {} {}`",
                            br.id, method, req.service, req.path
                        )
                    })?;
                    let resp = rule.to_response();
                    let rec = BranchRecordedOutbound {
                        service: req.service.clone(),
                        method,
                        path: req.path.clone(),
                        mocked: true,
                        status: resp.status,
                        recorded_at_ms: now_ms,
                    };
                    self.check_branch_budget_delta(br, rec.approx_bytes())?;
                    let mut outbox = br.outbox.lock().unwrap();
                    outbox.outbound_calls.push(rec);
                    br.set_outbox_bytes(outbox.approx_bytes());
                    return Ok(resp);
                }
                BranchOutboundPolicy::ReadOnly => {
                    if !matches!(method.as_str(), "GET" | "HEAD") {
                        return Err(format!(
                            "ephemeral branch `{}` blocked non-readonly outbound call `{} {} {}`",
                            br.id, method, req.service, req.path
                        ));
                    }
                    let resp = self.execute_live_outbound(
                        &svc.url,
                        &svc.headers,
                        svc.timeout,
                        svc.max_response,
                        &req,
                    )?;
                    let rec = BranchRecordedOutbound {
                        service: req.service.clone(),
                        method,
                        path: req.path.clone(),
                        mocked: false,
                        status: resp.status,
                        recorded_at_ms: now_ms,
                    };
                    self.check_branch_budget_delta(br, rec.approx_bytes())?;
                    let mut outbox = br.outbox.lock().unwrap();
                    outbox.outbound_calls.push(rec);
                    br.set_outbox_bytes(outbox.approx_bytes());
                    return Ok(resp);
                }
                BranchOutboundPolicy::Live => {
                    let resp = self.execute_live_outbound(
                        &svc.url,
                        &svc.headers,
                        svc.timeout,
                        svc.max_response,
                        &req,
                    )?;
                    let rec = BranchRecordedOutbound {
                        service: req.service.clone(),
                        method,
                        path: req.path.clone(),
                        mocked: false,
                        status: resp.status,
                        recorded_at_ms: now_ms,
                    };
                    self.check_branch_budget_delta(br, rec.approx_bytes())?;
                    let mut outbox = br.outbox.lock().unwrap();
                    outbox.outbound_calls.push(rec);
                    br.set_outbox_bytes(outbox.approx_bytes());
                    return Ok(resp);
                }
            }
        }

        self.execute_live_outbound(&svc.url, &svc.headers, svc.timeout, svc.max_response, &req)
    }

    fn fetch_all(&self, reqs: Vec<OutboundRequest>) -> Result<Vec<OutboundResponse>, String> {
        if reqs.len() <= 1 || self.shadow_mode || self.branch.is_some() {
            let mut out = Vec::with_capacity(reqs.len());
            for req in reqs {
                out.push(self.fetch(req)?);
            }
            return Ok(out);
        }
        // Validate all outbound services and allowlists upfront, resolve only needed
        // headers with PKU briefly unlocked, then re-lock BEFORE executing network I/O.
        let mut prepared = Vec::with_capacity(reqs.len());
        for req in reqs {
            let svc = self
                .slot
                .compiled
                .unsworn_project
                .outbound
                .get(&req.service)
                .ok_or_else(|| format!("outbound service `{}` is not declared", req.service))?;
            let method = req.method.to_ascii_uppercase();
            svc.allows(&method, &req.path)?;
            let header_pairs: Vec<(String, String)> = svc
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let injected = self.engine.pku.resolve_service_headers(
                self.slot.version,
                &req.service,
                &header_pairs,
            )?;
            prepared.push((
                svc.url.clone(),
                injected,
                req,
                svc.timeout,
                usize::try_from(svc.max_response).unwrap_or(16 * 1024 * 1024),
            ));
        }
        self.engine.outbound.execute_all(prepared)
    }

    fn fetch_stream_open(&self, req: OutboundRequest) -> Result<OutboundStreamMeta, String> {
        const MAX_OPEN_OUTBOUND_STREAMS: usize = 32;
        if self.open_outbound_streams.lock().unwrap().len() >= MAX_OPEN_OUTBOUND_STREAMS {
            return Err(format!(
                "maximum concurrent outbound streams per request ({MAX_OPEN_OUTBOUND_STREAMS}) reached"
            ));
        }
        if self.shadow_mode {
            return Err("shadow execution may not fire live outbound calls".to_string());
        }
        let svc = self
            .slot
            .compiled
            .unsworn_project
            .outbound
            .get(&req.service)
            .ok_or_else(|| format!("outbound service `{}` is not declared", req.service))?;
        let method = req.method.to_ascii_uppercase();
        svc.allows(&method, &req.path)?;

        let mut branch_record = false;
        if let Some(ref br) = self.branch {
            match &br.outbound {
                BranchOutboundPolicy::Block => {
                    return Err(format!(
                        "ephemeral branch `{}` blocked outbound stream `{} {} {}` (outbound policy = block)",
                        br.id, method, req.service, req.path
                    ));
                }
                BranchOutboundPolicy::Mock(_) => {
                    let resp = self.fetch(req)?;
                    let bytes = if let Some(ref b64) = resp.body_base64 {
                        decode_base64(b64)?
                    } else if let Some(s) = resp.body.as_str() {
                        s.as_bytes().to_vec()
                    } else if resp.body.is_null() {
                        Vec::new()
                    } else {
                        serde_json::to_vec(&resp.body).map_err(|e| e.to_string())?
                    };
                    let id = self.next_outbound_stream_id.fetch_add(1, Ordering::Relaxed);
                    self.open_outbound_streams
                        .lock()
                        .unwrap()
                        .insert(id, Box::new(BufferedByteStream::new(bytes)));
                    return Ok(OutboundStreamMeta {
                        stream_id: id,
                        status: resp.status,
                        headers: resp.headers,
                    });
                }
                BranchOutboundPolicy::ReadOnly => {
                    if !matches!(method.as_str(), "GET" | "HEAD") {
                        return Err(format!(
                            "ephemeral branch `{}` blocked non-readonly outbound stream `{} {} {}`",
                            br.id, method, req.service, req.path
                        ));
                    }
                    branch_record = true;
                }
                BranchOutboundPolicy::Live => {
                    branch_record = true;
                }
            }
        }

        let header_pairs: Vec<(String, String)> = svc
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut injected = self.engine.pku.resolve_service_headers(
            self.slot.version,
            &req.service,
            &header_pairs,
        )?;
        let res = self
            .engine
            .outbound
            .execute_stream(&svc.url, &injected, &req, svc.timeout);
        for v in injected.values_mut() {
            crate::pku::zeroize_vault_string(v);
        }
        let (status, headers, stream) = res?;
        if branch_record && let Some(ref br) = self.branch {
            let rec = BranchRecordedOutbound {
                service: req.service.clone(),
                method,
                path: req.path.clone(),
                mocked: false,
                status,
                recorded_at_ms: self.engine.clock.now_ms(),
            };
            self.check_branch_budget_delta(br, rec.approx_bytes())?;
            let mut outbox = br.outbox.lock().unwrap();
            outbox.outbound_calls.push(rec);
            br.set_outbox_bytes(outbox.approx_bytes());
        }
        let id = self.next_outbound_stream_id.fetch_add(1, Ordering::Relaxed);
        self.open_outbound_streams
            .lock()
            .unwrap()
            .insert(id, stream);
        Ok(OutboundStreamMeta {
            stream_id: id,
            status,
            headers,
        })
    }

    fn fetch_stream_read(
        &self,
        stream_id: u64,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut streams = self.open_outbound_streams.lock().unwrap();
        let Some(stream) = streams.get_mut(&stream_id) else {
            return Err(format!("unknown or closed outbound stream `{stream_id}`"));
        };
        let chunk = stream.next_chunk(max_bytes)?;
        if chunk.is_none() {
            streams.remove(&stream_id);
        }
        Ok(chunk)
    }

    fn fetch_stream_close(&self, stream_id: u64) -> Result<(), String> {
        self.open_outbound_streams
            .lock()
            .unwrap()
            .remove(&stream_id);
        Ok(())
    }

    fn stream_start(&self, status: u16, headers: BTreeMap<String, String>) -> Result<(), String> {
        let Some(ref sink) = self.stream_sink else {
            return Err(
                "streaming responses are only supported inside HTTP route handlers".to_string(),
            );
        };
        sink.lock().unwrap().start(status, headers)
    }

    fn stream_write(&self, chunk: &[u8]) -> Result<(), String> {
        let Some(ref sink) = self.stream_sink else {
            return Err(
                "streaming responses are only supported inside HTTP route handlers".to_string(),
            );
        };
        let live_tx = {
            let mut guard = sink.lock().unwrap();
            if !guard.started {
                guard.start(200, BTreeMap::new())?;
            }
            if guard.closed {
                return Err("response stream is already closed".to_string());
            }
            if let Some(ref tx) = guard.live_chunk_tx {
                Some(tx.clone())
            } else {
                guard.buffered.extend_from_slice(chunk);
                None
            }
        };
        if let Some(tx) = live_tx {
            let data = Bytes::copy_from_slice(chunk);
            let res = if let Ok(handle) = tokio::runtime::Handle::try_current() {
                if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                    tokio::task::block_in_place(|| {
                        handle.block_on(async {
                            tokio::time::timeout(Duration::from_secs(10), tx.send(data)).await
                        })
                    })
                } else {
                    match tx.try_send(data) {
                        Ok(()) => Ok(Ok(())),
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            return Err("response stream backpressure limit reached".to_string());
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                            return Err("client disconnected from response stream".to_string());
                        }
                    }
                }
            } else {
                Ok(tx.blocking_send(data))
            };
            match res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err("client disconnected from response stream".to_string()),
                Err(_) => return Err("timed out writing to response stream".to_string()),
            }
        }
        Ok(())
    }

    fn stream_close(&self) -> Result<(), String> {
        if let Some(ref sink) = self.stream_sink {
            sink.lock().unwrap().close();
        }
        Ok(())
    }

    fn call_fn(&self, name: &str, args: &Value) -> Result<Value, String> {
        if self.call_depth >= MAX_CALL_DEPTH {
            return Err(format!(
                "maximum cross-language function call depth ({MAX_CALL_DEPTH}) exceeded"
            ));
        }
        let func = self
            .slot
            .compiled
            .unsworn_project
            .functions
            .get(name)
            .ok_or_else(|| format!("function `{name}` is not declared"))?;

        let sub_req = HandlerRequest {
            request_id: self.request_id.clone(),
            method: "CALL".to_string(),
            path: format!("/_fn/{name}"),
            params: Map::new(),
            query: Map::new(),
            headers: BTreeMap::new(),
            body: args.clone(),
            raw_body_base64: None,
            auth: Value::Null,
            context: Map::new(),
        };

        let allow_workers = self.branch.as_ref().is_none_or(|b| b.allow_workers);
        let sub_cap: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(&self.engine),
            slot: Arc::clone(&self.slot),
            request_id: self.request_id.clone(),
            journal_scope: self.journal_scope.clone(),
            ephemeral_journal: Arc::clone(&self.ephemeral_journal),
            call_depth: self.call_depth + 1,
            read_set: Arc::clone(&self.read_set),
            logs: Arc::clone(&self.logs),
            shadow_mode: self.shadow_mode,
            shadow_blocked_by_state: Arc::clone(&self.shadow_blocked_by_state),
            open_txs: Mutex::new(BTreeMap::new()),
            staged_outbox: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::clone(&self.shadow_tx),
            shadow_tx_checkpoints: Mutex::new(BTreeMap::new()),
            next_tx_id: AtomicU64::new(1),
            branch: self.branch.clone(),
            workflow_id: self.workflow_id.clone(),
            workflow_suspend: Arc::clone(&self.workflow_suspend),
            open_outbound_streams: Mutex::new(BTreeMap::new()),
            next_outbound_stream_id: AtomicU64::new(1),
            stream_sink: None,
            ws_conn_id: self.ws_conn_id.clone(),
            exec_timeout_ms: self.exec_timeout_ms,
        });

        let resp = self
            .slot
            .dispatch_handler_sync(
                &func.handler,
                &sub_req,
                sub_cap,
                &self.engine.native,
                &self.engine.pku,
                self.shadow_mode,
                allow_workers,
                self.branch.as_deref(),
                &self.shadow_blocked_by_state,
                self.exec_timeout_ms,
            )
            .map_err(|e| e.to_string())?;
        if resp.status >= 400 {
            return Err(format!("function `{name}` returned status {}", resp.status));
        }
        Ok(resp
            .json
            .unwrap_or_else(|| resp.text.map(Value::String).unwrap_or(Value::Null)))
    }

    fn now_ms(&self) -> u64 {
        if let Some(ref br) = self.branch {
            br.now_ms(self.engine.clock.as_ref())
        } else {
            self.engine.clock.now_ms()
        }
    }

    fn rand_u64(&self) -> u64 {
        self.engine.rng.next_u64()
    }

    fn journal_get(&self, _request_id: &str, step_key: &str) -> Option<Value> {
        if let Some(ref scope) = self.journal_scope {
            self.engine.journal.get(scope, step_key)
        } else {
            self.ephemeral_journal
                .lock()
                .unwrap()
                .get(step_key)
                .cloned()
        }
    }

    fn journal_put(&self, _request_id: &str, step_key: &str, value: &Value) {
        if let Some(ref scope) = self.journal_scope {
            if !self.shadow_mode {
                let val = value.clone();
                run_blocking_io(|| self.engine.journal.put(scope, step_key, val));
            }
        } else {
            let mut ephem = self.ephemeral_journal.lock().unwrap();
            if ephem.len() < 1024 {
                ephem.insert(step_key.to_string(), value.clone());
            }
        }
    }

    fn enqueue_job(
        &self,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not enqueue live jobs".to_string());
        }
        if let Some(ref br) = self.branch {
            if !self.slot.compiled.jobs.iter().any(|j| j.name == queue) {
                return Err(format!("unknown `[[job]]` queue `{queue}`"));
            }
            let now_ms = br.now_ms(self.engine.clock.as_ref());
            let run_at_ms = now_ms.saturating_add(delay_ms);
            let id = self.engine.next_unique_id("job");
            let mut outbox = br.outbox.lock().unwrap();
            if let Some(dk) = dedupe_key
                && let Some(existing) = outbox
                    .jobs
                    .iter()
                    .find(|j| j.queue == queue && j.dedupe_key.as_deref() == Some(dk))
            {
                return Ok(json!({
                    "id": existing.id,
                    "queue": queue,
                    "run_at_ms": existing.run_at_ms,
                    "deduplicated": true,
                    "branch": br.id,
                }));
            }
            let rec = BranchRecordedJob {
                id: id.clone(),
                queue: queue.to_string(),
                payload: payload.clone(),
                run_at_ms,
                dedupe_key: dedupe_key.map(str::to_string),
                recorded_at_ms: now_ms,
            };
            self.check_branch_budget_delta(br, rec.approx_bytes())?;
            outbox.jobs.push(rec);
            br.set_outbox_bytes(outbox.approx_bytes());
            return Ok(json!({
                "id": id,
                "queue": queue,
                "run_at_ms": run_at_ms,
                "deduplicated": false,
                "branch": br.id,
            }));
        }
        self.engine
            .enqueue_job_for_slot(&self.slot, queue, payload, delay_ms, dedupe_key)
    }

    fn get_job(&self, job_id: &str) -> Result<Option<Value>, String> {
        if let Some(ref br) = self.branch {
            let outbox = br.outbox.lock().unwrap();
            return Ok(outbox.jobs.iter().find(|j| j.id == job_id).map(|j| {
                json!({
                    "id": j.id,
                    "queue": j.queue,
                    "payload": j.payload,
                    "status": "pending",
                    "run_at_ms": j.run_at_ms,
                    "dedupe_key": j.dedupe_key,
                    "recorded_at_ms": j.recorded_at_ms,
                    "branch": br.id,
                })
            }));
        }
        Ok(self.engine.system_db.get_job(job_id).map(|j| j.to_json()))
    }

    fn cancel_job(&self, job_id: &str) -> Result<bool, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not cancel live jobs".to_string());
        }
        if let Some(ref br) = self.branch {
            let mut outbox = br.outbox.lock().unwrap();
            let before = outbox.jobs.len();
            outbox.jobs.retain(|j| j.id != job_id);
            let removed = outbox.jobs.len() < before;
            if removed {
                br.set_outbox_bytes(outbox.approx_bytes());
            }
            return Ok(removed);
        }
        let now_ms = self.engine.clock.now_ms();
        run_blocking_io(|| self.engine.system_db.cancel_job(job_id, now_ms))
    }

    fn start_workflow(
        &self,
        name: &str,
        input: &Value,
        run_id: Option<&str>,
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not start live workflows".to_string());
        }
        if let Some(ref br) = self.branch {
            if !self.slot.compiled.workflows.iter().any(|w| w.name == name) {
                return Err(format!("unknown `[[workflow]]` `{name}`"));
            }
            let now_ms = br.now_ms(self.engine.clock.as_ref());
            let id = match run_id.filter(|s| !s.is_empty()) {
                Some(custom) => custom.to_string(),
                None => self.engine.next_unique_id("wf"),
            };
            let mut outbox = br.outbox.lock().unwrap();
            let created = if outbox.workflows.iter().any(|w| w.id == id) {
                false
            } else {
                let rec = BranchRecordedWorkflow {
                    id: id.clone(),
                    name: name.to_string(),
                    input: input.clone(),
                    recorded_at_ms: now_ms,
                };
                self.check_branch_budget_delta(br, rec.approx_bytes())?;
                outbox.workflows.push(rec);
                br.set_outbox_bytes(outbox.approx_bytes());
                true
            };
            return Ok(json!({
                "id": id,
                "name": name,
                "created": created,
                "cartridge_version": self.slot.version,
                "branch": br.id,
            }));
        }
        self.engine
            .start_workflow_for_slot(&self.slot, name, input, run_id)
    }

    fn get_workflow(&self, workflow_id: &str) -> Result<Option<Value>, String> {
        if let Some(ref br) = self.branch {
            let outbox = br.outbox.lock().unwrap();
            return Ok(outbox
                .workflows
                .iter()
                .find(|w| w.id == workflow_id)
                .map(|w| {
                    json!({
                        "id": w.id,
                        "name": w.name,
                        "input": w.input,
                        "status": "recorded",
                        "recorded_at_ms": w.recorded_at_ms,
                        "branch": br.id,
                    })
                }));
        }
        Ok(self
            .engine
            .system_db
            .get_workflow(workflow_id)
            .map(|w| w.to_json()))
    }

    fn signal_workflow(
        &self,
        workflow_id: &str,
        event: &str,
        payload: &Value,
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not signal live workflows".to_string());
        }
        if let Some(ref br) = self.branch {
            let exists = br
                .outbox
                .lock()
                .unwrap()
                .workflows
                .iter()
                .any(|w| w.id == workflow_id);
            return Ok(json!({
                "delivered": true,
                "workflow_id": workflow_id,
                "event": event,
                "workflow_exists": exists,
                "branch": br.id,
            }));
        }
        self.engine.signal_workflow(workflow_id, event, payload)
    }

    fn cancel_workflow(&self, workflow_id: &str) -> Result<bool, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not cancel live workflows".to_string());
        }
        if let Some(ref br) = self.branch {
            let mut outbox = br.outbox.lock().unwrap();
            let before = outbox.workflows.len();
            outbox.workflows.retain(|w| w.id != workflow_id);
            let removed = outbox.workflows.len() < before;
            if removed {
                br.set_outbox_bytes(outbox.approx_bytes());
            }
            return Ok(removed);
        }
        let now_ms = self.engine.clock.now_ms();
        run_blocking_io(|| self.engine.system_db.cancel_workflow(workflow_id, now_ms))
    }

    fn workflow_sleep(&self, step_key: &str, duration_ms: u64) -> Result<Value, String> {
        let Some(ref scope) = self.journal_scope else {
            return Err("workflow.sleep may only be called inside a [[workflow]] handler".into());
        };
        if self.workflow_id.is_none() {
            return Err("workflow.sleep may only be called inside a [[workflow]] handler".into());
        }
        let now_ms = self.engine.clock.now_ms();
        let jkey = format!("__sleep:{step_key}");
        if let Some(existing) = self.engine.journal.get(scope, &jkey) {
            if existing.get("done").and_then(Value::as_bool) == Some(true) {
                return Ok(json!({ "slept": true, "replayed": true }));
            }
            if let Some(wake) = existing.get("wake_at_ms").and_then(Value::as_u64) {
                if now_ms >= wake {
                    let done = json!({ "done": true, "wake_at_ms": wake });
                    run_blocking_io(|| self.engine.journal.put(scope, &jkey, done));
                    return Ok(json!({ "slept": true, "wake_at_ms": wake }));
                }
                *self.workflow_suspend.lock().unwrap() =
                    Some(WorkflowSuspend::Sleep { wake_at_ms: wake });
                return Err(WORKFLOW_SUSPEND_MARKER.to_string());
            }
        }
        if duration_ms == 0 {
            let done = json!({ "done": true, "wake_at_ms": now_ms });
            run_blocking_io(|| self.engine.journal.put(scope, &jkey, done));
            return Ok(json!({ "slept": true, "wake_at_ms": now_ms }));
        }
        let wake_at_ms = now_ms.saturating_add(duration_ms);
        let rec = json!({ "done": false, "wake_at_ms": wake_at_ms });
        run_blocking_io(|| self.engine.journal.put(scope, &jkey, rec));
        *self.workflow_suspend.lock().unwrap() = Some(WorkflowSuspend::Sleep { wake_at_ms });
        Err(WORKFLOW_SUSPEND_MARKER.to_string())
    }

    fn workflow_wait_event(&self, event: &str, timeout_ms: Option<u64>) -> Result<Value, String> {
        let Some(ref wf_id) = self.workflow_id else {
            return Err(
                "workflow.waitEvent may only be called inside a [[workflow]] handler".into(),
            );
        };
        let Some(ref scope) = self.journal_scope else {
            return Err(
                "workflow.waitEvent may only be called inside a [[workflow]] handler".into(),
            );
        };
        let jkey = format!("__event:{event}");
        if let Some(resolved) = self.engine.journal.get(scope, &jkey) {
            return Ok(resolved);
        }
        if let Some(payload) =
            run_blocking_io(|| self.engine.system_db.take_workflow_event(wf_id, event))?
        {
            let resolved = json!({
                "received": true,
                "timedOut": false,
                "payload": payload,
            });
            let copy = resolved.clone();
            run_blocking_io(|| self.engine.journal.put(scope, &jkey, copy));
            return Ok(resolved);
        }

        let now_ms = self.engine.clock.now_ms();
        let deadline_ms = if let Some(t) = timeout_ms {
            if t == 0 {
                let resolved = json!({
                    "received": false,
                    "timedOut": true,
                    "payload": Value::Null,
                });
                let copy = resolved.clone();
                run_blocking_io(|| self.engine.journal.put(scope, &jkey, copy));
                return Ok(resolved);
            }
            let dkey = format!("__event_deadline:{event}");
            if let Some(existing_dl) = self
                .engine
                .journal
                .get(scope, &dkey)
                .and_then(|v| v.as_u64())
            {
                existing_dl
            } else {
                let dl = now_ms.saturating_add(t);
                run_blocking_io(|| self.engine.journal.put(scope, &dkey, Value::from(dl)));
                dl
            }
        } else {
            0
        };

        if deadline_ms > 0 && now_ms >= deadline_ms {
            let resolved = json!({
                "received": false,
                "timedOut": true,
                "payload": Value::Null,
            });
            let copy = resolved.clone();
            run_blocking_io(|| self.engine.journal.put(scope, &jkey, copy));
            return Ok(resolved);
        }

        *self.workflow_suspend.lock().unwrap() = Some(WorkflowSuspend::WaitEvent {
            event: event.to_string(),
            deadline_ms,
        });
        Err(WORKFLOW_SUSPEND_MARKER.to_string())
    }

    fn blob_put(
        &self,
        bucket: &str,
        key: &str,
        data: &[u8],
        content_type: Option<&str>,
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not mutate live [blobs] storage".to_string());
        }
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        if data.len() > cfg.max_object_bytes {
            return Err(format!(
                "blob `{bucket}/{clean_key}` size {} exceeds max_object_bytes ({})",
                data.len(),
                cfg.max_object_bytes
            ));
        }
        if let Some(ref br) = self.branch {
            let mut overlay = br.blob_overlay.lock().unwrap();
            let okey = (bucket.to_string(), clean_key.clone());
            let prev_len = overlay
                .get(&okey)
                .and_then(|v| v.as_ref())
                .map_or(0, Vec::len);
            let delta = data.len().saturating_sub(prev_len);
            self.check_branch_budget_delta(br, delta)?;
            overlay.insert(okey.clone(), Some(data.to_vec()));
            {
                let mut cts = br.blob_content_types.lock().unwrap();
                if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
                    cts.insert(okey, ct.to_string());
                } else {
                    cts.remove(&okey);
                }
            }
            let total: usize = overlay
                .iter()
                .map(|((b, k), v)| b.len() + k.len() + v.as_ref().map_or(0, Vec::len) + 64)
                .sum();
            br.set_blob_overlay_bytes(total);
            return Ok(json!({
                "bucket": bucket,
                "key": clean_key,
                "size": data.len(),
                "content_type": content_type.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).or_else(|| guess_blob_mime(&clean_key)),
                "branch": br.id,
            }));
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        let payload = data.to_vec();
        let ct_owned = content_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let ct_for_store = ct_owned.clone();
        run_blocking_io(|| {
            store.put_with_content_type(&full_key, payload, ct_for_store.as_deref())
        })?;
        Ok(json!({
            "bucket": bucket,
            "key": clean_key,
            "size": data.len(),
            "content_type": ct_owned.or_else(|| guess_blob_mime(&clean_key)),
        }))
    }

    fn blob_get(&self, bucket: &str, key: &str) -> Result<Option<Value>, String> {
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        if let Some(ref br) = self.branch {
            let okey = (bucket.to_string(), clean_key.clone());
            let overlay = br.blob_overlay.lock().unwrap();
            if let Some(entry) = overlay.get(&okey) {
                let ct = br
                    .blob_content_types
                    .lock()
                    .unwrap()
                    .get(&okey)
                    .cloned()
                    .or_else(|| guess_blob_mime(&clean_key));
                return Ok(entry.as_ref().map(|bytes| {
                    json!({
                        "bucket": bucket,
                        "key": clean_key,
                        "size": bytes.len(),
                        "body_base64": encode_base64(bytes),
                        "content_type": ct,
                    })
                }));
            }
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        let Some((bytes, stored_ct)) = run_blocking_io(|| store.get_with_content_type(&full_key))?
        else {
            return Ok(None);
        };
        Ok(Some(json!({
            "bucket": bucket,
            "key": clean_key,
            "size": bytes.len(),
            "body_base64": encode_base64(&bytes),
            "content_type": stored_ct.or_else(|| guess_blob_mime(&clean_key)),
        })))
    }

    fn blob_head(&self, bucket: &str, key: &str) -> Result<Value, String> {
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        if let Some(ref br) = self.branch {
            let okey = (bucket.to_string(), clean_key.clone());
            let overlay = br.blob_overlay.lock().unwrap();
            if let Some(entry) = overlay.get(&okey) {
                let ct = br
                    .blob_content_types
                    .lock()
                    .unwrap()
                    .get(&okey)
                    .cloned()
                    .or_else(|| guess_blob_mime(&clean_key));
                return Ok(match entry {
                    Some(bytes) => json!({
                        "exists": true,
                        "size": bytes.len(),
                        "content_type": ct,
                    }),
                    None => json!({ "exists": false, "size": 0 }),
                });
            }
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        match run_blocking_io(|| store.head_with_content_type(&full_key))? {
            Some((size, stored_ct)) => Ok(json!({
                "exists": true,
                "size": size,
                "content_type": stored_ct.or_else(|| guess_blob_mime(&clean_key)),
            })),
            None => Ok(json!({ "exists": false, "size": 0 })),
        }
    }

    fn blob_delete(&self, bucket: &str, key: &str) -> Result<bool, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not delete live [blobs] objects".to_string());
        }
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        if let Some(ref br) = self.branch {
            let mut overlay = br.blob_overlay.lock().unwrap();
            let okey = (bucket.to_string(), clean_key);
            if !overlay.contains_key(&okey) {
                let tombstone_bytes = okey.0.len().saturating_add(okey.1.len()).saturating_add(64);
                self.check_branch_budget_delta(br, tombstone_bytes)?;
            }
            overlay.insert(okey.clone(), None);
            br.blob_content_types.lock().unwrap().remove(&okey);
            let total: usize = overlay
                .iter()
                .map(|((b, k), v)| b.len() + k.len() + v.as_ref().map_or(0, Vec::len) + 64)
                .sum();
            br.set_blob_overlay_bytes(total);
            return Ok(true);
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        run_blocking_io(|| store.delete(&full_key))?;
        Ok(true)
    }

    fn blob_list(&self, bucket: &str, prefix: &str) -> Result<Vec<String>, String> {
        let clean_prefix = prefix.trim_start_matches('/');
        if clean_prefix.contains('\0') || clean_prefix.contains('\\') || clean_prefix.contains("..")
        {
            return Err(format!("unsafe blob list prefix `{prefix}`"));
        }
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        let base_prefix = cfg
            .prefix
            .as_deref()
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty());
        let storage_prefix = match (base_prefix, clean_prefix.is_empty()) {
            (Some(bp), true) => format!("{bp}/"),
            (Some(bp), false) => format!("{bp}/{clean_prefix}"),
            (None, _) => clean_prefix.to_string(),
        };
        let raw_keys = run_blocking_io(|| store.list(&storage_prefix))?;
        let mut set: BTreeSet<String> = raw_keys
            .into_iter()
            .filter_map(|k| match base_prefix {
                Some(bp) => k.strip_prefix(&format!("{bp}/")).map(str::to_string),
                None => Some(k),
            })
            .filter(|k| k.starts_with(clean_prefix))
            .collect();
        if let Some(ref br) = self.branch {
            let overlay = br.blob_overlay.lock().unwrap();
            for ((b, k), val) in overlay.iter() {
                if b == bucket && k.starts_with(clean_prefix) {
                    if val.is_some() {
                        set.insert(k.clone());
                    } else {
                        set.remove(k);
                    }
                }
            }
        }
        Ok(set.into_iter().collect())
    }

    fn blob_presign(
        &self,
        bucket: &str,
        method: &str,
        key: &str,
        expires_in_secs: u64,
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_state.store(true, Ordering::Release);
            return Err("shadow execution may not mint presigned [blobs] URLs".to_string());
        }
        if self.branch.is_some() {
            return Err("ephemeral branches may not mint live presigned [blobs] URLs".to_string());
        }
        let upper = method.trim().to_ascii_uppercase();
        if !matches!(upper.as_str(), "GET" | "PUT" | "HEAD" | "DELETE") {
            return Err(format!(
                "unsupported blob presign method `{method}` (expected GET, PUT, HEAD, or DELETE)"
            ));
        }
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        let now_secs = self.now_ms() / 1000;
        let url = store.presign_url(&upper, &full_key, expires_in_secs, now_secs)?;
        Ok(json!({
            "url": url,
            "method": upper,
            "bucket": bucket,
            "key": clean_key,
            "expires_in_secs": expires_in_secs,
        }))
    }

    fn ws_send(
        &self,
        conn_id: Option<&str>,
        data: &Value,
        is_binary: bool,
    ) -> Result<bool, String> {
        if self.shadow_mode {
            return Err("shadow execution may not send live WebSocket frames".to_string());
        }
        if self.branch.is_some() {
            return Err("ephemeral branches may not send live WebSocket frames".to_string());
        }
        let target = conn_id
            .or(self.ws_conn_id.as_deref())
            .ok_or_else(|| "ws.send requires `connId` outside a [[ws]] handler".to_string())?;
        let cmd = ws_value_to_command(data, is_binary)?;
        Ok(self.engine.ws_hub.send(target, cmd))
    }

    fn ws_broadcast(
        &self,
        room: &str,
        data: &Value,
        is_binary: bool,
        exclude_self: bool,
    ) -> Result<usize, String> {
        if self.shadow_mode {
            return Err("shadow execution may not broadcast live WebSocket frames".to_string());
        }
        if self.branch.is_some() {
            return Err("ephemeral branches may not broadcast live WebSocket frames".to_string());
        }
        let cmd = ws_value_to_command(data, is_binary)?;
        let exclude = if exclude_self {
            self.ws_conn_id.as_deref()
        } else {
            None
        };
        Ok(self.engine.ws_hub.broadcast(room, cmd, exclude))
    }

    fn ws_join(&self, room: &str) -> Result<bool, String> {
        if self.branch.is_some() {
            return Err("ephemeral branches may not mutate live WebSocket rooms".to_string());
        }
        let conn_id = self
            .ws_conn_id
            .as_deref()
            .ok_or_else(|| "ws.join may only be called inside a [[ws]] handler".to_string())?;
        Ok(self.engine.ws_hub.join(conn_id, room))
    }

    fn ws_leave(&self, room: &str) -> Result<bool, String> {
        if self.branch.is_some() {
            return Err("ephemeral branches may not mutate live WebSocket rooms".to_string());
        }
        let conn_id = self
            .ws_conn_id
            .as_deref()
            .ok_or_else(|| "ws.leave may only be called inside a [[ws]] handler".to_string())?;
        Ok(self.engine.ws_hub.leave(conn_id, room))
    }

    fn ws_close(&self, code: u16, reason: &str) -> Result<bool, String> {
        if self.branch.is_some() {
            return Err("ephemeral branches may not close live WebSocket connections".to_string());
        }
        let conn_id = self
            .ws_conn_id
            .as_deref()
            .ok_or_else(|| "ws.close may only be called inside a [[ws]] handler".to_string())?;
        Ok(self.engine.ws_hub.send(
            conn_id,
            crate::ws::WsOutboundCommand::Close {
                code,
                reason: Arc::from(reason),
            },
        ))
    }

    fn log(&self, level: &str, message: &str) {
        self.logs
            .lock()
            .unwrap()
            .push((level.to_string(), message.to_string()));
    }

    fn read_set(&self) -> ReadSet {
        self.read_set.lock().unwrap().clone()
    }
}
