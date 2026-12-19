//! Cartridge hot-swap, admin auth, Prometheus metrics, PITR WAL capture, SQL mirrors, and blob store syncing.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bebox_abi::{Cartridge, CartridgeOp, ShadowReport};
#[cfg(feature = "sql")]
use bebox_core::config::check_sql_schema_safety;
use bebox_core::config::{
    CartridgeSource, CompiledBebox, ProjectSource, check_plan_safety, compile_project,
    pack_cartridge,
};
use http::StatusCode;
use serde_json::Value;
use tokio::sync::broadcast;

use crate::sql_bridge::{SqlReplicator, SqlStreamEvent, SqlWalFrame};

use super::BeboxEngine;
#[cfg(feature = "state")]
use super::dispatch::reconcile_all_mirrors;
use super::dispatch::{ct_eq, extract_bearer_token};
#[cfg(feature = "state")]
use super::state::{AppState, run_blocking_io};
use super::state::{
    BoxClock, BoxRng, CartridgeSlot, DeployReceipt, GenerationSnapshot, LATENCY_BUCKET_LABELS,
    OutboundExecutor, StateWalFrame, prune_slots,
};

impl BeboxEngine {
    /// Enables incremental WAL capture across `SystemDb`, `[state]`, and `[sql]` for PITR backups.
    pub fn enable_backup_wal_capture(&self) {
        self.backup_wal_capture.store(true, Ordering::Release);
        let clk = Arc::clone(&self.clock);
        self.system_db
            .enable_wal_capture(Arc::new(move || clk.now_ms()));
    }

    /// Renders Prometheus text exposition metrics (`text/plain; version=0.0.4`) for
    /// `/_bebox/metrics` covering HTTP traffic, latencies, cache efficiency, jobs/workflows,
    /// active branches/SSE streams, backup freshness, and cluster leadership.
    pub fn render_prometheus_metrics(
        &self,
        backup_status: Option<&crate::backup::BackupStatus>,
        cluster_status: Option<(u64, bool, bool)>,
    ) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(2048);
        let m = &self.metrics;
        let now_ms = self.clock.now_ms();

        let _ = writeln!(
            out,
            "# HELP bebox_http_requests_total Total HTTP requests handled by status class.\n\
             # TYPE bebox_http_requests_total counter\n\
             bebox_http_requests_total{{status_class=\"2xx\"}} {}\n\
             bebox_http_requests_total{{status_class=\"3xx\"}} {}\n\
             bebox_http_requests_total{{status_class=\"4xx\"}} {}\n\
             bebox_http_requests_total{{status_class=\"5xx\"}} {}",
            m.http_2xx.load(Ordering::Relaxed),
            m.http_3xx.load(Ordering::Relaxed),
            m.http_4xx.load(Ordering::Relaxed),
            m.http_5xx.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "# HELP bebox_http_requests_in_flight Current number of in-flight HTTP requests.\n\
             # TYPE bebox_http_requests_in_flight gauge\n\
             bebox_http_requests_in_flight {}",
            m.in_flight()
        );
        let _ = writeln!(
            out,
            "# HELP bebox_http_request_duration_seconds HTTP request latency histogram.\n\
             # TYPE bebox_http_request_duration_seconds histogram"
        );
        for (idx, label) in LATENCY_BUCKET_LABELS.iter().enumerate() {
            let _ = writeln!(
                out,
                "bebox_http_request_duration_seconds_bucket{{le=\"{label}\"}} {}",
                m.http_latency_buckets[idx].load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "bebox_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {}\n\
             bebox_http_request_duration_seconds_sum {:.6}\n\
             bebox_http_request_duration_seconds_count {}",
            m.http_latency_buckets[10].load(Ordering::Relaxed),
            (m.http_latency_sum_us.load(Ordering::Relaxed) as f64) / 1_000_000.0,
            m.http_latency_count.load(Ordering::Relaxed),
        );

        let _ = writeln!(
            out,
            "# HELP bebox_cache_hits_total Total ReadSetCache HTTP cache hits.\n\
             # TYPE bebox_cache_hits_total counter\n\
             bebox_cache_hits_total {}\n\
             # HELP bebox_cache_misses_total Total ReadSetCache HTTP cache misses.\n\
             # TYPE bebox_cache_misses_total counter\n\
             bebox_cache_misses_total {}\n\
             # HELP bebox_cache_invalidations_total Total exact ReadSetCache invalidations.\n\
             # TYPE bebox_cache_invalidations_total counter\n\
             bebox_cache_invalidations_total {}\n\
             # HELP bebox_cache_entries Current number of cached HTTP responses.\n\
             # TYPE bebox_cache_entries gauge\n\
             bebox_cache_entries {}",
            self.cache.hit_count(),
            self.cache.miss_count(),
            self.cache.invalidation_count(),
            self.cache.entry_count(),
        );

        let (j_pending, j_running, j_dead, w_active, w_failed) =
            self.system_db.job_and_workflow_counts();
        let _ = writeln!(
            out,
            "# HELP bebox_jobs_pending Pending durable jobs.\n\
             # TYPE bebox_jobs_pending gauge\n\
             bebox_jobs_pending {j_pending}\n\
             # HELP bebox_jobs_running Currently running durable jobs.\n\
             # TYPE bebox_jobs_running gauge\n\
             bebox_jobs_running {j_running}\n\
             # HELP bebox_jobs_dead Dead-lettered durable jobs.\n\
             # TYPE bebox_jobs_dead gauge\n\
             bebox_jobs_dead {j_dead}\n\
             # HELP bebox_workflows_active Active or suspended durable workflows.\n\
             # TYPE bebox_workflows_active gauge\n\
             bebox_workflows_active {w_active}\n\
             # HELP bebox_workflows_failed Failed durable workflows.\n\
             # TYPE bebox_workflows_failed gauge\n\
             bebox_workflows_failed {w_failed}"
        );

        let active_sse = self.stream_tracker.lock().map(|t| t.total).unwrap_or(0);
        let _ = writeln!(
            out,
            "# HELP bebox_sse_streams_active Active reactive SSE streams.\n\
             # TYPE bebox_sse_streams_active gauge\n\
             bebox_sse_streams_active {active_sse}\n\
             # HELP bebox_branches_active Active ephemeral CoW branches.\n\
             # TYPE bebox_branches_active gauge\n\
             bebox_branches_active {}\n\
             # HELP bebox_branches_overlay_bytes Total overlay bytes across active branches.\n\
             # TYPE bebox_branches_overlay_bytes gauge\n\
             bebox_branches_overlay_bytes {}\n\
             # HELP bebox_cartridge_active_version Currently active Cartridge generation.\n\
             # TYPE bebox_cartridge_active_version gauge\n\
             bebox_cartridge_active_version {}",
            self.branches.active_count(now_ms),
            self.branches.total_overlay_bytes(),
            self.active_version(),
        );

        if let Some(bs) = backup_status {
            let _ = writeln!(
                out,
                "# HELP bebox_backup_is_leader Whether this node currently streams backups (1 or 0).\n\
                 # TYPE bebox_backup_is_leader gauge\n\
                 bebox_backup_is_leader {}\n\
                 # HELP bebox_backup_snapshots_retained Retained base snapshots in object storage.\n\
                 # TYPE bebox_backup_snapshots_retained gauge\n\
                 bebox_backup_snapshots_retained {}\n\
                 # HELP bebox_backup_last_snapshot_timestamp_ms Timestamp (ms) of latest snapshot.\n\
                 # TYPE bebox_backup_last_snapshot_timestamp_ms gauge\n\
                 bebox_backup_last_snapshot_timestamp_ms {}\n\
                 # HELP bebox_backup_last_wal_timestamp_ms Timestamp (ms) of latest WAL upload.\n\
                 # TYPE bebox_backup_last_wal_timestamp_ms gauge\n\
                 bebox_backup_last_wal_timestamp_ms {}",
                if bs.is_leader { 1 } else { 0 },
                bs.total_snapshots,
                bs.last_snapshot_at_ms,
                bs.last_wal_flush_at_ms,
            );
        }

        if let Some((node_id, is_leader, is_split)) = cluster_status {
            let _ = writeln!(
                out,
                "# HELP bebox_cluster_is_leader Whether this node holds unified Raft leadership (1 or 0).\n\
                 # TYPE bebox_cluster_is_leader gauge\n\
                 bebox_cluster_is_leader{{node_id=\"{node_id}\"}} {}\n\
                 # HELP bebox_cluster_split_leader Whether dual-Raft groups momentarily disagree on leader (1 or 0).\n\
                 # TYPE bebox_cluster_split_leader gauge\n\
                 bebox_cluster_split_leader{{node_id=\"{node_id}\"}} {}",
                if is_leader { 1 } else { 0 },
                if is_split { 1 } else { 0 },
            );
        }

        out
    }

    #[inline]
    pub fn backup_wal_capture_enabled(&self) -> bool {
        self.backup_wal_capture.load(Ordering::Acquire)
    }

    /// Returns `true` when this node holds unified cluster leadership across both
    /// `SystemDb` Raft and (when `[state]` is clustered) the App `[state]`/`[sql]` Raft group.
    ///
    /// In single-node (non-clustered) mode this always returns `true`.
    #[inline]
    pub fn is_cluster_leader(&self) -> bool {
        if !self.system_db.is_leader() {
            return false;
        }
        #[cfg(all(feature = "state", feature = "cluster"))]
        if let Some(AppState::Cluster(ref c)) = self.state {
            return c.is_leader();
        }
        true
    }

    #[cfg(feature = "state")]
    pub(crate) fn record_state_wal(&self, seq: u64, command: &str, request_id: u128, args: &Value) {
        if !self.backup_wal_capture_enabled() || !self.system_db.is_leader() {
            return;
        }
        let frame = StateWalFrame {
            seq,
            time_ms: self.clock.now_ms(),
            command: command.to_string(),
            request_id,
            args: args.clone(),
        };
        // Only retain in-memory command history when disk-backed `dimedb` directory
        // snapshots are unavailable (SimDir / cluster cmdlog fallback). Real disk
        // embedded engines snapshot directly via `backup_state_dir` (`state.dir.bin`),
        // avoiding unbounded RAM growth in long-running production processes.
        let need_cmdlog_history = match &self.state {
            Some(AppState::Embedded(_)) => self.project_root.is_none(),
            _ => true,
        };
        if need_cmdlog_history {
            const MAX_STATE_WAL_HISTORY: usize = 50_000;
            let mut hist = self.state_wal_history.lock().unwrap();
            if hist.len() >= MAX_STATE_WAL_HISTORY {
                let drop_n = hist.len() - MAX_STATE_WAL_HISTORY + 1;
                hist.drain(0..drop_n);
                tracing::warn!(
                    dropped = drop_n,
                    max = MAX_STATE_WAL_HISTORY,
                    "trimmed oldest in-memory state_wal_history entries; enable backups to snapshot regularly"
                );
            }
            hist.push(frame.clone());
        }
        self.state_wal_buffer.lock().unwrap().push(frame);
    }

    pub(crate) fn record_sql_wal(&self, seq: u64, frame: Vec<u8>) {
        // In clustered mode, SQL replication frames are captured deterministically from
        // the Raft `on_app_blob` apply callback (`record_sql_wal_from_raft`) so split-leader
        // and failover transitions never drop or duplicate WAL frames.
        if self.sql_replicator.get().is_some() {
            return;
        }
        if !self.backup_wal_capture_enabled() || frame.is_empty() {
            return;
        }
        self.sql_wal_buffer.lock().unwrap().push(SqlWalFrame {
            seq,
            time_ms: self.clock.now_ms(),
            frame,
        });
    }

    /// Captures a Raft-committed `rodedb` `ReplicationFrame` directly from `on_app_blob`
    /// on the backup leader (`system_db.is_leader()`), deduplicated by monotonic `raft_index`.
    #[cfg(feature = "cluster")]
    pub(crate) fn record_sql_wal_from_raft(&self, raft_index: u64, frame: &[u8]) {
        if !self.backup_wal_capture_enabled() || frame.is_empty() || !self.system_db.is_leader() {
            return;
        }
        let prev = self
            .last_recorded_sql_wal_seq
            .fetch_max(raft_index, Ordering::AcqRel);
        if raft_index <= prev {
            return;
        }
        self.sql_wal_buffer.lock().unwrap().push(SqlWalFrame {
            seq: raft_index,
            time_ms: self.clock.now_ms(),
            frame: frame.to_vec(),
        });
    }

    /// Prunes in-memory `state_wal_history` entries covered by a completed base snapshot
    /// (`seq <= up_to_seq`), bounding memory in long-running processes.
    pub fn prune_state_wal_history(&self, up_to_seq: u64) {
        let mut hist = self.state_wal_history.lock().unwrap();
        if hist.is_empty() {
            return;
        }
        hist.retain(|f| f.seq > up_to_seq);
    }

    pub fn drain_state_wal(&self) -> Vec<StateWalFrame> {
        std::mem::take(&mut *self.state_wal_buffer.lock().unwrap())
    }

    pub fn requeue_state_wal(&self, mut failed: Vec<StateWalFrame>) {
        if failed.is_empty() {
            return;
        }
        let mut buf = self.state_wal_buffer.lock().unwrap();
        failed.append(&mut *buf);
        *buf = failed;
    }

    pub fn snapshot_state_wal_history(&self) -> Vec<StateWalFrame> {
        self.state_wal_history.lock().unwrap().clone()
    }

    pub fn drain_sql_wal(&self) -> Vec<SqlWalFrame> {
        std::mem::take(&mut *self.sql_wal_buffer.lock().unwrap())
    }

    pub fn requeue_sql_wal(&self, mut failed: Vec<SqlWalFrame>) {
        if failed.is_empty() {
            return;
        }
        let mut buf = self.sql_wal_buffer.lock().unwrap();
        failed.append(&mut *buf);
        *buf = failed;
    }

    /// Creates a consistent online directory backup of `[state]` (`dimedb`) when backed
    /// by an embedded filesystem `DynamicEngine`. Returns `Ok(true)` if written to `to`.
    pub fn backup_state_dir(&self, to: &Path) -> Result<bool, String> {
        #[cfg(feature = "state")]
        {
            let Some(AppState::Embedded(dyn_eng)) = &self.state else {
                return Ok(false);
            };
            if self.project_root.is_none() {
                return Ok(false);
            }
            match run_blocking_io(|| dyn_eng.backup(to)) {
                Ok(_) => Ok(true),
                Err(e) => {
                    tracing::debug!(error = %e, "embedded dimedb online dir backup unavailable; falling back to command log snapshot");
                    Ok(false)
                }
            }
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = to;
            Ok(false)
        }
    }

    /// Returns the filesystem project root when started from an `FsSource`, if any.
    pub fn project_root(&self) -> Option<&Path> {
        self.project_root.as_deref()
    }

    /// Reconciles all active `[[sql.mirror]]` tables against `[state]` (`dimedb`) when
    /// `[sql]`'s watermark lags behind `[state]` (used at startup, after hot-deploy
    /// adding new mirrors, and on `broadcast::error::RecvError::Lagged` recovery).
    pub fn reconcile_mirrors_now(&self) {
        #[cfg(feature = "state")]
        {
            let (Some(app_state), Some(app_sql)) = (&self.state, &self.sql) else {
                return;
            };
            let mirrors = self.active_mirrors.load();
            if mirrors.is_empty() {
                return;
            }
            reconcile_all_mirrors(app_state, app_sql, &mirrors);
        }
    }

    /// Lazily spawns the background `bebox-sql-mirror` thread when both `[state]` and
    /// `[sql]` exist and at least one `[[sql.mirror]]` is active. The mirror worker
    /// reads `self.active_mirrors` on every committed event so hot-deployed Cartridges
    /// can add/update mirrors live without restarting, and automatically reconciles
    /// from `[state]` if the broadcast channel ever lags.
    pub(super) fn ensure_mirror_running(&self) -> Result<(), String> {
        #[cfg(feature = "state")]
        {
            let (Some(app_state), Some(app_sql)) = (&self.state, &self.sql) else {
                return Ok(());
            };
            if self.active_mirrors.load().is_empty() {
                return Ok(());
            }
            if self
                .mirror_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Ok(());
            }
            let mut rx = self.change_tx.subscribe();
            let mirror_state = app_state.clone();
            let mirror_sql = Arc::clone(app_sql);
            let active_mirrors = Arc::clone(&self.active_mirrors);
            std::thread::Builder::new()
                .name("bebox-sql-mirror".into())
                .spawn(move || {
                    loop {
                        match rx.blocking_recv() {
                            Ok(ev) => {
                                let mirrors = active_mirrors.load();
                                if !mirrors.is_empty()
                                    && let Err(e) = mirror_sql.apply_state_mirror(&mirrors, &ev)
                                {
                                    tracing::warn!(
                                        seq = ev.seq,
                                        error = %e,
                                        "state -> sql mirror failed"
                                    );
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(
                                    skipped,
                                    "state -> sql mirror lagged; reconciling full mirror tables"
                                );
                                let mirrors = active_mirrors.load();
                                if !mirrors.is_empty() {
                                    reconcile_all_mirrors(&mirror_state, &mirror_sql, &mirrors);
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                })
                .map(|_| ())
                .map_err(|e| {
                    self.mirror_started.store(false, Ordering::Release);
                    format!("failed to spawn sql mirror thread: {e}")
                })
        }
        #[cfg(not(feature = "state"))]
        {
            Ok(())
        }
    }

    /// Subscribes to live `[sql]` (`rodedb`) change events for `[[stream]]` SSE routes.
    pub fn subscribe_sql_changes(&self) -> broadcast::Receiver<SqlStreamEvent> {
        self.sql_change_tx.subscribe()
    }

    /// Attaches a Raft [`SqlReplicator`] (called by `BeboxClusterNode` during cluster startup)
    /// so all live `[sql]` mutations replicate through Raft instead of committing locally-only.
    pub fn set_sql_replicator(&self, rep: Arc<dyn SqlReplicator>) {
        let _ = self.sql_replicator.set(rep);
    }

    /// Returns the attached Raft [`SqlReplicator`], if running in clustered mode.
    pub fn sql_replicator(&self) -> Option<&Arc<dyn SqlReplicator>> {
        self.sql_replicator.get()
    }

    /// Returns true if a Raft `AppBlob` payload is a `rodedb` `ReplicationFrame`.
    pub fn is_sql_raft_blob(bytes: &[u8]) -> bool {
        bytes.starts_with(b"RODERP01")
    }

    /// Applies a Raft-replicated `rodedb` `ReplicationFrame` atomically at `raft_index`
    /// (Single-Cluster Mode).
    pub fn apply_sql_raft_frame(&self, raft_index: u64, frame: &[u8]) -> Result<u64, String> {
        let sql = self
            .sql
            .as_ref()
            .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
        sql.apply_replication_frame(raft_index, frame)
    }

    /// Prepares a deterministic `rodedb` `ReplicationFrame` for a SQL mutation (Single-Cluster Mode).
    pub fn prepare_sql_frame(
        &self,
        sql: &str,
        params: &[Value],
    ) -> Result<(Value, Vec<u8>), String> {
        let app_sql = self
            .sql
            .as_ref()
            .ok_or_else(|| "no [sql] configured in bebox.toml".to_string())?;
        app_sql.prepare_sql_frame(sql, params)
    }

    /// Convenience wrapper when both `db_dir` and `sys_dir` are opened on disk.
    pub fn open_from_source(
        source: &dyn ProjectSource,
        config_file: &str,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        Self::start_with_dirs::<dimedb::disk::FileDir, dimedb::disk::FileDir>(
            source,
            config_file,
            None,
            None,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    /// Returns the currently active [`CartridgeSlot`].
    #[inline]
    pub fn active_slot(&self) -> Arc<CartridgeSlot> {
        Arc::clone(&self.generations.load().active_slot)
    }

    /// Returns the currently active [`CompiledBebox`] snapshot.
    pub fn compiled(&self) -> Arc<CompiledBebox> {
        Arc::clone(&self.active_slot().compiled)
    }

    pub fn active_version(&self) -> u64 {
        self.generations.load().active_version
    }

    pub fn shadow_version(&self) -> Option<u64> {
        self.generations.load().shadow_version
    }

    pub fn loaded_versions(&self) -> Vec<u64> {
        self.generations.load().slots.keys().copied().collect()
    }

    pub fn max_loaded_version(&self) -> u64 {
        self.generations
            .load()
            .slots
            .keys()
            .next_back()
            .copied()
            .unwrap_or(1)
    }

    /// For `bebox dev` startup: if a persisted Cartridge was restored as active but files on
    /// disk changed while `bebox dev` was stopped, packs and deploys the current disk files as
    /// a new monotonic Cartridge (`max_version + 1`) while keeping older versions in `slots`.
    pub fn sync_dev_disk_on_startup(
        &self,
        source: &dyn ProjectSource,
        config_file: &str,
    ) -> Result<Option<DeployReceipt>, String> {
        let (Some((prev_ver, active_bytes)), persisted_max) =
            self.system_db.load_active_cartridge()
        else {
            return Ok(None);
        };
        let active_cart = Cartridge::from_bytes(&active_bytes)?;
        let next_ver = self
            .max_loaded_version()
            .max(persisted_max)
            .saturating_add(1);
        let disk_cart = pack_cartridge(source, config_file, next_ver, self.clock.now_ms())?;
        if disk_cart.same_contents(&active_cart) {
            return Ok(None);
        }
        let receipt = self.apply_cartridge_op_checked(0, CartridgeOp::Deploy(disk_cart), true)?;
        tracing::info!(
            version = receipt.active_version,
            prev_version = prev_ver,
            "bebox dev synced offline disk edits into new cartridge"
        );
        Ok(Some(receipt))
    }

    pub fn shadow_reports(&self) -> Vec<ShadowReport> {
        self.shadow_reports.lock().unwrap().clone()
    }

    pub fn clear_shadow_reports(&self) {
        self.shadow_reports.lock().unwrap().clear();
    }

    /// Returns the maximum allowed request body size (in bytes) across active routes.
    pub fn max_request_body_bytes(&self) -> usize {
        self.active_slot().max_body_bytes
    }

    /// Verifies `[admin]` authentication for `/_bebox/*` control-plane requests
    /// on the main listener (`dedicated_admin_port = false`).
    pub fn verify_admin_request(
        &self,
        headers: &http::HeaderMap,
        peer_ip: IpAddr,
    ) -> Result<(), (StatusCode, String)> {
        self.verify_admin_request_on_port(headers, peer_ip, false)
    }

    /// Verifies `[admin]` authentication against the immutable host `startup_admin`
    /// configuration (`BBX-04`).
    ///
    /// - If `[admin].token` was configured at host startup: requires `Authorization: Bearer <token>`
    ///   verified in constant time (runtime Cartridge deploys cannot weaken or clear it, and an
    ///   empty/whitespace token fails closed instead of falling back to loopback).
    /// - If `[admin].token` is omitted: rejects any request carrying proxy/forwarding headers,
    ///   requires raw `peer_ip.to_canonical().is_loopback()`, and forbids unauthenticated
    ///   `/_bebox/*` on the main listener outside `--dev` mode.
    pub fn verify_admin_request_on_port(
        &self,
        headers: &http::HeaderMap,
        peer_ip: IpAddr,
        dedicated_admin_port: bool,
    ) -> Result<(), (StatusCode, String)> {
        const PROXY_HEADERS: &[&str] = &[
            "x-forwarded-for",
            "forwarded",
            "x-real-ip",
            "cf-connecting-ip",
            "true-client-ip",
            "fly-client-ip",
            "fastly-client-ip",
            "x-client-ip",
            "x-cluster-client-ip",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "via",
        ];

        let admin = &self.startup_admin;
        if let Some(raw_expected) = admin.token.as_deref() {
            let expected = raw_expected.trim();
            if expected.is_empty() {
                return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
            }
            let provided = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(extract_bearer_token)
                .unwrap_or("");
            if ct_eq(provided.as_bytes(), expected.as_bytes()) {
                return Ok(());
            }
            return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
        }
        if PROXY_HEADERS.iter().any(|h| headers.contains_key(*h)) {
            return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
        }
        if !peer_ip.to_canonical().is_loopback() {
            return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
        }
        if !dedicated_admin_port && !self.dev {
            return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
        }
        Ok(())
    }

    /// Ensures every `[blobs.<name>]` bucket declared in `compiled` is initialized
    /// in the engine's object store map (preserving existing stores across hot-swaps).
    fn sync_blob_stores(&self, compiled: &CompiledBebox) -> Result<(), String> {
        if compiled.blobs.is_empty() {
            return Ok(());
        }
        let sim_mode = self.project_root.is_none();
        let mut blobs = self.blobs.write().unwrap();
        for (name, cfg) in &compiled.blobs {
            let needs_rebuild = match blobs.get(name) {
                Some((existing_cfg, _)) => existing_cfg != cfg,
                None => true,
            };
            if needs_rebuild {
                let store = crate::object_store::build_blob_store(
                    name,
                    cfg,
                    self.project_root.as_deref(),
                    sim_mode,
                )?;
                blobs.insert(name.clone(), (cfg.clone(), store));
            }
        }
        Ok(())
    }

    /// Replaces the live dev `.env` fallback map used when compiling hot-swapped Cartridges.
    pub fn set_dev_env(&self, env: HashMap<String, String>) {
        self.dev_env.store(Arc::new(env));
    }

    /// Validates a [`CartridgeOp`] against `startup_workers` (`BBX-03`),
    /// `unsworn plan --diff`, and `rodedb::diff_catalogs` BEFORE committing
    /// or proposing it to Raft.
    pub fn check_op_safety(&self, op: &CartridgeOp, allow_looser: bool) -> Result<(), String> {
        let snap = self.generations.load();
        let current_compiled = Arc::clone(&snap.active_slot.compiled);
        let current_project = Arc::clone(&current_compiled.unsworn_project);
        #[cfg(feature = "sql")]
        let current_sql_cat = current_compiled.sql_catalog.as_ref();
        match op {
            CartridgeOp::Deploy(cartridge) | CartridgeOp::Stage(cartridge) => {
                let src = CartridgeSource::new(cartridge)
                    .with_env_fallback(self.dev_env.load().as_ref().clone());
                let compiled = compile_project(&src, "bebox.toml")?;
                if !self.startup_admin.allow_dynamic_workers
                    && compiled.workers != self.startup_workers
                {
                    return Err(
                        "runtime Cartridge cannot add or modify `[workers]` subprocesses unless `[admin].allow_dynamic_workers = true` is set at host startup"
                            .to_string(),
                    );
                }
                check_plan_safety(&current_project, &compiled.unsworn_project, allow_looser)?;
                #[cfg(feature = "sql")]
                check_sql_schema_safety(
                    current_sql_cat,
                    compiled.sql_catalog.as_ref(),
                    allow_looser,
                )?;
                Ok(())
            }
            CartridgeOp::Activate { version } => {
                let target_compiled = snap
                    .slots
                    .get(version)
                    .map(|s| Arc::clone(&s.compiled))
                    .ok_or_else(|| format!("cartridge version {version} is not loaded"))?;
                if !self.startup_admin.allow_dynamic_workers
                    && target_compiled.workers != self.startup_workers
                {
                    return Err(
                        "runtime Cartridge cannot add or modify `[workers]` subprocesses unless `[admin].allow_dynamic_workers = true` is set at host startup"
                            .to_string(),
                    );
                }
                check_plan_safety(
                    &current_project,
                    &target_compiled.unsworn_project,
                    allow_looser,
                )?;
                #[cfg(feature = "sql")]
                check_sql_schema_safety(
                    current_sql_cat,
                    target_compiled.sql_catalog.as_ref(),
                    allow_looser,
                )?;
                Ok(())
            }
            CartridgeOp::SetShadow { .. } => Ok(()),
        }
    }

    /// Applies an atomic [`CartridgeOp`] with the `unsworn plan --diff` safety gate
    /// enforced and persists deployed Cartridges durably into `SystemDb`.
    pub fn apply_cartridge_op_checked(
        &self,
        raft_index: u64,
        op: CartridgeOp,
        allow_looser: bool,
    ) -> Result<DeployReceipt, String> {
        self.apply_cartridge_op_internal(raft_index, op, allow_looser, true)
    }

    fn apply_cartridge_op_internal(
        &self,
        raft_index: u64,
        op: CartridgeOp,
        allow_looser: bool,
        persist_to_system_db: bool,
    ) -> Result<DeployReceipt, String> {
        self.check_op_safety(&op, allow_looser)?;
        let t0 = Instant::now();
        match op {
            CartridgeOp::Deploy(cartridge) => {
                let version = cartridge.manifest.version;
                let slot = self.compile_cartridge(&cartridge, raft_index)?;
                let receipt = {
                    let _wg = self.gen_write_lock.lock().unwrap();
                    if let (Some(sql), Some(ddl)) =
                        (&self.sql, slot.compiled.sql_schema_sql.as_deref())
                    {
                        let _ = sql.apply_schema_sql(ddl)?;
                    }
                    self.sync_blob_stores(&slot.compiled)?;
                    #[cfg(feature = "state")]
                    if let (Some(state), Some(rules)) =
                        (&self.state, &slot.compiled.state_rules_wasm)
                    {
                        state.hot_swap(rules)?;
                    }
                    let next_mirrors = slot
                        .compiled
                        .sql_config
                        .as_ref()
                        .map(|c| c.mirrors.clone())
                        .unwrap_or_default();
                    self.active_mirrors.store(Arc::new(next_mirrors));
                    self.ensure_mirror_running()?;
                    if persist_to_system_db && let Ok(raw_bytes) = cartridge.to_bytes() {
                        let _ = self.system_db.store_cartridge(version, raw_bytes, true);
                    }
                    let cur = self.generations.load();
                    let mut next_slots = cur.slots.clone();
                    next_slots.insert(version, slot);
                    let protected = self.system_db.protected_cartridge_versions();
                    prune_slots(&mut next_slots, version, cur.shadow_version, &protected);
                    let next = GenerationSnapshot::build(version, cur.shadow_version, next_slots);
                    let durable_rl = next.active_slot.compiled.durable_rate_limits;
                    let loaded_versions = next.slots.keys().copied().collect();
                    let shadow_version = next.shadow_version;
                    self.generations.store(next);
                    self.cache.set_durable_rate_limits(durable_rl);
                    self.cache.clear();
                    DeployReceipt {
                        active_version: version,
                        shadow_version,
                        loaded_versions,
                        raft_index,
                        compile_us: t0.elapsed().as_micros() as u64,
                    }
                };
                self.reconcile_mirrors_now();
                Ok(receipt)
            }
            CartridgeOp::Stage(cartridge) => {
                let version = cartridge.manifest.version;
                let slot = self.compile_cartridge_with_seal(&cartridge, raft_index, false)?;
                if persist_to_system_db && let Ok(raw_bytes) = cartridge.to_bytes() {
                    let _ = self.system_db.store_cartridge(version, raw_bytes, false);
                }
                let _wg = self.gen_write_lock.lock().unwrap();
                let cur = self.generations.load();
                let mut next_slots = cur.slots.clone();
                next_slots.insert(version, slot);
                let mut protected = self.system_db.protected_cartridge_versions();
                protected.insert(version);
                prune_slots(
                    &mut next_slots,
                    cur.active_version,
                    cur.shadow_version,
                    &protected,
                );
                let next =
                    GenerationSnapshot::build(cur.active_version, cur.shadow_version, next_slots);
                let active_version = next.active_version;
                let shadow_version = next.shadow_version;
                let loaded_versions = next.slots.keys().copied().collect();
                self.generations.store(next);
                Ok(DeployReceipt {
                    active_version,
                    shadow_version,
                    loaded_versions,
                    raft_index,
                    compile_us: t0.elapsed().as_micros() as u64,
                })
            }
            CartridgeOp::Activate { version } => {
                let receipt = {
                    let _wg = self.gen_write_lock.lock().unwrap();
                    let cur = self.generations.load();
                    let Some(target_slot) = cur.slots.get(&version) else {
                        return Err(format!("cartridge version {version} is not loaded"));
                    };
                    if let (Some(sql), Some(ddl)) =
                        (&self.sql, target_slot.compiled.sql_schema_sql.as_deref())
                    {
                        let _ = sql.apply_schema_sql(ddl)?;
                    }
                    self.sync_blob_stores(&target_slot.compiled)?;
                    #[cfg(feature = "state")]
                    if let (Some(state), Some(rules)) =
                        (&self.state, &target_slot.compiled.state_rules_wasm)
                    {
                        state.hot_swap(rules)?;
                    }
                    let next_mirrors = target_slot
                        .compiled
                        .sql_config
                        .as_ref()
                        .map(|c| c.mirrors.clone())
                        .unwrap_or_default();
                    self.active_mirrors.store(Arc::new(next_mirrors));
                    self.ensure_mirror_running()?;
                    let next =
                        GenerationSnapshot::build(version, cur.shadow_version, cur.slots.clone());
                    let durable_rl = next.active_slot.compiled.durable_rate_limits;
                    let shadow_version = next.shadow_version;
                    let loaded_versions = next.slots.keys().copied().collect();
                    self.generations.store(next);
                    self.cache.set_durable_rate_limits(durable_rl);
                    self.cache.clear();
                    if persist_to_system_db {
                        let _ = self.system_db.set_active_cartridge(version);
                    }
                    DeployReceipt {
                        active_version: version,
                        shadow_version,
                        loaded_versions,
                        raft_index,
                        compile_us: t0.elapsed().as_micros() as u64,
                    }
                };
                self.reconcile_mirrors_now();
                Ok(receipt)
            }
            CartridgeOp::SetShadow { version } => {
                let _wg = self.gen_write_lock.lock().unwrap();
                let cur = self.generations.load();
                if let Some(v) = version
                    && !cur.slots.contains_key(&v)
                {
                    return Err(format!("shadow cartridge version {v} is not loaded"));
                }
                let next =
                    GenerationSnapshot::build(cur.active_version, version, cur.slots.clone());
                let active_version = next.active_version;
                let loaded_versions = next.slots.keys().copied().collect();
                self.generations.store(next);
                Ok(DeployReceipt {
                    active_version,
                    shadow_version: version,
                    loaded_versions,
                    raft_index,
                    compile_us: t0.elapsed().as_micros() as u64,
                })
            }
        }
    }

    /// Applies an already-validated [`CartridgeOp`] (e.g., from a committed Raft entry
    /// or internal test harness).
    pub fn apply_cartridge_op(
        &self,
        raft_index: u64,
        op: CartridgeOp,
    ) -> Result<DeployReceipt, String> {
        self.apply_cartridge_op_internal(raft_index, op, true, true)
    }

    /// Decodes a raw `RaftPayload::AppBlob` payload and applies it atomically.
    /// Does not re-enter `SystemDb::store_cartridge` because the Raft log already
    /// durably persists the `AppBlob` and calls this on the Raft apply thread.
    pub fn apply_raft_blob(&self, raft_index: u64, bytes: &[u8]) -> Result<DeployReceipt, String> {
        let op = CartridgeOp::from_bytes(bytes)?;
        self.apply_cartridge_op_internal(raft_index, op, true, false)
    }

    pub(super) fn compile_cartridge(
        &self,
        cartridge: &Cartridge,
        raft_index: u64,
    ) -> Result<Arc<CartridgeSlot>, String> {
        self.compile_cartridge_with_seal(cartridge, raft_index, true)
    }

    pub(super) fn compile_cartridge_with_seal(
        &self,
        cartridge: &Cartridge,
        raft_index: u64,
        seal_unversioned: bool,
    ) -> Result<Arc<CartridgeSlot>, String> {
        let src =
            CartridgeSource::new(cartridge).with_env_fallback(self.dev_env.load().as_ref().clone());
        CartridgeSlot::build_from_source(
            &src,
            "bebox.toml",
            cartridge.manifest.version,
            raft_index,
            Arc::clone(&self.keys),
            &self.pku,
            seal_unversioned,
        )
    }

    /// Returns the next monotonically increasing live Cartridge version number.
    pub fn next_cartridge_version(&self) -> u64 {
        let cur = self.generations.load();
        let max_loaded = cur
            .slots
            .keys()
            .copied()
            .max()
            .unwrap_or(cur.active_version);
        max_loaded.max(cur.active_version).saturating_add(1)
    }
}
