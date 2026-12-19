//! Unified `BeboxEngine` wiring `unsworn-core`, embedded `dimedb`, `SystemDb`,
//! `ReadSetCache`, `DurableJournal`, Tier 0 fused DB, Tier 1A Wasmtime, Tier 1B
//! QuickJS-NG, Tier 2 native Rust, and hot-swappable versioned [`CartridgeSlot`]s
//! inside one live stateful binary.

mod branches;
mod cap_host;
mod deploy;
pub(crate) mod dispatch;
mod pipeline_host;
mod state;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use arc_swap::ArcSwap;
use bebox_abi::{Cartridge, ShadowReport};
use bebox_core::config::{
    AdminConfig, BlobBucketConfig, CartridgeSource, ProjectSource, SqlMirrorConfig, WorkerConfig,
    compile_project, discover_js_module_graph, resolve_project_path,
};
use bebox_core::{
    DurableJournal, MAX_STORED_CARTRIDGES, ReadSetCache, SystemDb, select_evictable_cartridges,
};
#[cfg(feature = "state")]
use dimedb::Options;
use dimedb::disk::Dir;
#[cfg(feature = "state")]
use dimedb_wasm::WasmConfig;
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::{DynamicChangeEvent, DynamicEngine};
use tokio::sync::broadcast;
use unsworn_core::pipeline::KeyCache;

use crate::branch::BranchManager;
use crate::native::NativeHandlerRuntime;
use crate::object_store::{ObjectStore, build_blob_store};
use crate::pku::PkuVault;
use crate::sql_bridge::{AppSql, SqlReplicator, SqlStreamEvent, SqlWalFrame};

use dispatch::is_js_or_ts;
pub(crate) use dispatch::{BackgroundOutcome, WorkflowSuspend};
pub(crate) use state::run_blocking_io;
#[cfg(all(feature = "cluster", feature = "state"))]
pub(crate) use state::run_cluster_fut;
#[cfg(feature = "state")]
pub use state::{AppState, FusedStateBackend};
pub use state::{
    BeboxMetrics, BoxClock, BoxRng, BufferedByteStream, CartridgeSlot,
    DEFAULT_MAX_SSE_STREAMS_PER_IP, DeployReceipt, HandledResponse, LiveHandledResponse,
    LiveStreamResponse, MAX_ACTIVE_SSE_STREAMS, NoopOutbound, OutboundByteStream, OutboundExecutor,
    StateWalFrame, StreamPermit, SystemClock, SystemRng,
};
use state::{GenerationSnapshot, SseStreamTracker, prune_slots};

type BlobStoreRegistry = BTreeMap<String, (BlobBucketConfig, Arc<dyn ObjectStore>)>;

pub struct BeboxEngine {
    generations: ArcSwap<GenerationSnapshot>,
    gen_write_lock: Mutex<()>,
    keys: Arc<KeyCache>,
    project_root: Option<PathBuf>,
    dev_env: ArcSwap<HashMap<String, String>>,
    startup_admin: AdminConfig,
    startup_workers: BTreeMap<String, WorkerConfig>,
    inflight_idem: Mutex<HashSet<String>>,
    stream_tracker: Mutex<SseStreamTracker>,
    #[cfg(feature = "state")]
    pub state: Option<AppState>,
    pub sql: Option<Arc<AppSql>>,
    sql_replicator: OnceLock<Arc<dyn SqlReplicator>>,
    #[cfg_attr(not(feature = "state"), allow(dead_code))]
    active_mirrors: Arc<ArcSwap<Vec<SqlMirrorConfig>>>,
    #[cfg_attr(not(feature = "state"), allow(dead_code))]
    mirror_started: AtomicBool,
    pub system_db: Arc<SystemDb>,
    pub cache: Arc<ReadSetCache>,
    pub journal: Arc<DurableJournal>,
    pub native: Arc<NativeHandlerRuntime>,
    pub pku: Arc<PkuVault>,
    pub clock: Arc<dyn BoxClock>,
    pub rng: Arc<dyn BoxRng>,
    pub outbound: Arc<dyn OutboundExecutor>,
    blobs: RwLock<BlobStoreRegistry>,
    pub ws_hub: Arc<crate::ws::BeboxWsHub>,
    pub branches: BranchManager,
    pub metrics: BeboxMetrics,
    config_file: String,
    base_memory_files: RwLock<BTreeMap<String, Vec<u8>>>,
    shadow_reports: Mutex<Vec<ShadowReport>>,
    #[cfg(feature = "state")]
    change_tx: broadcast::Sender<DynamicChangeEvent>,
    sql_change_tx: broadcast::Sender<SqlStreamEvent>,
    backup_wal_capture: AtomicBool,
    state_wal_buffer: Mutex<Vec<StateWalFrame>>,
    state_wal_history: Mutex<Vec<StateWalFrame>>,
    sql_wal_buffer: Mutex<Vec<SqlWalFrame>>,
    #[cfg_attr(not(feature = "cluster"), allow(dead_code))]
    last_recorded_sql_wal_seq: AtomicU64,
    req_seq: AtomicU64,
    dev: bool,
}

impl BeboxEngine {
    /// Builds a [`BeboxEngine`] from a [`ProjectSource`] using real disk or
    /// custom [`Dir`] backends for both the application `[state]` (`dimedb`) and `SystemDb`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_dirs<D, S>(
        source: &dyn ProjectSource,
        config_file: &str,
        state_dir: Option<D>,
        sys_dir: Option<S>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String>
    where
        D: Dir + Clone + Send + Sync + 'static,
        D::File: Send,
        S: Dir + Clone + Send + Sync + 'static,
        S::File: Send,
    {
        Self::start_with_dirs_and_sql(
            source,
            config_file,
            state_dir,
            sys_dir,
            None,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    /// Builds a [`BeboxEngine`] with custom [`Dir`] backends AND an optional
    /// pre-opened [`AppSql`] (`rodedb`, e.g. `AppSql::open_sim` in `bebox-sim`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_dirs_and_sql<D, S>(
        source: &dyn ProjectSource,
        config_file: &str,
        state_dir: Option<D>,
        sys_dir: Option<S>,
        sql_override: Option<Arc<AppSql>>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String>
    where
        D: Dir + Clone + Send + Sync + 'static,
        D::File: Send,
        S: Dir + Clone + Send + Sync + 'static,
        S::File: Send,
    {
        let compiled = compile_project(source, config_file)?;

        // Open durable native Rust `SystemDb` (zero-Redis rate limits, idempotency,
        // durable execution journal, instant key revocation, and workflow version pinning).
        let system_db = match sys_dir {
            Some(dir) => SystemDb::start(dir)?,
            None => {
                let base = compiled
                    .state_config
                    .as_ref()
                    .map(|c| c.dir.as_str())
                    .or_else(|| compiled.sql_config.as_ref().map(|c| c.dir.as_str()))
                    .unwrap_or("data");
                let sys_path = resolve_project_path(source, base).join("__bebox_system");
                SystemDb::open(&sys_path)?
            }
        };

        // Open embedded `dimedb` when `[state]` is declared.
        #[cfg(feature = "state")]
        let state = match (&compiled.state_config, &compiled.state_schema) {
            (Some(state_cfg), Some(schema)) => {
                let mut opts = Options::default();
                opts.limits.retry_window_ms = state_cfg.retry_window_ms;
                opts.limits.lookup_window_ms = state_cfg.lookup_window_ms;
                opts.abort_on_writer_panic = true;
                let engine = match state_dir {
                    Some(dir) => DynamicEngine::start_with_rules(
                        dir,
                        schema.clone(),
                        compiled.state_rules_wasm.as_deref(),
                        opts,
                        WasmConfig::default(),
                    )?,
                    None => {
                        let resolved_dir = resolve_project_path(source, &state_cfg.dir);
                        std::fs::create_dir_all(&resolved_dir).map_err(|e| {
                            format!(
                                "failed to create state dir `{}`: {e}",
                                resolved_dir.display()
                            )
                        })?;
                        DynamicEngine::open_with_rules(
                            &resolved_dir,
                            schema.clone(),
                            compiled.state_rules_wasm.as_deref(),
                            opts,
                            WasmConfig::default(),
                        )?
                    }
                };
                Some(AppState::Embedded(Arc::new(engine)))
            }
            _ => None,
        };
        #[cfg(not(feature = "state"))]
        let _ = state_dir;

        #[cfg(feature = "state")]
        {
            if let Some(sql) = sql_override {
                Self::from_parts_with_sql(
                    source,
                    config_file,
                    state,
                    Some(sql),
                    system_db,
                    clock,
                    rng,
                    outbound,
                    dev,
                )
            } else {
                Self::from_parts(
                    source,
                    config_file,
                    state,
                    system_db,
                    clock,
                    rng,
                    outbound,
                    dev,
                )
            }
        }
        #[cfg(not(feature = "state"))]
        {
            let sql = match sql_override {
                Some(s) => Some(s),
                None => match &compiled.sql_config {
                    Some(scfg) => {
                        let resolved_dir = resolve_project_path(source, &scfg.dir);
                        std::fs::create_dir_all(&resolved_dir).map_err(|e| {
                            format!("failed to create sql dir `{}`: {e}", resolved_dir.display())
                        })?;
                        Some(Arc::new(AppSql::open_file(
                            &resolved_dir,
                            scfg.memory_limit_mb,
                            compiled.sql_schema_sql.as_deref(),
                        )?))
                    }
                    None => None,
                },
            };
            Self::from_parts_without_state(
                source,
                config_file,
                sql,
                system_db,
                clock,
                rng,
                outbound,
                dev,
            )
        }
    }

    /// Builds a [`BeboxEngine`] from pre-opened [`AppState`] and [`SystemDb`] handles
    /// (opening a file-backed `[sql]` `rodedb` automatically if declared in `bebox.toml`).
    #[cfg(feature = "state")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        source: &dyn ProjectSource,
        config_file: &str,
        state: Option<AppState>,
        system_db: Arc<SystemDb>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        let compiled = compile_project(source, config_file)?;
        let sql = match &compiled.sql_config {
            Some(scfg) => {
                let resolved_dir = resolve_project_path(source, &scfg.dir);
                std::fs::create_dir_all(&resolved_dir).map_err(|e| {
                    format!("failed to create sql dir `{}`: {e}", resolved_dir.display())
                })?;
                Some(Arc::new(AppSql::open_file(
                    &resolved_dir,
                    scfg.memory_limit_mb,
                    compiled.sql_schema_sql.as_deref(),
                )?))
            }
            None => None,
        };
        Self::from_parts_with_sql(
            source,
            config_file,
            state,
            sql,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    /// Builds a [`BeboxEngine`] from pre-opened [`AppSql`] (`rodedb`) and [`SystemDb`] handles
    /// when `bebox-runtime` is compiled without the `state` (`dimedb-wasm`) Cargo feature.
    #[cfg(not(feature = "state"))]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_without_state(
        source: &dyn ProjectSource,
        config_file: &str,
        sql: Option<Arc<AppSql>>,
        system_db: Arc<SystemDb>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        Self::from_parts_inner(
            source,
            config_file,
            sql,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    /// Builds a [`BeboxEngine`] from pre-opened [`AppState`], optional [`AppSql`] (`rodedb`),
    /// and [`SystemDb`] handles (used by `from_parts`, `bebox-sim`, and Single-Cluster Mode).
    #[cfg(feature = "state")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_sql(
        source: &dyn ProjectSource,
        config_file: &str,
        state: Option<AppState>,
        sql: Option<Arc<AppSql>>,
        system_db: Arc<SystemDb>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        Self::from_parts_inner(
            source,
            config_file,
            state,
            sql,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts_inner(
        source: &dyn ProjectSource,
        config_file: &str,
        #[cfg(feature = "state")] state: Option<AppState>,
        sql: Option<Arc<AppSql>>,
        system_db: Arc<SystemDb>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        let project_root = source.fs_root().map(Path::to_path_buf);
        let keys = Arc::new(KeyCache::default());
        // Store all declared `[outbound.*]` credential headers inside the hardware
        // PKU-protected vault (scrubbing them from `CompiledBebox` heap strings!).
        let pku = Arc::new(PkuVault::new());
        let initial_slot = CartridgeSlot::build_from_source(
            source,
            config_file,
            1,
            0,
            Arc::clone(&keys),
            &pku,
            true,
        )?;
        let mut initial_memory_files = BTreeMap::new();
        if project_root.is_none() {
            if let Some(cfg_bytes) = source.read_bytes(config_file) {
                initial_memory_files.insert(config_file.to_string(), cfg_bytes);
            }
            if let Some(lock_bytes) = source.read_bytes("bebox.lock") {
                initial_memory_files.insert("bebox.lock".to_string(), lock_bytes);
            }
            let mut js_entries = BTreeSet::new();
            for (raw_file, _) in initial_slot.compiled.all_handler_refs() {
                let file = raw_file.trim_start_matches("./").replace('\\', "/");
                if file.ends_with(".__sse") || file.ends_with(".__ws") || file.ends_with(".__br") {
                    continue;
                }
                if let Some(b) = source.read_bytes(&file) {
                    if is_js_or_ts(&file) {
                        js_entries.insert(file.clone());
                    }
                    initial_memory_files.insert(file, b);
                }
            }
            if let Ok(discovered) = discover_js_module_graph(source, &js_entries) {
                for f in discovered {
                    if let Some(b) = source.read_bytes(&f) {
                        initial_memory_files.insert(f, b);
                    }
                }
            }
            if let Some(ref sql_cfg) = initial_slot.compiled.sql_config
                && let Some(ref schema_path) = sql_cfg.schema
                && let Some(b) = source.read_bytes(schema_path)
            {
                initial_memory_files.insert(schema_path.clone(), b);
            }
            if let Some(ref st_cfg) = initial_slot.compiled.state_config {
                if let Some(ref schema_path) = st_cfg.schema
                    && let Some(b) = source.read_bytes(schema_path)
                {
                    initial_memory_files.insert(schema_path.clone(), b);
                }
                if let Some(ref rules_path) = st_cfg.rules
                    && let Some(b) = source.read_bytes(rules_path)
                {
                    initial_memory_files.insert(rules_path.clone(), b);
                }
            }
        }
        let startup_admin = initial_slot.compiled.admin.clone();
        let startup_workers = initial_slot.compiled.workers.clone();

        let clock_for_cache = Arc::clone(&clock);
        let cache = ReadSetCache::new_with_system_db(
            Arc::new(move || clock_for_cache.now_ms()),
            Arc::clone(&system_db),
        );
        cache.set_durable_rate_limits(initial_slot.compiled.durable_rate_limits);
        let journal = Arc::new(DurableJournal::with_system_db(Arc::clone(&system_db)));

        // Wire `[state]` (`dimedb`)'s live change feed (embedded, fused Tier 0, AND clustered Raft followers!)
        // directly into `ReadSetCache` invalidation AND the `[[stream]]` SSE broadcast channel.
        #[cfg(feature = "state")]
        let change_tx = {
            let (tx, _) = broadcast::channel(1024);
            if let Some(ref app_state) = state {
                app_state.start_change_feed(Arc::clone(&cache), tx.clone())?;
            }
            tx
        };

        // Wire `[sql]` (`rodedb`)'s live change feed directly into `ReadSetCache::invalidate_sql_change`
        // AND `[[stream]]` SSE (`sql_table`).
        let (sql_change_tx, _) = broadcast::channel(1024);
        if let Some(ref app_sql) = sql {
            app_sql.start_change_feed(Arc::clone(&cache), sql_change_tx.clone())?;
        }

        let mut slots = BTreeMap::new();
        let initial_version = initial_slot.version;
        slots.insert(initial_version, initial_slot);

        // Restore previously deployed Cartridge generations persisted in `SystemDb`
        // WAL/snapshots so restarts and Raft followers resume active, rollback, and
        // workflow-pinned Cartridge versions (capped via pinned-aware FIFO so older
        // unpinned dev/deploy generations do not grow unbounded).
        let (persisted_active, persisted_list) = system_db.load_persisted_cartridges();
        let mut persisted_versions: Vec<u64> = persisted_list.iter().map(|(v, _)| *v).collect();
        persisted_versions.sort_unstable();
        let mut boot_protected = system_db.protected_cartridge_versions();
        if let Some(pa) = persisted_active {
            boot_protected.insert(pa);
        }
        let skip_persisted: BTreeSet<u64> = select_evictable_cartridges(
            &persisted_versions,
            &boot_protected,
            MAX_STORED_CARTRIDGES,
        )
        .into_iter()
        .collect();

        let initial_dev_env = source.env_fallback_map();
        for (ver, bytes) in persisted_list {
            if skip_persisted.contains(&ver) {
                continue;
            }
            if let Ok(cart) = Cartridge::from_bytes(&bytes) {
                let src = CartridgeSource::new(&cart).with_env_fallback(initial_dev_env.clone());
                if let Ok(slot) = CartridgeSlot::build_from_source(
                    &src,
                    "bebox.toml",
                    ver,
                    0,
                    Arc::clone(&keys),
                    &pku,
                    true,
                ) && (startup_admin.allow_dynamic_workers
                    || slot.compiled.workers == startup_workers)
                {
                    slots.insert(ver, slot);
                }
            }
        }
        let active_version = persisted_active
            .filter(|v| slots.contains_key(v))
            .unwrap_or(initial_version);

        let final_protected = system_db.protected_cartridge_versions();
        prune_slots(&mut slots, active_version, None, &final_protected);

        let initial_snap = GenerationSnapshot::build(active_version, None, slots);

        // Apply any additive `[sql]` schema DDL from the restored active Cartridge,
        // and initialize dynamic `[[sql.mirror]]` rules (hot-swappable on deploy!).
        if let (Some(app_sql), Some(ddl)) = (
            &sql,
            initial_snap.active_slot.compiled.sql_schema_sql.as_deref(),
        ) {
            let _ = app_sql.apply_schema_sql(ddl)?;
        }
        let initial_mirrors = initial_snap
            .active_slot
            .compiled
            .sql_config
            .as_ref()
            .map(|c| c.mirrors.clone())
            .unwrap_or_default();
        let active_mirrors = Arc::new(ArcSwap::from_pointee(initial_mirrors));

        let mut initial_blobs: BTreeMap<String, (BlobBucketConfig, Arc<dyn ObjectStore>)> =
            BTreeMap::new();
        let sim_blobs = project_root.is_none();
        for (bname, bcfg) in &initial_snap.active_slot.compiled.blobs {
            let store = build_blob_store(bname, bcfg, project_root.as_deref(), sim_blobs)?;
            initial_blobs.insert(bname.clone(), (bcfg.clone(), store));
        }

        let engine = Arc::new(Self {
            generations: ArcSwap::from(initial_snap),
            gen_write_lock: Mutex::new(()),
            keys,
            project_root,
            dev_env: ArcSwap::from_pointee(initial_dev_env),
            startup_admin,
            startup_workers,
            inflight_idem: Mutex::new(HashSet::new()),
            stream_tracker: Mutex::new(SseStreamTracker::default()),
            #[cfg(feature = "state")]
            state,
            sql,
            sql_replicator: OnceLock::new(),
            active_mirrors,
            mirror_started: AtomicBool::new(false),
            system_db,
            cache,
            journal,
            native: Arc::new(NativeHandlerRuntime::new()),
            pku,
            clock,
            rng,
            outbound,
            blobs: RwLock::new(initial_blobs),
            ws_hub: Arc::new(crate::ws::BeboxWsHub::new()),
            branches: BranchManager::new(),
            metrics: BeboxMetrics::default(),
            config_file: config_file.to_string(),
            base_memory_files: RwLock::new(initial_memory_files),
            shadow_reports: Mutex::new(Vec::new()),
            #[cfg(feature = "state")]
            change_tx,
            sql_change_tx,
            backup_wal_capture: AtomicBool::new(false),
            state_wal_buffer: Mutex::new(Vec::new()),
            state_wal_history: Mutex::new(Vec::new()),
            sql_wal_buffer: Mutex::new(Vec::new()),
            last_recorded_sql_wal_seq: AtomicU64::new(0),
            req_seq: AtomicU64::new(1),
            dev,
        });
        if engine.compiled().backup.as_ref().is_some_and(|b| b.enabled) {
            engine.enable_backup_wal_capture();
        }
        #[cfg(feature = "state")]
        engine.recover_pending_sql_frames();
        engine.reconcile_mirrors_now();
        engine.ensure_mirror_running()?;
        Ok(engine)
    }

    #[cfg(feature = "state")]
    pub(super) fn stage_pending_sql_frame(
        &self,
        request_id: u128,
        frame: &[u8],
    ) -> Option<std::path::PathBuf> {
        if frame.is_empty() || self.sql_replicator.get().is_some() {
            return None;
        }
        let root = self.project_root.as_ref()?;
        let dir = root.join(".bebox").join("pending_sql");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::warn!(error = %e, "failed to create pending_sql recovery dir");
            return None;
        }
        let final_path = dir.join(format!("{request_id}.frame"));
        let tmp_path = dir.join(format!("{request_id}.{}.tmp", std::process::id()));
        let write_res = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(frame)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            tracing::warn!(request_id, error = %e, "failed to stage pending SQL frame for multi_commit recovery");
            return None;
        }
        Some(final_path)
    }

    #[cfg(feature = "state")]
    pub(super) fn remove_pending_sql_frame(path: Option<&Path>) {
        if let Some(p) = path {
            let _ = std::fs::remove_file(p);
        }
    }

    #[cfg(feature = "state")]
    fn recover_pending_sql_frames(&self) {
        let (Some(state), Some(app_sql), Some(root)) = (&self.state, &self.sql, &self.project_root)
        else {
            return;
        };
        #[cfg(feature = "cluster")]
        if matches!(state, AppState::Cluster(_)) {
            return;
        }
        let dir = root.join(".bebox").join("pending_sql");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".frame"))
            else {
                continue;
            };
            let Ok(request_id) = stem.parse::<u128>() else {
                continue;
            };
            let committed = state
                .lookup_json(request_id)
                .ok()
                .and_then(|v| {
                    v.get("state")
                        .and_then(serde_json::Value::as_str)
                        .map(|s| s == "applied")
                })
                .unwrap_or(false);
            if committed {
                match std::fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|frame| app_sql.apply_replication_frame(0, &frame))
                {
                    Ok(seq) => {
                        tracing::info!(
                            request_id,
                            sql_seq = seq,
                            "recovered staged pending SQL frame from interrupted single-node multi_commit"
                        );
                        let _ = std::fs::remove_file(&path);
                    }
                    Err(e) => {
                        tracing::error!(
                            request_id,
                            error = %e,
                            "failed to recover staged pending SQL frame; retaining on disk"
                        );
                    }
                }
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}
