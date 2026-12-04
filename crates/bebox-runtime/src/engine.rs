//! Unified `BeboxEngine` wiring `unsworn-core`, embedded `dimedb`, `SystemDb`,
//! `ReadSetCache`, `DurableJournal`, Tier 0 fused DB, Tier 1A Wasmtime, Tier 1B
//! QuickJS-NG, Tier 2 native Rust, and hot-swappable versioned [`CartridgeSlot`]s
//! inside one live stateful binary.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bebox_abi::{
    BoxHost, Cartridge, CartridgeOp, HandlerRequest, HandlerResponse, OutboundRequest,
    OutboundResponse, ReadSet, ShadowReport,
};
#[cfg(feature = "store")]
use bebox_core::config::check_store_schema_safety;
use bebox_core::config::{
    CartridgeSource, CompiledBebox, ProjectSource, StoreProjectionConfig, check_plan_safety,
    compile_project,
};
use bebox_core::{DurableJournal, ReadSetCache, RequestStore, StoredHttpRow, SystemDb};
use bytes::Bytes;
use dimedb::Options;
use dimedb::disk::Dir;
use dimedb_wasm::WasmConfig;
#[cfg(feature = "cluster")]
use dimedb_wasm::dynamic::DynamicClusterNode;
use dimedb_wasm::dynamic::{DynamicChangeEvent, DynamicEngine, DynamicSchema};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::broadcast;
use unsworn_core::pipeline::{
    Body, CallError, ClientIp, Deadline, FetchError, Host as PipelineHost, KeyCache, Problem,
    ProxyRequest, Reply, Response as PipelineResponse, Router, StaticRequest, Step,
};
use unsworn_core::policy::HandlerRef;
use unsworn_core::project::Action;
use unsworn_proto::{HeaderValues, Json as ProtoJson};

use crate::js::{JsHandlerConfig, JsHandlerRuntime};
use crate::native::NativeHandlerRuntime;
use crate::pku::PkuVault;
use crate::static_files::{StaticAssetSource, serve_static_asset};
use crate::store_bridge::{
    AppStore, AppTx, StoreReplicator, StoreStreamEvent, merge_rode_read_set,
};
use crate::wasm::{WasmHandlerConfig, WasmHandlerRuntime};
use crate::worker::WorkerRuntime;

/// Runs potentially blocking synchronous work (`dimedb` WAL `fsync`, Tier 3 IPC)
/// safely when called inline on a multi-threaded Tokio worker thread, allowing
/// Tokio to promote spare threads so concurrent group-commit writers never starve.
#[inline]
pub(crate) fn run_blocking_io<R>(f: impl FnOnce() -> R) -> R {
    if let Ok(h) = tokio::runtime::Handle::try_current()
        && h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

/// Pluggable clock interface (real wall/monotonic clock in prod, virtual clock in `bebox-sim`).
pub trait BoxClock: Send + Sync {
    fn now_ms(&self) -> u64;
    fn monotonic(&self) -> Duration;
}

/// Real wall + monotonic clock for production `bebox serve`.
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxClock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }
}

/// Pluggable RNG interface (OS/counter-seeded in prod, deterministic `u64` PRNG in `bebox-sim`).
pub trait BoxRng: Send + Sync {
    fn next_u64(&self) -> u64;
}

/// Fast atomic SplitMix64 RNG seeded from current time for production.
pub struct SystemRng {
    state: AtomicU64,
}

impl SystemRng {
    pub fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        Self {
            state: AtomicU64::new(seed),
        }
    }
}

impl Default for SystemRng {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxRng for SystemRng {
    fn next_u64(&self) -> u64 {
        let mut z = self
            .state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Pluggable outbound service executor (real HTTP/HTTPS in prod, deterministic mock in `bebox-sim`).
pub trait OutboundExecutor: Send + Sync {
    fn execute(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
    ) -> Result<OutboundResponse, String>;

    /// Executes an outgoing pipeline HTTP/HTTPS fetch (e.g. remote JWKS `[auth.jwt] url = "https://..."`
    /// or API-key verifier) within `timeout` and capped at `limit` response bytes.
    fn fetch_raw(
        &self,
        _request: http::Request<Bytes>,
        _timeout: Duration,
        _limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Bytes>, FetchError>> + Send + '_>> {
        Box::pin(async {
            Err(FetchError::Connect(
                "remote JWKS/verifier fetch not enabled in offline host".into(),
            ))
        })
    }

    /// Forwards an HTTP/HTTPS reverse-proxy request (`proxy` routes in `bebox.toml`).
    fn proxy_raw(
        &self,
        _request: http::Request<Bytes>,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Bytes>, String>> + Send + '_>> {
        Box::pin(async { Err("reverse proxy HTTP client not enabled in offline host".into()) })
    }
}

/// Default outbound executor rejecting unconfigured external calls in offline mode.
pub struct NoopOutbound;

impl OutboundExecutor for NoopOutbound {
    fn execute(
        &self,
        service_url: &str,
        _injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
    ) -> Result<OutboundResponse, String> {
        Err(format!(
            "outbound HTTP client not configured for `{}` ({} {service_url}{})",
            req.service, req.method, req.path
        ))
    }
}

/// Zero-overhead statically fused Tier 0 `dimedb` backend synthesized by `boxc`.
pub trait FusedDbBackend: Send + Sync {
    fn schema(&self) -> &DynamicSchema;
    fn published_seq(&self) -> u64;
    fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String>;
    fn list_json(
        &self,
        table: &str,
        after: Option<&Value>,
        limit: usize,
    ) -> Result<Value, String>;
    fn find_json(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String>;
    fn call_json(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
    ) -> Result<Value, String>;
    fn lookup_json(&self, request_id: u128) -> Result<Value, String>;
    fn spawn_change_forwarder(
        &self,
        cache: Arc<ReadSetCache>,
        tx: broadcast::Sender<DynamicChangeEvent>,
    ) -> Result<(), String>;
}

/// Receipt returned when a [`CartridgeOp`] is applied to a live [`BeboxEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployReceipt {
    pub active_version: u64,
    pub shadow_version: Option<u64>,
    pub loaded_versions: Vec<u64>,
    pub raft_index: u64,
    pub compile_us: u64,
}

/// One self-contained, immutable runtime generation for a deployed [`Cartridge`] version.
///
/// Multiple generations remain loaded simultaneously in memory so in-flight durable
/// workflows stay pinned to the exact code version that started them, shadow traffic
/// can run side-by-side, and rollbacks complete in microseconds.
pub struct CartridgeSlot {
    pub version: u64,
    pub version_header: http::HeaderValue,
    pub raft_index: u64,
    pub compiled: Arc<CompiledBebox>,
    pub router: Arc<Router>,
    pub client_ip: ClientIp,
    pub static_assets: Arc<StaticAssetSource>,
    pub wasm: Arc<WasmHandlerRuntime>,
    pub js: Arc<JsHandlerRuntime>,
    pub workers: Arc<WorkerRuntime>,
}

impl CartridgeSlot {
    fn build_from_source(
        source: &dyn ProjectSource,
        config_file: &str,
        version: u64,
        raft_index: u64,
        keys: Arc<KeyCache>,
    ) -> Result<Arc<Self>, String> {
        let compiled = Arc::new(compile_project(source, config_file)?);
        let client_ip = ClientIp::new(&compiled.unsworn_project.server.trusted_proxies)?;
        let static_assets = Arc::new(StaticAssetSource::from_source(
            source,
            &compiled.unsworn_project,
        )?);
        let router = Arc::new(Router::new(Arc::clone(&compiled.unsworn_project), keys));
        let wasm = Arc::new(WasmHandlerRuntime::new(WasmHandlerConfig::default())?);
        let js = Arc::new(JsHandlerRuntime::new(JsHandlerConfig::default()));
        let workers = Arc::new(WorkerRuntime::from_configs(&compiled.workers));

        let mut handler_files = std::collections::BTreeSet::new();
        for route in &compiled.unsworn_project.routes {
            if let Action::Handler(h) = &route.action {
                handler_files.insert(h.file.clone());
            }
            if let Some(unsworn_core::config::OrOff::On(list)) = &route.low.before {
                for b in list {
                    handler_files.insert(b.file.clone());
                }
            }
            if let Some(unsworn_core::config::OrOff::On(list)) = &route.high.before {
                for b in list {
                    handler_files.insert(b.file.clone());
                }
            }
        }
        for func in compiled.unsworn_project.functions.values() {
            handler_files.insert(func.handler.file.clone());
        }

        for file in handler_files {
            if workers.handles_file(&file) {
                continue;
            }
            if file.ends_with(".wasm") {
                let bytes = source
                    .read_bytes(&file)
                    .ok_or_else(|| format!("could not read Wasm handler `{file}`"))?;
                wasm.register_module(&file, &bytes)?;
            } else if is_js_or_ts(&file) {
                let text = source
                    .read_text(&file)
                    .ok_or_else(|| format!("could not read JS/TS handler `{file}`"))?;
                js.register_source(&file, text)?;
            }
        }

        let version_header = http::HeaderValue::from_str(&version.to_string())
            .unwrap_or_else(|_| http::HeaderValue::from_static("1"));

        Ok(Arc::new(Self {
            version,
            version_header,
            raft_index,
            compiled,
            router,
            client_ip,
            static_assets,
            wasm,
            js,
            workers,
        }))
    }

    fn dispatch_handler_sync(
        &self,
        handler: &HandlerRef,
        req: &HandlerRequest,
        cap_host: Arc<dyn BoxHost>,
        native: &NativeHandlerRuntime,
        pku: &Arc<PkuVault>,
    ) -> Result<HandlerResponse, CallError> {
        let export_name = handler.name.as_deref().unwrap_or("handler");
        if self.workers.handles_file(&handler.file) {
            run_blocking_io(|| {
                self.workers
                    .invoke(&handler.file, export_name, req, cap_host.as_ref())
            })
            .map_err(CallError::Handler)
        } else if handler.file.ends_with(".rs") {
            native
                .invoke(&handler.file, export_name, req, cap_host.as_ref(), Some(pku))
                .map_err(CallError::Handler)
        } else if handler.file.ends_with(".wasm") {
            self.wasm
                .invoke(&handler.file, export_name, req, cap_host)
                .map_err(CallError::Handler)
        } else if is_js_or_ts(&handler.file) {
            self.js
                .invoke(&handler.file, export_name, req, cap_host)
                .map_err(CallError::Handler)
        } else {
            Err(CallError::Unavailable(format!(
                "handler `{}` is not an in-process .rs, .wasm, .js, .ts, or registered Tier 3 worker module",
                handler.raw
            )))
        }
    }
}

/// Immutable wait-free snapshot of loaded Cartridge generations.
#[derive(Clone)]
struct GenerationSnapshot {
    active_version: u64,
    shadow_version: Option<u64>,
    active_slot: Arc<CartridgeSlot>,
    shadow_slot: Option<Arc<CartridgeSlot>>,
    slots: BTreeMap<u64, Arc<CartridgeSlot>>,
}

impl GenerationSnapshot {
    fn build(
        active_version: u64,
        shadow_version: Option<u64>,
        slots: BTreeMap<u64, Arc<CartridgeSlot>>,
    ) -> Arc<Self> {
        let active_slot = Arc::clone(
            slots
                .get(&active_version)
                .expect("active cartridge version must exist"),
        );
        let shadow_slot = shadow_version
            .filter(|&sv| sv != active_version)
            .and_then(|sv| slots.get(&sv).cloned());
        Arc::new(Self {
            active_version,
            shadow_version,
            active_slot,
            shadow_slot,
            slots,
        })
    }
}

/// Result of handling one HTTP request through [`BeboxEngine`].
#[derive(Debug, Clone)]
pub struct HandledResponse {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub body: Bytes,
    pub route: String,
    pub steps: Vec<String>,
    pub read_set: ReadSet,
    pub logs: Vec<(String, String)>,
    pub cartridge_version: u64,
}

/// Application `[db]` storage engine: single-node embedded `DynamicEngine`,
/// statically fused Tier 0 `FusedDbBackend`, or a live multi-host TCP Raft
/// `DynamicClusterNode` (`RPO = 0`).
#[derive(Clone)]
pub enum AppDb {
    Embedded(Arc<DynamicEngine>),
    Fused(Arc<dyn FusedDbBackend>),
    #[cfg(feature = "cluster")]
    Cluster(Arc<DynamicClusterNode>),
}

#[cfg(feature = "cluster")]
pub(crate) fn run_cluster_fut<F: std::future::Future + Send>(fut: F) -> F::Output
where
    F::Output: Send,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            let h = handle.clone();
            std::thread::scope(|s| s.spawn(move || h.block_on(fut)).join().unwrap())
        }
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to build fallback tokio runtime for cluster call")
            .block_on(fut)
    }
}

impl AppDb {
    pub fn schema(&self) -> &DynamicSchema {
        match self {
            AppDb::Embedded(e) => e.schema(),
            AppDb::Fused(f) => f.schema(),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => c.schema(),
        }
    }

    #[inline]
    pub fn published_seq(&self) -> u64 {
        match self {
            AppDb::Embedded(e) => e.published_seq(),
            AppDb::Fused(f) => f.published_seq(),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(_) => 0,
        }
    }

    pub fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        match self {
            AppDb::Embedded(e) => e.get_json(table, key),
            AppDb::Fused(f) => f.get_json(table, key),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => {
                run_cluster_fut(c.get_json_async(table, key)).map_err(|e| e.to_string())
            }
        }
    }

    pub fn list_json(
        &self,
        table: &str,
        after: Option<&Value>,
        limit: usize,
    ) -> Result<Value, String> {
        match self {
            AppDb::Embedded(e) => e.list_json(table, after, limit),
            AppDb::Fused(f) => f.list_json(table, after, limit),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => {
                run_cluster_fut(c.list_json_async(table, after, limit)).map_err(|e| e.to_string())
            }
        }
    }

    pub fn find_json(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String> {
        match self {
            AppDb::Embedded(e) => e.find_json(table, index, value, limit),
            AppDb::Fused(f) => f.find_json(table, index, value, limit),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => run_cluster_fut(c.find_json_async(table, index, value, limit))
                .map_err(|e| e.to_string()),
        }
    }

    pub fn call_json(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
    ) -> Result<Value, String> {
        match self {
            AppDb::Embedded(e) => run_blocking_io(|| e.call_json(command, request_id, args)),
            AppDb::Fused(f) => run_blocking_io(|| f.call_json(command, request_id, args)),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => {
                run_cluster_fut(c.call_json_async(command, request_id, args))
                    .map_err(|e| e.to_string())
            }
        }
    }

    pub fn lookup_json(&self, request_id: u128) -> Result<Value, String> {
        match self {
            AppDb::Embedded(e) => run_blocking_io(|| e.lookup_json(request_id)),
            AppDb::Fused(f) => run_blocking_io(|| f.lookup_json(request_id)),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => {
                run_cluster_fut(c.lookup_json_async(request_id)).map_err(|e| e.to_string())
            }
        }
    }

    fn start_change_feed(
        &self,
        cache: Arc<ReadSetCache>,
        tx: broadcast::Sender<DynamicChangeEvent>,
    ) -> Result<(), String> {
        match self {
            AppDb::Embedded(e) => {
                let mut sub = e.subscribe_changes();
                std::thread::Builder::new()
                    .name("bebox-change-feed".into())
                    .spawn(move || {
                        while let Some(ev) = sub.recv() {
                            cache.invalidate_change(&ev);
                            let _ = tx.send(ev);
                        }
                    })
                    .map(|_| ())
                    .map_err(|e| format!("failed to spawn change-feed thread: {e}"))
            }
            AppDb::Fused(f) => f.spawn_change_forwarder(cache, tx),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => {
                let mut sub = c.subscribe_changes();
                std::thread::Builder::new()
                    .name("bebox-change-feed".into())
                    .spawn(move || {
                        while let Some(ev) = sub.recv() {
                            cache.invalidate_change(&ev);
                            let _ = tx.send(ev);
                        }
                    })
                    .map(|_| ())
                    .map_err(|e| format!("failed to spawn change-feed thread: {e}"))
            }
        }
    }

    pub fn hot_swap(&self, wasm_bytes: &[u8]) -> Result<(), String> {
        match self {
            AppDb::Embedded(e) => e.hot_swap(wasm_bytes).map(|_| ()),
            AppDb::Fused(_) => Err(
                "cannot hot-swap Wasm DB rules on a statically fused Tier 0 native engine".into(),
            ),
            #[cfg(feature = "cluster")]
            AppDb::Cluster(c) => {
                // Only the App DB leader replicates Wasm rule swaps across the App Raft group.
                if c.is_leader() {
                    run_cluster_fut(c.hot_swap_async(wasm_bytes.to_vec()))
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
    }
}

/// The unified single-process `bebox` live stateful kernel.
pub struct BeboxEngine {
    generations: ArcSwap<GenerationSnapshot>,
    gen_write_lock: Mutex<()>,
    keys: Arc<KeyCache>,
    pub db: Option<AppDb>,
    pub store: Option<Arc<AppStore>>,
    store_replicator: OnceLock<Arc<dyn StoreReplicator>>,
    active_projections: Arc<ArcSwap<Vec<StoreProjectionConfig>>>,
    projector_started: AtomicBool,
    pub system_db: Arc<SystemDb>,
    pub cache: Arc<ReadSetCache>,
    pub journal: Arc<DurableJournal>,
    pub native: Arc<NativeHandlerRuntime>,
    pub pku: Arc<PkuVault>,
    pub clock: Arc<dyn BoxClock>,
    pub rng: Arc<dyn BoxRng>,
    pub outbound: Arc<dyn OutboundExecutor>,
    shadow_reports: Mutex<Vec<ShadowReport>>,
    change_tx: broadcast::Sender<DynamicChangeEvent>,
    store_change_tx: broadcast::Sender<StoreStreamEvent>,
    req_seq: AtomicU64,
    dev: bool,
}

impl BeboxEngine {
    /// Builds a [`BeboxEngine`] from a [`ProjectSource`] using real disk or
    /// custom [`Dir`] backends for both the application `dimedb` and `SystemDb`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_dirs<D, S>(
        source: &dyn ProjectSource,
        config_file: &str,
        db_dir: Option<D>,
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
        Self::start_with_dirs_and_store(
            source,
            config_file,
            db_dir,
            sys_dir,
            None,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    /// Builds a [`BeboxEngine`] with custom [`Dir`] backends AND an optional
    /// pre-opened [`AppStore`] (`rodedb`, e.g. `AppStore::open_sim` in `bebox-sim`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_dirs_and_store<D, S>(
        source: &dyn ProjectSource,
        config_file: &str,
        db_dir: Option<D>,
        sys_dir: Option<S>,
        store_override: Option<Arc<AppStore>>,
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
                    .db_config
                    .as_ref()
                    .map(|c| c.dir.as_str())
                    .or_else(|| compiled.store_config.as_ref().map(|c| c.dir.as_str()))
                    .unwrap_or("data");
                let sys_path = std::path::Path::new(base).join("__bebox_system");
                SystemDb::open(&sys_path)?
            }
        };

        // Open embedded `dimedb` when `[db]` is declared.
        let db = match (&compiled.db_config, &compiled.db_schema) {
            (Some(db_cfg), Some(schema)) => {
                let mut opts = Options::default();
                opts.limits.retry_window_ms = db_cfg.retry_window_ms;
                opts.limits.lookup_window_ms = db_cfg.lookup_window_ms;
                opts.abort_on_writer_panic = true;
                let engine = match db_dir {
                    Some(dir) => DynamicEngine::start_with_rules(
                        dir,
                        schema.clone(),
                        compiled.db_rules_wasm.as_deref(),
                        opts,
                        WasmConfig::default(),
                    )?,
                    None => {
                        std::fs::create_dir_all(&db_cfg.dir)
                            .map_err(|e| format!("failed to create db dir `{}`: {e}", db_cfg.dir))?;
                        DynamicEngine::open_with_rules(
                            std::path::Path::new(&db_cfg.dir),
                            schema.clone(),
                            compiled.db_rules_wasm.as_deref(),
                            opts,
                            WasmConfig::default(),
                        )?
                    }
                };
                Some(AppDb::Embedded(Arc::new(engine)))
            }
            _ => None,
        };

        if let Some(store) = store_override {
            Self::from_parts_with_store(
                source,
                config_file,
                db,
                Some(store),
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
                db,
                system_db,
                clock,
                rng,
                outbound,
                dev,
            )
        }
    }

    /// Builds a [`BeboxEngine`] from pre-opened [`AppDb`] and [`SystemDb`] handles
    /// (opening a file-backed `[store]` `rodedb` automatically if declared in `bebox.toml`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        source: &dyn ProjectSource,
        config_file: &str,
        db: Option<AppDb>,
        system_db: Arc<SystemDb>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        let compiled = compile_project(source, config_file)?;
        let store = match &compiled.store_config {
            Some(scfg) => {
                std::fs::create_dir_all(&scfg.dir)
                    .map_err(|e| format!("failed to create store dir `{}`: {e}", scfg.dir))?;
                Some(Arc::new(AppStore::open_file(
                    &scfg.dir,
                    scfg.memory_limit_mb,
                    compiled.store_schema_sql.as_deref(),
                )?))
            }
            None => None,
        };
        Self::from_parts_with_store(
            source,
            config_file,
            db,
            store,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )
    }

    /// Builds a [`BeboxEngine`] from pre-opened [`AppDb`], optional [`AppStore`] (`rodedb`),
    /// and [`SystemDb`] handles (used by `from_parts`, `bebox-sim`, and Single-Cluster Mode).
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_store(
        source: &dyn ProjectSource,
        config_file: &str,
        db: Option<AppDb>,
        store: Option<Arc<AppStore>>,
        system_db: Arc<SystemDb>,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<Arc<Self>, String> {
        let keys = Arc::new(KeyCache::default());
        let initial_slot =
            CartridgeSlot::build_from_source(source, config_file, 1, 0, Arc::clone(&keys))?;
        let compiled = Arc::clone(&initial_slot.compiled);

        let clock_for_cache = Arc::clone(&clock);
        let cache = ReadSetCache::new_with_system_db(
            Arc::new(move || clock_for_cache.now_ms()),
            Arc::clone(&system_db),
        );
        let journal = Arc::new(DurableJournal::with_system_db(Arc::clone(&system_db)));

        // Wire `dimedb`'s live change feed (embedded, fused Tier 0, AND clustered Raft followers!)
        // directly into `ReadSetCache` invalidation AND the `[[stream]]` SSE broadcast channel.
        let (change_tx, _) = broadcast::channel(1024);
        if let Some(ref app_db) = db {
            app_db.start_change_feed(Arc::clone(&cache), change_tx.clone())?;
        }

        // Wire `rodedb`'s live change feed directly into `ReadSetCache::invalidate_store_change`
        // AND `[[stream]]` SSE (`store_table`).
        let (store_change_tx, _) = broadcast::channel(1024);
        if let Some(ref app_store) = store {
            app_store.start_change_feed(Arc::clone(&cache), store_change_tx.clone())?;
        }

        // Store all declared `[outbound.*]` credential headers inside the hardware
        // PKU-protected vault so Tier 2 native handlers cannot inspect them in RAM.
        let pku = Arc::new(PkuVault::new());
        let mut vault_secrets = BTreeMap::new();
        for (svc_name, svc) in &compiled.unsworn_project.outbound {
            for (hdr, val) in &svc.headers {
                vault_secrets.insert(format!("{svc_name}:{hdr}"), val.clone());
            }
        }
        let _ = pku.store_secrets(&vault_secrets);

        let mut slots = BTreeMap::new();
        let initial_version = initial_slot.version;
        slots.insert(initial_version, initial_slot);

        // Restore any previously deployed Cartridge generations persisted in `SystemDb`
        // WAL/snapshots so restarts and Raft followers immediately resume the exact
        // active & workflow-pinned Cartridge versions.
        let (persisted_active, persisted_list) = system_db.load_persisted_cartridges();
        for (ver, bytes) in persisted_list {
            if let Ok(cart) = Cartridge::from_bytes(&bytes) {
                let src = CartridgeSource::new(&cart);
                if let Ok(slot) =
                    CartridgeSlot::build_from_source(&src, "bebox.toml", ver, 0, Arc::clone(&keys))
                {
                    slots.insert(ver, slot);
                }
            }
        }
        let active_version = persisted_active
            .filter(|v| slots.contains_key(v))
            .unwrap_or(initial_version);

        let initial_snap = GenerationSnapshot::build(active_version, None, slots);

        // Apply any additive `[store]` schema DDL from the restored active Cartridge,
        // and initialize dynamic `[[store.projection]]` rules (hot-swappable on deploy!).
        if let (Some(app_store), Some(sql)) = (
            &store,
            initial_snap.active_slot.compiled.store_schema_sql.as_deref(),
        ) {
            let _ = app_store.apply_schema_sql(sql)?;
        }
        let initial_projs = initial_snap
            .active_slot
            .compiled
            .store_config
            .as_ref()
            .map(|c| c.projections.clone())
            .unwrap_or_default();
        let active_projections = Arc::new(ArcSwap::from_pointee(initial_projs));

        let engine = Arc::new(Self {
            generations: ArcSwap::from(initial_snap),
            gen_write_lock: Mutex::new(()),
            keys,
            db,
            store,
            store_replicator: OnceLock::new(),
            active_projections,
            projector_started: AtomicBool::new(false),
            system_db,
            cache,
            journal,
            native: Arc::new(NativeHandlerRuntime::new()),
            pku,
            clock,
            rng,
            outbound,
            shadow_reports: Mutex::new(Vec::new()),
            change_tx,
            store_change_tx,
            req_seq: AtomicU64::new(1),
            dev,
        });
        engine.reconcile_projections_now();
        engine.ensure_projector_running()?;
        Ok(engine)
    }

    /// Reconciles all active `[[store.projection]]` tables against `dimedb` when
    /// `[store]`'s watermark lags behind `dimedb` (used at startup, after hot-deploy
    /// adding new projections, and on `broadcast::error::RecvError::Lagged` recovery).
    pub fn reconcile_projections_now(&self) {
        let (Some(app_db), Some(app_store)) = (&self.db, &self.store) else {
            return;
        };
        let projs = self.active_projections.load();
        if projs.is_empty() {
            return;
        }
        reconcile_all_projections(app_db, app_store, &projs);
    }

    /// Lazily spawns the background `bebox-store-projector` thread when both `[db]` and
    /// `[store]` exist and at least one `[[store.projection]]` is active. The projector
    /// reads `self.active_projections` on every committed event so hot-deployed Cartridges
    /// can add/update projections live without restarting, and automatically reconciles
    /// from `dimedb` if the broadcast channel ever lags.
    fn ensure_projector_running(&self) -> Result<(), String> {
        let (Some(app_db), Some(app_store)) = (&self.db, &self.store) else {
            return Ok(());
        };
        if self.active_projections.load().is_empty() {
            return Ok(());
        }
        if self
            .projector_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let mut rx = self.change_tx.subscribe();
        let proj_db = app_db.clone();
        let proj_store = Arc::clone(app_store);
        let active_projs = Arc::clone(&self.active_projections);
        std::thread::Builder::new()
            .name("bebox-store-projector".into())
            .spawn(move || {
                loop {
                    match rx.blocking_recv() {
                        Ok(ev) => {
                            let projs = active_projs.load();
                            if !projs.is_empty()
                                && let Err(e) = proj_store.apply_dimedb_projection(&projs, &ev)
                            {
                                tracing::warn!(
                                    seq = ev.seq,
                                    error = %e,
                                    "dimedb -> rodedb projection failed"
                                );
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                skipped,
                                "dimedb -> rodedb projector lagged; reconciling full projection tables"
                            );
                            let projs = active_projs.load();
                            if !projs.is_empty() {
                                reconcile_all_projections(&proj_db, &proj_store, &projs);
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            })
            .map(|_| ())
            .map_err(|e| {
                self.projector_started.store(false, Ordering::Release);
                format!("failed to spawn store projector thread: {e}")
            })
    }

    /// Subscribes to live `[store]` (`rodedb`) change events for `[[stream]]` SSE routes.
    pub fn subscribe_store_changes(&self) -> broadcast::Receiver<StoreStreamEvent> {
        self.store_change_tx.subscribe()
    }

    /// Attaches a Raft [`StoreReplicator`] (called by `BeboxClusterNode` during cluster startup)
    /// so all live `[store]` mutations replicate through Raft instead of committing locally-only.
    pub fn set_store_replicator(&self, rep: Arc<dyn StoreReplicator>) {
        let _ = self.store_replicator.set(rep);
    }

    /// Returns the attached Raft [`StoreReplicator`], if running in clustered mode.
    pub fn store_replicator(&self) -> Option<&Arc<dyn StoreReplicator>> {
        self.store_replicator.get()
    }

    /// Returns true if a Raft `AppBlob` payload is a `rodedb` `ReplicationFrame`.
    pub fn is_store_raft_blob(bytes: &[u8]) -> bool {
        bytes.starts_with(b"RODERP01")
    }

    /// Applies a Raft-replicated `rodedb` `ReplicationFrame` atomically at `raft_index`
    /// (Single-Cluster Mode).
    pub fn apply_store_raft_frame(&self, raft_index: u64, frame: &[u8]) -> Result<u64, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| "no [store] configured in bebox.toml".to_string())?;
        store.apply_replication_frame(raft_index, frame)
    }

    /// Prepares a deterministic `rodedb` `ReplicationFrame` for a SQL mutation (Single-Cluster Mode).
    pub fn prepare_store_sql_frame(
        &self,
        sql: &str,
        params: &[Value],
    ) -> Result<(Value, Vec<u8>), String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| "no [store] configured in bebox.toml".to_string())?;
        store.prepare_sql_frame(sql, params)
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

    pub fn shadow_reports(&self) -> Vec<ShadowReport> {
        self.shadow_reports.lock().unwrap().clone()
    }

    pub fn clear_shadow_reports(&self) {
        self.shadow_reports.lock().unwrap().clear();
    }

    /// Verifies `[admin]` authentication for `/_bebox/*` control-plane requests.
    ///
    /// - If `[admin].token` is configured: requires `Authorization: Bearer <token>`
    ///   verified in constant time (allowed from loopback or remote).
    /// - If `[admin].token` is omitted: allows loopback clients only, rejecting all
    ///   non-loopback requests with `403 Forbidden`.
    pub fn verify_admin_request(
        &self,
        headers: &http::HeaderMap,
        client_ip: IpAddr,
    ) -> Result<(), (StatusCode, String)> {
        let admin = &self.compiled().admin;
        if let Some(expected) = admin.token.as_deref().filter(|s| !s.is_empty()) {
            let provided = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.strip_prefix("Bearer ")
                        .or_else(|| s.strip_prefix("bearer "))
                })
                .unwrap_or("");
            if ct_eq(provided.as_bytes(), expected.as_bytes()) {
                return Ok(());
            }
            return Err((
                StatusCode::UNAUTHORIZED,
                "invalid or missing admin Bearer token".to_string(),
            ));
        }
        if client_ip.is_loopback() {
            Ok(())
        } else {
            Err((
                StatusCode::FORBIDDEN,
                "non-loopback access to `/_bebox/*` requires `[admin].token` in bebox.toml"
                    .to_string(),
            ))
        }
    }

    /// Validates a [`CartridgeOp`] against BOTH `unsworn plan --diff` AND
    /// `rodedb::diff_catalogs` BEFORE committing or proposing it to Raft.
    /// Rejects deploys that loosen auth/policies, open new unauthenticated routes,
    /// or introduce breaking `[store]` DDL unless `allow_looser` is true.
    pub fn check_op_safety(&self, op: &CartridgeOp, allow_looser: bool) -> Result<(), String> {
        let snap = self.generations.load();
        let current_compiled = Arc::clone(&snap.active_slot.compiled);
        let current_project = Arc::clone(&current_compiled.unsworn_project);
        #[cfg(feature = "store")]
        let current_store_cat = current_compiled.store_catalog.as_ref();
        match op {
            CartridgeOp::Deploy(cartridge) => {
                let src = CartridgeSource::new(cartridge);
                let compiled = compile_project(&src, "bebox.toml")?;
                check_plan_safety(&current_project, &compiled.unsworn_project, allow_looser)?;
                #[cfg(feature = "store")]
                check_store_schema_safety(
                    current_store_cat,
                    compiled.store_catalog.as_ref(),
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
                check_plan_safety(
                    &current_project,
                    &target_compiled.unsworn_project,
                    allow_looser,
                )?;
                #[cfg(feature = "store")]
                check_store_schema_safety(
                    current_store_cat,
                    target_compiled.store_catalog.as_ref(),
                    allow_looser,
                )?;
                Ok(())
            }
            CartridgeOp::Stage(_) | CartridgeOp::SetShadow { .. } => Ok(()),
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
                if let (Some(db), Some(rules)) = (&self.db, &slot.compiled.db_rules_wasm) {
                    db.hot_swap(rules)?;
                }
                if let (Some(store), Some(sql)) =
                    (&self.store, slot.compiled.store_schema_sql.as_deref())
                {
                    let _ = store.apply_schema_sql(sql)?;
                }
                let next_projs = slot
                    .compiled
                    .store_config
                    .as_ref()
                    .map(|c| c.projections.clone())
                    .unwrap_or_default();
                self.active_projections.store(Arc::new(next_projs));
                self.reconcile_projections_now();
                self.ensure_projector_running()?;
                if persist_to_system_db && let Ok(raw_bytes) = cartridge.to_bytes() {
                    let _ = self.system_db.store_cartridge(version, raw_bytes, true);
                }
                let _wg = self.gen_write_lock.lock().unwrap();
                let cur = self.generations.load();
                let mut next_slots = cur.slots.clone();
                next_slots.insert(version, slot);
                let next = GenerationSnapshot::build(version, cur.shadow_version, next_slots);
                let loaded_versions = next.slots.keys().copied().collect();
                let shadow_version = next.shadow_version;
                self.generations.store(next);
                Ok(DeployReceipt {
                    active_version: version,
                    shadow_version,
                    loaded_versions,
                    raft_index,
                    compile_us: t0.elapsed().as_micros() as u64,
                })
            }
            CartridgeOp::Stage(cartridge) => {
                let version = cartridge.manifest.version;
                let slot = self.compile_cartridge(&cartridge, raft_index)?;
                if persist_to_system_db && let Ok(raw_bytes) = cartridge.to_bytes() {
                    let _ = self.system_db.store_cartridge(version, raw_bytes, false);
                }
                let _wg = self.gen_write_lock.lock().unwrap();
                let cur = self.generations.load();
                let mut next_slots = cur.slots.clone();
                next_slots.insert(version, slot);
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
                let _wg = self.gen_write_lock.lock().unwrap();
                let cur = self.generations.load();
                let Some(target_slot) = cur.slots.get(&version) else {
                    return Err(format!("cartridge version {version} is not loaded"));
                };
                if let (Some(store), Some(sql)) =
                    (&self.store, target_slot.compiled.store_schema_sql.as_deref())
                {
                    let _ = store.apply_schema_sql(sql)?;
                }
                let next_projs = target_slot
                    .compiled
                    .store_config
                    .as_ref()
                    .map(|c| c.projections.clone())
                    .unwrap_or_default();
                self.active_projections.store(Arc::new(next_projs));
                self.reconcile_projections_now();
                self.ensure_projector_running()?;
                let next = GenerationSnapshot::build(version, cur.shadow_version, cur.slots.clone());
                let shadow_version = next.shadow_version;
                let loaded_versions = next.slots.keys().copied().collect();
                self.generations.store(next);
                if persist_to_system_db {
                    let _ = self.system_db.set_active_cartridge(version);
                }
                Ok(DeployReceipt {
                    active_version: version,
                    shadow_version,
                    loaded_versions,
                    raft_index,
                    compile_us: t0.elapsed().as_micros() as u64,
                })
            }
            CartridgeOp::SetShadow { version } => {
                let _wg = self.gen_write_lock.lock().unwrap();
                let cur = self.generations.load();
                if let Some(v) = version
                    && !cur.slots.contains_key(&v)
                {
                    return Err(format!("shadow cartridge version {v} is not loaded"));
                }
                let next = GenerationSnapshot::build(cur.active_version, version, cur.slots.clone());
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

    fn compile_cartridge(
        &self,
        cartridge: &Cartridge,
        raft_index: u64,
    ) -> Result<Arc<CartridgeSlot>, String> {
        let src = CartridgeSource::new(cartridge);
        CartridgeSlot::build_from_source(
            &src,
            "bebox.toml",
            cartridge.manifest.version,
            raft_index,
            Arc::clone(&self.keys),
        )
    }

    /// Subscribes to live `dimedb` change events (used by reactive `[[stream]]` SSE routes).
    /// Connections stay alive across Cartridge hot-swaps!
    pub fn subscribe_changes(&self) -> broadcast::Receiver<DynamicChangeEvent> {
        self.change_tx.subscribe()
    }

    /// Handles one HTTP request through the full `unsworn-core` pipeline,
    /// `SystemDb` revocation, idempotency short-circuiting, version-pinned
    /// durable workflows, and optional live shadow execution.
    pub async fn handle_request(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
    ) -> HandledResponse {
        self.handle_request_with_tls(req, peer_ip, false).await
    }

    /// Handles one HTTP/HTTPS request, resolving `[server].trusted_proxies` (`X-Forwarded-For`)
    /// from `peer_ip` and propagating `tls` into proxy forwarding headers.
    pub async fn handle_request_with_tls(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> HandledResponse {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let trusted_peer = active_slot.client_ip.trusts(peer_ip);

        // 1. Instant wait-free API key / bearer token revocation check (zero Redis!).
        if let Some(revoked) = self.check_revoked_credential(req.headers()) {
            let body = serde_json::to_vec(&json!({
                "error": "credential revoked",
                "reason": revoked.reason,
                "revoked_at_ms": revoked.revoked_at_ms,
            }))
            .unwrap_or_default();
            let mut headers = http::HeaderMap::new();
            headers.insert(
                "content-type",
                http::HeaderValue::from_static("application/json"),
            );
            return HandledResponse {
                status: StatusCode::UNAUTHORIZED,
                headers,
                body: Bytes::from(body),
                route: req.uri().path().to_string(),
                steps: if self.dev {
                    vec!["Revoked".to_string()]
                } else {
                    Vec::new()
                },
                read_set: ReadSet::default(),
                logs: Vec::new(),
                cartridge_version: active_slot.version,
            };
        }

        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let is_mutating = matches!(
            req.method().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        );

        let idempotency_hdr = req
            .headers()
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(String::from);

        let mut mutating_meta: Option<(String, String)> = None;

        // 2. Router-level `Idempotency-Key` short-circuiting backed durably by `SystemDb`.
        if is_mutating && let Some(ref idem_key) = idempotency_hdr {
            let m_str = req.method().as_str().to_string();
            let p_str = req.uri().path().to_string();
            if let Some(stored) = self.system_db.get_idempotent(&m_str, &p_str, idem_key) {
                let mut headers = http::HeaderMap::new();
                for (k, v) in stored.headers {
                    if let (Ok(hn), Ok(hv)) = (
                        http::header::HeaderName::from_bytes(k.as_bytes()),
                        http::HeaderValue::from_str(&v),
                    ) {
                        headers.insert(hn, hv);
                    }
                }
                headers.insert(
                    "x-bebox-idempotent-replay",
                    http::HeaderValue::from_static("true"),
                );
                let ver = self
                    .system_db
                    .get_workflow_version(idem_key)
                    .unwrap_or(active_slot.version);
                return HandledResponse {
                    status: StatusCode::from_u16(stored.status).unwrap_or(StatusCode::OK),
                    headers,
                    body: Bytes::from(stored.body),
                    route: p_str,
                    steps: if self.dev {
                        vec!["Idempotency(Hit)".to_string()]
                    } else {
                        Vec::new()
                    },
                    read_set: ReadSet::default(),
                    logs: Vec::new(),
                    cartridge_version: ver,
                };
            }
            mutating_meta = Some((m_str, p_str));
        }

        // 3. Version-Pinned Durable Workflows:
        //    Mutating requests with an `Idempotency-Key` pin their Cartridge version in
        //    `SystemDb`. If a deploy happens while a workflow is in-flight/retrying after
        //    a crash, the retry automatically runs on the exact Cartridge version that
        //    started it—zero workflow-versioning boilerplate!
        let selected_slot = if is_mutating && let Some(ref idem_key) = idempotency_hdr {
            let ver = active_slot.version;
            let key_clone = idem_key.clone();
            let sys = Arc::clone(&self.system_db);
            let pinned = run_blocking_io(move || sys.pin_workflow_version(&key_clone, ver))
                .unwrap_or(ver);
            snap.slots
                .get(&pinned)
                .cloned()
                .unwrap_or_else(|| Arc::clone(active_slot))
        } else {
            Arc::clone(active_slot)
        };

        // Keep a copy of requests when live shadow execution is active.
        // Read-only requests always shadow; mutating requests also shadow when `[store]`
        // (`rodedb`) is configured because `rodedb` provides a discardable CoW write-overlay.
        // Pin `rodedb`'s MVCC shadow snapshot BEFORE live execution mutates `[store]` so
        // shadow v2 runs against the exact same pre-request database state as live v1!
        let shadow_pair = if (!is_mutating || self.store.is_some())
            && let Some(ref sh_slot) = snap.shadow_slot
        {
            let pre_shadow_tx = self.store.as_ref().map(|s| s.begin_tx(true));
            Some((
                Arc::clone(sh_slot),
                req.method().as_str().to_string(),
                req.uri().path().to_string(),
                req.clone(),
                pre_shadow_tx,
            ))
        } else {
            None
        };

        let (mut handled_resp, _) = self
            .run_on_slot(
                &selected_slot,
                req,
                client_ip,
                trusted_peer,
                tls,
                seq,
                idempotency_hdr.clone(),
                false,
                None,
            )
            .await;

        handled_resp.headers.insert(
            "x-bebox-cartridge-version",
            selected_slot.version_header.clone(),
        );

        // 4. Persist committed non-transient responses for future `Idempotency-Key` retries.
        let status_code = handled_resp.status.as_u16();
        if let (Some((m_str, p_str)), Some(idem_key)) = (mutating_meta, idempotency_hdr)
            && status_code < 500
            && !matches!(status_code, 401 | 403 | 429)
        {
            let mut hdr_pairs = Vec::new();
            for (k, v) in &handled_resp.headers {
                if let Ok(s) = v.to_str() {
                    hdr_pairs.push((k.as_str().to_string(), s.to_string()));
                }
            }
            let row = StoredHttpRow {
                status: status_code,
                headers: hdr_pairs,
                body: handled_resp.body.to_vec(),
                stored_at_ms: self.clock.now_ms(),
            };
            let sys = Arc::clone(&self.system_db);
            let _ = run_blocking_io(move || sys.put_idempotent(&m_str, &p_str, &idem_key, row));
        }

        // 5. Live in-process shadow execution against staged Cartridge version
        //    (read-only for `[db]`, write-capable CoW overlay for `[store]`).
        //    If a mutating route touches `[db]` (`dimedb`), skip recording a spurious
        //    500 mismatch since `[db]` mutations are intentionally blocked in shadow mode.
        if let Some((shadow, m_str, p_str, s_req, pre_shadow_tx)) = shadow_pair {
            let shadow_id = Some(format!("shadow-{seq}"));
            let (s_resp, blocked_by_db) = self
                .run_on_slot(
                    &shadow,
                    s_req,
                    client_ip,
                    trusted_peer,
                    tls,
                    seq,
                    shadow_id,
                    true,
                    pre_shadow_tx,
                )
                .await;
            if !blocked_by_db {
                let report = ShadowReport {
                    method: m_str,
                    path: p_str,
                    active_version: selected_slot.version,
                    shadow_version: shadow.version,
                    active_status: handled_resp.status.as_u16(),
                    shadow_status: s_resp.status.as_u16(),
                    body_match: handled_resp.body == s_resp.body,
                };
                self.shadow_reports.lock().unwrap().push(report);
            }
        }

        handled_resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_on_slot(
        self: &Arc<Self>,
        slot: &Arc<CartridgeSlot>,
        req: http::Request<Bytes>,
        client_ip: IpAddr,
        trusted_peer: bool,
        tls: bool,
        seq: u64,
        explicit_id: Option<String>,
        shadow_mode: bool,
        pre_shadow_tx: Option<AppTx>,
    ) -> (HandledResponse, bool) {
        let shadow_blocked_by_db = Arc::new(AtomicBool::new(false));
        let host = RequestHost {
            engine: Arc::clone(self),
            slot: Arc::clone(slot),
            seq,
            explicit_id,
            trusted_peer,
            tls,
            read_set: OnceLock::new(),
            read_seq: AtomicU64::new(0),
            store_read_seq: AtomicU64::new(0),
            steps: Mutex::new(Vec::new()),
            logs: OnceLock::new(),
            shadow_mode,
            shadow_blocked_by_db: Arc::clone(&shadow_blocked_by_db),
            shadow_tx: Arc::new(Mutex::new(pre_shadow_tx)),
        };

        let handled = slot.router.handle(&host, req, client_ip).await;
        let (resp_parts, resp_body) = handled.response.into_parts();
        let body_out = match resp_body {
            Body::Empty => Bytes::new(),
            Body::Bytes(b) => b,
            Body::Host(b) => b,
        };

        let steps_out = if self.dev {
            std::mem::take(&mut *host.steps.lock().unwrap())
        } else {
            Vec::new()
        };
        let read_set_out = host
            .read_set
            .get()
            .map(|rs| rs.lock().unwrap().clone())
            .unwrap_or_default();
        let logs_out = host
            .logs
            .get()
            .map(|l| l.lock().unwrap().clone())
            .unwrap_or_default();

        (
            HandledResponse {
                status: resp_parts.status,
                headers: resp_parts.headers,
                body: body_out,
                route: handled.route,
                steps: steps_out,
                read_set: read_set_out,
                logs: logs_out,
                cartridge_version: slot.version,
            },
            shadow_blocked_by_db.load(Ordering::Acquire),
        )
    }

    #[inline]
    fn check_revoked_credential(
        &self,
        headers: &http::HeaderMap,
    ) -> Option<bebox_core::RevocationRow> {
        if let Some(val) = headers.get("x-api-key").and_then(|v| v.to_str().ok())
            && let Some(row) = self.system_db.is_revoked(val)
        {
            return Some(row);
        }
        if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
            let token = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
                .unwrap_or(auth);
            if let Some(row) = self.system_db.is_revoked(token) {
                return Some(row);
            }
        }
        None
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_js_or_ts(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
}

fn reconcile_all_projections(
    db: &AppDb,
    store: &AppStore,
    projections: &[StoreProjectionConfig],
) {
    let target_seq = db.published_seq();
    for proj in projections {
        let proj_wm_key = format!("dimedb_proj_seq:{}", proj.into_table);
        let proj_wm = store.get_watermark(&proj_wm_key).unwrap_or(0);
        // Reconcile if dimedb has commits past this projection's watermark (or on lag/initial sync).
        if target_seq > 0 && proj_wm >= target_seq {
            continue;
        }
        let mut live_rows: Vec<(Value, Value)> = Vec::new();
        let mut after: Option<Value> = None;
        let mut scan_ok = true;
        loop {
            match db.list_json(&proj.from_db_table, after.as_ref(), 500) {
                Ok(page) => {
                    if let Some(arr) = page.get("rows").and_then(Value::as_array) {
                        for entry in arr {
                            if let (Some(k), Some(r)) = (entry.get("key"), entry.get("row")) {
                                live_rows.push((k.clone(), r.clone()));
                            }
                        }
                    }
                    match page.get("next_cursor") {
                        Some(c) if !c.is_null() => after = Some(c.clone()),
                        _ => break,
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        table = %proj.from_db_table,
                        error = %e,
                        "failed scanning dimedb table for rodedb projection backfill"
                    );
                    scan_ok = false;
                    break;
                }
            }
        }
        if scan_ok
            && (!live_rows.is_empty() || target_seq > 0)
            && let Err(e) = store.reconcile_projection_table(proj, &live_rows, target_seq)
        {
            tracing::warn!(
                into_table = %proj.into_table,
                error = %e,
                "failed reconciling dimedb -> rodedb projection"
            );
        }
    }
}

/// Per-request capability host passed into Tier 1/2/3 handlers.
struct RequestCapHost {
    engine: Arc<BeboxEngine>,
    slot: Arc<CartridgeSlot>,
    request_id: String,
    read_set: Arc<Mutex<ReadSet>>,
    logs: Arc<Mutex<Vec<(String, String)>>>,
    shadow_mode: bool,
    shadow_blocked_by_db: Arc<AtomicBool>,
    open_txs: Mutex<BTreeMap<u64, AppTx>>,
    shadow_tx: Arc<Mutex<Option<AppTx>>>,
    shadow_tx_ids: Mutex<BTreeSet<u64>>,
    next_tx_id: AtomicU64,
}

impl BoxHost for RequestCapHost {
    fn db_get(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        let db = self
            .engine
            .db
            .as_ref()
            .ok_or_else(|| "no [db] configured in bebox.toml".to_string())?;
        self.read_set.lock().unwrap().record_row(table, key);
        db.get_json(table, key)
    }

    fn db_list(
        &self,
        table: &str,
        after: Option<&Value>,
        limit: usize,
    ) -> Result<Value, String> {
        let db = self
            .engine
            .db
            .as_ref()
            .ok_or_else(|| "no [db] configured in bebox.toml".to_string())?;
        self.read_set.lock().unwrap().record_table_scan(table);
        db.list_json(table, after, limit)
    }

    fn db_find(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String> {
        let db = self
            .engine
            .db
            .as_ref()
            .ok_or_else(|| "no [db] configured in bebox.toml".to_string())?;
        self.read_set.lock().unwrap().record_table_scan(table);
        db.find_json(table, index, value, limit)
    }

    fn db_call(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_db.store(true, Ordering::Release);
            return Err("shadow execution may not mutate dimedb state".to_string());
        }
        let db = self
            .engine
            .db
            .as_ref()
            .ok_or_else(|| "no [db] configured in bebox.toml".to_string())?;
        let res = db.call_json(command, request_id, args)?;
        if self.engine.cache.has_tracked_deps()
            && res.get("outcome").and_then(Value::as_str) == Some("done")
            && let Some(obj) = args.as_object()
        {
            for table in &db.schema().tables {
                for val in obj.values() {
                    if val.is_number() || val.is_string() {
                        self.engine.cache.invalidate_row(&table.name, val);
                    }
                }
            }
        }
        Ok(res)
    }

    fn db_lookup(&self, request_id: u128) -> Result<Value, String> {
        let db = self
            .engine
            .db
            .as_ref()
            .ok_or_else(|| "no [db] configured in bebox.toml".to_string())?;
        db.lookup_json(request_id)
    }

    fn store_query(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        let store = self
            .engine
            .store
            .as_ref()
            .ok_or_else(|| "no [store] configured in bebox.toml".to_string())?;
        if self.shadow_mode {
            let mut guard = self.shadow_tx.lock().unwrap();
            let tx = guard.get_or_insert_with(|| store.begin_tx(true));
            let res = run_blocking_io(|| tx.query_sql_json(sql, params))?;
            let rode_rs = tx.read_set();
            merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rode_rs);
            return Ok(res);
        }
        let rep = self.engine.store_replicator().map(|r| r.as_ref());
        let (res, rode_rs, touched) =
            run_blocking_io(|| store.run_sql_json_replicated(sql, params, false, rep))?;
        merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rode_rs);
        if !touched.is_empty() && self.engine.cache.has_tracked_deps() {
            self.engine.cache.invalidate_store_change(&touched);
        }
        Ok(res)
    }

    fn store_exec(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        self.store_query(sql, params)
    }

    fn store_tx_begin(&self) -> Result<u64, String> {
        let store = self
            .engine
            .store
            .as_ref()
            .ok_or_else(|| "no [store] configured in bebox.toml".to_string())?;
        let id = self.next_tx_id.fetch_add(1, Ordering::Relaxed);
        if self.shadow_mode {
            // Share one CoW shadow overlay across all `store.query`, `store.exec`,
            // and `store.tx` operations within the same shadow request so writes
            // inside `tx` remain visible to subsequent reads in that shadow request.
            let mut guard = self.shadow_tx.lock().unwrap();
            let _ = guard.get_or_insert_with(|| store.begin_tx(true));
            self.shadow_tx_ids.lock().unwrap().insert(id);
            return Ok(id);
        }
        if let Some(rep) = self.engine.store_replicator() {
            run_blocking_io(|| rep.read_barrier())?;
        }
        let tx = store.begin_tx(false);
        self.open_txs.lock().unwrap().insert(id, tx);
        Ok(id)
    }

    fn store_tx_query(&self, tx_id: u64, sql: &str, params: &[Value]) -> Result<Value, String> {
        if self.shadow_mode {
            if !self.shadow_tx_ids.lock().unwrap().contains(&tx_id) {
                return Err(format!("unknown or closed store tx `{tx_id}`"));
            }
            let mut guard = self.shadow_tx.lock().unwrap();
            let tx = guard
                .as_mut()
                .ok_or_else(|| format!("unknown or closed store tx `{tx_id}`"))?;
            return run_blocking_io(|| tx.query_sql_json(sql, params));
        }
        let mut guard = self.open_txs.lock().unwrap();
        let tx = guard
            .get_mut(&tx_id)
            .ok_or_else(|| format!("unknown or closed store tx `{tx_id}`"))?;
        run_blocking_io(|| tx.query_sql_json(sql, params))
    }

    fn store_tx_commit(&self, tx_id: u64) -> Result<Value, String> {
        if self.shadow_mode {
            if !self.shadow_tx_ids.lock().unwrap().remove(&tx_id) {
                return Err(format!("unknown or closed store tx `{tx_id}`"));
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
            .ok_or_else(|| format!("unknown or closed store tx `{tx_id}`"))?;
        let touched = tx.pending_write_keys();
        if touched.is_empty() {
            let rs = tx.read_set();
            merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
            return Ok(json!({ "committed": true, "seq": 0 }));
        }
        if let Some(rep) = self.engine.store_replicator() {
            let (frame, rs) = run_blocking_io(|| tx.prepare_replication_frame())?;
            let raft_index = if frame.is_empty() {
                0
            } else {
                run_blocking_io(|| rep.propose_store_frame(frame))?
            };
            merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
            if self.engine.cache.has_tracked_deps() {
                self.engine.cache.invalidate_store_change(&touched);
            }
            return Ok(json!({ "committed": true, "raft_index": raft_index }));
        }
        let (seq, rs) = run_blocking_io(|| tx.commit())?;
        merge_rode_read_set(&mut self.read_set.lock().unwrap(), &rs);
        if self.engine.cache.has_tracked_deps() {
            self.engine
                .cache
                .invalidate_store_change_at_seq(seq, &touched);
        }
        Ok(json!({ "committed": true, "seq": seq }))
    }

    fn store_tx_rollback(&self, tx_id: u64) -> Result<(), String> {
        if self.shadow_mode {
            self.shadow_tx_ids.lock().unwrap().remove(&tx_id);
            *self.shadow_tx.lock().unwrap() = None;
            return Ok(());
        }
        let _ = self.open_txs.lock().unwrap().remove(&tx_id);
        Ok(())
    }

    fn multi_commit(
        &self,
        db_command: &str,
        request_id: u128,
        db_args: &Value,
        store_sql: &str,
        store_params: &[Value],
    ) -> Result<Value, String> {
        if self.shadow_mode {
            self.shadow_blocked_by_db.store(true, Ordering::Release);
            return Err("shadow execution may not invoke multi_commit".to_string());
        }
        let db = self
            .engine
            .db
            .as_ref()
            .ok_or_else(|| "multi_commit requires [db] configured in bebox.toml".to_string())?;
        let store = self
            .engine
            .store
            .as_ref()
            .ok_or_else(|| "multi_commit requires [store] configured in bebox.toml".to_string())?;

        if let Some(rep) = self.engine.store_replicator() {
            // Ensure local store snapshot reflects latest Raft commits before preparing frame.
            run_blocking_io(|| rep.read_barrier())?;
            let (store_res, frame) =
                run_blocking_io(|| store.prepare_sql_frame(store_sql, store_params))?;
            let (raft_index, db_res) = run_blocking_io(|| {
                rep.propose_multi_commit(db_command, request_id, db_args, frame)
            })?;
            let committed = db_res.get("outcome").and_then(Value::as_str) == Some("done");
            if committed && self.engine.cache.has_tracked_deps() {
                if let Some(obj) = db_args.as_object() {
                    for table in &db.schema().tables {
                        for val in obj.values() {
                            if val.is_number() || val.is_string() {
                                self.engine.cache.invalidate_row(&table.name, val);
                            }
                        }
                    }
                }
            }
            return Ok(json!({
                "committed": committed,
                "raft_index": raft_index,
                "db": db_res,
                "store": if committed { store_res } else { Value::Null },
            }));
        }

        // Single-node atomic orchestration: validate/prepare store frame first, execute dimedb
        // command, and apply store frame only if dimedb accepted the command.
        let (store_res, frame) =
            run_blocking_io(|| store.prepare_sql_frame(store_sql, store_params))?;
        let db_res = db.call_json(db_command, request_id, db_args)?;
        let committed = db_res.get("outcome").and_then(Value::as_str) == Some("done");
        if committed {
            if !frame.is_empty() {
                run_blocking_io(|| store.apply_replication_frame(0, &frame))?;
            }
            if self.engine.cache.has_tracked_deps()
                && let Some(obj) = db_args.as_object()
            {
                for table in &db.schema().tables {
                    for val in obj.values() {
                        if val.is_number() || val.is_string() {
                            self.engine.cache.invalidate_row(&table.name, val);
                        }
                    }
                }
            }
        }
        Ok(json!({
            "committed": committed,
            "raft_index": 0,
            "db": db_res,
            "store": if committed { store_res } else { Value::Null },
        }))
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

        // Host trampoline: unlock the PKU memory domain briefly to read outbound
        // credentials, execute the call, and automatically re-lock before returning
        // to the caller (even across panics).
        self.engine.pku.with_domain_unlocked(|| {
            let vault = self.engine.pku.read_all_secrets();
            let mut injected = BTreeMap::new();
            for (k, v) in &svc.headers {
                let resolved = vault
                    .get(&format!("{}:{k}", req.service))
                    .cloned()
                    .unwrap_or_else(|| v.clone());
                injected.insert(k.clone(), resolved);
            }
            self.engine.outbound.execute(&svc.url, &injected, &req)
        })
    }

    fn call_fn(&self, name: &str, args: &Value) -> Result<Value, String> {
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
            auth: Value::Null,
            context: Map::new(),
        };

        let sub_cap: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(&self.engine),
            slot: Arc::clone(&self.slot),
            request_id: self.request_id.clone(),
            read_set: Arc::clone(&self.read_set),
            logs: Arc::clone(&self.logs),
            shadow_mode: self.shadow_mode,
            shadow_blocked_by_db: Arc::clone(&self.shadow_blocked_by_db),
            open_txs: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::clone(&self.shadow_tx),
            shadow_tx_ids: Mutex::new(BTreeSet::new()),
            next_tx_id: AtomicU64::new(1),
        });

        let resp = self
            .slot
            .dispatch_handler_sync(
                &func.handler,
                &sub_req,
                sub_cap,
                &self.engine.native,
                &self.engine.pku,
            )
            .map_err(|e| e.to_string())?;
        if resp.status >= 400 {
            return Err(format!("function `{name}` returned status {}", resp.status));
        }
        Ok(resp.json.unwrap_or_else(|| {
            resp.text.map(Value::String).unwrap_or(Value::Null)
        }))
    }

    fn now_ms(&self) -> u64 {
        self.engine.clock.now_ms()
    }

    fn rand_u64(&self) -> u64 {
        self.engine.rng.next_u64()
    }

    fn journal_get(&self, request_id: &str, step_key: &str) -> Option<Value> {
        self.engine.journal.get(request_id, step_key)
    }

    fn journal_put(&self, request_id: &str, step_key: &str, value: &Value) {
        if !self.shadow_mode {
            let val = value.clone();
            run_blocking_io(|| self.engine.journal.put(request_id, step_key, val));
        }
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

/// Per-request adapter implementing `unsworn_core::pipeline::Host`.
///
/// Allocates zero `Arc<Mutex<...>>` or formatted step strings on static routes
/// and `ReadSetCache` hits; lazily initializes handler capability tracking only
/// when a handler actually executes.
struct RequestHost {
    engine: Arc<BeboxEngine>,
    slot: Arc<CartridgeSlot>,
    seq: u64,
    explicit_id: Option<String>,
    trusted_peer: bool,
    tls: bool,
    read_set: OnceLock<Arc<Mutex<ReadSet>>>,
    read_seq: AtomicU64,
    store_read_seq: AtomicU64,
    steps: Mutex<Vec<String>>,
    logs: OnceLock<Arc<Mutex<Vec<(String, String)>>>>,
    shadow_mode: bool,
    shadow_blocked_by_db: Arc<AtomicBool>,
    shadow_tx: Arc<Mutex<Option<AppTx>>>,
}

impl RequestHost {
    #[inline]
    fn ensure_read_set(&self) -> Arc<Mutex<ReadSet>> {
        Arc::clone(self.read_set.get_or_init(|| {
            if let Some(ref db) = self.engine.db {
                self.read_seq.store(db.published_seq(), Ordering::Release);
            }
            if let Some(ref store) = self.engine.store {
                self.store_read_seq
                    .store(store.published_seq(), Ordering::Release);
            }
            Arc::new(Mutex::new(ReadSet::default()))
        }))
    }

    #[inline]
    fn ensure_logs(&self) -> Arc<Mutex<Vec<(String, String)>>> {
        Arc::clone(self.logs.get_or_init(|| Arc::new(Mutex::new(Vec::new()))))
    }
}

impl PipelineHost for RequestHost {
    type RequestBody = Bytes;
    type ResponseBody = Bytes;
    type Store = RequestStore;

    #[inline]
    fn store(&self) -> Self::Store {
        let rseq = self.read_seq.load(Ordering::Acquire);
        let store_rseq = self.store_read_seq.load(Ordering::Acquire);
        if self.shadow_mode {
            // Shadow requests bypass the live HTTP cache so they always execute the
            // staged cartridge code and never pollute production cache entries.
            let clock = Arc::clone(&self.engine.clock);
            ReadSetCache::new_with_clock(Arc::new(move || clock.now_ms()))
                .for_request_opt_seqs(self.read_set.get().cloned(), rseq, store_rseq)
        } else {
            self.engine.cache.for_request_opt_seqs(
                self.read_set.get().cloned(),
                rseq,
                store_rseq,
            )
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.engine.clock.now_ms()
    }

    #[inline]
    fn monotonic(&self) -> Duration {
        self.engine.clock.monotonic()
    }

    #[inline]
    fn dev(&self) -> bool {
        self.engine.dev
    }

    async fn read_body(&self, body: Self::RequestBody, max: u64) -> Result<Bytes, Problem> {
        if body.len() as u64 > max {
            return Err(Problem::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload too large",
            ));
        }
        Ok(body)
    }

    fn limit_body(&self, body: Self::RequestBody, _max: u64) -> Self::RequestBody {
        body
    }

    async fn collect(
        &self,
        body: Self::ResponseBody,
        limit: usize,
    ) -> Result<Bytes, Self::ResponseBody> {
        if body.len() <= limit {
            Ok(body)
        } else {
            Err(body)
        }
    }

    async fn call(
        &self,
        handler: &HandlerRef,
        request: unsworn_proto::Request,
        body: Body<Self::RequestBody>,
        _deadline: Deadline,
    ) -> Result<Reply<Self::ResponseBody>, CallError> {
        let body_val = if let Some(j) = &request.json {
            j.to_value()
        } else if let Some(t) = &request.text {
            Value::String(t.clone())
        } else {
            let raw = match body {
                Body::Empty => Bytes::new(),
                Body::Bytes(b) | Body::Host(b) => b,
            };
            if raw.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&raw)
                    .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).to_string()))
            }
        };

        let auth = request.context.get("auth").cloned().unwrap_or(Value::Null);
        let req_id = self
            .explicit_id
            .clone()
            .unwrap_or_else(|| format!("req-{}", self.seq));

        let hreq = HandlerRequest {
            request_id: req_id.clone(),
            method: request.method,
            path: request.path,
            params: request.params,
            query: request.query,
            headers: request.headers,
            body: body_val,
            auth,
            context: request.context,
        };

        let cap_host: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(&self.engine),
            slot: Arc::clone(&self.slot),
            request_id: req_id,
            read_set: self.ensure_read_set(),
            logs: self.ensure_logs(),
            shadow_mode: self.shadow_mode,
            shadow_blocked_by_db: Arc::clone(&self.shadow_blocked_by_db),
            open_txs: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::clone(&self.shadow_tx),
            shadow_tx_ids: Mutex::new(BTreeSet::new()),
            next_tx_id: AtomicU64::new(1),
        });

        // On multi-threaded Tokio runtimes (`bebox serve`, `boxc`, `bebox-bench`),
        // execute Tier 1/2 handlers directly inline (~50 ns native dispatch, zero
        // `spawn_blocking` thread-hop overhead; blocking I/O enters `block_in_place`).
        // On single-threaded `#[tokio::test]` runtimes, fall back to `spawn_blocking`.
        let on_multi_thread = tokio::runtime::Handle::try_current()
            .map(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
            .unwrap_or(false);

        let hresp = if on_multi_thread && !self.slot.workers.handles_file(&handler.file) {
            self.slot.dispatch_handler_sync(
                handler,
                &hreq,
                cap_host,
                &self.engine.native,
                &self.engine.pku,
            )?
        } else {
            let slot = Arc::clone(&self.slot);
            let native = Arc::clone(&self.engine.native);
            let pku = Arc::clone(&self.engine.pku);
            let handler_owned = handler.clone();
            tokio::task::spawn_blocking(move || {
                slot.dispatch_handler_sync(&handler_owned, &hreq, cap_host, &native, &pku)
            })
            .await
            .map_err(|e| CallError::WorkerFailed(format!("handler task panicked: {e}")))??
        };

        let mut proto_resp = unsworn_proto::Response::new(request.id, hresp.status);
        for (k, v) in hresp.headers {
            proto_resp.headers.insert(k, HeaderValues::One(v));
        }
        if let Some(j) = hresp.json {
            proto_resp.json = Some(ProtoJson::Value(j));
        } else if let Some(t) = hresp.text {
            proto_resp.text = Some(t);
        }

        Ok(Reply::Response {
            response: proto_resp,
            body: Body::Empty,
        })
    }

    async fn proxy(
        &self,
        request: ProxyRequest<Self::RequestBody>,
    ) -> PipelineResponse<Self::ResponseBody> {
        use unsworn_core::pipeline::problem_response;
        use unsworn_core::pipeline::proxy::{
            ForwardInfo, forward_context, response_headers, rewrite, rewrite_to,
        };
        use unsworn_core::project::Target;

        let (mut parts, body_enum) = request.request.into_parts();
        let body_bytes = match body_enum {
            Body::Empty => Bytes::new(),
            Body::Bytes(b) | Body::Host(b) => b,
        };

        let req_id_hdr = self
            .explicit_id
            .as_deref()
            .and_then(|s| http::HeaderValue::from_str(s).ok())
            .or_else(|| http::HeaderValue::from_str(&format!("req-{}", self.seq)).ok());
        let info = ForwardInfo {
            client_ip: request.client_ip,
            tls: self.tls,
            request_id: req_id_hdr,
            trusted_peer: self.trusted_peer,
        };

        // Support both direct upstream URLs (`proxy = "https://..."`) and `[workers.<name>]` HTTP servers.
        let upstream_label = match &request.proxy.runtime {
            Some(rt_name) => {
                let worker_url = self
                    .slot
                    .compiled
                    .workers
                    .get(rt_name)
                    .and_then(|w| w.url.as_deref());
                let Some(url) = worker_url else {
                    return problem_response(Problem::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("runtime `{rt_name}` has no HTTP `url` configured"),
                    ));
                };
                let trimmed = url.trim_end_matches('/');
                if let Err(p) = rewrite_to(&request.proxy, &Target::Url, trimmed, &mut parts, &info)
                {
                    return problem_response(p);
                }
                trimmed.to_string()
            }
            None => match rewrite(&request.proxy, &mut parts, &info) {
                Ok(idx) => request.proxy.upstreams[idx].clone(),
                Err(p) => return problem_response(p),
            },
        };

        forward_context(&mut parts.headers, &request.context, &request.proxy);
        let outbound_req = http::Request::from_parts(parts, body_bytes);
        let timeout = request
            .deadline
            .0
            .saturating_sub(self.monotonic())
            .clamp(Duration::from_millis(100), Duration::from_secs(60));

        match self.engine.outbound.proxy_raw(outbound_req, timeout).await {
            Ok(resp) => {
                let (mut rparts, rbytes) = resp.into_parts();
                response_headers(&mut rparts.headers, rparts.version);
                let body = if rbytes.is_empty() {
                    Body::Empty
                } else {
                    Body::Bytes(rbytes)
                };
                http::Response::from_parts(rparts, body)
            }
            Err(e) => {
                let detail = if self.engine.dev {
                    format!("the upstream at {upstream_label} couldn't be reached: {e}")
                } else {
                    format!("the upstream at {upstream_label} couldn't be reached")
                };
                problem_response(Problem::new(StatusCode::BAD_GATEWAY, detail))
            }
        }
    }

    async fn serve_static(&self, request: StaticRequest) -> PipelineResponse<Self::ResponseBody> {
        serve_static_asset(&self.slot.static_assets, request)
    }

    async fn fetch(
        &self,
        request: http::Request<Bytes>,
        timeout: Duration,
        limit: usize,
    ) -> Result<http::Response<Bytes>, FetchError> {
        self.engine.outbound.fetch_raw(request, timeout, limit).await
    }

    async fn timeout<F>(&self, _timeout: Duration, future: F) -> Option<F::Output>
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        Some(future.await)
    }

    #[inline]
    fn step(&self, step: Step<'_>) {
        if self.engine.dev {
            self.steps.lock().unwrap().push(format!("{step:?}"));
        }
    }

    async fn background(&self, future: impl std::future::Future<Output = ()> + Send + 'static) {
        future.await;
    }
}
