//! Unified `BeboxEngine` wiring `unsworn-core`, embedded `dimedb`, `SystemDb`,
//! `ReadSetCache`, `DurableJournal`, Tier 0 fused DB, Tier 1A Wasmtime, Tier 1B
//! QuickJS-NG, Tier 2 native Rust, and hot-swappable versioned [`CartridgeSlot`]s
//! inside one live stateful binary.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bebox_abi::{
    BoxHost, Cartridge, CartridgeOp, HandlerRequest, HandlerResponse, OutboundRequest,
    OutboundResponse, OutboundStreamMeta, ReadSet, ShadowReport, WORKFLOW_SUSPEND_MARKER,
    decode_base64, encode_base64,
};
#[cfg(feature = "sql")]
use bebox_core::config::check_sql_schema_safety;
use bebox_core::config::{
    AdminConfig, BlobBucketConfig, BranchesConfig, CartridgeSource, CompiledBebox, ProjectSource,
    SqlMirrorConfig, StreamRoute, WorkerConfig, check_plan_safety, compile_project,
    discover_js_module_graph, pack_cartridge, resolve_project_path, split_handler_ref,
};
use bebox_core::{
    DurableJournal, JobRow, JobStatus, MAX_STORED_CARTRIDGES, ReadSetCache, RequestStore,
    StoredHttpRow, SystemDb, WorkflowRow, WorkflowStatus, encode_composite_key,
    select_evictable_cartridges,
};
use bytes::Bytes;
#[cfg(feature = "state")]
use dimedb::Options;
use dimedb::disk::Dir;
#[cfg(feature = "state")]
use dimedb_wasm::WasmConfig;
#[cfg(all(feature = "cluster", feature = "state"))]
use dimedb_wasm::dynamic::DynamicClusterNode;
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::{DynamicChangeEvent, DynamicEngine, DynamicSchema};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use unsworn_core::pipeline::{
    Body, CallError, ClientIp, Deadline, FetchError, Host as PipelineHost, KeyCache, Problem,
    ProxyRequest, Reply, Response as PipelineResponse, Router, StaticRequest, Step,
};
use unsworn_core::policy::HandlerRef;
use unsworn_core::project::Action;
use unsworn_core::store::{CachedResponse, RateLimiter, ResponseCache, StoreError};
use unsworn_proto::{HeaderValues, Json as ProtoJson};

use crate::branch::{
    BeboxBranch, BranchManager, BranchOutboundPolicy, BranchOutbox, BranchRecordedJob,
    BranchRecordedOutbound, BranchRecordedWorkflow, BranchStoredResponse, BranchSummary,
    CreateBranchRequest, OverlayProjectSource,
};
#[cfg(feature = "state")]
use crate::branch::{FusedStateBranch, StateBranch};
use crate::js::{BranchJsPool, JsHandlerConfig, JsHandlerRuntime};
use crate::native::NativeHandlerRuntime;
use crate::object_store::{ObjectStore, build_blob_store};
use crate::pku::PkuVault;
use crate::sql_bridge::{
    AppSql, AppTx, OutboxEntry, SqlReplicator, SqlStreamEvent, SqlWalFrame, merge_rode_read_set,
};
use crate::static_files::{StaticAssetSource, StaticStreamBody, serve_static_asset};
use crate::wasm::{BranchWasmPool, PRECOMPILED_WASM_MAGIC, WasmHandlerConfig, WasmHandlerRuntime};
use crate::worker::WorkerRuntime;

const MAX_CALL_DEPTH: u32 = 16;
const MAX_SHADOW_REPORTS: usize = 1024;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 256;
pub const MAX_ACTIVE_SSE_STREAMS: usize = 1024;
pub const DEFAULT_MAX_SSE_STREAMS_PER_IP: usize = 32;

#[derive(Default)]
struct SseStreamTracker {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// RAII permit representing one active SSE connection counted toward both the global
/// ([`MAX_ACTIVE_SSE_STREAMS`]) and per-IP concurrent SSE stream limits.
///
/// Dropping the permit automatically releases the global and per-IP slots.
pub struct StreamPermit {
    engine: Arc<BeboxEngine>,
    ip: IpAddr,
}

impl std::fmt::Debug for StreamPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamPermit")
            .field("ip", &self.ip)
            .finish()
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut guard = self.engine.stream_tracker.lock().unwrap();
        guard.total = guard.total.saturating_sub(1);
        if let Some(cnt) = guard.per_ip.get_mut(&self.ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.per_ip.remove(&self.ip);
            }
        }
    }
}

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

/// OS CSPRNG-backed random number generator for production (`bebox-sim` uses `SimRng`).
pub struct SystemRng {
    urandom: Mutex<Option<std::fs::File>>,
}

impl SystemRng {
    pub fn new() -> Self {
        let f = std::fs::File::open("/dev/urandom").ok();
        Self {
            urandom: Mutex::new(f),
        }
    }

    pub fn fill_bytes(&self, out: &mut [u8]) {
        #[cfg(target_os = "linux")]
        {
            let rc =
                unsafe { libc::getrandom(out.as_mut_ptr() as *mut libc::c_void, out.len(), 0) };
            if rc == out.len() as isize {
                return;
            }
        }
        use std::io::Read as _;
        if let Ok(mut g) = self.urandom.lock()
            && let Some(ref mut f) = *g
            && f.read_exact(out).is_ok()
        {
            return;
        }
        // Emergency fallback open if handle was absent.
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(out).is_ok()
        {
            return;
        }
        panic!("OS CSPRNG (/dev/urandom / getrandom) unavailable");
    }
}

impl Default for SystemRng {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxRng for SystemRng {
    fn next_u64(&self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }
}

/// Pull-based byte stream for streaming `[outbound.*]` HTTP responses (`ctx.fetchStream`).
pub trait OutboundByteStream: Send {
    fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String>;
}

/// Simple in-memory byte stream adapter used by mock/deterministic outbound executors.
pub struct BufferedByteStream {
    data: Vec<u8>,
    pos: usize,
}

impl BufferedByteStream {
    pub fn new(data: Vec<u8>) -> Self {
        Self { data, pos: 0 }
    }
}

impl OutboundByteStream for BufferedByteStream {
    fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let cap = max_bytes.max(1);
        let end = (self.pos + cap).min(self.data.len());
        let chunk = self.data[self.pos..end].to_vec();
        self.pos = end;
        Ok(Some(chunk))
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

    fn execute_with_limits(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
        _timeout: Duration,
        _max_response: usize,
    ) -> Result<OutboundResponse, String> {
        // Validate target path & strip forbidden headers before delegating to executors
        // (including `MockOutbound` in `bebox-sim`).
        let mut clean_req = req.clone();
        let (_, hdrs) = crate::outbound::validate_outbound_target_and_headers(
            service_url,
            injected_headers,
            req,
        )?;
        clean_req.headers.clear();
        for (k, v) in &hdrs {
            if !injected_headers
                .keys()
                .any(|ik| ik.eq_ignore_ascii_case(k.as_str()))
                && let Ok(s) = v.to_str()
            {
                clean_req
                    .headers
                    .insert(k.as_str().to_string(), s.to_string());
            }
        }
        self.execute(service_url, injected_headers, &clean_req)
    }

    /// Executes a batch of outbound requests concurrently where supported (default: sequential).
    #[allow(clippy::type_complexity)]
    fn execute_all(
        &self,
        items: Vec<(
            String,
            BTreeMap<String, String>,
            OutboundRequest,
            Duration,
            usize,
        )>,
    ) -> Result<Vec<OutboundResponse>, String> {
        let mut out = Vec::with_capacity(items.len());
        for (url, hdrs, req, timeout, max_resp) in items {
            out.push(self.execute_with_limits(&url, &hdrs, &req, timeout, max_resp)?);
        }
        Ok(out)
    }

    /// Opens a streaming outbound HTTP response returning `(status, headers, byte_stream)`.
    #[allow(clippy::type_complexity)]
    fn execute_stream(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
        timeout: Duration,
    ) -> Result<(u16, BTreeMap<String, String>, Box<dyn OutboundByteStream>), String> {
        let resp = self.execute_with_limits(
            service_url,
            injected_headers,
            req,
            timeout,
            16 * 1024 * 1024,
        )?;
        let bytes = if let Some(ref b64) = resp.body_base64 {
            decode_base64(b64)?
        } else if let Some(s) = resp.body.as_str() {
            s.as_bytes().to_vec()
        } else if resp.body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&resp.body).map_err(|e| e.to_string())?
        };
        Ok((
            resp.status,
            resp.headers,
            Box::new(BufferedByteStream::new(bytes)),
        ))
    }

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
#[cfg(feature = "state")]
pub trait FusedStateBackend: Send + Sync {
    fn schema(&self) -> &DynamicSchema;
    fn published_seq(&self) -> u64;
    fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String>;
    fn list_json(&self, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String>;
    fn find_json(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String>;
    fn call_json(&self, command: &str, request_id: u128, args: &Value) -> Result<Value, String>;
    fn lookup_json(&self, request_id: u128) -> Result<Value, String>;
    fn spawn_change_forwarder(
        &self,
        cache: Arc<ReadSetCache>,
        tx: broadcast::Sender<DynamicChangeEvent>,
    ) -> Result<(), String>;
    /// Forks an ephemeral Copy-on-Write branch over this fused state backend.
    fn fork_branch(&self) -> Result<Box<dyn FusedStateBranch>, String> {
        Err("fused state backend does not implement CoW branching".to_string())
    }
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
    pub max_body_bytes: usize,
    /// When set (candidate branch Cartridges with unique monotonic version IDs),
    /// removes `v{version}:...` secrets from `PkuVault` when the last `Arc<CartridgeSlot>` drops.
    pku_cleanup: Option<Arc<PkuVault>>,
}

impl Drop for CartridgeSlot {
    fn drop(&mut self) {
        if let Some(ref pku) = self.pku_cleanup {
            pku.remove_version(self.version);
        }
    }
}

struct PkuVersionRollbackGuard<'a> {
    pku: &'a PkuVault,
    version: u64,
    armed: bool,
}

impl Drop for PkuVersionRollbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pku.remove_version(self.version);
        }
    }
}

fn zeroize_string(s: &mut String) {
    // SAFETY: Overwriting valid UTF-8 bytes with ASCII `0` preserves UTF-8 validity before clearing.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
    s.shrink_to_fit();
}

impl CartridgeSlot {
    fn build_from_source(
        source: &dyn ProjectSource,
        config_file: &str,
        version: u64,
        raft_index: u64,
        keys: Arc<KeyCache>,
        pku: &Arc<PkuVault>,
        seal_unversioned: bool,
    ) -> Result<Arc<Self>, String> {
        let mut compiled_raw = compile_project(source, config_file)?;
        // Seal `[outbound.*]` credential headers into the hardware PKU vault (`v{version}:...`)
        // and scrub plaintext secret strings out of `CompiledBebox` heap memory (`BBX-13`)!
        let mut vault_secrets = BTreeMap::new();
        if let Some(proj) = Arc::get_mut(&mut compiled_raw.unsworn_project) {
            for (svc_name, svc) in &mut proj.outbound {
                if let Some(svc_mut) = Arc::get_mut(svc) {
                    for (hdr, val) in &mut svc_mut.headers {
                        vault_secrets.insert(format!("v{version}:{svc_name}:{hdr}"), val.clone());
                        if seal_unversioned {
                            vault_secrets.insert(format!("{svc_name}:{hdr}"), val.clone());
                        }
                        zeroize_string(val);
                    }
                } else {
                    for (hdr, val) in &svc.headers {
                        vault_secrets.insert(format!("v{version}:{svc_name}:{hdr}"), val.clone());
                        if seal_unversioned {
                            vault_secrets.insert(format!("{svc_name}:{hdr}"), val.clone());
                        }
                    }
                }
            }
        }
        let has_versioned_secrets = !vault_secrets.is_empty();
        if has_versioned_secrets {
            zeroize_string(&mut compiled_raw.unsworn_toml);
            let upsert_res = pku.upsert_secrets(&vault_secrets);
            for v in vault_secrets.values_mut() {
                zeroize_string(v);
            }
            upsert_res?;
        }
        // If any subsequent step (handler compile, static load, etc.) fails on a
        // candidate Cartridge, immediately roll back its `v{version}:` PKU entries.
        let mut pku_rollback =
            (!seal_unversioned && has_versioned_secrets).then(|| PkuVersionRollbackGuard {
                pku: pku.as_ref(),
                version,
                armed: true,
            });

        let mut max_body = compiled_raw.unsworn_project.server.max_body;
        for route in &compiled_raw.unsworn_project.routes {
            if let Some(b) = route.low.max_body {
                max_body = max_body.max(b);
            }
            if let Some(b) = route.high.max_body {
                max_body = max_body.max(b);
            }
        }
        let max_body_bytes = usize::try_from(max_body)
            .unwrap_or(64 * 1024 * 1024)
            .clamp(64 * 1024, 64 * 1024 * 1024);

        let compiled = Arc::new(compiled_raw);
        let client_ip = ClientIp::new(&compiled.unsworn_project.server.trusted_proxies)?;
        let static_assets = Arc::new(StaticAssetSource::from_source(
            source,
            &compiled.unsworn_project,
        )?);
        let router = Arc::new(Router::new(Arc::clone(&compiled.unsworn_project), keys));
        let wasm = Arc::new(WasmHandlerRuntime::new(WasmHandlerConfig::default())?);
        let js = Arc::new(JsHandlerRuntime::new(JsHandlerConfig::default()));
        let workers = Arc::new(WorkerRuntime::from_configs_with_root(
            &compiled.workers,
            source.fs_root(),
        ));

        let mut handler_files = std::collections::BTreeSet::new();
        for route in &compiled.unsworn_project.routes {
            if let Action::Handler(h) = &route.action
                && !h.file.ends_with(".__sse")
                && !h.file.ends_with(".__ws")
                && !h.file.ends_with(".__br")
            {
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
        for job in &compiled.jobs {
            if let Ok((file, _)) = split_handler_ref(&job.handler) {
                handler_files.insert(file);
            }
        }
        for cron in &compiled.crons {
            if let Some(ref h) = cron.handler
                && let Ok((file, _)) = split_handler_ref(h)
            {
                handler_files.insert(file);
            }
        }
        for wf in &compiled.workflows {
            if let Ok((file, _)) = split_handler_ref(&wf.handler) {
                handler_files.insert(file);
            }
        }
        for ws in &compiled.ws_routes {
            let file = ws
                .handler
                .split_once('#')
                .map(|(f, _)| f.trim_start_matches("./").replace('\\', "/"))
                .unwrap_or_else(|| ws.handler.trim_start_matches("./").replace('\\', "/"));
            handler_files.insert(file);
        }

        let js_entries: BTreeSet<String> = handler_files
            .iter()
            .filter(|f| !workers.handles_file(f) && is_js_or_ts(f))
            .cloned()
            .collect();
        let discovered_js = discover_js_module_graph(source, &js_entries)?;
        handler_files.extend(discovered_js);

        let allow_aot = source.allows_embedded_aot();
        for file in handler_files {
            if workers.handles_file(&file) {
                continue;
            }
            if file.ends_with(".wasm") {
                let bytes = source
                    .read_bytes(&file)
                    .ok_or_else(|| format!("could not read Wasm handler `{file}`"))?;
                if allow_aot && bytes.starts_with(PRECOMPILED_WASM_MAGIC) {
                    // SAFETY: `source.allows_embedded_aot()` is true exclusively for `boxc`
                    // static binaries (`CartridgeSource::new_embedded`).
                    unsafe { wasm.register_embedded_aot(&file, &bytes) }?;
                } else {
                    wasm.register_module(&file, &bytes)?;
                }
            } else if is_js_or_ts(&file) || file.ends_with(".json") {
                let text = source
                    .read_text(&file)
                    .ok_or_else(|| format!("could not read JS/TS module `{file}`"))?;
                js.register_source(&file, text)?;
            }
        }

        let version_header = http::HeaderValue::from_str(&version.to_string())
            .unwrap_or_else(|_| http::HeaderValue::from_static("1"));

        if let Some(ref mut guard) = pku_rollback {
            guard.armed = false;
        }
        let pku_cleanup = (!seal_unversioned && has_versioned_secrets).then(|| Arc::clone(pku));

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
            max_body_bytes,
            pku_cleanup,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_handler_sync(
        &self,
        handler: &HandlerRef,
        req: &HandlerRequest,
        cap_host: Arc<dyn BoxHost>,
        native: &NativeHandlerRuntime,
        pku: &Arc<PkuVault>,
        shadow_mode: bool,
        allow_workers: bool,
        branch: Option<&BeboxBranch>,
        shadow_blocked_by_state: &AtomicBool,
        exec_timeout_ms: Option<u64>,
    ) -> Result<HandlerResponse, CallError> {
        let export_name = handler.name.as_deref().unwrap_or("handler");
        if self.workers.handles_file(&handler.file) {
            if shadow_mode {
                shadow_blocked_by_state.store(true, Ordering::Release);
                return Err(CallError::Handler(
                    "shadow execution may not invoke Tier 3 subprocess workers".to_string(),
                ));
            }
            if !allow_workers {
                return Err(CallError::Handler(
                    "ephemeral branch blocked Tier 3 subprocess worker (pass `allow_workers: true` to opt in)".to_string(),
                ));
            }
            run_blocking_io(|| {
                self.workers
                    .invoke(&handler.file, export_name, req, cap_host.as_ref())
            })
            .map_err(CallError::Handler)
        } else if handler.file.ends_with(".rs") {
            native
                .invoke(
                    &handler.file,
                    export_name,
                    req,
                    cap_host.as_ref(),
                    Some(pku),
                )
                .map_err(CallError::Handler)
        } else if handler.file.ends_with(".wasm") {
            let bp = branch.map(|b| (self.version, &b.wasm_pool));
            run_blocking_io(|| {
                self.wasm
                    .invoke_with_pool(&handler.file, export_name, req, cap_host, bp)
            })
            .map_err(CallError::Handler)
        } else if is_js_or_ts(&handler.file) {
            let bp = branch.map(|b| (self.version, &b.js_pool));
            run_blocking_io(|| {
                self.js.invoke_with_pool_and_timeout(
                    &handler.file,
                    export_name,
                    req,
                    cap_host,
                    bp,
                    exec_timeout_ms,
                )
            })
            .map_err(CallError::Handler)
        } else {
            Err(CallError::Unavailable(format!(
                "handler `{}` is not an in-process .rs, .wasm, .js, .ts, or registered Tier 3 worker module",
                handler.raw
            )))
        }
    }
}

/// Prunes oldest unpinned in-memory Cartridge slots (FIFO) down to [`MAX_STORED_CARTRIDGES`],
/// always preserving `active_version`, `shadow_version`, and every version in `protected`.
fn prune_slots(
    slots: &mut BTreeMap<u64, Arc<CartridgeSlot>>,
    active_version: u64,
    shadow_version: Option<u64>,
    protected: &BTreeSet<u64>,
) {
    if slots.len() <= MAX_STORED_CARTRIDGES {
        return;
    }
    let mut keep = protected.clone();
    keep.insert(active_version);
    if let Some(sv) = shadow_version {
        keep.insert(sv);
    }
    let versions: Vec<u64> = slots.keys().copied().collect();
    for evict in select_evictable_cartridges(&versions, &keep, MAX_STORED_CARTRIDGES) {
        slots.remove(&evict);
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
    /// Present for large disk-backed static assets (`> 2 MiB`) streamed directly from disk
    /// (`(canonical_path, byte_offset, byte_len)`) without buffering into RAM.
    pub disk_stream: Option<(PathBuf, u64, u64)>,
    pub route: String,
    pub steps: Vec<String>,
    pub read_set: ReadSet,
    pub logs: Vec<(String, String)>,
    pub cartridge_version: u64,
}

/// Live handler-driven HTTP/SSE streaming response opened via `ctx.stream.start` / `ctx.stream.sse`.
pub struct LiveStreamResponse {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub rx: tokio::sync::mpsc::Receiver<Bytes>,
}

/// Outcome of [`BeboxEngine::handle_request_live`]: either a buffered [`HandledResponse`]
/// or a live [`LiveStreamResponse`] whose handler is still writing chunks asynchronously.
#[allow(clippy::large_enum_variant)]
pub enum LiveHandledResponse {
    Buffered(HandledResponse),
    Stream(LiveStreamResponse),
}

#[derive(Default)]
struct StreamSinkState {
    started: bool,
    closed: bool,
    status: u16,
    headers: BTreeMap<String, String>,
    live_head_tx: Option<tokio::sync::oneshot::Sender<LiveStreamResponse>>,
    live_chunk_tx: Option<tokio::sync::mpsc::Sender<Bytes>>,
    buffered: Vec<u8>,
}

impl StreamSinkState {
    fn start(&mut self, status: u16, headers: BTreeMap<String, String>) -> Result<(), String> {
        if self.started {
            return Err("response stream has already been started".to_string());
        }
        self.started = true;
        self.status = status;
        self.headers = headers.clone();
        if let Some(head_tx) = self.live_head_tx.take() {
            let (chunk_tx, chunk_rx) = tokio::sync::mpsc::channel(64);
            self.live_chunk_tx = Some(chunk_tx);
            let mut hmap = http::HeaderMap::new();
            for (k, v) in &headers {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    http::HeaderValue::from_str(v),
                ) {
                    hmap.insert(hn, hv);
                }
            }
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            let _ = head_tx.send(LiveStreamResponse {
                status: st,
                headers: hmap,
                rx: chunk_rx,
            });
        }
        Ok(())
    }

    fn close(&mut self) {
        self.closed = true;
        self.live_chunk_tx.take();
    }
}

/// Application `[state]` (`dimedb`) storage engine: single-node embedded `DynamicEngine`,
/// statically fused Tier 0 `FusedStateBackend`, or a live multi-host TCP Raft
/// `DynamicClusterNode` (`RPO = 0`).
#[cfg(feature = "state")]
#[derive(Clone)]
pub enum AppState {
    Embedded(Arc<DynamicEngine>),
    Fused(Arc<dyn FusedStateBackend>),
    #[cfg(feature = "cluster")]
    Cluster(Arc<DynamicClusterNode>),
}

#[cfg(all(feature = "cluster", feature = "state"))]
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

#[cfg(feature = "state")]
impl AppState {
    pub fn schema(&self) -> &DynamicSchema {
        match self {
            AppState::Embedded(e) => e.schema(),
            AppState::Fused(f) => f.schema(),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => c.schema(),
        }
    }

    #[inline]
    pub fn published_seq(&self) -> u64 {
        match self {
            AppState::Embedded(e) => e.published_seq(),
            AppState::Fused(f) => f.published_seq(),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => c.published_seq(),
        }
    }

    pub fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        match self {
            AppState::Embedded(e) => e.get_json(table, key),
            AppState::Fused(f) => f.get_json(table, key),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => {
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
            AppState::Embedded(e) => e.list_json(table, after, limit),
            AppState::Fused(f) => f.list_json(table, after, limit),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => {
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
            AppState::Embedded(e) => e.find_json(table, index, value, limit),
            AppState::Fused(f) => f.find_json(table, index, value, limit),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => run_cluster_fut(c.find_json_async(table, index, value, limit))
                .map_err(|e| e.to_string()),
        }
    }

    /// Captures a wait-free immutable snapshot handle for bulk-forking `[state]` branches.
    pub fn snapshot_for_branch(
        &self,
    ) -> Option<Arc<dimedb::core::Snapshot<dimedb_wasm::dynamic::DynamicProgram>>> {
        match self {
            AppState::Embedded(e) => Some(e.snapshot()),
            AppState::Fused(_) => None,
            #[cfg(feature = "cluster")]
            AppState::Cluster(_) => None,
        }
    }

    /// Forks an ephemeral Copy-on-Write [`StateBranch`] over this `[state]` backend.
    pub fn fork_branch(&self) -> Result<StateBranch, String> {
        match self {
            AppState::Embedded(e) => e.fork_branch().map(|b| StateBranch::Dynamic(Box::new(b))),
            AppState::Fused(f) => f.fork_branch().map(StateBranch::Fused),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => c.fork_branch().map(|b| StateBranch::Dynamic(Box::new(b))),
        }
    }

    /// Forks an ephemeral Copy-on-Write [`StateBranch`] from an optional shared
    /// `dimedb` snapshot (falling back to [`Self::fork_branch`] when `None`).
    pub fn fork_branch_from_snapshot(
        &self,
        snap: Option<&dimedb::core::Snapshot<dimedb_wasm::dynamic::DynamicProgram>>,
    ) -> Result<StateBranch, String> {
        match (self, snap) {
            (AppState::Embedded(e), Some(s)) => e
                .fork_branch_from_snapshot(s, Default::default())
                .map(|b| StateBranch::Dynamic(Box::new(b))),
            _ => self.fork_branch(),
        }
    }

    pub fn call_json(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
    ) -> Result<Value, String> {
        match self {
            AppState::Embedded(e) => run_blocking_io(|| e.call_json(command, request_id, args)),
            AppState::Fused(f) => run_blocking_io(|| f.call_json(command, request_id, args)),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => run_cluster_fut(c.call_json_async(command, request_id, args))
                .map_err(|e| e.to_string()),
        }
    }

    pub fn lookup_json(&self, request_id: u128) -> Result<Value, String> {
        match self {
            AppState::Embedded(e) => run_blocking_io(|| e.lookup_json(request_id)),
            AppState::Fused(f) => run_blocking_io(|| f.lookup_json(request_id)),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => {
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
            AppState::Embedded(e) => {
                let mut sub = e.subscribe_changes();
                let state_weak = Arc::downgrade(e);
                let cache_weak = Arc::downgrade(&cache);
                std::thread::Builder::new()
                    .name("bebox-change-feed".into())
                    .spawn(move || {
                        let mut last_seq = 0u64;
                        loop {
                            while let Some(ev) = sub.recv() {
                                last_seq = ev.seq;
                                let Some(cache) = cache_weak.upgrade() else {
                                    return;
                                };
                                cache.invalidate_change(&ev);
                                let _ = tx.send(ev);
                            }
                            let Some(eng) = state_weak.upgrade() else {
                                break;
                            };
                            if eng.is_stopped() {
                                break;
                            }
                            // Subscriber lagged & got dropped by `dimedb`: flush cache and reconnect!
                            let Some(cache) = cache_weak.upgrade() else {
                                break;
                            };
                            cache.clear();
                            sub = eng
                                .subscribe_changes_from(last_seq.saturating_add(1))
                                .unwrap_or_else(|_| eng.subscribe_changes());
                        }
                    })
                    .map(|_| ())
                    .map_err(|e| format!("failed to spawn change-feed thread: {e}"))
            }
            AppState::Fused(f) => f.spawn_change_forwarder(cache, tx),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => {
                let mut sub = c.subscribe_changes();
                let node_weak = Arc::downgrade(c);
                let cache_weak = Arc::downgrade(&cache);
                std::thread::Builder::new()
                    .name("bebox-change-feed".into())
                    .spawn(move || {
                        let mut last_seq = 0u64;
                        loop {
                            while let Some(ev) = sub.recv() {
                                last_seq = ev.seq;
                                let Some(cache) = cache_weak.upgrade() else {
                                    return;
                                };
                                cache.invalidate_change(&ev);
                                let _ = tx.send(ev);
                            }
                            let Some(node) = node_weak.upgrade() else {
                                break;
                            };
                            let Some(cache) = cache_weak.upgrade() else {
                                break;
                            };
                            cache.clear();
                            sub = node
                                .subscribe_changes_from(last_seq.saturating_add(1))
                                .unwrap_or_else(|_| node.subscribe_changes());
                            if node.published_seq() == last_seq {
                                std::thread::sleep(Duration::from_millis(25));
                            }
                        }
                    })
                    .map(|_| ())
                    .map_err(|e| format!("failed to spawn change-feed thread: {e}"))
            }
        }
    }

    pub fn hot_swap(&self, wasm_bytes: &[u8]) -> Result<(), String> {
        match self {
            AppState::Embedded(e) => e.hot_swap(wasm_bytes).map(|_| ()),
            AppState::Fused(_) => Err(
                "cannot hot-swap Wasm state rules on a statically fused Tier 0 native engine"
                    .into(),
            ),
            #[cfg(feature = "cluster")]
            AppState::Cluster(c) => {
                // Only the App `[state]` leader replicates Wasm rule swaps across the App Raft group.
                if c.is_leader() {
                    run_cluster_fut(c.hot_swap_async(wasm_bytes.to_vec()))
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
    }
}

/// Lightweight lock-free atomic Prometheus metrics collector embedded in [`BeboxEngine`].
pub struct BeboxMetrics {
    http_2xx: AtomicU64,
    http_3xx: AtomicU64,
    http_4xx: AtomicU64,
    http_5xx: AtomicU64,
    http_in_flight: AtomicUsize,
    http_latency_sum_us: AtomicU64,
    http_latency_count: AtomicU64,
    /// Cumulative histogram buckets in microseconds:
    /// `[1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 5s, +Inf]`.
    http_latency_buckets: [AtomicU64; 11],
}

const LATENCY_BUCKET_BOUNDS_US: [u64; 10] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 5_000_000,
];

const LATENCY_BUCKET_LABELS: [&str; 10] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "5",
];

impl Default for BeboxMetrics {
    fn default() -> Self {
        Self {
            http_2xx: AtomicU64::new(0),
            http_3xx: AtomicU64::new(0),
            http_4xx: AtomicU64::new(0),
            http_5xx: AtomicU64::new(0),
            http_in_flight: AtomicUsize::new(0),
            http_latency_sum_us: AtomicU64::new(0),
            http_latency_count: AtomicU64::new(0),
            http_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl BeboxMetrics {
    #[inline]
    pub fn inc_in_flight(&self) {
        self.http_in_flight.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_in_flight(&self) {
        self.http_in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn in_flight(&self) -> usize {
        self.http_in_flight.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn record_http_request(&self, status: u16, latency_us: u64) {
        match status {
            200..=299 => {
                self.http_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.http_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.http_4xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.http_5xx.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.http_latency_sum_us
            .fetch_add(latency_us, Ordering::Relaxed);
        self.http_latency_count.fetch_add(1, Ordering::Relaxed);
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
            if latency_us <= bound {
                self.http_latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.http_latency_buckets[10].fetch_add(1, Ordering::Relaxed);
    }
}

/// The unified single-process `bebox` live stateful kernel.
/// One incremental timestamped `[state]` (`dimedb`) command WAL frame for S3/R2 PITR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateWalFrame {
    pub seq: u64,
    pub time_ms: u64,
    pub command: String,
    pub request_id: u128,
    pub args: Value,
}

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
            for route in &initial_slot.compiled.unsworn_project.routes {
                if let Action::Handler(h) = &route.action
                    && !h.file.ends_with(".__sse")
                    && !h.file.ends_with(".__ws")
                    && !h.file.ends_with(".__br")
                    && let Some(b) = source.read_bytes(&h.file)
                {
                    if is_js_or_ts(&h.file) {
                        js_entries.insert(h.file.clone());
                    }
                    initial_memory_files.insert(h.file.clone(), b);
                }
            }
            for func in initial_slot.compiled.unsworn_project.functions.values() {
                if let Some(b) = source.read_bytes(&func.handler.file) {
                    if is_js_or_ts(&func.handler.file) {
                        js_entries.insert(func.handler.file.clone());
                    }
                    initial_memory_files.insert(func.handler.file.clone(), b);
                }
            }
            for ws in &initial_slot.compiled.ws_routes {
                let file = ws
                    .handler
                    .split_once('#')
                    .map(|(f, _)| f.trim_start_matches("./").replace('\\', "/"))
                    .unwrap_or_else(|| ws.handler.trim_start_matches("./").replace('\\', "/"));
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
        engine.reconcile_mirrors_now();
        engine.ensure_mirror_running()?;
        Ok(engine)
    }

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
            self.state_wal_history.lock().unwrap().push(frame.clone());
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
    fn ensure_mirror_running(&self) -> Result<(), String> {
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
                #[cfg(feature = "state")]
                if let (Some(state), Some(rules)) = (&self.state, &slot.compiled.state_rules_wasm) {
                    state.hot_swap(rules)?;
                }
                if let (Some(sql), Some(ddl)) = (&self.sql, slot.compiled.sql_schema_sql.as_deref())
                {
                    let _ = sql.apply_schema_sql(ddl)?;
                }
                let next_mirrors = slot
                    .compiled
                    .sql_config
                    .as_ref()
                    .map(|c| c.mirrors.clone())
                    .unwrap_or_default();
                self.active_mirrors.store(Arc::new(next_mirrors));
                self.sync_blob_stores(&slot.compiled)?;
                self.reconcile_mirrors_now();
                self.ensure_mirror_running()?;
                if persist_to_system_db && let Ok(raw_bytes) = cartridge.to_bytes() {
                    let _ = self.system_db.store_cartridge(version, raw_bytes, true);
                }
                let _wg = self.gen_write_lock.lock().unwrap();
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
                let next_mirrors = target_slot
                    .compiled
                    .sql_config
                    .as_ref()
                    .map(|c| c.mirrors.clone())
                    .unwrap_or_default();
                self.active_mirrors.store(Arc::new(next_mirrors));
                self.sync_blob_stores(&target_slot.compiled)?;
                self.reconcile_mirrors_now();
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

    fn compile_cartridge(
        &self,
        cartridge: &Cartridge,
        raft_index: u64,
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
            true,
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

    /// Compiles a branch-scoped candidate [`CartridgeSlot`] from either a packed
    /// `.cartridge` bundle or inline file overrides layered over the active project/cartridge,
    /// and retains a promotable self-contained [`Cartridge`] bundle.
    ///
    /// Uses a dedicated high slot version (`>= 1_000_000`) and `seal_unversioned = false`
    /// so branch cartridges never overwrite production PKU vault secrets or active slots.
    #[allow(clippy::type_complexity)]
    fn compile_branch_cartridge(
        &self,
        cartridge_bytes: Option<&[u8]>,
        files: &BTreeMap<String, String>,
    ) -> Result<
        (
            Arc<CartridgeSlot>,
            String,
            Option<String>,
            Option<Cartridge>,
        ),
        String,
    > {
        let cfg = &self.compiled().branches;
        if !cfg.allow_candidate_cartridge {
            return Err("per-branch candidate cartridges are disabled in `[branches]`".to_string());
        }
        let branch_ver = self.branches.alloc_candidate_slot_version();
        let now_ms = self.clock.now_ms();
        let dev_env = self.dev_env.load().as_ref().clone();
        let (slot, label, packed_candidate) = if let Some(raw) = cartridge_bytes {
            let cart = Cartridge::from_bytes(raw)?;
            let orig_ver = cart.manifest.version;
            if files.is_empty() {
                let src = CartridgeSource::new(&cart).with_env_fallback(dev_env);
                let slot = CartridgeSlot::build_from_source(
                    &src,
                    "bebox.toml",
                    branch_ver,
                    0,
                    Arc::clone(&self.keys),
                    &self.pku,
                    false,
                )?;
                (slot, format!("candidate:cartridge-v{orig_ver}"), Some(cart))
            } else {
                let overrides: BTreeMap<String, Vec<u8>> = files
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.trim_start_matches("./").replace('\\', "/"),
                            v.as_bytes().to_vec(),
                        )
                    })
                    .collect();
                let src = OverlayProjectSource::from_cartridge(cart, overrides, dev_env);
                let slot = CartridgeSlot::build_from_source(
                    &src,
                    "bebox.toml",
                    branch_ver,
                    0,
                    Arc::clone(&self.keys),
                    &self.pku,
                    false,
                )?;
                let packed = pack_cartridge(&src, "bebox.toml", branch_ver, now_ms)?;
                (
                    slot,
                    format!("candidate:cartridge-v{orig_ver}+patch"),
                    Some(packed),
                )
            }
        } else {
            let overrides: BTreeMap<String, Vec<u8>> = files
                .iter()
                .map(|(k, v)| {
                    (
                        k.trim_start_matches("./").replace('\\', "/"),
                        v.as_bytes().to_vec(),
                    )
                })
                .collect();
            let active_ver = self.active_version();
            let persisted_cart = self
                .system_db
                .load_persisted_cartridges()
                .1
                .into_iter()
                .find(|(v, _)| *v == active_ver)
                .and_then(|(_, bytes)| Cartridge::from_bytes(&bytes).ok());
            let (src, cfg_file) = if let Some(cart) = persisted_cart {
                (
                    OverlayProjectSource::from_cartridge(cart, overrides, dev_env),
                    "bebox.toml".to_string(),
                )
            } else if let Some(ref root) = self.project_root {
                (
                    OverlayProjectSource::from_fs(root.clone(), overrides, dev_env),
                    self.config_file.clone(),
                )
            } else {
                let base_mem = self.base_memory_files.read().unwrap().clone();
                (
                    OverlayProjectSource::from_memory(base_mem, overrides, dev_env),
                    self.config_file.clone(),
                )
            };
            let slot = CartridgeSlot::build_from_source(
                &src,
                &cfg_file,
                branch_ver,
                0,
                Arc::clone(&self.keys),
                &self.pku,
                false,
            )?;
            let packed = pack_cartridge(&src, &cfg_file, branch_ver, now_ms)?;
            (slot, format!("candidate:patch-b{branch_ver}"), Some(packed))
        };

        if !self.startup_admin.allow_dynamic_workers
            && slot.compiled.workers != self.startup_workers
        {
            return Err(
                "branch candidate cartridge may not add or modify `[workers.*]` unless `[admin].allow_dynamic_workers = true`"
                    .to_string(),
            );
        }
        let sql_ddl = slot.compiled.sql_schema_sql.clone();
        Ok((slot, label, sql_ddl, packed_candidate))
    }

    /// Creates one or more isolated Ephemeral CoW Branches (`count >= 1`, sharing
    /// a single base snapshot when bulk-forked).
    pub fn create_branches(&self, req: CreateBranchRequest) -> Result<Vec<BranchSummary>, String> {
        let gen_snap = self.generations.load();
        let cfg = &gen_snap.active_slot.compiled.branches;
        if !cfg.enabled {
            return Err("ephemeral branches are disabled (`[branches].enabled = false`)".into());
        }
        let count = req.count.max(1);
        if count > cfg.max_active {
            return Err(format!(
                "requested branch count ({count}) exceeds `[branches].max_active` ({})",
                cfg.max_active
            ));
        }

        let now_ms = self.clock.now_ms();
        let ttl_secs = req
            .ttl_secs
            .unwrap_or(cfg.default_ttl_secs)
            .clamp(1, cfg.max_ttl_secs);
        let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        let max_overlay_mb = req
            .max_overlay_mb
            .unwrap_or(cfg.max_overlay_mb)
            .clamp(1, cfg.max_overlay_mb);
        let max_overlay_bytes = max_overlay_mb.saturating_mul(1024 * 1024);

        let outbound_name = req.outbound.as_deref().unwrap_or(&cfg.default_outbound);
        let outbound_policy = BranchOutboundPolicy::from_name(outbound_name, req.mocks)?;

        // Resolve optional parent branch (for nested branch-of-a-branch).
        let parent_branch = match &req.from_branch {
            Some(pid) => Some(
                self.branches
                    .get(pid, now_ms)
                    .ok_or_else(|| format!("parent branch `{pid}` not found or expired"))?,
            ),
            None => None,
        };

        // Resolve branch CartridgeSlot (candidate bundle/patch, loaded version, parent, or active).
        let (slot, cartridge_label, candidate_sql_ddl, candidate_cartridge) =
            if req.cartridge_base64.is_some() || !req.files.is_empty() {
                let raw_bytes = match &req.cartridge_base64 {
                    Some(b64) => Some(decode_base64(b64)?),
                    None => None,
                };
                self.compile_branch_cartridge(raw_bytes.as_deref(), &req.files)?
            } else if let Some(ver) = req.cartridge_version {
                let s = gen_snap
                    .slots
                    .get(&ver)
                    .cloned()
                    .ok_or_else(|| format!("cartridge version {ver} is not loaded"))?;
                (s, format!("version:v{ver}"), None, None)
            } else if let Some(ref parent) = parent_branch {
                (
                    parent.cartridge_slot(),
                    parent.cartridge_label.read().unwrap().clone(),
                    None,
                    parent.candidate_cartridge(),
                )
            } else {
                (
                    Arc::clone(&gen_snap.active_slot),
                    format!("active:v{}", gen_snap.active_version),
                    None,
                    None,
                )
            };

        // Check SQL schema safety if a candidate cartridge supplies modified SQL DDL.
        #[cfg(feature = "sql")]
        if let Some(ref new_cat) = slot.compiled.sql_catalog
            && let Some(ref cur_cat) = gen_snap.active_slot.compiled.sql_catalog
            && candidate_sql_ddl.is_some()
        {
            let _ = check_sql_schema_safety(Some(cur_cat), Some(new_cat), req.allow_breaking_ddl)?;
        }

        // Capture shared base snapshots ONCE so bulk-forked branches pin one epoch.
        #[cfg(feature = "state")]
        let shared_state_snap = if parent_branch.is_none() {
            self.state.as_ref().and_then(|s| s.snapshot_for_branch())
        } else {
            None
        };
        let shared_sql_snap = if parent_branch.is_none() {
            self.sql.as_ref().map(|s| s.snapshot_for_branch())
        } else {
            None
        };

        let mut created = Vec::with_capacity(count);
        let mut summaries = Vec::with_capacity(count);
        for _ in 0..count {
            #[cfg(feature = "state")]
            let state_branch = if let Some(ref parent) = parent_branch {
                match &parent.state {
                    Some(m) => Some(Mutex::new(m.lock().unwrap().fork()?)),
                    None => None,
                }
            } else if let Some(ref app_state) = self.state {
                Some(Mutex::new(
                    app_state.fork_branch_from_snapshot(shared_state_snap.as_deref())?,
                ))
            } else {
                None
            };

            let mut sql_branch = if let Some(ref parent) = parent_branch {
                parent.sql.as_ref().map(|m| m.lock().unwrap().fork())
            } else if let Some(ref app_sql) = self.sql {
                match &shared_sql_snap {
                    Some(snap) => Some(app_sql.fork_branch_from_snapshot(snap)?),
                    None => Some(app_sql.fork_branch()),
                }
            } else {
                None
            };

            if let (Some(sb), Some(ddl)) = (&mut sql_branch, &candidate_sql_ddl) {
                sb.exec_ddl(ddl)?;
            }

            #[cfg(feature = "state")]
            let init_state_bytes = state_branch
                .as_ref()
                .map_or(0, |m| m.lock().unwrap().overlay_bytes());
            #[cfg(not(feature = "state"))]
            let init_state_bytes = 0usize;
            let init_sql_bytes = sql_branch.as_ref().map_or(0, |s| s.overlay_bytes());

            let id = self.branches.generate_branch_id();
            let token = self.branches.generate_branch_token();
            let clock_off = parent_branch
                .as_ref()
                .map_or(0, |p| p.clock_offset_ms.load(Ordering::Relaxed));

            let (init_blob_overlay, init_blob_bytes) = match &parent_branch {
                Some(p) => {
                    let map = p.blob_overlay.lock().unwrap().clone();
                    let bytes = p.blob_overlay_bytes.load(Ordering::Relaxed);
                    (map, bytes)
                }
                None => (BTreeMap::new(), 0),
            };

            let branch = Arc::new(BeboxBranch {
                id,
                token,
                parent_branch_id: parent_branch.as_ref().map(|p| p.id.clone()),
                created_at_ms: now_ms,
                expires_at_ms: AtomicU64::new(expires_at_ms),
                clock_offset_ms: AtomicI64::new(clock_off),
                max_overlay_bytes,
                outbound: outbound_policy.clone(),
                allow_workers: req.allow_workers,
                cartridge: RwLock::new(Arc::clone(&slot)),
                cartridge_label: RwLock::new(cartridge_label.clone()),
                candidate_cartridge: RwLock::new(candidate_cartridge.clone()),
                js_pool: BranchJsPool::new(),
                wasm_pool: BranchWasmPool::new(),
                #[cfg(feature = "state")]
                state: state_branch,
                sql: sql_branch.map(Mutex::new),
                outbox: Mutex::new(BranchOutbox::default()),
                idempotency: Mutex::new(BTreeMap::new()),
                rate_limits: Mutex::new(HashMap::new()),
                blob_overlay: Mutex::new(init_blob_overlay),
                state_overlay_bytes: AtomicUsize::new(init_state_bytes),
                sql_overlay_bytes: AtomicUsize::new(init_sql_bytes),
                outbox_bytes: AtomicUsize::new(0),
                idempotency_bytes: AtomicUsize::new(0),
                rate_limit_bytes: AtomicUsize::new(0),
                blob_overlay_bytes: AtomicUsize::new(init_blob_bytes),
                request_count: AtomicU64::new(0),
            });
            summaries.push(branch.summary(true));
            created.push(branch);
        }

        self.branches.insert_batch(created, cfg, now_ms)?;
        Ok(summaries)
    }

    /// Hot-swaps a per-branch candidate Cartridge (from raw `.cartridge` bytes
    /// and/or inline file overrides) on one existing branch without affecting
    /// production or any other branch.
    pub fn update_branch_cartridge(
        &self,
        branch_id: &str,
        cartridge_bytes: Option<&[u8]>,
        files: &BTreeMap<String, String>,
        allow_breaking_ddl: bool,
    ) -> Result<BranchSummary, String> {
        let now_ms = self.clock.now_ms();
        let branch = self
            .branches
            .get(branch_id, now_ms)
            .ok_or_else(|| format!("branch `{branch_id}` not found or expired"))?;
        let (slot, label, sql_ddl, candidate_cart) =
            self.compile_branch_cartridge(cartridge_bytes, files)?;
        #[cfg(feature = "sql")]
        if let Some(ref new_cat) = slot.compiled.sql_catalog
            && let Some(ref cur_cat) = branch.cartridge_slot().compiled.sql_catalog
            && sql_ddl.is_some()
        {
            let _ = check_sql_schema_safety(Some(cur_cat), Some(new_cat), allow_breaking_ddl)?;
        }
        #[cfg(not(feature = "sql"))]
        let _ = allow_breaking_ddl;
        if let (Some(sql_mtx), Some(ddl)) = (&branch.sql, &sql_ddl) {
            let mut sql_guard = sql_mtx.lock().unwrap();
            let old_sql_bytes = branch.sql_overlay_bytes.load(Ordering::Relaxed);
            let sql_ckpt = sql_guard.fork();
            if let Err(e) = sql_guard.exec_ddl(ddl) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            let new_sql_bytes = sql_guard.overlay_bytes();
            let delta = new_sql_bytes.saturating_sub(old_sql_bytes);
            if let Err(e) = self.branches.check_overlay_budget_for_delta(
                &branch,
                &self.branches_config(),
                delta,
            ) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            branch.set_sql_overlay_bytes(new_sql_bytes);
        }
        branch.set_cartridge(slot, label, candidate_cart);
        Ok(branch.summary(false))
    }

    /// Reaps any expired ephemeral branches and returns the number removed.
    pub fn reap_expired_branches(&self) -> usize {
        self.branches.reap_expired(self.clock.now_ms())
    }

    /// Returns the active `[branches]` configuration.
    pub fn branches_config(&self) -> BranchesConfig {
        self.active_slot().compiled.branches.clone()
    }

    /// Executes one HTTP request isolated inside an ephemeral Copy-on-Write branch.
    pub async fn handle_request_on_branch(
        self: &Arc<Self>,
        branch: Arc<BeboxBranch>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> HandledResponse {
        let branch_slot = branch.cartridge_slot();
        let client_ip = branch_slot.client_ip.resolve(peer_ip, req.headers());
        let trusted_peer = branch_slot.client_ip.trusts(peer_ip);
        let raw_query = req.uri().query().map(String::from);

        if let Some(revoked) =
            self.check_revoked_credential(&branch_slot, req.headers(), raw_query.as_deref())
        {
            return revoked_handled_response(
                revoked,
                req.uri().path().to_string(),
                branch_slot.version,
                self.dev,
            );
        }

        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let is_mutating = matches!(req.method().as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

        let idempotency_hdr = match req.headers().get("idempotency-key") {
            None => None,
            Some(raw_val) => match raw_val.to_str() {
                Ok("") => None,
                Ok(s)
                    if s.len() <= MAX_IDEMPOTENCY_KEY_LEN
                        && !s.bytes().any(|b| b < 0x20 || b == 0x7f) =>
                {
                    Some(s.to_string())
                }
                _ => {
                    return json_handled_error(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": format!(
                                "invalid `Idempotency-Key` header (must be valid ASCII/UTF-8 without control characters and <= {MAX_IDEMPOTENCY_KEY_LEN} bytes)"
                            )
                        }),
                        req.uri().path().to_string(),
                        branch_slot.version,
                    );
                }
            },
        };

        let req_body_hash = if is_mutating && idempotency_hdr.is_some() {
            Sha256::digest(req.body()).to_vec()
        } else {
            Vec::new()
        };

        branch.request_count.fetch_add(1, Ordering::Relaxed);
        let raw_headers = req.headers().clone();
        let (mut handled_resp, _, _) = self
            .run_on_slot(
                &branch_slot,
                req,
                raw_headers,
                raw_query,
                req_body_hash,
                client_ip,
                trusted_peer,
                tls,
                seq,
                idempotency_hdr,
                false,
                None,
                Some(Arc::clone(&branch)),
                None,
            )
            .await;

        if let Ok(hv) = http::HeaderValue::from_str(&branch.id) {
            handled_resp.headers.insert("x-bebox-branch", hv);
        }
        handled_resp
    }

    /// Subscribes to live `dimedb` change events (used by reactive `[[stream]]` SSE routes).
    /// Connections stay alive across Cartridge hot-swaps!
    #[cfg(feature = "state")]
    pub fn subscribe_changes(&self) -> broadcast::Receiver<DynamicChangeEvent> {
        self.change_tx.subscribe()
    }

    /// Returns the total number of active SSE stream connections across all clients.
    pub fn active_stream_count(&self) -> usize {
        self.stream_tracker.lock().unwrap().total
    }

    /// Returns the number of active SSE stream connections for a single client IP.
    pub fn active_stream_count_for_ip(&self, ip: IpAddr) -> usize {
        self.stream_tracker
            .lock()
            .unwrap()
            .per_ip
            .get(&ip.to_canonical())
            .copied()
            .unwrap_or(0)
    }

    #[allow(clippy::result_large_err)]
    fn try_acquire_stream_permit(
        self: &Arc<Self>,
        client_ip: IpAddr,
        per_ip_limit: usize,
        route_path: &str,
        slot_version: u64,
    ) -> Result<StreamPermit, HandledResponse> {
        let canonical_ip = client_ip.to_canonical();
        let mut tracker = self.stream_tracker.lock().unwrap();
        if tracker.total >= MAX_ACTIVE_SSE_STREAMS {
            return Err(json_handled_error(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": "maximum concurrent SSE stream connections reached" }),
                route_path.to_string(),
                slot_version,
            ));
        }
        let ip_count = tracker.per_ip.get(&canonical_ip).copied().unwrap_or(0);
        if ip_count >= per_ip_limit {
            return Err(json_handled_error(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": "maximum concurrent SSE stream connections per IP reached",
                    "limit": per_ip_limit,
                }),
                route_path.to_string(),
                slot_version,
            ));
        }
        tracker.total += 1;
        *tracker.per_ip.entry(canonical_ip).or_insert(0) += 1;
        Ok(StreamPermit {
            engine: Arc::clone(self),
            ip: canonical_ip,
        })
    }

    /// Runs full `unsworn` gateway authentication, IP/CORS/rate-limit checks, credential
    /// revocation, URL-decoded `key_query`, `key_claim` enforcement, and atomic global +
    /// per-IP concurrent connection caps for `[[stream]]` SSE (`BBX-01`).
    #[allow(clippy::result_large_err)]
    pub async fn authorize_stream_request(
        self: &Arc<Self>,
        stream_cfg: &StreamRoute,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        is_tls: bool,
    ) -> Result<(Option<String>, http::HeaderMap, StreamPermit), HandledResponse> {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let raw_query = req.uri().query().map(String::from);
        let route_path = req.uri().path().to_string();
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let canonical_ip = client_ip.to_canonical();
        let per_ip_limit = stream_cfg
            .max_connections_per_ip
            .unwrap_or(DEFAULT_MAX_SSE_STREAMS_PER_IP)
            .clamp(1, MAX_ACTIVE_SSE_STREAMS);

        // Fast-reject before running preflight if global or per-IP concurrent caps are full.
        {
            let tracker = self.stream_tracker.lock().unwrap();
            if tracker.total >= MAX_ACTIVE_SSE_STREAMS {
                return Err(json_handled_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "maximum concurrent SSE stream connections reached" }),
                    route_path,
                    active_slot.version,
                ));
            }
            if tracker.per_ip.get(&canonical_ip).copied().unwrap_or(0) >= per_ip_limit {
                return Err(json_handled_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "error": "maximum concurrent SSE stream connections per IP reached",
                        "limit": per_ip_limit,
                    }),
                    route_path,
                    active_slot.version,
                ));
            }
        }

        if let Some(revoked) =
            self.check_revoked_credential(active_slot, req.headers(), raw_query.as_deref())
        {
            return Err(revoked_handled_response(
                revoked,
                route_path,
                active_slot.version,
                self.dev,
            ));
        }

        let trusted_peer = active_slot.client_ip.trusts(peer_ip);
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let raw_headers = req.headers().clone();

        let (preflight_resp, _, captured_auth) = self
            .run_on_slot(
                active_slot,
                req,
                raw_headers,
                raw_query.clone(),
                Vec::new(),
                client_ip,
                trusted_peer,
                is_tls,
                seq,
                None,
                false,
                None,
                None,
                None,
            )
            .await;

        if preflight_resp.status != StatusCode::OK {
            return Err(preflight_resp);
        }

        let decoded_pairs = decode_query_pairs(raw_query.as_deref());
        let mut filter_key: Option<String> = None;

        if let Some(ref param) = stream_cfg.key_query {
            let found = decoded_pairs
                .iter()
                .find(|(k, _)| k == param)
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty());
            match found {
                Some(v) => filter_key = Some(v),
                None => {
                    return Err(json_handled_error(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": format!("missing required stream query parameter `{param}`")
                        }),
                        route_path,
                        active_slot.version,
                    ));
                }
            }
        }

        if let Some(ref claim_name) = stream_cfg.key_claim {
            let auth_val = captured_auth.unwrap_or(Value::Null);
            let claim_val = auth_val
                .get(claim_name)
                .or_else(|| auth_val.get("claims").and_then(|c| c.get(claim_name)));
            let claim_str = match claim_val {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => {
                    return Err(json_handled_error(
                        StatusCode::FORBIDDEN,
                        json!({
                            "error": format!("authenticated principal missing required stream claim `{claim_name}`")
                        }),
                        route_path,
                        active_slot.version,
                    ));
                }
            };
            if let Some(ref fk) = filter_key
                && fk != &claim_str
            {
                return Err(json_handled_error(
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": format!("stream key `{fk}` does not match authenticated `{claim_name}` claim")
                    }),
                    route_path,
                    active_slot.version,
                ));
            }
            filter_key = Some(claim_str);
        }

        // Atomically acquire both global and per-IP concurrent SSE slots (no TOCTOU race).
        let permit = self.try_acquire_stream_permit(
            client_ip,
            per_ip_limit,
            &route_path,
            active_slot.version,
        )?;

        Ok((filter_key, preflight_resp.headers, permit))
    }

    /// Runs full `unsworn` gateway authentication, IP/CORS/rate-limit checks, credential
    /// revocation, and atomic global + per-IP concurrent WebSocket caps before upgrading
    /// a `[[ws]]` connection to RFC 6455 WebSockets.
    #[allow(clippy::result_large_err)]
    pub async fn authorize_ws_request(
        self: &Arc<Self>,
        ws_cfg: &bebox_core::WsRoute,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        is_tls: bool,
    ) -> Result<(Value, http::HeaderMap, crate::ws::WsPermit), HandledResponse> {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let raw_query = req.uri().query().map(String::from);
        let route_path = req.uri().path().to_string();
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let per_ip_limit = ws_cfg
            .max_connections_per_ip
            .unwrap_or(crate::ws::DEFAULT_MAX_WS_CONNECTIONS_PER_IP);

        if let Some(revoked) =
            self.check_revoked_credential(active_slot, req.headers(), raw_query.as_deref())
        {
            return Err(revoked_handled_response(
                revoked,
                route_path,
                active_slot.version,
                self.dev,
            ));
        }

        let trusted_peer = active_slot.client_ip.trusts(peer_ip);
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let raw_headers = req.headers().clone();

        let (preflight_resp, _, captured_auth) = self
            .run_on_slot(
                active_slot,
                req,
                raw_headers,
                raw_query,
                Vec::new(),
                client_ip,
                trusted_peer,
                is_tls,
                seq,
                None,
                false,
                None,
                None,
                None,
            )
            .await;

        if preflight_resp.status != StatusCode::OK {
            return Err(preflight_resp);
        }

        let permit = self
            .ws_hub
            .try_acquire_permit(client_ip, per_ip_limit)
            .map_err(|(code, msg)| {
                json_handled_error(
                    StatusCode::from_u16(code).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
                    json!({ "error": msg }),
                    route_path.clone(),
                    active_slot.version,
                )
            })?;

        Ok((
            captured_auth.unwrap_or(Value::Null),
            preflight_resp.headers,
            permit,
        ))
    }

    /// Dispatches one WebSocket lifecycle event (`onConnect`, `onMessage`, `onClose`) against
    /// the active Cartridge slot's handler module with full `ctx.*` (`sql`, `state`, `blobs`,
    /// `jobs`, `ws`, `fetch`) capabilities.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_ws_event(
        self: &Arc<Self>,
        ws_cfg: &bebox_core::WsRoute,
        conn_id: &str,
        event: &str,
        body: Value,
        raw_body_base64: Option<String>,
        auth: Value,
        params: BTreeMap<String, String>,
        query: Map<String, Value>,
        headers: BTreeMap<String, String>,
    ) -> Result<Option<HandlerResponse>, String> {
        let slot = self.active_slot();
        let (file, explicit_export) = match ws_cfg.handler.split_once('#') {
            Some((f, e)) => (
                f.trim_start_matches("./").replace('\\', "/"),
                Some(e.trim().to_string()),
            ),
            None => (
                ws_cfg.handler.trim_start_matches("./").replace('\\', "/"),
                None,
            ),
        };
        let export_name = explicit_export.clone().unwrap_or_else(|| event.to_string());
        let href = unsworn_core::policy::HandlerRef {
            raw: format!("{file}#{export_name}"),
            file,
            name: Some(export_name),
            runtime: String::new(),
        };
        let mut param_map = Map::new();
        for (k, v) in params {
            param_map.insert(k, Value::String(v));
        }
        let mut ctx_map = Map::new();
        ctx_map.insert("conn_id".to_string(), Value::String(conn_id.to_string()));
        ctx_map.insert("ws_event".to_string(), Value::String(event.to_string()));
        let req = HandlerRequest {
            request_id: self.next_unique_id("ws"),
            method: "WS".to_string(),
            path: ws_cfg.path.clone(),
            params: param_map,
            query,
            headers,
            body,
            raw_body_base64,
            auth,
            context: ctx_map,
        };
        let shadow_blocked = Arc::new(AtomicBool::new(false));
        let cap_host: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(self),
            slot: Arc::clone(&slot),
            request_id: req.request_id.clone(),
            journal_scope: None,
            ephemeral_journal: Arc::new(Mutex::new(BTreeMap::new())),
            call_depth: 0,
            read_set: Arc::new(Mutex::new(ReadSet::default())),
            logs: Arc::new(Mutex::new(Vec::new())),
            shadow_mode: false,
            shadow_blocked_by_state: Arc::clone(&shadow_blocked),
            open_txs: Mutex::new(BTreeMap::new()),
            staged_outbox: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::new(Mutex::new(None)),
            shadow_tx_ids: Mutex::new(BTreeSet::new()),
            next_tx_id: AtomicU64::new(1),
            branch: None,
            workflow_id: None,
            workflow_suspend: Arc::new(Mutex::new(None)),
            open_outbound_streams: Mutex::new(BTreeMap::new()),
            next_outbound_stream_id: AtomicU64::new(1),
            stream_sink: None,
            ws_conn_id: Some(conn_id.to_string()),
            exec_timeout_ms: Some(slot.js.max_exec_ms()),
        });
        match slot.dispatch_handler_sync(
            &href,
            &req,
            cap_host,
            &self.native,
            &self.pku,
            false,
            true,
            None,
            &shadow_blocked,
            Some(slot.js.max_exec_ms()),
        ) {
            Ok(resp) => Ok(Some(resp)),
            Err(CallError::Handler(msg))
                if explicit_export.is_none()
                    && matches!(event, "onConnect" | "onClose")
                    && msg.contains("not found in module") =>
            {
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Handles one HTTP request through the full `unsworn-core` pipeline,
    /// `SystemDb` revocation, post-auth scoped idempotency, version-pinned
    /// durable workflows, and optional live shadow execution.
    pub async fn handle_request(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
    ) -> HandledResponse {
        self.handle_request_with_tls(req, peer_ip, false).await
    }

    /// Handles one HTTP/HTTPS request, returning immediately with [`LiveHandledResponse::Stream`]
    /// if the handler starts a live response stream (`ctx.stream.start` / `ctx.stream.sse`) while
    /// continuing to drive the handler in the background, or [`LiveHandledResponse::Buffered`]
    /// for standard buffered/static responses.
    pub async fn handle_request_live(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> LiveHandledResponse {
        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<LiveStreamResponse>();
        let eng = Arc::clone(self);
        let mut handle = tokio::spawn(async move {
            eng.handle_request_with_tls_inner(req, peer_ip, tls, Some(head_tx))
                .await
        });
        tokio::select! {
            biased;
            Ok(live_stream) = head_rx => LiveHandledResponse::Stream(live_stream),
            res = &mut handle => {
                match res {
                    Ok(resp) => LiveHandledResponse::Buffered(resp),
                    Err(e) => LiveHandledResponse::Buffered(json_handled_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": format!("request task failed: {e}") }),
                        String::new(),
                        self.active_version(),
                    )),
                }
            }
        }
    }

    /// Handles one HTTP/HTTPS request, resolving `[server].trusted_proxies` (`X-Forwarded-For`)
    /// from `peer_ip` and propagating `tls` into proxy forwarding headers.
    pub async fn handle_request_with_tls(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> HandledResponse {
        self.handle_request_with_tls_inner(req, peer_ip, tls, None)
            .await
    }

    async fn handle_request_with_tls_inner(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
        live_stream_tx: Option<tokio::sync::oneshot::Sender<LiveStreamResponse>>,
    ) -> HandledResponse {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let trusted_peer = active_slot.client_ip.trusts(peer_ip);
        let raw_query = req.uri().query().map(String::from);

        // 1. Instant wait-free API key / bearer token revocation check across ALL
        //    configured credential headers & query parameters (`BBX-05`).
        if let Some(revoked) =
            self.check_revoked_credential(active_slot, req.headers(), raw_query.as_deref())
        {
            return revoked_handled_response(
                revoked,
                req.uri().path().to_string(),
                active_slot.version,
                self.dev,
            );
        }

        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let is_mutating = matches!(req.method().as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

        let idempotency_hdr = match req.headers().get("idempotency-key") {
            None => None,
            Some(raw_val) => match raw_val.to_str() {
                Ok("") => None,
                Ok(s)
                    if s.len() <= MAX_IDEMPOTENCY_KEY_LEN
                        && !s.bytes().any(|b| b < 0x20 || b == 0x7f) =>
                {
                    Some(s.to_string())
                }
                _ => {
                    return json_handled_error(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": format!(
                                "invalid `Idempotency-Key` header (must be valid ASCII/UTF-8 without control characters and <= {MAX_IDEMPOTENCY_KEY_LEN} bytes)"
                            )
                        }),
                        req.uri().path().to_string(),
                        active_slot.version,
                    );
                }
            },
        };

        // Read-only pre-router slot lookup for already-pinned durable workflows (zero pre-auth writes,
        // authenticated principals only — never lookup by anonymous shared scope).
        let selected_slot = if is_mutating
            && snap.slots.len() > 1
            && let Some(ref idem_key) = idempotency_hdr
            && let Some(provisional_scope) = presented_principal_scope(
                active_slot,
                req.headers(),
                raw_query.as_deref(),
                &Value::Null,
            ) {
            self.system_db
                .get_workflow_version_scoped(
                    &provisional_scope,
                    req.method().as_str(),
                    req.uri().path(),
                    idem_key,
                )
                .and_then(|pinned| snap.slots.get(&pinned).cloned())
                .unwrap_or_else(|| Arc::clone(active_slot))
        } else {
            Arc::clone(active_slot)
        };

        let req_body_hash = if is_mutating && idempotency_hdr.is_some() {
            Sha256::digest(req.body()).to_vec()
        } else {
            Vec::new()
        };

        // Keep a copy of requests when live shadow execution is active.
        // Read-only requests always shadow; mutating requests also shadow when `[sql]`
        // (`rodedb`) is configured because `rodedb` provides a discardable CoW write-overlay.
        // Pin `rodedb`'s MVCC shadow snapshot BEFORE live execution mutates `[sql]` so
        // shadow v2 runs against the exact same pre-request database state as live v1!
        let shadow_pair = if (!is_mutating || self.sql.is_some())
            && let Some(ref sh_slot) = snap.shadow_slot
        {
            let pre_shadow_tx = self.sql.as_ref().map(|s| s.begin_tx(true));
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

        let raw_headers = req.headers().clone();
        let (handled_resp, _, _) = self
            .run_on_slot(
                &selected_slot,
                req,
                raw_headers,
                raw_query.clone(),
                req_body_hash,
                client_ip,
                trusted_peer,
                tls,
                seq,
                idempotency_hdr,
                false,
                None,
                None,
                live_stream_tx,
            )
            .await;

        // Live in-process shadow execution against staged Cartridge version
        // (read-only for `[state]`, write-capable CoW overlay for `[sql]`, Tier 3 blocked).
        if let Some((shadow, m_str, p_str, s_req, pre_shadow_tx)) = shadow_pair {
            let shadow_id = Some(format!("shadow-{seq}"));
            let s_headers = s_req.headers().clone();
            let (s_resp, blocked_by_db, _) = self
                .run_on_slot(
                    &shadow,
                    s_req,
                    s_headers,
                    raw_query,
                    Vec::new(),
                    client_ip,
                    trusted_peer,
                    tls,
                    seq,
                    shadow_id,
                    true,
                    pre_shadow_tx,
                    None,
                    None,
                )
                .await;
            if !blocked_by_db {
                let report = ShadowReport {
                    method: m_str,
                    path: p_str,
                    active_version: handled_resp.cartridge_version,
                    shadow_version: shadow.version,
                    active_status: handled_resp.status.as_u16(),
                    shadow_status: s_resp.status.as_u16(),
                    body_match: handled_resp.body == s_resp.body,
                };
                let mut reports = self.shadow_reports.lock().unwrap();
                if reports.len() >= MAX_SHADOW_REPORTS {
                    reports.remove(0);
                }
                reports.push(report);
            }
        }

        handled_resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_on_slot(
        self: &Arc<Self>,
        slot: &Arc<CartridgeSlot>,
        req: http::Request<Bytes>,
        raw_headers: http::HeaderMap,
        raw_query: Option<String>,
        req_body_hash: Vec<u8>,
        client_ip: IpAddr,
        trusted_peer: bool,
        tls: bool,
        seq: u64,
        explicit_id: Option<String>,
        shadow_mode: bool,
        pre_shadow_tx: Option<AppTx>,
        branch: Option<Arc<BeboxBranch>>,
        live_stream_tx: Option<tokio::sync::oneshot::Sender<LiveStreamResponse>>,
    ) -> (HandledResponse, bool, Option<Value>) {
        let shadow_blocked_by_state = Arc::new(AtomicBool::new(false));
        let raw_body_bytes = req.body().clone();
        let stream_sink = Arc::new(Mutex::new(StreamSinkState {
            live_head_tx: live_stream_tx,
            ..Default::default()
        }));
        let host = RequestHost {
            engine: Arc::clone(self),
            slot: Arc::clone(slot),
            raw_headers,
            raw_query,
            raw_body_bytes,
            req_body_hash,
            seq,
            explicit_id,
            client_ip,
            trusted_peer,
            tls,
            read_set: OnceLock::new(),
            read_seq: AtomicU64::new(0),
            sql_read_seq: AtomicU64::new(0),
            steps: Mutex::new(Vec::new()),
            logs: OnceLock::new(),
            shadow_mode,
            shadow_blocked_by_state: Arc::clone(&shadow_blocked_by_state),
            shadow_tx: Arc::new(Mutex::new(pre_shadow_tx)),
            branch: branch.clone(),
            executed_version: AtomicU64::new(slot.version),
            replayed_idem: Mutex::new(None),
            pending_idem_store: Mutex::new(None),
            captured_auth: Mutex::new(None),
            stream_sink: Arc::clone(&stream_sink),
        };

        let handled = slot.router.handle(&host, req, client_ip).await;
        // Close any active response stream sink so live clients receive clean EOF.
        stream_sink.lock().unwrap().close();
        let steps_out = if self.dev {
            std::mem::take(&mut *host.steps.lock().unwrap())
        } else {
            Vec::new()
        };
        let captured_auth = host.captured_auth.lock().unwrap().take();

        if let Some((stored, ver)) = host.replayed_idem.lock().unwrap().take() {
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
            return (
                HandledResponse {
                    status: StatusCode::from_u16(stored.status).unwrap_or(StatusCode::OK),
                    headers,
                    body: Bytes::from(stored.body),
                    disk_stream: None,
                    route: handled.route,
                    steps: steps_out,
                    read_set: ReadSet::default(),
                    logs: Vec::new(),
                    cartridge_version: ver,
                },
                shadow_blocked_by_state.load(Ordering::Acquire),
                captured_auth,
            );
        }

        let (mut resp_parts, resp_body) = handled.response.into_parts();
        let (mut body_out, disk_stream) = match resp_body {
            Body::Empty => (Bytes::new(), None),
            Body::Bytes(b) => (b, None),
            Body::Host(StaticStreamBody::Bytes(b)) => (b, None),
            Body::Host(StaticStreamBody::DiskFile { path, start, len }) => {
                (Bytes::new(), Some((path, start, len)))
            }
        };
        // When a handler used `ctx.stream.start` / `ctx.stream.write` in buffered mode (`bebox-sim`),
        // apply its streamed status, headers, and buffered bytes onto the returned `HandledResponse`.
        {
            let mut sink = stream_sink.lock().unwrap();
            if sink.started && !sink.buffered.is_empty() || sink.started {
                if let Ok(st) = StatusCode::from_u16(sink.status) {
                    resp_parts.status = st;
                }
                for (k, v) in &sink.headers {
                    if let (Ok(hn), Ok(hv)) = (
                        http::header::HeaderName::from_bytes(k.as_bytes()),
                        http::HeaderValue::from_str(v),
                    ) {
                        resp_parts.headers.insert(hn, hv);
                    }
                }
                body_out = Bytes::from(std::mem::take(&mut sink.buffered));
            }
        }
        let exec_ver = host.executed_version.load(Ordering::Acquire);

        if !shadow_mode && let Some(pending) = host.pending_idem_store.lock().unwrap().take() {
            let status_code = resp_parts.status.as_u16();
            if status_code < 500 && !matches!(status_code, 401 | 403 | 408 | 429) {
                let mut hdr_pairs = Vec::new();
                for (k, v) in &resp_parts.headers {
                    if let Ok(s) = v.to_str() {
                        hdr_pairs.push((k.as_str().to_string(), s.to_string()));
                    }
                }
                if let Some(ref br) = branch {
                    let composite = encode_composite_key(&[
                        &pending.principal_scope,
                        &pending.method,
                        &pending.path,
                        &pending.idem_key,
                    ]);
                    let stored = BranchStoredResponse {
                        body_hash: pending.req_body_hash,
                        status: status_code,
                        headers: hdr_pairs,
                        body: body_out.to_vec(),
                    };
                    let mut idem_guard = br.idempotency.lock().unwrap();
                    let new_bytes = stored.approx_bytes(&composite);
                    let prev_bytes = idem_guard
                        .get(&composite)
                        .map_or(0, |old| old.approx_bytes(&composite));
                    let delta = new_bytes.saturating_sub(prev_bytes);
                    if self
                        .branches
                        .check_overlay_budget_for_delta(br, &self.branches_config(), delta)
                        .is_ok()
                    {
                        idem_guard.insert(composite, stored);
                        if new_bytes >= prev_bytes {
                            br.add_idempotency_bytes(new_bytes - prev_bytes);
                        } else {
                            br.idempotency_bytes
                                .fetch_sub(prev_bytes - new_bytes, Ordering::Relaxed);
                        }
                    }
                } else {
                    let row = StoredHttpRow {
                        status: status_code,
                        headers: hdr_pairs,
                        body: body_out.to_vec(),
                        stored_at_ms: self.clock.now_ms(),
                        req_body_hash: pending.req_body_hash,
                    };
                    let sys = Arc::clone(&self.system_db);
                    if let Err(e) = run_blocking_io(move || {
                        sys.put_idempotent_scoped(
                            &pending.principal_scope,
                            &pending.method,
                            &pending.path,
                            &pending.idem_key,
                            row,
                        )
                    }) {
                        tracing::warn!(
                            error = %e,
                            "failed to persist Idempotency-Key response in SystemDb"
                        );
                    }
                }
            }
        }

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
                disk_stream,
                route: handled.route,
                steps: steps_out,
                read_set: read_set_out,
                logs: logs_out,
                cartridge_version: exec_ver,
            },
            shadow_blocked_by_state.load(Ordering::Acquire),
            captured_auth,
        )
    }

    #[inline]
    fn check_revoked_credential(
        &self,
        slot: &CartridgeSlot,
        headers: &http::HeaderMap,
        raw_query: Option<&str>,
    ) -> Option<bebox_core::RevocationRow> {
        let decoded_pairs = decode_query_pairs(raw_query);
        for cred in slot
            .compiled
            .unsworn_project
            .presented_credentials(headers, &decoded_pairs)
        {
            if let Some(row) = self.system_db.is_revoked(&cred) {
                return Some(row);
            }
        }
        for val in headers.get_all("x-api-key") {
            if let Ok(s) = val.to_str()
                && let Some(row) = self.system_db.is_revoked(s.trim())
            {
                return Some(row);
            }
        }
        for val in headers.get_all("authorization") {
            if let Ok(auth) = val.to_str() {
                let token = extract_bearer_token(auth).unwrap_or_else(|| auth.trim());
                if let Some(row) = self.system_db.is_revoked(token) {
                    return Some(row);
                }
            }
        }
        None
    }

    fn check_revoked_auth_claims(&self, auth: &Value) -> Option<bebox_core::RevocationRow> {
        for key in ["jti", "sub", "key"] {
            if let Some(s) = auth.get(key).and_then(Value::as_str)
                && !s.is_empty()
                && let Some(row) = self.system_db.is_revoked(s)
            {
                return Some(row);
            }
            if let Some(s) = auth
                .get("claims")
                .and_then(|c| c.get(key))
                .and_then(Value::as_str)
                && !s.is_empty()
                && let Some(row) = self.system_db.is_revoked(s)
            {
                return Some(row);
            }
        }
        None
    }
}

fn extract_bearer_token(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = rest.trim();
        (!tok.is_empty()).then_some(tok)
    } else {
        None
    }
}

fn url_decode_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(q) = query.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (url_decode_component(k), url_decode_component(v)),
            None => (url_decode_component(pair), String::new()),
        })
        .collect()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn presented_principal_scope(
    slot: &CartridgeSlot,
    headers: &http::HeaderMap,
    raw_query: Option<&str>,
    auth: &Value,
) -> Option<String> {
    let decoded_pairs = decode_query_pairs(raw_query);
    let creds = slot
        .compiled
        .unsworn_project
        .presented_credentials(headers, &decoded_pairs);
    if !creds.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(b"bebox-principal-cred-v1:");
        for val in creds {
            hasher.update((val.len() as u32).to_le_bytes());
            hasher.update(val.as_bytes());
        }
        return Some(bytes_to_hex(&hasher.finalize()));
    }
    if !auth.is_null()
        && let Ok(encoded) = serde_json::to_vec(auth)
    {
        let mut hasher = Sha256::new();
        hasher.update(b"bebox-principal-auth-v1:");
        hasher.update(&encoded);
        return Some(bytes_to_hex(&hasher.finalize()));
    }
    None
}

fn json_handled_error(
    status: StatusCode,
    payload: Value,
    route: String,
    cartridge_version: u64,
) -> HandledResponse {
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "content-type",
        http::HeaderValue::from_static("application/json"),
    );
    HandledResponse {
        status,
        headers,
        body: Bytes::from(body),
        disk_stream: None,
        route,
        steps: Vec::new(),
        read_set: ReadSet::default(),
        logs: Vec::new(),
        cartridge_version,
    }
}

fn revoked_handled_response(
    revoked: bebox_core::RevocationRow,
    route: String,
    cartridge_version: u64,
    dev: bool,
) -> HandledResponse {
    let mut resp = json_handled_error(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": "credential revoked",
            "reason": revoked.reason,
            "revoked_at_ms": revoked.revoked_at_ms,
        }),
        route,
        cartridge_version,
    );
    if dev {
        resp.steps.push("Revoked".to_string());
    }
    resp
}

struct InflightIdemGuard {
    engine: Arc<BeboxEngine>,
    key: String,
}

impl Drop for InflightIdemGuard {
    fn drop(&mut self) {
        self.engine.inflight_idem.lock().unwrap().remove(&self.key);
    }
}

struct PendingIdemStore {
    principal_scope: String,
    method: String,
    path: String,
    idem_key: String,
    req_body_hash: Vec<u8>,
}

fn parse_json_strict_no_dup_keys(raw: &[u8]) -> Result<Value, String> {
    struct StrictVal(Value);

    impl<'de> Deserialize<'de> for StrictVal {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct StrictVisitor;

            impl<'de> serde::de::Visitor<'de> for StrictVisitor {
                type Value = StrictVal;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any valid JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Bool(v)))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Number(v.into())))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Number(v.into())))
                }

                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| StrictVal(Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite JSON float"))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::String(v.to_string())))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::String(v)))
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Null))
                }

                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Null))
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut vec = Vec::new();
                    while let Some(elem) = seq.next_element::<StrictVal>()? {
                        vec.push(elem.0);
                    }
                    Ok(StrictVal(Value::Array(vec)))
                }

                fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut map = Map::new();
                    while let Some(key) = map_access.next_key::<String>()? {
                        if map.contains_key(&key) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON object key `{key}` is forbidden"
                            )));
                        }
                        let val = map_access.next_value::<StrictVal>()?;
                        map.insert(key, val.0);
                    }
                    Ok(StrictVal(Value::Object(map)))
                }
            }

            deserializer.deserialize_any(StrictVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(raw);
    let v = StrictVal::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v.0)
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

#[cfg(feature = "state")]
fn reconcile_all_mirrors(state: &AppState, sql: &AppSql, mirrors: &[SqlMirrorConfig]) {
    let target_seq = state.published_seq();
    for mirror in mirrors {
        let mirror_wm_key = format!("dimedb_mirror_seq:{}", mirror.to);
        let mirror_wm = sql.get_watermark(&mirror_wm_key).unwrap_or(0);
        // Reconcile if `[state]` has commits past this mirror's watermark (or on lag/initial sync).
        if target_seq > 0 && mirror_wm >= target_seq {
            continue;
        }
        let mut live_rows: Vec<(Value, Value)> = Vec::new();
        let mut after: Option<Value> = None;
        let mut scan_ok = true;
        loop {
            match state.list_json(&mirror.from, after.as_ref(), 500) {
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
                        table = %mirror.from,
                        error = %e,
                        "failed scanning [state] table for [sql] mirror backfill"
                    );
                    scan_ok = false;
                    break;
                }
            }
        }
        if scan_ok
            && (!live_rows.is_empty() || target_seq > 0)
            && let Err(e) = sql.reconcile_mirror_table(mirror, &live_rows, target_seq)
        {
            tracing::warn!(
                to = %mirror.to,
                error = %e,
                "failed reconciling [state] -> [sql] mirror"
            );
        }
    }
}

/// Suspension reason captured when a `[[workflow]]` handler calls `sleep` or `waitEvent`.
#[derive(Debug, Clone)]
pub(crate) enum WorkflowSuspend {
    Sleep { wake_at_ms: u64 },
    WaitEvent { event: String, deadline_ms: u64 },
}

/// Outcome of invoking a background `[[job]]`, `[[cron]]`, or `[[workflow]]` handler.
#[derive(Debug)]
pub(crate) enum BackgroundOutcome {
    Completed(HandlerResponse),
    Suspended(WorkflowSuspend),
}

impl BeboxEngine {
    pub(crate) fn slot_for_version(&self, version: u64) -> Arc<CartridgeSlot> {
        let snap = self.generations.load();
        snap.slots
            .get(&version)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&snap.active_slot))
    }

    /// Generates a deterministic-under-`bebox-sim` unique identifier with `prefix`.
    pub(crate) fn next_unique_id(&self, prefix: &str) -> String {
        let now = self.clock.now_ms();
        let r = self.rng.next_u64();
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}_{now:013x}_{r:016x}_{seq:x}")
    }

    /// Enqueues a durable background job on the active Cartridge generation.
    pub fn enqueue_job(
        &self,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        let slot = self.active_slot();
        self.enqueue_job_for_slot(&slot, queue, payload, delay_ms, dedupe_key)
    }

    pub(crate) fn enqueue_job_for_slot(
        &self,
        slot: &CartridgeSlot,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        let jcfg = slot
            .compiled
            .jobs
            .iter()
            .find(|j| j.name == queue)
            .ok_or_else(|| format!("unknown `[[job]]` queue `{queue}`"))?;
        let now_ms = self.clock.now_ms();
        let run_at_ms = now_ms.saturating_add(delay_ms);
        let id = self.next_unique_id("job");
        let payload_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        let row = JobRow {
            id,
            queue: queue.to_string(),
            payload: payload_bytes,
            status: JobStatus::Pending,
            run_at_ms,
            attempts: 0,
            max_retries: jcfg.max_retries,
            backoff_ms: jcfg.backoff_ms,
            max_backoff_ms: jcfg.max_backoff_ms,
            lease_until_ms: 0,
            dedupe_key: dedupe_key.map(str::to_string),
            cartridge_version: slot.version,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            last_error: None,
            result: None,
        };
        let (final_id, deduplicated) = run_blocking_io(|| self.system_db.enqueue_job(row))?;
        Ok(json!({
            "id": final_id,
            "queue": queue,
            "run_at_ms": run_at_ms,
            "deduplicated": deduplicated,
        }))
    }

    /// Flushes committed `[sql]` `__bebox_outbox` entries into `SystemDb` idempotently
    /// and removes the drained rows from `__bebox_outbox`.
    pub(crate) fn flush_outbox_entries(&self, entries: &[OutboxEntry]) -> Result<usize, String> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut drained_ids = Vec::with_capacity(entries.len());
        for entry in entries {
            let slot = self.slot_for_version(entry.cartridge_version);
            let Some(jcfg) = slot.compiled.jobs.iter().find(|j| j.name == entry.queue) else {
                tracing::warn!(
                    queue = %entry.queue,
                    outbox_id = %entry.id,
                    "skipping outbox entry for unknown [[job]] queue"
                );
                drained_ids.push(entry.id.clone());
                continue;
            };
            let payload_bytes = serde_json::to_vec(&entry.payload).map_err(|e| e.to_string())?;
            let row = JobRow {
                id: entry.id.clone(),
                queue: entry.queue.clone(),
                payload: payload_bytes,
                status: JobStatus::Pending,
                run_at_ms: entry.run_at_ms,
                attempts: 0,
                max_retries: jcfg.max_retries,
                backoff_ms: jcfg.backoff_ms,
                max_backoff_ms: jcfg.max_backoff_ms,
                lease_until_ms: 0,
                dedupe_key: entry.dedupe_key.clone().or_else(|| Some(entry.id.clone())),
                cartridge_version: entry.cartridge_version,
                created_at_ms: entry.created_at_ms,
                updated_at_ms: entry.created_at_ms,
                last_error: None,
                result: None,
            };
            let _ = run_blocking_io(|| self.system_db.enqueue_job(row))?;
            drained_ids.push(entry.id.clone());
        }
        if let Some(ref app_sql) = self.sql {
            let rep = self.sql_replicator().map(|r| r.as_ref());
            let _ = run_blocking_io(|| app_sql.delete_outbox(&drained_ids, rep));
        }
        Ok(drained_ids.len())
    }

    /// Scans `[sql]` `__bebox_outbox` for any committed-but-unflushed transactional outbox
    /// jobs (e.g. after a crash right between SQL commit and `SystemDb` enqueue) and flushes them.
    pub fn drain_sql_outbox(&self) -> Result<usize, String> {
        let Some(ref app_sql) = self.sql else {
            return Ok(0);
        };
        let entries = run_blocking_io(|| app_sql.list_outbox(128))?;
        self.flush_outbox_entries(&entries)
    }

    /// Starts a durable `[[workflow]]` run on the active Cartridge generation.
    pub fn start_workflow(
        &self,
        name: &str,
        input: &Value,
        run_id: Option<&str>,
    ) -> Result<Value, String> {
        let slot = self.active_slot();
        self.start_workflow_for_slot(&slot, name, input, run_id)
    }

    pub(crate) fn start_workflow_for_slot(
        &self,
        slot: &CartridgeSlot,
        name: &str,
        input: &Value,
        run_id: Option<&str>,
    ) -> Result<Value, String> {
        let wcfg = slot
            .compiled
            .workflows
            .iter()
            .find(|w| w.name == name)
            .ok_or_else(|| format!("unknown `[[workflow]]` `{name}`"))?;
        let now_ms = self.clock.now_ms();
        let id = match run_id.filter(|s| !s.is_empty()) {
            Some(custom) => custom.to_string(),
            None => self.next_unique_id("wf"),
        };
        let input_bytes = serde_json::to_vec(input).map_err(|e| e.to_string())?;
        let row = WorkflowRow {
            id,
            name: name.to_string(),
            input: input_bytes,
            status: WorkflowStatus::Running,
            wake_at_ms: now_ms,
            waiting_event: None,
            attempts: 0,
            max_retries: wcfg.max_retries,
            backoff_ms: wcfg.backoff_ms,
            max_backoff_ms: wcfg.max_backoff_ms,
            lease_until_ms: 0,
            cartridge_version: slot.version,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            output: None,
            last_error: None,
        };
        let (final_id, created) = run_blocking_io(|| self.system_db.start_workflow(row))?;
        Ok(json!({
            "id": final_id,
            "name": name,
            "created": created,
            "cartridge_version": slot.version,
        }))
    }

    /// Delivers an external signal event to a durable workflow (buffering it if the workflow
    /// has not reached `waitEvent` yet, or waking it immediately if it is currently waiting).
    pub fn signal_workflow(
        &self,
        workflow_id: &str,
        event: &str,
        payload: &Value,
    ) -> Result<Value, String> {
        let now_ms = self.clock.now_ms();
        let exists = run_blocking_io(|| {
            self.system_db
                .signal_workflow(workflow_id, event, payload, now_ms)
        })?;
        Ok(json!({
            "delivered": true,
            "workflow_id": workflow_id,
            "event": event,
            "workflow_exists": exists,
        }))
    }

    /// Executes a `[[job]]`, `[[cron]]`, or `[[workflow]]` handler on the specified `CartridgeSlot`.
    pub(crate) fn invoke_background_handler(
        self: &Arc<Self>,
        slot: &Arc<CartridgeSlot>,
        handler_raw: &str,
        req: &HandlerRequest,
        journal_scope: Option<String>,
        workflow_id: Option<String>,
        exec_timeout_ms: Option<u64>,
    ) -> Result<BackgroundOutcome, String> {
        let (file, export) = split_handler_ref(handler_raw)?;
        let href = HandlerRef {
            raw: handler_raw.to_string(),
            file,
            name: Some(export),
            runtime: String::new(),
        };
        let workflow_suspend = Arc::new(Mutex::new(None));
        let shadow_blocked = Arc::new(AtomicBool::new(false));
        let cap_host: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(self),
            slot: Arc::clone(slot),
            request_id: req.request_id.clone(),
            journal_scope,
            ephemeral_journal: Arc::new(Mutex::new(BTreeMap::new())),
            call_depth: 0,
            read_set: Arc::new(Mutex::new(ReadSet::default())),
            logs: Arc::new(Mutex::new(Vec::new())),
            shadow_mode: false,
            shadow_blocked_by_state: Arc::clone(&shadow_blocked),
            open_txs: Mutex::new(BTreeMap::new()),
            staged_outbox: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::new(Mutex::new(None)),
            shadow_tx_ids: Mutex::new(BTreeSet::new()),
            next_tx_id: AtomicU64::new(1),
            branch: None,
            workflow_id,
            workflow_suspend: Arc::clone(&workflow_suspend),
            open_outbound_streams: Mutex::new(BTreeMap::new()),
            next_outbound_stream_id: AtomicU64::new(1),
            stream_sink: None,
            ws_conn_id: None,
            exec_timeout_ms,
        });

        let res = slot.dispatch_handler_sync(
            &href,
            req,
            cap_host,
            &self.native,
            &self.pku,
            false,
            true,
            None,
            &shadow_blocked,
            exec_timeout_ms,
        );

        // If `workflow.sleep` or `workflow.waitEvent` recorded a durable suspension, return it
        // cleanly regardless of the sentinel exception used to unwind the guest VM.
        if let Some(suspend) = workflow_suspend.lock().unwrap().take() {
            return Ok(BackgroundOutcome::Suspended(suspend));
        }

        match res {
            Ok(resp) => Ok(BackgroundOutcome::Completed(resp)),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Per-request capability host passed into Tier 1/2/3 handlers.
struct RequestCapHost {
    engine: Arc<BeboxEngine>,
    slot: Arc<CartridgeSlot>,
    request_id: String,
    journal_scope: Option<String>,
    ephemeral_journal: Arc<Mutex<BTreeMap<String, Value>>>,
    call_depth: u32,
    read_set: Arc<Mutex<ReadSet>>,
    logs: Arc<Mutex<Vec<(String, String)>>>,
    shadow_mode: bool,
    shadow_blocked_by_state: Arc<AtomicBool>,
    open_txs: Mutex<BTreeMap<u64, AppTx>>,
    staged_outbox: Mutex<BTreeMap<u64, Vec<OutboxEntry>>>,
    shadow_tx: Arc<Mutex<Option<AppTx>>>,
    shadow_tx_ids: Mutex<BTreeSet<u64>>,
    next_tx_id: AtomicU64,
    branch: Option<Arc<BeboxBranch>>,
    workflow_id: Option<String>,
    workflow_suspend: Arc<Mutex<Option<WorkflowSuspend>>>,
    open_outbound_streams: Mutex<BTreeMap<u64, Box<dyn OutboundByteStream>>>,
    next_outbound_stream_id: AtomicU64,
    stream_sink: Option<Arc<Mutex<StreamSinkState>>>,
    ws_conn_id: Option<String>,
    exec_timeout_ms: Option<u64>,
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
        // Host trampoline: unlock the PKU memory domain briefly to read outbound
        // credentials, execute the call, and automatically re-lock before returning
        // to the caller (even across panics).
        self.engine.pku.with_domain_unlocked(|| {
            let vault = self.engine.pku.read_all_secrets();
            let mut injected = BTreeMap::new();
            for (k, v) in headers {
                let resolved = vault
                    .get(&format!("v{}:{}:{k}", self.slot.version, req.service))
                    .or_else(|| vault.get(&format!("{}:{k}", req.service)))
                    .cloned()
                    .unwrap_or_else(|| v.clone());
                injected.insert(k.clone(), resolved);
            }
            self.engine.outbound.execute_with_limits(
                url,
                &injected,
                req,
                timeout,
                usize::try_from(max_response).unwrap_or(16 * 1024 * 1024),
            )
        })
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
        Ok(crate::ws::WsOutboundCommand::Binary(bytes))
    } else {
        let text = match data {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).map_err(|e| e.to_string())?,
        };
        Ok(crate::ws::WsOutboundCommand::Text(text))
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
            let _ = guard.get_or_insert_with(|| app_sql.begin_tx(true));
            self.shadow_tx_ids.lock().unwrap().insert(id);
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
            if !self.shadow_tx_ids.lock().unwrap().contains(&tx_id) {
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
        run_blocking_io(|| tx.query_sql_json(sql, params))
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
                outbox.jobs.extend(staged_jobs);
                br.set_outbox_bytes(outbox.approx_bytes());
            }
            return Ok(json!({ "committed": true, "seq": seq, "branch": br.id }));
        }
        if self.shadow_mode {
            if !self.shadow_tx_ids.lock().unwrap().remove(&tx_id) {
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
            let wal_copy = if capture_wal && !frame.is_empty() {
                Some(frame.clone())
            } else {
                None
            };
            let raft_index = if frame.is_empty() {
                0
            } else {
                run_blocking_io(|| rep.propose_sql_frame(frame))?
            };
            if let Some(wf) = wal_copy {
                let seq = self
                    .engine
                    .sql
                    .as_ref()
                    .map(|s| s.published_seq())
                    .unwrap_or(raft_index);
                self.engine.record_sql_wal(seq, wf);
            }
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
            let (frame, rs) = run_blocking_io(|| tx.prepare_replication_frame())?;
            let seq = if frame.is_empty() {
                0
            } else {
                let app_sql = self.engine.sql.as_ref().unwrap();
                let s = run_blocking_io(|| app_sql.apply_replication_frame(0, &frame))?;
                self.engine.record_sql_wal(s, frame);
                s
            };
            (seq, rs)
        } else {
            run_blocking_io(|| tx.commit())?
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
            self.shadow_tx_ids.lock().unwrap().remove(&tx_id);
            if let Some(tx) = self.shadow_tx.lock().unwrap().as_mut() {
                tx.clear_shadow_writes();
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
            if !self.shadow_tx_ids.lock().unwrap().contains(&tx_id) {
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
                let wal_copy = if capture_wal && !frame.is_empty() {
                    Some(frame.clone())
                } else {
                    None
                };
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
                    if let Some(wf) = wal_copy {
                        self.engine.record_sql_wal(app_sql.published_seq(), wf);
                    }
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

            // Single-node atomic orchestration: validate/prepare `[sql]` frame first, execute `[state]`
            // command, and apply `[sql]` frame only if `[state]` accepted the command.
            let (sql_res, frame) =
                run_blocking_io(|| app_sql.prepare_sql_frame(sql_stmt, sql_params))?;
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
                    if capture_wal {
                        self.engine.record_sql_wal(seq, frame);
                    }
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
        // Validate all outbound services and allowlists upfront before unlocking PKU.
        let mut prepared = Vec::with_capacity(reqs.len());
        self.engine.pku.with_domain_unlocked(|| {
            let vault = self.engine.pku.read_all_secrets();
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
                let mut injected = BTreeMap::new();
                for (k, v) in &svc.headers {
                    let resolved = vault
                        .get(&format!("v{}:{}:{k}", self.slot.version, req.service))
                        .or_else(|| vault.get(&format!("{}:{k}", req.service)))
                        .cloned()
                        .unwrap_or_else(|| v.clone());
                    injected.insert(k.clone(), resolved);
                }
                prepared.push((
                    svc.url.clone(),
                    injected,
                    req,
                    svc.timeout,
                    usize::try_from(svc.max_response).unwrap_or(16 * 1024 * 1024),
                ));
            }
            self.engine.outbound.execute_all(prepared)
        })
    }

    fn fetch_stream_open(&self, req: OutboundRequest) -> Result<OutboundStreamMeta, String> {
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
                }
                BranchOutboundPolicy::Live => {}
            }
        }

        let (status, headers, stream) = self.engine.pku.with_domain_unlocked(|| {
            let vault = self.engine.pku.read_all_secrets();
            let mut injected = BTreeMap::new();
            for (k, v) in &svc.headers {
                let resolved = vault
                    .get(&format!("v{}:{}:{k}", self.slot.version, req.service))
                    .or_else(|| vault.get(&format!("{}:{k}", req.service)))
                    .cloned()
                    .unwrap_or_else(|| v.clone());
                injected.insert(k.clone(), resolved);
            }
            self.engine
                .outbound
                .execute_stream(&svc.url, &injected, &req, svc.timeout)
        })?;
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
            run_blocking_io(|| tx.blocking_send(data))
                .map_err(|_| "client disconnected from response stream".to_string())?;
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
            shadow_tx_ids: Mutex::new(BTreeSet::new()),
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
            if let Some(j) = outbox.jobs.iter().find(|j| j.id == job_id) {
                return Ok(Some(json!({
                    "id": j.id,
                    "queue": j.queue,
                    "payload": j.payload,
                    "status": "pending",
                    "run_at_ms": j.run_at_ms,
                    "dedupe_key": j.dedupe_key,
                    "recorded_at_ms": j.recorded_at_ms,
                    "branch": br.id,
                })));
            }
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
            if let Some(w) = outbox.workflows.iter().find(|w| w.id == workflow_id) {
                return Ok(Some(json!({
                    "id": w.id,
                    "name": w.name,
                    "input": w.input,
                    "status": "recorded",
                    "recorded_at_ms": w.recorded_at_ms,
                    "branch": br.id,
                })));
            }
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
            let dkey = format!("__event_deadline:{event}");
            if let Some(existing_dl) = self
                .engine
                .journal
                .get(scope, &dkey)
                .and_then(|v| v.as_u64())
            {
                existing_dl
            } else {
                let dl = now_ms.saturating_add(t.max(1));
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
            overlay.insert(okey, Some(data.to_vec()));
            let total: usize = overlay
                .iter()
                .map(|((b, k), v)| b.len() + k.len() + v.as_ref().map_or(0, Vec::len) + 64)
                .sum();
            br.set_blob_overlay_bytes(total);
            return Ok(json!({
                "bucket": bucket,
                "key": clean_key,
                "size": data.len(),
                "content_type": content_type.map(str::to_string).or_else(|| guess_blob_mime(&clean_key)),
                "branch": br.id,
            }));
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        let payload = data.to_vec();
        run_blocking_io(|| store.put(&full_key, payload))?;
        Ok(json!({
            "bucket": bucket,
            "key": clean_key,
            "size": data.len(),
            "content_type": content_type.map(str::to_string).or_else(|| guess_blob_mime(&clean_key)),
        }))
    }

    fn blob_get(&self, bucket: &str, key: &str) -> Result<Option<Value>, String> {
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        if let Some(ref br) = self.branch {
            let overlay = br.blob_overlay.lock().unwrap();
            if let Some(entry) = overlay.get(&(bucket.to_string(), clean_key.clone())) {
                return Ok(entry.as_ref().map(|bytes| {
                    json!({
                        "bucket": bucket,
                        "key": clean_key,
                        "size": bytes.len(),
                        "body_base64": encode_base64(bytes),
                        "content_type": guess_blob_mime(&clean_key),
                    })
                }));
            }
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        let Some(bytes) = run_blocking_io(|| store.get(&full_key))? else {
            return Ok(None);
        };
        Ok(Some(json!({
            "bucket": bucket,
            "key": clean_key,
            "size": bytes.len(),
            "body_base64": encode_base64(&bytes),
            "content_type": guess_blob_mime(&clean_key),
        })))
    }

    fn blob_head(&self, bucket: &str, key: &str) -> Result<Value, String> {
        let clean_key = sanitize_blob_key(key)?;
        let (cfg, store) = self.resolve_blob_bucket(bucket)?;
        if let Some(ref br) = self.branch {
            let overlay = br.blob_overlay.lock().unwrap();
            if let Some(entry) = overlay.get(&(bucket.to_string(), clean_key.clone())) {
                return Ok(match entry {
                    Some(bytes) => json!({
                        "exists": true,
                        "size": bytes.len(),
                        "content_type": guess_blob_mime(&clean_key),
                    }),
                    None => json!({ "exists": false, "size": 0 }),
                });
            }
        }
        let full_key = apply_blob_prefix(cfg.prefix.as_deref(), &clean_key);
        match run_blocking_io(|| store.get(&full_key))? {
            Some(bytes) => Ok(json!({
                "exists": true,
                "size": bytes.len(),
                "content_type": guess_blob_mime(&clean_key),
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
            overlay.insert((bucket.to_string(), clean_key), None);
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
        let cmd = ws_value_to_command(data, is_binary)?;
        let exclude = if exclude_self {
            self.ws_conn_id.as_deref()
        } else {
            None
        };
        Ok(self.engine.ws_hub.broadcast(room, cmd, exclude))
    }

    fn ws_join(&self, room: &str) -> Result<bool, String> {
        let conn_id = self
            .ws_conn_id
            .as_deref()
            .ok_or_else(|| "ws.join may only be called inside a [[ws]] handler".to_string())?;
        Ok(self.engine.ws_hub.join(conn_id, room))
    }

    fn ws_leave(&self, room: &str) -> Result<bool, String> {
        let conn_id = self
            .ws_conn_id
            .as_deref()
            .ok_or_else(|| "ws.leave may only be called inside a [[ws]] handler".to_string())?;
        Ok(self.engine.ws_hub.leave(conn_id, room))
    }

    fn ws_close(&self, code: u16, reason: &str) -> Result<bool, String> {
        let conn_id = self
            .ws_conn_id
            .as_deref()
            .ok_or_else(|| "ws.close may only be called inside a [[ws]] handler".to_string())?;
        Ok(self.engine.ws_hub.send(
            conn_id,
            crate::ws::WsOutboundCommand::Close {
                code,
                reason: reason.to_string(),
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

/// Per-request adapter implementing `unsworn_core::pipeline::Host`.
///
/// Allocates zero `Arc<Mutex<...>>` or formatted step strings on static routes
/// and `ReadSetCache` hits; lazily initializes handler capability tracking only
/// when a handler actually executes.
struct RequestHost {
    engine: Arc<BeboxEngine>,
    slot: Arc<CartridgeSlot>,
    raw_headers: http::HeaderMap,
    raw_query: Option<String>,
    raw_body_bytes: Bytes,
    req_body_hash: Vec<u8>,
    seq: u64,
    explicit_id: Option<String>,
    client_ip: IpAddr,
    trusted_peer: bool,
    tls: bool,
    read_set: OnceLock<Arc<Mutex<ReadSet>>>,
    read_seq: AtomicU64,
    sql_read_seq: AtomicU64,
    steps: Mutex<Vec<String>>,
    #[allow(clippy::type_complexity)]
    logs: OnceLock<Arc<Mutex<Vec<(String, String)>>>>,
    shadow_mode: bool,
    shadow_blocked_by_state: Arc<AtomicBool>,
    shadow_tx: Arc<Mutex<Option<AppTx>>>,
    branch: Option<Arc<BeboxBranch>>,
    executed_version: AtomicU64,
    replayed_idem: Mutex<Option<(StoredHttpRow, u64)>>,
    pending_idem_store: Mutex<Option<PendingIdemStore>>,
    captured_auth: Mutex<Option<Value>>,
    stream_sink: Arc<Mutex<StreamSinkState>>,
}

impl RequestHost {
    #[inline]
    fn ensure_read_set(&self) -> Arc<Mutex<ReadSet>> {
        Arc::clone(self.read_set.get_or_init(|| {
            #[cfg(feature = "state")]
            if let Some(ref state) = self.engine.state {
                self.read_seq
                    .store(state.published_seq(), Ordering::Release);
            }
            if let Some(ref sql) = self.engine.sql {
                self.sql_read_seq
                    .store(sql.published_seq(), Ordering::Release);
            }
            Arc::new(Mutex::new(ReadSet::default()))
        }))
    }

    #[inline]
    fn ensure_logs(&self) -> Arc<Mutex<Vec<(String, String)>>> {
        Arc::clone(self.logs.get_or_init(|| Arc::new(Mutex::new(Vec::new()))))
    }

    fn handle_branch_mcp_tool<'a>(
        &'a self,
        export: &'a str,
        request_id: String,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Reply<StaticStreamBody>> + Send + 'a>> {
        Box::pin(async move {
            let json_reply = |status: u16, body: Value| -> Reply<StaticStreamBody> {
                let mut resp = unsworn_proto::Response::new(request_id.clone(), status);
                resp.json = Some(ProtoJson::Value(body));
                Reply::Response {
                    response: resp,
                    body: Body::Empty,
                }
            };

            let cfg = &self.slot.compiled.branches;
            if !cfg.enabled || !cfg.mcp.enabled {
                return json_reply(
                    403,
                    json!({ "error": "MCP branch tools are disabled (`[branches.mcp].enabled = false`)" }),
                );
            }
            if self.branch.is_some() {
                return json_reply(
                    400,
                    json!({ "error": "branch lifecycle MCP tools cannot be invoked recursively inside an active branch call" }),
                );
            }

            let resolve_branch = |args: &Value| -> Result<Arc<BeboxBranch>, (u16, String)> {
                let bid = args
                    .get("branch_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| (400, "missing required string `branch_id`".to_string()))?;
                let tok = args
                    .get("branch_token")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| (400, "missing required string `branch_token`".to_string()))?;
                let now_ms = self.engine.clock.now_ms();
                let br = self
                    .engine
                    .branches
                    .get(bid, now_ms)
                    .ok_or_else(|| (404, format!("branch `{bid}` not found or expired")))?;
                if !br.verify_token(tok) {
                    return Err((401, "invalid `branch_token`".to_string()));
                }
                Ok(br)
            };

            match export {
                "create" => {
                    let mut req: CreateBranchRequest = if args.is_null() {
                        CreateBranchRequest {
                            count: 1,
                            ..Default::default()
                        }
                    } else {
                        match serde_json::from_value(args) {
                            Ok(r) => r,
                            Err(e) => {
                                return json_reply(
                                    400,
                                    json!({ "error": format!("invalid branch_create arguments: {e}") }),
                                );
                            }
                        }
                    };
                    if !cfg.mcp.allow_cartridge
                        && (req.cartridge_base64.is_some() || !req.files.is_empty())
                    {
                        return json_reply(
                            403,
                            json!({
                                "error": "attaching candidate Cartridges over MCP requires `[branches.mcp].allow_cartridge = true`"
                            }),
                        );
                    }
                    // Never allow MCP callers to opt into Tier 3 subprocess workers on a branch.
                    req.allow_workers = false;
                    let eng = Arc::clone(&self.engine);
                    match run_blocking_io(move || eng.create_branches(req)) {
                        Ok(branches) if branches.len() == 1 => json_reply(
                            200,
                            json!({
                                "branch": branches[0],
                                "branches": branches,
                            }),
                        ),
                        Ok(branches) => json_reply(
                            200,
                            json!({
                                "count": branches.len(),
                                "branches": branches,
                            }),
                        ),
                        Err(e) => json_reply(400, json!({ "error": e })),
                    }
                }
                "diff" => {
                    let br = match resolve_branch(&args) {
                        Ok(b) => b,
                        Err((st, e)) => return json_reply(st, json!({ "error": e })),
                    };
                    match br.diff_json() {
                        Ok(diff) => json_reply(200, diff),
                        Err(e) => json_reply(500, json!({ "error": e })),
                    }
                }
                "rm" => {
                    let br = match resolve_branch(&args) {
                        Ok(b) => b,
                        Err((st, e)) => return json_reply(st, json!({ "error": e })),
                    };
                    let _ = self.engine.branches.remove(&br.id);
                    json_reply(200, json!({ "deleted": br.id }))
                }
                "cartridge" => {
                    if !cfg.mcp.allow_cartridge {
                        return json_reply(
                            403,
                            json!({
                                "error": "`branch_cartridge` requires `[branches.mcp].allow_cartridge = true`"
                            }),
                        );
                    }
                    let br = match resolve_branch(&args) {
                        Ok(b) => b,
                        Err((st, e)) => return json_reply(st, json!({ "error": e })),
                    };
                    let cart_bytes = match args.get("cartridge_base64").and_then(Value::as_str) {
                        Some(b64) => match decode_base64(b64) {
                            Ok(b) => Some(b),
                            Err(e) => return json_reply(400, json!({ "error": e })),
                        },
                        None => None,
                    };
                    let files: BTreeMap<String, String> = match args.get("files") {
                        Some(v) if !v.is_null() => match serde_json::from_value(v.clone()) {
                            Ok(m) => m,
                            Err(e) => {
                                return json_reply(
                                    400,
                                    json!({ "error": format!("invalid `files` map: {e}") }),
                                );
                            }
                        },
                        _ => BTreeMap::new(),
                    };
                    if cart_bytes.is_none() && files.is_empty() {
                        return json_reply(
                            400,
                            json!({ "error": "specify `cartridge_base64` and/or `files`" }),
                        );
                    }
                    let allow_breaking = args
                        .get("allow_breaking_ddl")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let eng = Arc::clone(&self.engine);
                    let bid = br.id.clone();
                    match run_blocking_io(move || {
                        eng.update_branch_cartridge(
                            &bid,
                            cart_bytes.as_deref(),
                            &files,
                            allow_breaking,
                        )
                    }) {
                        Ok(summary) => json_reply(200, json!(summary)),
                        Err(e) => json_reply(400, json!({ "error": e })),
                    }
                }
                "call" => {
                    let br = match resolve_branch(&args) {
                        Ok(b) => b,
                        Err((st, e)) => return json_reply(st, json!({ "error": e })),
                    };
                    let has_single = args.get("tool").is_some_and(|v| !v.is_null());
                    let has_batch = args.get("calls").is_some_and(|v| !v.is_null());
                    if has_single && has_batch {
                        return json_reply(
                            400,
                            json!({ "error": "specify either `tool` (single call) or `calls` (batch), not both" }),
                        );
                    }
                    if !has_single && !has_batch {
                        return json_reply(
                            400,
                            json!({ "error": "missing `tool` (single call) or `calls` (batched calls)" }),
                        );
                    }

                    let mut calls: Vec<(String, Value)> = Vec::new();
                    if has_batch {
                        let Some(arr) = args.get("calls").and_then(Value::as_array) else {
                            return json_reply(400, json!({ "error": "`calls` must be an array" }));
                        };
                        if arr.is_empty() {
                            return json_reply(
                                400,
                                json!({ "error": "`calls` must contain at least one tool call" }),
                            );
                        }
                        let max_batch = cfg.mcp.max_batch_calls.max(1);
                        if arr.len() > max_batch {
                            return json_reply(
                                400,
                                json!({
                                    "error": format!(
                                        "batch size ({}) exceeds `[branches.mcp].max_batch_calls` ({max_batch})",
                                        arr.len()
                                    )
                                }),
                            );
                        }
                        for (idx, item) in arr.iter().enumerate() {
                            let Some(tool_name) = item
                                .get("tool")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            else {
                                return json_reply(
                                    400,
                                    json!({ "error": format!("`calls[{idx}].tool` must be a non-empty string") }),
                                );
                            };
                            if is_builtin_branch_mcp_tool(tool_name) {
                                return json_reply(
                                    400,
                                    json!({ "error": format!("cannot invoke branch meta-tool `{tool_name}` inside `branch_call`") }),
                                );
                            }
                            let tool_args = match item.get("arguments") {
                                Some(Value::Object(_)) => item.get("arguments").unwrap().clone(),
                                Some(Value::Null) | None => json!({}),
                                Some(_) => {
                                    return json_reply(
                                        400,
                                        json!({ "error": format!("`calls[{idx}].arguments` must be a JSON object") }),
                                    );
                                }
                            };
                            calls.push((tool_name.to_string(), tool_args));
                        }
                    } else {
                        let Some(tool_name) = args
                            .get("tool")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return json_reply(
                                400,
                                json!({ "error": "`tool` must be a non-empty string" }),
                            );
                        };
                        if is_builtin_branch_mcp_tool(tool_name) {
                            return json_reply(
                                400,
                                json!({ "error": format!("cannot invoke branch meta-tool `{tool_name}` inside `branch_call`") }),
                            );
                        }
                        let tool_args = match args.get("arguments") {
                            Some(Value::Object(_)) => args.get("arguments").unwrap().clone(),
                            Some(Value::Null) | None => json!({}),
                            Some(_) => {
                                return json_reply(
                                    400,
                                    json!({ "error": "`arguments` must be a JSON object" }),
                                );
                            }
                        };
                        calls.push((tool_name.to_string(), tool_args));
                    }

                    let stop_on_error = args
                        .get("stop_on_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let branch_slot = br.cartridge_slot();
                    let mcp_ep = branch_slot.compiled.unsworn_project.mcp.as_ref();
                    let mcp_path = mcp_ep
                        .map(|m| m.path.clone())
                        .unwrap_or_else(|| "/mcp".to_string());
                    let proto_ver = self
                        .raw_headers
                        .get("mcp-protocol-version")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("2026-07-28");

                    let mut results = Vec::with_capacity(calls.len());
                    let mut succeeded = 0usize;
                    let mut failed = 0usize;
                    let mut stopped_early = false;

                    for (idx, (tool_name, tool_args)) in calls.iter().enumerate() {
                        let rpc_body = serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": idx + 1,
                            "method": "tools/call",
                            "params": {
                                "name": tool_name,
                                "arguments": tool_args,
                                "_meta": {
                                    "io.modelcontextprotocol/protocolVersion": proto_ver,
                                    "io.modelcontextprotocol/clientCapabilities": {},
                                    "io.modelcontextprotocol/clientInfo": {
                                        "name": "bebox-branch-call",
                                        "version": crate::BEBOX_VERSION,
                                    }
                                }
                            }
                        }))
                        .unwrap_or_default();

                        let mut builder = http::Request::builder()
                            .method(http::Method::POST)
                            .uri(&mcp_path);
                        for (name, val) in &self.raw_headers {
                            let k = name.as_str();
                            if matches!(
                                k,
                                "host"
                                    | "content-length"
                                    | "content-type"
                                    | "accept"
                                    | "transfer-encoding"
                                    | "connection"
                            ) || k.starts_with("mcp-")
                                || k.starts_with("x-bebox-branch")
                            {
                                continue;
                            }
                            builder = builder.header(name, val);
                        }
                        builder = builder
                            .header("content-type", "application/json")
                            .header("accept", "application/json, text/event-stream")
                            .header("mcp-protocol-version", proto_ver)
                            .header("mcp-method", "tools/call")
                            .header("mcp-name", tool_name.as_str());

                        if let Some(ep) = mcp_ep
                            && let Some(tool_def) = ep.tools.iter().find(|t| t.name == *tool_name)
                        {
                            for ph in &tool_def.param_headers {
                                if let Some(s) = json_path_scalar(tool_args, &ph.path) {
                                    builder = builder.header(ph.header.as_str(), s);
                                }
                            }
                        }

                        let inner_req = match builder.body(Bytes::from(rpc_body)) {
                            Ok(r) => r,
                            Err(e) => {
                                failed += 1;
                                results.push(json!({
                                "index": idx,
                                "tool": tool_name,
                                "status": 500,
                                "is_error": true,
                                "result": { "error": format!("failed to build inner MCP request: {e}") },
                            }));
                                if has_batch && stop_on_error {
                                    stopped_early = idx + 1 < calls.len();
                                    break;
                                }
                                continue;
                            }
                        };

                        let fut: Pin<Box<dyn Future<Output = HandledResponse> + Send + '_>> =
                            Box::pin(self.engine.handle_request_on_branch(
                                Arc::clone(&br),
                                inner_req,
                                self.client_ip,
                                self.tls,
                            ));
                        let handled = fut.await;
                        let status_code = handled.status.as_u16();
                        let (is_error, payload) = extract_mcp_tool_call_result(&handled);
                        if is_error {
                            failed += 1;
                        } else {
                            succeeded += 1;
                        }
                        results.push(json!({
                            "index": idx,
                            "tool": tool_name,
                            "status": status_code,
                            "is_error": is_error,
                            "result": payload,
                        }));
                        if has_batch && is_error && stop_on_error {
                            stopped_early = idx + 1 < calls.len();
                            break;
                        }
                    }

                    if has_batch {
                        json_reply(
                            200,
                            json!({
                                "branch_id": br.id,
                                "count": calls.len(),
                                "executed": results.len(),
                                "succeeded": succeeded,
                                "failed": failed,
                                "stopped_early": stopped_early,
                                "results": results,
                            }),
                        )
                    } else {
                        let item = results.into_iter().next().unwrap_or_else(|| json!({}));
                        json_reply(
                            200,
                            json!({
                                "branch_id": br.id,
                                "tool": item.get("tool").cloned().unwrap_or(Value::Null),
                                "status": item.get("status").cloned().unwrap_or(json!(500)),
                                "is_error": item.get("is_error").cloned().unwrap_or(json!(true)),
                                "result": item.get("result").cloned().unwrap_or(Value::Null),
                            }),
                        )
                    }
                }
                other => json_reply(
                    404,
                    json!({ "error": format!("unknown branch MCP action `{other}`") }),
                ),
            }
        })
    }
}

fn is_builtin_branch_mcp_tool(name: &str) -> bool {
    matches!(
        name,
        "branch_create" | "branch_call" | "branch_diff" | "branch_rm" | "branch_cartridge"
    )
}

fn json_path_scalar(root: &Value, path: &[String]) -> Option<String> {
    let mut cur = root;
    for seg in path {
        cur = cur.get(seg)?;
    }
    match cur {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_mcp_tool_call_result(handled: &HandledResponse) -> (bool, Value) {
    let parsed: Value = match serde_json::from_slice(&handled.body) {
        Ok(v) => v,
        Err(_) => {
            let text = String::from_utf8_lossy(&handled.body).to_string();
            return (!handled.status.is_success(), json!({ "text": text }));
        }
    };
    if let Some(err) = parsed.get("error") {
        return (true, err.clone());
    }
    if let Some(res) = parsed.get("result") {
        let is_err = !handled.status.is_success()
            || res.get("isError").and_then(Value::as_bool).unwrap_or(false);
        if let Some(sc) = res.get("structuredContent") {
            return (is_err, sc.clone());
        }
        if let Some(content) = res.get("content").and_then(Value::as_array)
            && content.len() == 1
            && content[0].get("type").and_then(Value::as_str) == Some("text")
            && let Some(text) = content[0].get("text").and_then(Value::as_str)
        {
            if let Ok(inner_json) = serde_json::from_str::<Value>(text) {
                return (is_err, inner_json);
            }
            return (is_err, Value::String(text.to_string()));
        }
        return (is_err, res.clone());
    }
    (!handled.status.is_success(), parsed)
}

/// Per-request `unsworn-core` store adapter routing live requests to the shared
/// `ReadSetCache` and branch/shadow requests to isolated zero-allocation stores.
#[derive(Clone)]
enum RequestPipelineStore {
    Live(RequestStore),
    Shadow,
    Branch {
        branch: Arc<BeboxBranch>,
        clock: Arc<dyn BoxClock>,
    },
}

impl RateLimiter for RequestPipelineStore {
    async fn take(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
    ) -> Result<Option<Duration>, StoreError> {
        match self {
            RequestPipelineStore::Live(store) => store.take(key, requests, per).await,
            RequestPipelineStore::Shadow => Ok(None),
            RequestPipelineStore::Branch { branch, clock } => {
                let now_ms = branch.now_ms(clock.as_ref());
                Ok(branch.take_rate_limit(key, requests, per, now_ms))
            }
        }
    }
}

impl ResponseCache for RequestPipelineStore {
    async fn get(&self, key: &str) -> Result<Option<CachedResponse>, StoreError> {
        match self {
            RequestPipelineStore::Live(store) => store.get(key).await,
            RequestPipelineStore::Shadow | RequestPipelineStore::Branch { .. } => Ok(None),
        }
    }

    async fn put(&self, key: &str, value: CachedResponse) -> Result<(), StoreError> {
        match self {
            RequestPipelineStore::Live(store) => store.put(key, value).await,
            RequestPipelineStore::Shadow | RequestPipelineStore::Branch { .. } => Ok(()),
        }
    }
}

impl PipelineHost for RequestHost {
    type RequestBody = Bytes;
    type ResponseBody = StaticStreamBody;
    type Store = RequestPipelineStore;

    #[inline]
    fn store(&self) -> Self::Store {
        if let Some(ref br) = self.branch {
            // Ephemeral branch requests bypass the live HTTP cache and enforce
            // rate limits against a branch-local bucket map driven by the branch clock.
            return RequestPipelineStore::Branch {
                branch: Arc::clone(br),
                clock: Arc::clone(&self.engine.clock),
            };
        }
        if self.shadow_mode {
            return RequestPipelineStore::Shadow;
        }
        let rseq = self.read_seq.load(Ordering::Acquire);
        let sql_rseq = self.sql_read_seq.load(Ordering::Acquire);
        RequestPipelineStore::Live(self.engine.cache.for_request_opt_seqs(
            self.read_set.get().cloned(),
            rseq,
            sql_rseq,
        ))
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        if let Some(ref br) = self.branch {
            br.now_ms(self.engine.clock.as_ref())
        } else {
            self.engine.clock.now_ms()
        }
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
        match body {
            StaticStreamBody::Bytes(b) => {
                if b.len() <= limit {
                    Ok(b)
                } else {
                    Err(StaticStreamBody::Bytes(b))
                }
            }
            other @ StaticStreamBody::DiskFile { .. } => Err(other),
        }
    }

    async fn call(
        &self,
        handler: &HandlerRef,
        request: unsworn_proto::Request,
        body: Body<Self::RequestBody>,
        deadline: Deadline,
    ) -> Result<Reply<Self::ResponseBody>, CallError> {
        let auth = request.context.get("auth").cloned().unwrap_or(Value::Null);

        // Enforce post-JWT `jti` / `sub` / `key` claim revocation (`BBX-05`)!
        if let Some(revoked) = self.engine.check_revoked_auth_claims(&auth) {
            if self.engine.dev {
                self.steps.lock().unwrap().push("Revoked".to_string());
            }
            let mut proto_resp = unsworn_proto::Response::new(request.id, 401);
            proto_resp.json = Some(ProtoJson::Value(json!({
                "error": "credential revoked",
                "reason": revoked.reason,
                "revoked_at_ms": revoked.revoked_at_ms,
            })));
            return Ok(Reply::Response {
                response: proto_resp,
                body: Body::Empty,
            });
        }

        // Virtual `[[stream]]` SSE & `[[ws]]` WebSocket preflight routes (`BBX-01`): `unsworn`
        // has already validated auth, IP rules, CORS, and rate limits; capture `auth` and return `200`.
        if handler.file == "__bebox_stream.__sse" || handler.file == "__bebox_ws.__ws" {
            *self.captured_auth.lock().unwrap() = Some(auth);
            let proto_resp = unsworn_proto::Response::new(request.id, 200);
            return Ok(Reply::Response {
                response: proto_resp,
                body: Body::Empty,
            });
        }

        let body_val = if let Some(j) = &request.json {
            match j {
                ProtoJson::Value(v) => v.clone(),
                ProtoJson::Raw(raw) => match parse_json_strict_no_dup_keys(raw.text()) {
                    Ok(v) => v,
                    Err(err_msg) => {
                        let mut proto_resp = unsworn_proto::Response::new(request.id, 400);
                        proto_resp.json = Some(ProtoJson::Value(json!({
                            "error": format!("invalid JSON request body: {err_msg}")
                        })));
                        return Ok(Reply::Response {
                            response: proto_resp,
                            body: Body::Empty,
                        });
                    }
                },
            }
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
                let is_json_ct = request
                    .headers
                    .get("content-type")
                    .map(|ct| {
                        let ct_l = ct.to_ascii_lowercase();
                        ct_l.starts_with("application/json") || ct_l.contains("+json")
                    })
                    .unwrap_or(false);
                match parse_json_strict_no_dup_keys(&raw) {
                    Ok(v) => v,
                    Err(err_msg) if is_json_ct => {
                        let mut proto_resp = unsworn_proto::Response::new(request.id, 400);
                        proto_resp.json = Some(ProtoJson::Value(json!({
                            "error": format!("invalid JSON request body: {err_msg}")
                        })));
                        return Ok(Reply::Response {
                            response: proto_resp,
                            body: Body::Empty,
                        });
                    }
                    Err(_) => Value::String(String::from_utf8_lossy(&raw).to_string()),
                }
            }
        };

        // Virtual opt-in MCP-native Ephemeral CoW Branch tools (`[branches.mcp].enabled = true`).
        // `unsworn` has already enforced `[mcp]` + per-tool auth/scopes, Origin/IP checks,
        // rate limits, and JSON Schema validation on `body_val`.
        if handler.file == "__bebox_branch.__br" {
            return Ok(self
                .handle_branch_mcp_tool(handler.name.as_deref().unwrap_or(""), request.id, body_val)
                .await);
        }

        let is_main_handler = request.phase == unsworn_proto::Phase::Handle;
        let is_mutating = matches!(request.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        let principal_scope = presented_principal_scope(
            &self.slot,
            &self.raw_headers,
            self.raw_query.as_deref(),
            &auth,
        );

        let mut exec_slot = Arc::clone(&self.slot);
        let mut _inflight_guard: Option<InflightIdemGuard> = None;

        // Post-auth, principal-scoped `Idempotency-Key` replay, body-hash verification,
        // concurrent in-flight lock, and durable workflow version pinning (`BBX-02`).
        // Unauthenticated (`auth = "none"`) routes have `principal_scope == None` and
        // never share a global `"anon"` idempotency or journal namespace across public callers.
        if !self.shadow_mode
            && is_main_handler
            && is_mutating
            && let Some(ref p_scope) = principal_scope
            && let Some(ref idem_key) = self.explicit_id
        {
            let composite =
                encode_composite_key(&[p_scope, &request.method, &request.path, idem_key]);
            if let Some(ref br) = self.branch {
                if let Some(stored) = br.idempotency.lock().unwrap().get(&composite).cloned() {
                    if !stored.body_hash.is_empty()
                        && !ct_eq(&stored.body_hash, &self.req_body_hash)
                    {
                        let mut proto_resp = unsworn_proto::Response::new(request.id, 422);
                        proto_resp.json = Some(ProtoJson::Value(json!({
                            "error": "Idempotency-Key cannot be reused with a different request payload"
                        })));
                        return Ok(Reply::Response {
                            response: proto_resp,
                            body: Body::Empty,
                        });
                    }
                    if self.engine.dev {
                        self.steps
                            .lock()
                            .unwrap()
                            .push("Idempotency(BranchHit)".to_string());
                    }
                    let ver = self.slot.version;
                    self.executed_version.store(ver, Ordering::Release);
                    *self.replayed_idem.lock().unwrap() = Some((
                        StoredHttpRow {
                            status: stored.status,
                            headers: stored.headers,
                            body: stored.body,
                            stored_at_ms: br.now_ms(self.engine.clock.as_ref()),
                            req_body_hash: stored.body_hash,
                        },
                        ver,
                    ));
                    let proto_resp = unsworn_proto::Response::new(request.id, 200);
                    return Ok(Reply::Response {
                        response: proto_resp,
                        body: Body::Empty,
                    });
                }
            } else {
                if let Some(stored) = self.engine.system_db.get_idempotent_scoped(
                    p_scope,
                    &request.method,
                    &request.path,
                    idem_key,
                ) {
                    if !stored.req_body_hash.is_empty()
                        && !ct_eq(&stored.req_body_hash, &self.req_body_hash)
                    {
                        let mut proto_resp = unsworn_proto::Response::new(request.id, 422);
                        proto_resp.json = Some(ProtoJson::Value(json!({
                            "error": "Idempotency-Key cannot be reused with a different request payload"
                        })));
                        return Ok(Reply::Response {
                            response: proto_resp,
                            body: Body::Empty,
                        });
                    }
                    if self.engine.dev {
                        self.steps
                            .lock()
                            .unwrap()
                            .push("Idempotency(Hit)".to_string());
                    }
                    let ver = self
                        .engine
                        .system_db
                        .get_workflow_version_scoped(
                            p_scope,
                            &request.method,
                            &request.path,
                            idem_key,
                        )
                        .unwrap_or(self.slot.version);
                    self.executed_version.store(ver, Ordering::Release);
                    *self.replayed_idem.lock().unwrap() = Some((stored, ver));
                    let proto_resp = unsworn_proto::Response::new(request.id, 200);
                    return Ok(Reply::Response {
                        response: proto_resp,
                        body: Body::Empty,
                    });
                }

                {
                    let mut inflight = self.engine.inflight_idem.lock().unwrap();
                    if !inflight.insert(composite.clone()) {
                        let mut proto_resp = unsworn_proto::Response::new(request.id, 409);
                        proto_resp.json = Some(ProtoJson::Value(json!({
                            "error": "a request with this Idempotency-Key is currently in progress"
                        })));
                        return Ok(Reply::Response {
                            response: proto_resp,
                            body: Body::Empty,
                        });
                    }
                }
                _inflight_guard = Some(InflightIdemGuard {
                    engine: Arc::clone(&self.engine),
                    key: composite,
                });

                let snap = self.engine.generations.load();
                let active_ver = snap.active_slot.version;
                let p_scope_owned = p_scope.clone();
                let m_str = request.method.clone();
                let p_str = request.path.clone();
                let k_str = idem_key.clone();
                let sys = Arc::clone(&self.engine.system_db);
                let pinned = run_blocking_io(move || {
                    sys.pin_workflow_version_scoped(
                        &p_scope_owned,
                        &m_str,
                        &p_str,
                        &k_str,
                        active_ver,
                    )
                })
                .unwrap_or(self.slot.version);
                if let Some(pinned_slot) = snap.slots.get(&pinned) {
                    exec_slot = Arc::clone(pinned_slot);
                }
                self.executed_version
                    .store(exec_slot.version, Ordering::Release);
            }
        }

        let req_id = if principal_scope.is_some() {
            self.explicit_id.clone()
        } else {
            None
        }
        .unwrap_or_else(|| {
            format!(
                "req-{:016x}{:016x}",
                self.engine.rng.next_u64(),
                self.engine.rng.next_u64()
            )
        });
        let journal_scope = if !self.shadow_mode
            && self.branch.is_none()
            && is_mutating
            && let Some(ref p_scope) = principal_scope
        {
            self.explicit_id.as_ref().map(|idem_key| {
                encode_composite_key(&[p_scope, &request.method, &request.path, idem_key])
            })
        } else {
            None
        };

        let method_for_idem = request.method.clone();
        let path_for_idem = request.path.clone();

        let raw_body_base64 = if self.raw_body_bytes.is_empty() {
            None
        } else {
            Some(encode_base64(&self.raw_body_bytes))
        };

        let hreq = HandlerRequest {
            request_id: req_id.clone(),
            method: request.method,
            path: request.path,
            params: request.params,
            query: request.query,
            headers: request.headers,
            body: body_val,
            raw_body_base64,
            auth,
            context: request.context,
        };

        // Cap HTTP handler JS execution time to the tighter of the route's remaining
        // deadline and QuickJS's configured `max_exec_ms` ceiling (so a default 30s
        // HTTP route deadline never relaxes the 5s CPU sandbox limit or races 504).
        let route_timeout_ms = {
            let rem = deadline.0.saturating_sub(self.monotonic());
            let js_cap = exec_slot.js.max_exec_ms();
            if rem.is_zero() {
                Some(js_cap)
            } else {
                Some(
                    (rem.as_millis() as u64)
                        .min(js_cap)
                        .clamp(50, js_cap.max(50)),
                )
            }
        };

        let allow_workers = self.branch.as_ref().is_none_or(|b| b.allow_workers);
        let cap_host: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(&self.engine),
            slot: Arc::clone(&exec_slot),
            request_id: req_id,
            journal_scope,
            ephemeral_journal: Arc::new(Mutex::new(BTreeMap::new())),
            call_depth: 0,
            read_set: self.ensure_read_set(),
            logs: self.ensure_logs(),
            shadow_mode: self.shadow_mode,
            shadow_blocked_by_state: Arc::clone(&self.shadow_blocked_by_state),
            open_txs: Mutex::new(BTreeMap::new()),
            staged_outbox: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::clone(&self.shadow_tx),
            shadow_tx_ids: Mutex::new(BTreeSet::new()),
            next_tx_id: AtomicU64::new(1),
            branch: self.branch.clone(),
            workflow_id: None,
            workflow_suspend: Arc::new(Mutex::new(None)),
            open_outbound_streams: Mutex::new(BTreeMap::new()),
            next_outbound_stream_id: AtomicU64::new(1),
            stream_sink: if is_main_handler && !self.shadow_mode {
                Some(Arc::clone(&self.stream_sink))
            } else {
                None
            },
            ws_conn_id: None,
            exec_timeout_ms: route_timeout_ms,
        });

        let on_multi_thread = tokio::runtime::Handle::try_current()
            .map(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
            .unwrap_or(false);

        let shadow_mode = self.shadow_mode;
        let hresp = if on_multi_thread && !exec_slot.workers.handles_file(&handler.file) {
            exec_slot.dispatch_handler_sync(
                handler,
                &hreq,
                cap_host,
                &self.engine.native,
                &self.engine.pku,
                shadow_mode,
                allow_workers,
                self.branch.as_deref(),
                &self.shadow_blocked_by_state,
                route_timeout_ms,
            )?
        } else {
            let slot_run = Arc::clone(&exec_slot);
            let native = Arc::clone(&self.engine.native);
            let pku = Arc::clone(&self.engine.pku);
            let shadow_blocked = Arc::clone(&self.shadow_blocked_by_state);
            let handler_owned = handler.clone();
            let branch_owned = self.branch.clone();
            tokio::task::spawn_blocking(move || {
                slot_run.dispatch_handler_sync(
                    &handler_owned,
                    &hreq,
                    cap_host,
                    &native,
                    &pku,
                    shadow_mode,
                    allow_workers,
                    branch_owned.as_deref(),
                    &shadow_blocked,
                    route_timeout_ms,
                )
            })
            .await
            .map_err(|e| CallError::WorkerFailed(format!("handler task panicked: {e}")))??
        };

        if !self.shadow_mode
            && is_main_handler
            && is_mutating
            && hresp.status < 500
            && !matches!(hresp.status, 401 | 403 | 408 | 429)
            && let Some(p_scope) = principal_scope
            && let Some(ref idem_key) = self.explicit_id
        {
            *self.pending_idem_store.lock().unwrap() = Some(PendingIdemStore {
                principal_scope: p_scope,
                method: method_for_idem,
                path: path_for_idem,
                idem_key: idem_key.clone(),
                req_body_hash: self.req_body_hash.clone(),
            });
        }

        let mut proto_resp = unsworn_proto::Response::new(request.id, hresp.status);
        let mut has_ct = false;
        for (k, v) in hresp.headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            proto_resp.headers.insert(k, HeaderValues::One(v));
        }
        let resp_body = if let Some(b64) = hresp.body_base64 {
            let raw = decode_base64(&b64).map_err(CallError::Handler)?;
            if !has_ct {
                proto_resp.headers.insert(
                    "content-type".to_string(),
                    HeaderValues::One("application/octet-stream".to_string()),
                );
            }
            Body::Bytes(Bytes::from(raw))
        } else if let Some(j) = hresp.json {
            proto_resp.json = Some(ProtoJson::Value(j));
            Body::Empty
        } else if let Some(t) = hresp.text {
            proto_resp.text = Some(t);
            Body::Empty
        } else {
            Body::Empty
        };

        Ok(Reply::Response {
            response: proto_resp,
            body: resp_body,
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

        if let Some(ref br) = self.branch {
            let method = request.request.method().as_str();
            let allowed = match &br.outbound {
                BranchOutboundPolicy::Live => true,
                BranchOutboundPolicy::ReadOnly => matches!(method, "GET" | "HEAD"),
                BranchOutboundPolicy::Block | BranchOutboundPolicy::Mock(_) => false,
            };
            if !allowed {
                return problem_response(Problem::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "ephemeral branch `{}` blocked upstream proxy call `{method}` (outbound policy = {})",
                        br.id,
                        br.outbound.as_str()
                    ),
                ));
            }
        }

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
                    tracing::warn!(upstream = %upstream_label, error = %e, "upstream proxy request failed");
                    "upstream couldn't be reached".to_string()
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
        self.engine
            .outbound
            .fetch_raw(request, timeout, limit)
            .await
    }

    async fn timeout<F>(&self, timeout: Duration, future: F) -> Option<F::Output>
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        tokio::time::timeout(timeout.max(Duration::from_millis(1)), future)
            .await
            .ok()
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
