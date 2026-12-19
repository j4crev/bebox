//! Core engine state types: clocks, RNGs, outbound traits, `CartridgeSlot`, `AppState`, `BeboxMetrics`, and SSE permits.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bebox_abi::{
    BoxHost, HandlerRequest, HandlerResponse, OutboundRequest, OutboundResponse, ReadSet,
    decode_base64,
};
#[cfg(feature = "state")]
use bebox_core::ReadSetCache;
use bebox_core::config::{
    CompiledBebox, ProjectSource, compile_project, discover_js_module_graph, split_handler_ref,
};
use bebox_core::{MAX_STORED_CARTRIDGES, select_evictable_cartridges};
use bytes::Bytes;
#[cfg(all(feature = "cluster", feature = "state"))]
use dimedb_wasm::dynamic::DynamicClusterNode;
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::{DynamicChangeEvent, DynamicEngine, DynamicSchema};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "state")]
use tokio::sync::broadcast;
use unsworn_core::pipeline::{CallError, ClientIp, FetchError, KeyCache, Router};
use unsworn_core::policy::HandlerRef;
use unsworn_core::project::Action;

use crate::branch::BeboxBranch;
#[cfg(feature = "state")]
use crate::branch::{FusedStateBranch, StateBranch};
use crate::js::{JsHandlerConfig, JsHandlerRuntime};
use crate::native::NativeHandlerRuntime;
use crate::pku::PkuVault;
use crate::static_files::StaticAssetSource;
use crate::wasm::{PRECOMPILED_WASM_MAGIC, WasmHandlerConfig, WasmHandlerRuntime};
use crate::worker::WorkerRuntime;

use super::BeboxEngine;
use super::dispatch::is_js_or_ts;

pub(super) const MAX_CALL_DEPTH: u32 = 16;
pub(super) const MAX_SHADOW_REPORTS: usize = 1024;
pub(super) const MAX_IDEMPOTENCY_KEY_LEN: usize = 256;
pub const MAX_ACTIVE_SSE_STREAMS: usize = 1024;
pub const DEFAULT_MAX_SSE_STREAMS_PER_IP: usize = 32;

#[derive(Default)]
pub(super) struct SseStreamTracker {
    pub(super) total: usize,
    pub(super) per_ip: HashMap<IpAddr, usize>,
}

/// RAII permit representing one active SSE connection counted toward both the global
/// ([`MAX_ACTIVE_SSE_STREAMS`]) and per-IP concurrent SSE stream limits.
///
/// Dropping the permit automatically releases the global and per-IP slots.
pub struct StreamPermit {
    pub(super) engine: Arc<BeboxEngine>,
    pub(super) ip: IpAddr,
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
    pub(super) fn build_from_source(
        source: &dyn ProjectSource,
        config_file: &str,
        version: u64,
        raft_index: u64,
        keys: Arc<KeyCache>,
        pku: &Arc<PkuVault>,
        seal_unversioned: bool,
    ) -> Result<Arc<Self>, String> {
        let compiled_raw = compile_project(source, config_file)?;
        Self::build_from_compiled(
            source,
            compiled_raw,
            version,
            raft_index,
            keys,
            pku,
            seal_unversioned,
        )
    }

    pub(super) fn build_from_compiled(
        source: &dyn ProjectSource,
        compiled_raw: CompiledBebox,
        version: u64,
        raft_index: u64,
        keys: Arc<KeyCache>,
        pku: &Arc<PkuVault>,
        seal_unversioned: bool,
    ) -> Result<Arc<Self>, String> {
        Self::build_from_compiled_reusing(
            source,
            compiled_raw,
            version,
            raft_index,
            keys,
            pku,
            seal_unversioned,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_from_compiled_reusing(
        source: &dyn ProjectSource,
        mut compiled_raw: CompiledBebox,
        version: u64,
        raft_index: u64,
        keys: Arc<KeyCache>,
        pku: &Arc<PkuVault>,
        seal_unversioned: bool,
        prev_workers: Option<&WorkerRuntime>,
    ) -> Result<Arc<Self>, String> {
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
        // If any subsequent step (handler compile, static load, etc.) fails,
        // immediately roll back this Cartridge's `v{version}:` PKU entries.
        let mut pku_rollback = has_versioned_secrets.then(|| PkuVersionRollbackGuard {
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
        let workers = Arc::new(WorkerRuntime::from_configs_reusing(
            &compiled.workers,
            source.fs_root(),
            prev_workers,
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
        let pku_cleanup = has_versioned_secrets.then(|| Arc::clone(pku));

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
                self.workers.invoke_with_timeout(
                    &handler.file,
                    export_name,
                    req,
                    cap_host.as_ref(),
                    exec_timeout_ms,
                )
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
                self.wasm.invoke_with_pool_and_timeout(
                    &handler.file,
                    export_name,
                    req,
                    cap_host,
                    bp,
                    exec_timeout_ms,
                )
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
pub(super) fn prune_slots(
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
pub(super) struct GenerationSnapshot {
    pub(super) active_version: u64,
    pub(super) shadow_version: Option<u64>,
    pub(super) active_slot: Arc<CartridgeSlot>,
    pub(super) shadow_slot: Option<Arc<CartridgeSlot>>,
    pub(super) slots: BTreeMap<u64, Arc<CartridgeSlot>>,
}

impl GenerationSnapshot {
    pub(super) fn build(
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
pub(super) struct StreamSinkState {
    pub(super) started: bool,
    pub(super) closed: bool,
    pub(super) status: u16,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) live_head_tx: Option<tokio::sync::oneshot::Sender<LiveStreamResponse>>,
    pub(super) live_chunk_tx: Option<tokio::sync::mpsc::Sender<Bytes>>,
    pub(super) buffered: Vec<u8>,
}

impl StreamSinkState {
    pub(super) fn start(
        &mut self,
        status: u16,
        headers: BTreeMap<String, String>,
    ) -> Result<(), String> {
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

    pub(super) fn close(&mut self) {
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
            // Avoid deadlocking the single-threaded Tokio driver waiting on itself.
            std::thread::scope(|s| {
                s.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("failed to build fallback tokio runtime for cluster call")
                        .block_on(fut)
                })
                .join()
                .unwrap()
            })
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

    pub(super) fn start_change_feed(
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
                        let mut backoff_ms = 5u64;
                        loop {
                            let mut saw_event = false;
                            while let Some(ev) = sub.recv() {
                                saw_event = true;
                                last_seq = ev.seq;
                                let Some(cache) = cache_weak.upgrade() else {
                                    return;
                                };
                                cache.invalidate_change(&ev);
                                let _ = tx.send(ev);
                            }
                            if saw_event {
                                backoff_ms = 5;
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
                            if !saw_event {
                                std::thread::sleep(Duration::from_millis(backoff_ms));
                                backoff_ms = (backoff_ms * 2).min(250);
                            }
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

    /// Hot-swaps Wasm `[state]` validation rules. When `off_apply_thread` is `true`,
    /// clustered `AppState::Cluster::hot_swap_async` is dispatched off the calling thread
    /// so `sys_consensus` Raft apply never stalls on `app_cluster` network round-trips.
    pub fn hot_swap_with_mode(
        &self,
        wasm_bytes: &[u8],
        #[cfg_attr(not(feature = "cluster"), allow(unused_variables))] off_apply_thread: bool,
    ) -> Result<(), String> {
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
                    if off_apply_thread {
                        let node = Arc::clone(c);
                        let bytes = wasm_bytes.to_vec();
                        std::thread::Builder::new()
                            .name("bebox-state-hotswap".to_string())
                            .spawn(move || {
                                if let Err(e) = run_cluster_fut(node.hot_swap_async(bytes)) {
                                    tracing::error!(
                                        error = %e,
                                        "failed to replicate clustered [state] Wasm rule hot-swap"
                                    );
                                }
                            })
                            .map_err(|e| format!("failed spawning state hot-swap thread: {e}"))?;
                    } else {
                        run_cluster_fut(c.hot_swap_async(wasm_bytes.to_vec()))
                            .map_err(|e| e.to_string())?;
                    }
                }
                Ok(())
            }
        }
    }

    pub fn hot_swap(&self, wasm_bytes: &[u8]) -> Result<(), String> {
        self.hot_swap_with_mode(wasm_bytes, false)
    }
}

/// Lightweight lock-free atomic Prometheus metrics collector embedded in [`BeboxEngine`].
pub struct BeboxMetrics {
    pub(super) http_2xx: AtomicU64,
    pub(super) http_3xx: AtomicU64,
    pub(super) http_4xx: AtomicU64,
    pub(super) http_5xx: AtomicU64,
    pub(super) http_in_flight: AtomicUsize,
    pub(super) http_latency_sum_us: AtomicU64,
    pub(super) http_latency_count: AtomicU64,
    /// Cumulative histogram buckets in microseconds:
    /// `[1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 5s, +Inf]`.
    pub(super) http_latency_buckets: [AtomicU64; 11],
}

const LATENCY_BUCKET_BOUNDS_US: [u64; 10] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 5_000_000,
];

pub(super) const LATENCY_BUCKET_LABELS: [&str; 10] = [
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
