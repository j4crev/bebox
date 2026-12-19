//! Tier 1A in-process WebAssembly handler runtime powered by `wasmtime`.
//!
//! Supports both standard `.wasm` bytecode (when feature `wasm-jit` is enabled)
//! and AOT-precompiled `.cwasm` modules (`BEBOXCW1` header, requiring ONLY
//! `wasmtime/runtime` with zero Cranelift JIT in production `boxc` binaries!).
//!
//! Pre-links WASI Preview 1 + `bebox` host imports once via [`InstancePre`] and
//! pools warm [`PooledInstance`]s per module so steady-state requests avoid
//! `Linker` setup, `mmap`/`munmap` syscalls, and WASI reactor `_initialize` boots.

#[cfg(feature = "wasm")]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "wasm")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "wasm")]
use std::sync::{Mutex, OnceLock, RwLock, Weak};
#[cfg(feature = "wasm")]
use std::time::Duration;

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};
#[cfg(feature = "wasm")]
use bebox_abi::{
    WASM_GUEST_ALLOC, WASM_GUEST_HANDLE, WASM_GUEST_RESET, WASM_HOST_CALL, WASM_HOST_MODULE,
    dispatch_host_op, pack_ptr_len, unpack_ptr_len,
};
#[cfg(feature = "wasm")]
use serde_json::{Value, json};
#[cfg(feature = "wasm")]
use wasmtime::{
    Caller, Config, Engine, InstancePre, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TypedFunc,
};

/// Header magic for AOT-precompiled `wasmtime` handler artifacts produced by `boxc`.
pub const PRECOMPILED_WASM_MAGIC: &[u8; 8] = b"BEBOXCW1";

/// Epoch ticker interval in milliseconds for wall-clock Wasmtime interruption.
#[cfg(feature = "wasm")]
const WASM_EPOCH_TICK_MS: u64 = 25;

#[derive(Debug, Clone, Copy)]
pub struct WasmHandlerConfig {
    pub consume_fuel: bool,
    pub fuel_per_request: u64,
    pub max_exec_ms: u64,
    pub max_memory_bytes: usize,
    pub max_pooled_instances: usize,
    pub max_pooled_memory_bytes: usize,
}

impl Default for WasmHandlerConfig {
    fn default() -> Self {
        Self {
            consume_fuel: true,
            fuel_per_request: 50_000_000,
            max_exec_ms: 5_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_pooled_instances: 64,
            max_pooled_memory_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Precompiles a `.wasm` module into a native AOT `.cwasm` blob prefixed with
/// [`PRECOMPILED_WASM_MAGIC`] so production binaries can run without Cranelift JIT.
#[cfg(feature = "wasm-jit")]
pub fn precompile_wasm(wasm_bytes: &[u8], config: WasmHandlerConfig) -> Result<Vec<u8>, String> {
    let mut wt = Config::new();
    wt.consume_fuel(config.consume_fuel);
    wt.epoch_interruption(true);
    let engine = Engine::new(&wt).map_err(|e| format!("wasmtime engine init failed: {e}"))?;
    let aot = engine
        .precompile_module(wasm_bytes)
        .map_err(|e| format!("AOT Wasm precompile failed: {e}"))?;
    let mut out = Vec::with_capacity(PRECOMPILED_WASM_MAGIC.len() + aot.len());
    out.extend_from_slice(PRECOMPILED_WASM_MAGIC);
    out.extend_from_slice(&aot);
    Ok(out)
}

#[cfg(feature = "wasm")]
struct GuestState {
    /// Bound only for the duration of a single `invoke()` call; cleared to `None`
    /// before returning the instance to the pool so no `Arc<BeboxEngine>` cycle forms.
    host: Option<Arc<dyn BoxHost>>,
    limits: StoreLimits,
}

#[cfg(feature = "wasm")]
struct PooledInstance {
    store: Store<GuestState>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    handle_fn: TypedFunc<(u32, u32, u32, u32), u64>,
    reset_fn: Option<TypedFunc<(), ()>>,
    has_reactor_init: bool,
    uses: u64,
}

#[cfg(feature = "wasm")]
struct LoadedModule {
    instance_pre: InstancePre<GuestState>,
    pool: Mutex<Vec<PooledInstance>>,
}

/// Isolated per-branch warm Wasm instance pool so branch execution never
/// shares Wasm linear memory or static globals with production or sibling branches.
#[derive(Default)]
pub struct BranchWasmPool {
    #[cfg(feature = "wasm")]
    pools: Mutex<HashMap<(u64, String), Vec<PooledInstance>>>,
}

impl BranchWasmPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&self) {
        #[cfg(feature = "wasm")]
        {
            self.pools.lock().unwrap().clear();
        }
    }
}

#[cfg(feature = "wasm")]
fn register_epoch_engine(engine: &Arc<Engine>) {
    static REGISTRY: OnceLock<Mutex<Vec<Weak<Engine>>>> = OnceLock::new();
    let reg = REGISTRY.get_or_init(|| {
        let list: Mutex<Vec<Weak<Engine>>> = Mutex::new(Vec::new());
        let _ = std::thread::Builder::new()
            .name("bebox-wasm-epoch".to_string())
            .spawn(|| {
                let interval = Duration::from_millis(WASM_EPOCH_TICK_MS);
                loop {
                    std::thread::sleep(interval);
                    let Some(reg) = REGISTRY.get() else {
                        continue;
                    };
                    let live: Vec<Arc<Engine>> = {
                        let mut guard = reg.lock().unwrap_or_else(|e| e.into_inner());
                        guard.retain(|w| w.strong_count() > 0);
                        guard.iter().filter_map(Weak::upgrade).collect()
                    };
                    for eng in live {
                        eng.increment_epoch();
                    }
                }
            });
        list
    });
    let mut guard = reg.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|w| w.strong_count() > 0);
    guard.push(Arc::downgrade(engine));
}

/// Manages compiled Wasm handler modules and warm instance pools for fast in-process invocation.
pub struct WasmHandlerRuntime {
    #[cfg(feature = "wasm")]
    engine: Arc<Engine>,
    #[cfg(feature = "wasm")]
    linker: Arc<Linker<GuestState>>,
    #[cfg(feature = "wasm")]
    config: WasmHandlerConfig,
    #[cfg(feature = "wasm")]
    modules: RwLock<HashMap<String, Arc<LoadedModule>>>,
    #[cfg(feature = "wasm")]
    epoch_started: AtomicBool,
}

impl WasmHandlerRuntime {
    pub fn new(config: WasmHandlerConfig) -> Result<Self, String> {
        #[cfg(feature = "wasm")]
        {
            let mut wt = Config::new();
            wt.consume_fuel(config.consume_fuel);
            wt.epoch_interruption(true);
            let engine = Arc::new(
                Engine::new(&wt).map_err(|e| format!("wasmtime engine init failed: {e}"))?,
            );
            let linker = Arc::new(build_shared_linker(&engine)?);
            Ok(Self {
                engine,
                linker,
                config,
                modules: RwLock::new(HashMap::new()),
                epoch_started: AtomicBool::new(false),
            })
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = config;
            Ok(Self {})
        }
    }

    #[cfg(feature = "wasm")]
    fn ensure_epoch_ticker_started(&self) {
        if !self.epoch_started.swap(true, Ordering::AcqRel) {
            register_epoch_engine(&self.engine);
        }
    }

    /// Registers a portable `.wasm` bytecode module, pre-linking all WASI and `bebox`
    /// host imports once via [`InstancePre`].
    ///
    /// Rejects precompiled `BEBOXCW1` (`.cwasm`) native machine-code payloads on all
    /// runtime Cartridge paths (`BBX-03`); static `boxc` binaries use
    /// [`Self::register_embedded_aot`] exclusively.
    pub fn register_module(&self, path: &str, wasm_bytes: &[u8]) -> Result<(), String> {
        #[cfg(feature = "wasm")]
        {
            if wasm_bytes.starts_with(PRECOMPILED_WASM_MAGIC) {
                return Err(format!(
                    "precompiled AOT `.cwasm` payload (`BEBOXCW1`) is forbidden in runtime Cartridge handler `{path}`; deploy portable `.wasm` bytecode instead"
                ));
            }
            #[cfg(feature = "wasm-jit")]
            let module = Module::new(&self.engine, wasm_bytes)
                .map_err(|e| format!("failed to compile Wasm handler `{path}`: {e}"))?;
            #[cfg(not(feature = "wasm-jit"))]
            let module: Module = return Err(format!(
                "Wasm handler `{path}` is uncompiled bytecode, but this slim binary was built without `wasm-jit` (Cranelift)"
            ));

            self.insert_compiled_module(path, module)
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = wasm_bytes;
            Err(format!(
                "cannot load Wasm handler `{path}`: binary was built without `wasm` feature"
            ))
        }
    }

    /// Registers an AOT-precompiled `BEBOXCW1` (`.cwasm`) module statically embedded inside
    /// a `boxc` binary (`include_bytes!("embedded.cartridge")`).
    ///
    /// # Safety
    /// Caller must ensure `wasm_bytes` originates from trusted `boxc` static binary data
    /// compiled with the matching `wasmtime` version, never from an untrusted network Cartridge.
    pub unsafe fn register_embedded_aot(
        &self,
        path: &str,
        wasm_bytes: &[u8],
    ) -> Result<(), String> {
        #[cfg(feature = "wasm")]
        {
            if let Some(aot_bytes) = wasm_bytes.strip_prefix(PRECOMPILED_WASM_MAGIC) {
                // SAFETY: Guaranteed by caller (`CartridgeSource::new_embedded` in `boxc`).
                let module =
                    unsafe { Module::deserialize(&self.engine, aot_bytes) }.map_err(|e| {
                        format!("failed to load embedded AOT Wasm handler `{path}`: {e}")
                    })?;
                self.insert_compiled_module(path, module)
            } else {
                self.register_module(path, wasm_bytes)
            }
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = wasm_bytes;
            Err(format!(
                "cannot load Wasm handler `{path}`: binary was built without `wasm` feature"
            ))
        }
    }

    #[cfg(feature = "wasm")]
    fn insert_compiled_module(&self, path: &str, module: Module) -> Result<(), String> {
        self.ensure_epoch_ticker_started();
        let instance_pre = self
            .linker
            .instantiate_pre(&module)
            .map_err(|e| format!("failed to pre-link Wasm handler `{path}`: {e}"))?;
        self.modules.write().unwrap().insert(
            path.to_string(),
            Arc::new(LoadedModule {
                instance_pre,
                pool: Mutex::new(Vec::new()),
            }),
        );
        Ok(())
    }

    pub fn has_module(&self, path: &str) -> bool {
        #[cfg(feature = "wasm")]
        {
            self.modules.read().unwrap().contains_key(path)
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = path;
            false
        }
    }

    #[cfg(feature = "wasm")]
    fn instantiate_fresh(
        &self,
        module_path: &str,
        loaded: &LoadedModule,
        host: Arc<dyn BoxHost>,
    ) -> Result<PooledInstance, String> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.config.max_memory_bytes)
            .tables(16)
            .table_elements(100_000)
            .instances(16)
            .build();
        let mut store = Store::new(
            &self.engine,
            GuestState {
                host: Some(host),
                limits,
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_epoch_deadline(
            self.config
                .max_exec_ms
                .max(WASM_EPOCH_TICK_MS)
                .div_ceil(WASM_EPOCH_TICK_MS)
                .max(1),
        );
        if self.config.consume_fuel {
            store
                .set_fuel(self.config.fuel_per_request)
                .map_err(|e| e.to_string())?;
        }

        let instance = loaded
            .instance_pre
            .instantiate(&mut store)
            .map_err(|e| format!("failed to instantiate `{module_path}`: {e}"))?;

        // WASI Preview 1 Reactor modules (e.g. Go `GOOS=wasip1 -buildmode=c-shared`,
        // TinyGo, WASI libc) export `_initialize` to bootstrap their runtime once per instance.
        let mut has_reactor_init = false;
        if let Ok(init_fn) = instance.get_typed_func::<(), ()>(&mut store, "_initialize") {
            has_reactor_init = true;
            init_fn.call(&mut store, ()).map_err(|e| {
                format!("WASI reactor `_initialize` failed in `{module_path}`: {e}")
            })?;
        }

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| format!("Wasm handler `{module_path}` missing `memory` export"))?;
        let alloc_fn: TypedFunc<u32, u32> = instance
            .get_typed_func(&mut store, WASM_GUEST_ALLOC)
            .map_err(|e| {
            format!("Wasm handler `{module_path}` missing `{WASM_GUEST_ALLOC}`: {e}")
        })?;
        let handle_fn: TypedFunc<(u32, u32, u32, u32), u64> = instance
            .get_typed_func(&mut store, WASM_GUEST_HANDLE)
            .map_err(|e| {
                format!("Wasm handler `{module_path}` missing `{WASM_GUEST_HANDLE}`: {e}")
            })?;
        let reset_fn: Option<TypedFunc<(), ()>> =
            instance.get_typed_func(&mut store, WASM_GUEST_RESET).ok();

        Ok(PooledInstance {
            store,
            memory,
            alloc_fn,
            handle_fn,
            reset_fn,
            has_reactor_init,
            uses: 0,
        })
    }

    /// Executes `handler_name` inside a warm pooled Wasm instance for `module_path`.
    pub fn invoke(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
    ) -> Result<HandlerResponse, String> {
        self.invoke_with_pool(module_path, handler_name, req, host, None)
    }

    /// Executes `handler_name` inside either the Cartridge's shared warm pool
    /// (`branch_pool == None`) or an isolated per-branch [`BranchWasmPool`]
    /// (`branch_pool == Some((slot_version, pool))`).
    pub fn invoke_with_pool(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
        branch_pool: Option<(u64, &BranchWasmPool)>,
    ) -> Result<HandlerResponse, String> {
        self.invoke_with_pool_and_timeout(module_path, handler_name, req, host, branch_pool, None)
    }

    /// Executes `handler_name` with an optional wall-clock epoch timeout (`timeout_ms`).
    pub fn invoke_with_pool_and_timeout(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
        branch_pool: Option<(u64, &BranchWasmPool)>,
        timeout_ms: Option<u64>,
    ) -> Result<HandlerResponse, String> {
        #[cfg(feature = "wasm")]
        {
            const MAX_BRANCH_POOLED_INSTANCES: usize = 4;

            let loaded = self
                .modules
                .read()
                .unwrap()
                .get(module_path)
                .cloned()
                .ok_or_else(|| format!("Wasm module `{module_path}` not loaded"))?;

            let popped = match branch_pool {
                Some((ver, bp)) => bp
                    .pools
                    .lock()
                    .unwrap()
                    .get_mut(&(ver, module_path.to_string()))
                    .and_then(Vec::pop),
                None => loaded.pool.lock().unwrap().pop(),
            };
            let mut inst = match popped {
                Some(mut existing) => {
                    existing.store.data_mut().host = Some(host);
                    existing
                }
                None => self.instantiate_fresh(module_path, &loaded, host)?,
            };

            let effective_ms = timeout_ms
                .unwrap_or(self.config.max_exec_ms)
                .max(WASM_EPOCH_TICK_MS);
            let ticks = effective_ms.div_ceil(WASM_EPOCH_TICK_MS).max(1);
            inst.store.set_epoch_deadline(ticks);

            if self.config.consume_fuel
                && let Err(e) = inst.store.set_fuel(self.config.fuel_per_request)
            {
                inst.store.data_mut().host = None;
                return Err(e.to_string());
            }

            let h_bytes = handler_name.as_bytes();
            let req_bytes = match serde_json::to_vec(req) {
                Ok(b) => b,
                Err(e) => {
                    inst.store.data_mut().host = None;
                    return Err(e.to_string());
                }
            };

            let call_res = (|| -> Result<HandlerResponse, String> {
                let h_ptr = inst
                    .alloc_fn
                    .call(&mut inst.store, h_bytes.len() as u32)
                    .map_err(|e| format!("guest alloc failed: {e}"))?;
                if !h_bytes.is_empty() && h_ptr == 0 {
                    return Err("guest bebox_alloc returned null pointer (out of memory)".into());
                }
                inst.memory
                    .write(&mut inst.store, h_ptr as usize, h_bytes)
                    .map_err(|e| format!("guest memory write failed: {e}"))?;

                let req_ptr = inst
                    .alloc_fn
                    .call(&mut inst.store, req_bytes.len() as u32)
                    .map_err(|e| format!("guest alloc failed: {e}"))?;
                if !req_bytes.is_empty() && req_ptr == 0 {
                    return Err("guest bebox_alloc returned null pointer (out of memory)".into());
                }
                inst.memory
                    .write(&mut inst.store, req_ptr as usize, &req_bytes)
                    .map_err(|e| format!("guest memory write failed: {e}"))?;

                let packed = inst
                    .handle_fn
                    .call(
                        &mut inst.store,
                        (h_ptr, h_bytes.len() as u32, req_ptr, req_bytes.len() as u32),
                    )
                    .map_err(|e| {
                        format!("Wasm handler `{module_path}#{handler_name}` trapped: {e}")
                    })?;

                let (out_ptr, out_len) = unpack_ptr_len(packed);
                let out_start = out_ptr as usize;
                let out_end = out_start
                    .checked_add(out_len as usize)
                    .ok_or_else(|| "Wasm handler response slice overflow".to_string())?;
                let parsed = {
                    let mem_data = inst.memory.data(&inst.store);
                    let out_slice = mem_data
                        .get(out_start..out_end)
                        .ok_or_else(|| "Wasm handler response slice out of bounds".to_string())?;
                    serde_json::from_slice::<HandlerResponse>(out_slice)
                        .map_err(|e| format!("invalid JSON response from Wasm handler: {e}"))?
                };

                if let Some(ref reset_fn) = inst.reset_fn {
                    reset_fn
                        .call(&mut inst.store, ())
                        .map_err(|e| format!("guest reset failed: {e}"))?;
                }
                Ok(parsed)
            })();

            // Always detach the per-request host before returning or dropping.
            inst.store.data_mut().host = None;

            if call_res.is_ok() {
                inst.uses += 1;
                let mem_ok =
                    inst.memory.data_size(&inst.store) <= self.config.max_pooled_memory_bytes;
                let arena_ok = inst.reset_fn.is_some() || inst.has_reactor_init || inst.uses < 256;
                if mem_ok && arena_ok {
                    match branch_pool {
                        Some((ver, bp)) => {
                            let cap = self
                                .config
                                .max_pooled_instances
                                .min(MAX_BRANCH_POOLED_INSTANCES);
                            let mut pools = bp.pools.lock().unwrap();
                            let entry = pools.entry((ver, module_path.to_string())).or_default();
                            if entry.len() < cap {
                                entry.push(inst);
                            }
                        }
                        None => {
                            let mut pool = loaded.pool.lock().unwrap();
                            if pool.len() < self.config.max_pooled_instances {
                                pool.push(inst);
                            }
                        }
                    }
                }
            }

            call_res
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (req, host, branch_pool, timeout_ms);
            Err(format!(
                "cannot invoke `{module_path}#{handler_name}`: binary was built without `wasm` feature"
            ))
        }
    }
}

#[cfg(feature = "wasm")]
fn build_shared_linker(engine: &Engine) -> Result<Linker<GuestState>, String> {
    let mut linker = Linker::new(engine);
    register_wasi_preview1_shims(&mut linker)?;
    linker
        .func_wrap(
            WASM_HOST_MODULE,
            WASM_HOST_CALL,
            |mut caller: Caller<'_, GuestState>,
             op_ptr: u32,
             op_len: u32,
             arg_ptr: u32,
             arg_len: u32|
             -> u64 {
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return 0;
                };
                let host_opt = caller.data().host.clone();
                let Some(host_ref) = host_opt else {
                    return 0;
                };

                let response_json = {
                    let data = mem.data(&caller);
                    let op_end = (op_ptr as usize).checked_add(op_len as usize);
                    let arg_end = (arg_ptr as usize).checked_add(arg_len as usize);
                    match (
                        op_end.and_then(|e| data.get(op_ptr as usize..e)),
                        arg_end.and_then(|e| data.get(arg_ptr as usize..e)),
                    ) {
                        (Some(op_b), Some(arg_b)) => {
                            let op = std::str::from_utf8(op_b).unwrap_or("");
                            let arg_val: Value =
                                serde_json::from_slice(arg_b).unwrap_or(Value::Null);
                            match dispatch_host_op(host_ref.as_ref(), op, &arg_val) {
                                Ok(v) => json!({ "ok": v }),
                                Err(e) => json!({ "err": e }),
                            }
                        }
                        _ => json!({ "err": "invalid guest memory slice in host_call" }),
                    }
                };

                let bytes = serde_json::to_vec(&response_json).unwrap_or_default();
                match write_guest_allocated(&mut caller, &bytes) {
                    Ok(packed) => packed,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed writing host_call response to Wasm guest memory");
                        0
                    }
                }
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(linker)
}

#[cfg(feature = "wasm")]
fn write_guest_allocated(caller: &mut Caller<'_, GuestState>, bytes: &[u8]) -> Result<u64, String> {
    if bytes.is_empty() {
        return Ok(pack_ptr_len(0, 0));
    }
    let alloc_fn = caller
        .get_export(WASM_GUEST_ALLOC)
        .and_then(|e| e.into_func())
        .ok_or_else(|| format!("missing `{WASM_GUEST_ALLOC}`"))?;
    let alloc: TypedFunc<u32, u32> = alloc_fn.typed(&caller).map_err(|e| e.to_string())?;
    let ptr = alloc
        .call(&mut *caller, bytes.len() as u32)
        .map_err(|e| e.to_string())?;
    if ptr == 0 {
        return Err("guest bebox_alloc returned null pointer".to_string());
    }
    let mem = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "missing `memory`".to_string())?;
    mem.write(caller, ptr as usize, bytes)
        .map_err(|e| e.to_string())?;
    Ok(pack_ptr_len(ptr, bytes.len() as u32))
}

#[cfg(feature = "wasm")]
fn charge_wasi_fuel(c: &mut Caller<'_, GuestState>, bytes: usize) -> bool {
    let Ok(cur) = c.get_fuel() else {
        return true;
    };
    let cost = 16u64.saturating_add((bytes as u64) / 8);
    if cur < cost {
        let _ = c.set_fuel(0);
        return false;
    }
    let _ = c.set_fuel(cur - cost);
    true
}

/// Deterministic WASI Preview 1 host shims wired directly to [`BoxHost`].
///
/// Enables standard Go 1.24+ (`GOOS=wasip1 GOARCH=wasm -buildmode=c-shared`),
/// TinyGo, and WASI C/C++/Zig reactor modules to run in-process inside Wasmtime
/// while remaining 100% deterministic in `bebox-sim`.
#[cfg(feature = "wasm")]
fn register_wasi_preview1_shims(linker: &mut Linker<GuestState>) -> Result<(), String> {
    const WASI: &str = "wasi_snapshot_preview1";
    const EBADF: i32 = 8;
    const ENOSYS: i32 = 52;

    linker
        .func_wrap(
            WASI,
            "args_sizes_get",
            |mut c: Caller<'_, GuestState>, argc: u32, argv_buf: u32| -> i32 {
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let _ = m.write(&mut c, argc as usize, &0u32.to_le_bytes());
                    let _ = m.write(&mut c, argv_buf as usize, &0u32.to_le_bytes());
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "args_get", |_: u32, _: u32| -> i32 { 0 })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "environ_sizes_get",
            |mut c: Caller<'_, GuestState>, cnt: u32, sz: u32| -> i32 {
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let _ = m.write(&mut c, cnt as usize, &0u32.to_le_bytes());
                    let _ = m.write(&mut c, sz as usize, &0u32.to_le_bytes());
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "environ_get", |_: u32, _: u32| -> i32 { 0 })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "clock_time_get",
            |mut c: Caller<'_, GuestState>, _id: u32, _prec: u64, out_ptr: u32| -> i32 {
                let ns = c
                    .data()
                    .host
                    .as_ref()
                    .map(|h| h.now_ms().saturating_mul(1_000_000))
                    .unwrap_or(0);
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let _ = m.write(&mut c, out_ptr as usize, &ns.to_le_bytes());
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "clock_res_get",
            |mut c: Caller<'_, GuestState>, _id: u32, out_ptr: u32| -> i32 {
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let _ = m.write(&mut c, out_ptr as usize, &1_000_000u64.to_le_bytes());
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "random_get",
            |mut c: Caller<'_, GuestState>, buf_ptr: u32, buf_len: u32| -> i32 {
                const EFAULT: i32 = 21;
                const EINVAL: i32 = 28;
                const MAX_RANDOM_LEN: usize = 1024 * 1024;
                let len = buf_len as usize;
                if len > MAX_RANDOM_LEN {
                    return EINVAL;
                }
                let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) else {
                    return EFAULT;
                };
                let start = buf_ptr as usize;
                let Some(end) = start.checked_add(len) else {
                    return EFAULT;
                };
                if end > m.data_size(&c) {
                    return EFAULT;
                }
                if !charge_wasi_fuel(&mut c, len) {
                    return EINVAL;
                }
                let host_opt = c.data().host.clone();
                let mut offset = 0usize;
                let mut chunk = [0u8; 256];
                while offset < len {
                    let step = (len - offset).min(chunk.len());
                    if let Some(ref host) = host_opt {
                        let mut i = 0usize;
                        while i < step {
                            let r = host.rand_u64().to_le_bytes();
                            let n = (step - i).min(8);
                            chunk[i..i + n].copy_from_slice(&r[..n]);
                            i += n;
                        }
                    } else {
                        chunk[..step].fill(0);
                    }
                    if m.write(&mut c, start + offset, &chunk[..step]).is_err() {
                        return EFAULT;
                    }
                    offset += step;
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_write",
            |mut c: Caller<'_, GuestState>,
             fd: u32,
             iovs_ptr: u32,
             iovs_len: u32,
             nwritten_ptr: u32|
             -> i32 {
                const EFAULT: i32 = 21;
                const EINVAL: i32 = 28;
                const MAX_IOVS: u32 = 64;
                const MAX_LOG_BYTES: usize = 64 * 1024;
                if iovs_len > MAX_IOVS {
                    return EINVAL;
                }
                let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) else {
                    return EBADF;
                };
                if !charge_wasi_fuel(&mut c, (iovs_len as usize).saturating_mul(16)) {
                    return EINVAL;
                }
                let mut total = 0u32;
                let mut text = Vec::new();
                for idx in 0..iovs_len {
                    let Some(byte_off) = idx
                        .checked_mul(8)
                        .and_then(|o| iovs_ptr.checked_add(o))
                        .map(|v| v as usize)
                    else {
                        return EFAULT;
                    };
                    let mut entry = [0u8; 8];
                    if m.read(&c, byte_off, &mut entry).is_err() {
                        return EFAULT;
                    }
                    let ptr = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
                    let len = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
                    let Some(end) = ptr.checked_add(len) else {
                        return EFAULT;
                    };
                    if end > m.data_size(&c) {
                        return EFAULT;
                    }
                    if !charge_wasi_fuel(&mut c, len) {
                        return EINVAL;
                    }
                    total = total.saturating_add(len as u32);
                    if (fd == 1 || fd == 2) && text.len() < MAX_LOG_BYTES {
                        let keep = len.min(MAX_LOG_BYTES - text.len());
                        if let Some(slice) = m.data(&c).get(ptr..ptr + keep) {
                            text.extend_from_slice(slice);
                        }
                    }
                }
                if !text.is_empty()
                    && (fd == 1 || fd == 2)
                    && let Some(host) = c.data().host.as_ref()
                {
                    let level = if fd == 2 { "warn" } else { "info" };
                    host.log(level, String::from_utf8_lossy(&text).trim_end());
                }
                if m.write(&mut c, nwritten_ptr as usize, &total.to_le_bytes())
                    .is_err()
                {
                    return EFAULT;
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_read",
            |mut c: Caller<'_, GuestState>,
             _fd: u32,
             _iovs: u32,
             _iovs_len: u32,
             nread_ptr: u32|
             -> i32 {
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let _ = m.write(&mut c, nread_ptr as usize, &0u32.to_le_bytes());
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_fdstat_get",
            |mut c: Caller<'_, GuestState>, fd: u32, stat_ptr: u32| -> i32 {
                if fd > 2 {
                    return EBADF;
                }
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let mut stat = [0u8; 24];
                    stat[0] = 2; // filetype = character_device
                    let _ = m.write(&mut c, stat_ptr as usize, &stat);
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_fdstat_set_flags", |_: u32, _: u32| -> i32 { 0 })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_close", |_: u32| -> i32 { 0 })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_sync", |_: u32| -> i32 { 0 })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_seek", |_: u32, _: i64, _: u32, _: u32| -> i32 {
            EBADF
        })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_filestat_get", |_: u32, _: u32| -> i32 { EBADF })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_filestat_set_size", |_: u32, _: u64| -> i32 {
            EBADF
        })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_filestat_set_times",
            |_: u32, _: u64, _: u64, _: u32| -> i32 { EBADF },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "fd_prestat_get", |_: u32, _: u32| -> i32 { EBADF })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_prestat_dir_name",
            |_: u32, _: u32, _: u32| -> i32 { EBADF },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_readdir",
            |_: u32, _: u32, _: u32, _: u64, _: u32| -> i32 { EBADF },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_pread",
            |_: u32, _: u32, _: u32, _: u64, _: u32| -> i32 { EBADF },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "fd_pwrite",
            |_: u32, _: u32, _: u32, _: u64, _: u32| -> i32 { EBADF },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_open",
            |_: u32, _: u32, _: u32, _: u32, _: u32, _: u64, _: u64, _: u32, _: u32| -> i32 {
                ENOSYS
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_filestat_get",
            |_: u32, _: u32, _: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_create_directory",
            |_: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_remove_directory",
            |_: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "path_unlink_file", |_: u32, _: u32, _: u32| -> i32 {
            ENOSYS
        })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_rename",
            |_: u32, _: u32, _: u32, _: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_readlink",
            |_: u32, _: u32, _: u32, _: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_symlink",
            |_: u32, _: u32, _: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_link",
            |_: u32, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "path_filestat_set_times",
            |_: u32, _: u32, _: u32, _: u32, _: u64, _: u64, _: u32| -> i32 { ENOSYS },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(
            WASI,
            "poll_oneoff",
            |mut c: Caller<'_, GuestState>,
             _in_ptr: u32,
             _out_ptr: u32,
             _nsubs: u32,
             nevents_ptr: u32|
             -> i32 {
                if let Some(m) = c.get_export("memory").and_then(|e| e.into_memory()) {
                    let _ = m.write(&mut c, nevents_ptr as usize, &0u32.to_le_bytes());
                }
                0
            },
        )
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "sched_yield", || -> i32 { 0 })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "proc_exit", |_code: i32| {})
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "sock_accept", |_: u32, _: u32, _: u32| -> i32 {
            ENOSYS
        })
        .map_err(|e| e.to_string())?;
    linker
        .func_wrap(WASI, "sock_shutdown", |_: u32, _: u32| -> i32 { ENOSYS })
        .map_err(|e| e.to_string())?;

    Ok(())
}

#[cfg(all(test, feature = "wasm-jit"))]
mod tests {
    use super::*;
    use bebox_abi::{OutboundRequest, OutboundResponse, ReadSet};
    use serde_json::Map;
    use std::collections::BTreeMap;
    use std::time::Instant;

    struct NoopHost;
    impl BoxHost for NoopHost {
        fn state_get(&self, _: &str, _: &Value) -> Result<Option<Value>, String> {
            Ok(None)
        }
        fn state_list(&self, _: &str, _: Option<&Value>, _: usize) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn state_find(&self, _: &str, _: &str, _: &Value, _: usize) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn state_call(&self, _: &str, _: u128, _: &Value) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn state_lookup(&self, _: u128) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn fetch(&self, _: OutboundRequest) -> Result<OutboundResponse, String> {
            Err("unused".into())
        }
        fn call_fn(&self, _: &str, _: &Value) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn now_ms(&self) -> u64 {
            0
        }
        fn rand_u64(&self) -> u64 {
            0
        }
        fn journal_get(&self, _: &str, _: &str) -> Option<Value> {
            None
        }
        fn journal_put(&self, _: &str, _: &str, _: &Value) {}
        fn log(&self, _: &str, _: &str) {}
        fn read_set(&self) -> ReadSet {
            ReadSet::default()
        }
    }

    #[test]
    fn wasm_epoch_interruption_traps_infinite_loop_within_wall_clock_deadline() {
        // Minimal valid Wasm module exporting `memory`, `bebox_alloc`, and `bebox_handle`
        // where `bebox_handle` executes an infinite `loop { br 0 }` with fuel disabled.
        let mut wasm = Vec::new();
        wasm.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
        // Type section: (i32)->i32 and (i32,i32,i32,i32)->i64
        wasm.extend_from_slice(&[
            0x01, 0x0e, 0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f,
            0x01, 0x7e,
        ]);
        // Function section: func 0 -> type 0, func 1 -> type 1
        wasm.extend_from_slice(&[0x03, 0x03, 0x02, 0x00, 0x01]);
        // Memory section: 1 page
        wasm.extend_from_slice(&[0x05, 0x03, 0x01, 0x00, 0x01]);
        // Export section: memory, bebox_alloc, bebox_handle
        wasm.extend_from_slice(&[0x07, 0x27, 0x03]);
        wasm.push(6);
        wasm.extend_from_slice(b"memory");
        wasm.extend_from_slice(&[0x02, 0x00]);
        wasm.push(11);
        wasm.extend_from_slice(b"bebox_alloc");
        wasm.extend_from_slice(&[0x00, 0x00]);
        wasm.push(12);
        wasm.extend_from_slice(b"bebox_handle");
        wasm.extend_from_slice(&[0x00, 0x01]);
        // Code section: bebox_alloc returns 16; bebox_handle loops forever
        wasm.extend_from_slice(&[
            0x0a, 0x10, 0x02, 0x04, 0x00, 0x41, 0x10, 0x0b, 0x09, 0x00, 0x03, 0x40, 0x0c, 0x00,
            0x0b, 0x42, 0x00, 0x0b,
        ]);

        let rt = WasmHandlerRuntime::new(WasmHandlerConfig {
            consume_fuel: false,
            max_exec_ms: 5_000,
            ..Default::default()
        })
        .unwrap();
        rt.register_module("spin.wasm", &wasm).unwrap();

        let req = HandlerRequest {
            request_id: "r1".into(),
            method: "GET".into(),
            path: "/spin".into(),
            params: Map::new(),
            query: Map::new(),
            headers: BTreeMap::new(),
            body: Value::Null,
            raw_body_base64: None,
            auth: Value::Null,
            context: Map::new(),
        };
        let t0 = Instant::now();
        let err = rt
            .invoke_with_pool_and_timeout(
                "spin.wasm",
                "spin",
                &req,
                Arc::new(NoopHost),
                None,
                Some(100),
            )
            .expect_err("infinite Wasm loop must trap on epoch deadline");
        let elapsed = t0.elapsed();
        assert!(
            err.to_ascii_lowercase().contains("interrupt")
                || err.to_ascii_lowercase().contains("epoch")
                || err.to_ascii_lowercase().contains("trap"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "epoch interruption took too long: {elapsed:?}"
        );
    }
}
