//! Tier 1B in-process JavaScript/TypeScript handler runtime powered by embedded
//! QuickJS-NG (`rquickjs`).
//!
//! Feature-gated:
//! - `js`: embeds QuickJS-NG (~1 MB) with native ES module resolution, `async`/`await`
//!   Promise draining, and standard Web globals (`URL`, `URLSearchParams`, `TextEncoder`,
//!   `TextDecoder`, `atob`/`btoa`, `structuredClone`, `console`, `crypto`/`crypto.subtle`).
//! - `ts-compiler`: embeds pure-Rust `oxc` to transpile `.ts`/`.mts` on load with
//!   generated-line → original `.ts` source line maps for error traces.
//!   Slim `boxc` binaries disable `ts-compiler` and embed pre-transpiled JS
//!   prefixed with [`PRECOMPILED_JS_HEADER`].
//!
//! Pools warm pre-evaluated `(Runtime, Context)` isolates per module so steady-state
//! requests invoke compiled JS handler functions directly in microseconds without
//! re-initializing ES intrinsics or re-parsing JS source code.

#[cfg(feature = "js")]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "js")]
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "js")]
use std::sync::{Mutex, RwLock};
#[cfg(feature = "js")]
use std::time::{Duration, Instant};

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};
#[cfg(feature = "js")]
use bebox_abi::{decode_base64, dispatch_host_op, encode_base64};
#[cfg(feature = "js")]
use rquickjs::loader::{ImportAttributes, Loader, Resolver};
#[cfg(feature = "js")]
use rquickjs::module::Declared;
#[cfg(feature = "js")]
use rquickjs::promise::MaybePromise;
#[cfg(feature = "js")]
use rquickjs::{
    Context, Ctx, Error as JsError, Function, Module, Object, Runtime, Value as JsValue,
};
#[cfg(feature = "js")]
use serde_json::{Value, json};

#[cfg(feature = "ts-compiler")]
use crate::ts::transpile_ts_with_map;

/// Marker placed at the top of `.ts` modules pre-transpiled by `boxc` at build time
/// so slim production binaries can run them with zero `oxc` dependency.
pub const PRECOMPILED_JS_HEADER: &str = "// bebox:precompiled-js\n";

/// Configuration limits for each QuickJS isolate.
#[derive(Debug, Clone, Copy)]
pub struct JsHandlerConfig {
    pub memory_limit_bytes: usize,
    pub max_stack_bytes: usize,
    pub max_pooled_isolates: usize,
    pub max_exec_ms: u64,
}

impl Default for JsHandlerConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: 16 * 1024 * 1024,
            max_stack_bytes: 1024 * 1024,
            max_pooled_isolates: 64,
            max_exec_ms: 5_000,
        }
    }
}

#[cfg(feature = "js")]
type HostSlot = Arc<Mutex<Option<Arc<dyn BoxHost>>>>;

#[cfg(feature = "js")]
struct PooledIsolate {
    ctx: Context,
    rt: Runtime,
    host_slot: HostSlot,
    epoch: Instant,
    deadline_ns: Arc<AtomicU64>,
    uses: u64,
    pooled_bytes: usize,
}

#[cfg(feature = "js")]
struct LoadedJsModule {
    js_source: String,
    /// Raw JSON text for `.json` files (used by `BeboxModuleResolver` to parse `package.json`).
    raw_json: Option<String>,
    /// Optional 1-based source line map: `line_map[dst_line_0based] == orig_ts_line_1based`.
    line_map: Vec<u32>,
    is_cjs_fallback: bool,
    pool: Mutex<Vec<PooledIsolate>>,
}

#[cfg(feature = "js")]
type ModuleRegistry = Arc<RwLock<HashMap<String, Arc<LoadedJsModule>>>>;

/// Guard that unconditionally detaches the per-request [`BoxHost`] and clears
/// the CPU interrupt deadline before a QuickJS isolate returns to the pool.
#[cfg(feature = "js")]
struct HostSlotGuard<'a> {
    slot: &'a HostSlot,
    deadline_ns: &'a AtomicU64,
}

#[cfg(feature = "js")]
impl Drop for HostSlotGuard<'_> {
    fn drop(&mut self) {
        self.deadline_ns.store(0, Ordering::Relaxed);
        if let Ok(mut g) = self.slot.lock() {
            *g = None;
        }
    }
}

#[cfg(feature = "js")]
struct BeboxModuleResolver {
    registry: ModuleRegistry,
}

#[cfg(feature = "js")]
impl Resolver for BeboxModuleResolver {
    fn resolve<'js>(
        &mut self,
        _ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        let map = self.registry.read().unwrap();
        match bebox_core::resolve_js_module_specifier(
            base,
            name,
            |cand| map.contains_key(cand),
            |cand| {
                map.get(cand)
                    .map(|m| m.raw_json.clone().unwrap_or_else(|| m.js_source.clone()))
            },
        ) {
            Ok(Some(resolved)) => Ok(resolved),
            Ok(None) => Err(JsError::new_resolving_message(
                base,
                name,
                "empty module specifier",
            )),
            Err(msg) => Err(JsError::new_resolving_message(base, name, msg)),
        }
    }
}

#[cfg(feature = "js")]
struct BeboxModuleLoader {
    registry: ModuleRegistry,
}

#[cfg(feature = "js")]
impl Loader for BeboxModuleLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, Declared>> {
        if name == "@bebox/sdk" {
            let sdk_src =
                "export const defineHandler = (fn) => fn;\nexport default { defineHandler };\n";
            return Module::declare(ctx.clone(), "@bebox/sdk", sdk_src);
        }
        let source = {
            let map = self.registry.read().unwrap();
            map.get(name).map(|m| m.js_source.clone())
        };
        let Some(code) = source else {
            return Err(JsError::new_loading_message(
                name,
                format!("module `{name}` is not registered in this Cartridge"),
            ));
        };
        Module::declare(ctx.clone(), name, code)
    }
}

/// Isolated per-branch warm QuickJS isolate pool so branch execution never
/// shares module-level JS state with production or sibling branches.
#[derive(Default)]
pub struct BranchJsPool {
    #[cfg(feature = "js")]
    pools: Mutex<HashMap<(u64, String), Vec<PooledIsolate>>>,
}

impl BranchJsPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&self) {
        #[cfg(feature = "js")]
        {
            self.pools.lock().unwrap().clear();
        }
    }
}

/// Manages in-process QuickJS handler modules and warm isolate pools.
pub struct JsHandlerRuntime {
    #[cfg(feature = "js")]
    config: JsHandlerConfig,
    #[cfg(feature = "js")]
    modules: ModuleRegistry,
    #[cfg(feature = "js")]
    pooled_bytes: AtomicUsize,
}

impl JsHandlerRuntime {
    pub fn new(config: JsHandlerConfig) -> Self {
        #[cfg(feature = "js")]
        {
            Self {
                config,
                modules: Arc::new(RwLock::new(HashMap::new())),
                pooled_bytes: AtomicUsize::new(0),
            }
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = config;
            Self {}
        }
    }

    /// Configured default CPU execution limit for HTTP JS/TS invocations (in milliseconds).
    pub fn max_exec_ms(&self) -> u64 {
        #[cfg(feature = "js")]
        {
            self.config.max_exec_ms
        }
        #[cfg(not(feature = "js"))]
        {
            5_000
        }
    }

    /// Registers a `.js`, `.mjs`, `.ts`, `.mts`, or `.json` handler/module file,
    /// transpiling TypeScript once at load time (or accepting build-time pre-transpiled JS).
    pub fn register_source(&self, path: &str, source: String) -> Result<(), String> {
        #[cfg(feature = "js")]
        {
            let norm_path = path
                .trim_start_matches("./")
                .trim_start_matches('/')
                .replace('\\', "/");

            let (js_source, raw_json, line_map, is_cjs_fallback) = if norm_path.ends_with(".json") {
                // Validate JSON and expose as default ESM export.
                let _: Value = serde_json::from_str(&source)
                    .map_err(|e| format!("invalid JSON module `{norm_path}`: {e}"))?;
                (
                    format!("export default {source};\n"),
                    Some(source),
                    Vec::new(),
                    false,
                )
            } else if source.starts_with(PRECOMPILED_JS_HEADER) {
                let is_cjs = detect_cjs_fallback(&source);
                (source, None, Vec::new(), is_cjs)
            } else if norm_path.ends_with(".ts") || norm_path.ends_with(".mts") {
                #[cfg(feature = "ts-compiler")]
                {
                    let transpiled = transpile_ts_with_map(&norm_path, &source)?;
                    let is_cjs = detect_cjs_fallback(&transpiled.code);
                    (transpiled.code, None, transpiled.line_map, is_cjs)
                }
                #[cfg(not(feature = "ts-compiler"))]
                {
                    return Err(format!(
                        "TypeScript handler `{norm_path}` was not pre-transpiled, and this slim binary was built without `ts-compiler`"
                    ));
                }
            } else {
                let is_cjs = detect_cjs_fallback(&source);
                (source, None, Vec::new(), is_cjs)
            };

            let loaded = Arc::new(LoadedJsModule {
                js_source,
                raw_json,
                line_map,
                is_cjs_fallback,
                pool: Mutex::new(Vec::new()),
            });
            let mut map = self.modules.write().unwrap();
            map.insert(norm_path.clone(), Arc::clone(&loaded));
            if path != norm_path {
                map.insert(path.to_string(), loaded);
            }
            Ok(())
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = source;
            Err(format!(
                "cannot load JS/TS handler `{path}`: binary was built without `js` feature"
            ))
        }
    }

    pub fn has_source(&self, path: &str) -> bool {
        #[cfg(feature = "js")]
        {
            let norm = path
                .trim_start_matches("./")
                .trim_start_matches('/')
                .replace('\\', "/");
            let map = self.modules.read().unwrap();
            map.contains_key(path) || map.contains_key(&norm)
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = path;
            false
        }
    }

    #[cfg(feature = "js")]
    fn create_isolate(
        &self,
        module_path: &str,
        loaded: &LoadedJsModule,
        initial_host: Option<Arc<dyn BoxHost>>,
    ) -> Result<PooledIsolate, String> {
        let rt = Runtime::new().map_err(|e| format!("QuickJS runtime init failed: {e}"))?;
        rt.set_memory_limit(self.config.memory_limit_bytes);
        rt.set_max_stack_size(self.config.max_stack_bytes);
        rt.set_loader(
            BeboxModuleResolver {
                registry: Arc::clone(&self.modules),
            },
            BeboxModuleLoader {
                registry: Arc::clone(&self.modules),
            },
        );
        let epoch = Instant::now();
        let deadline_ns = Arc::new(AtomicU64::new(0));
        let dl_for_cb = Arc::clone(&deadline_ns);
        rt.set_interrupt_handler(Some(Box::new(move || {
            let dl = dl_for_cb.load(Ordering::Relaxed);
            dl != 0 && (epoch.elapsed().as_nanos() as u64) >= dl
        })));
        let ctx = Context::full(&rt).map_err(|e| format!("QuickJS context init failed: {e}"))?;

        let host_slot: HostSlot = Arc::new(Mutex::new(initial_host));
        let slot_for_bridge = Arc::clone(&host_slot);

        let init_deadline = epoch
            .elapsed()
            .saturating_add(Duration::from_millis(self.config.max_exec_ms.max(50)))
            .as_nanos() as u64;
        deadline_ns.store(init_deadline.max(1), Ordering::Relaxed);

        let bootstrap = build_bootstrap_script();
        let registry_ref = Arc::clone(&self.modules);

        let init_res = ctx.with(|js| -> Result<(), String> {
            let globals = js.globals();
            let bridge = Function::new(js.clone(), move |op: String, arg_json: String| -> String {
                let host_opt = slot_for_bridge.lock().unwrap().clone();
                let Some(host_ref) = host_opt else {
                    return r#"{"err":"no active request host bound to QuickJS isolate"}"#.into();
                };
                let arg_val: Value = serde_json::from_str(&arg_json).unwrap_or(Value::Null);
                let out = match dispatch_host_op(host_ref.as_ref(), &op, &arg_val) {
                    Ok(v) => json!({ "ok": v }),
                    Err(e) => json!({ "err": e }),
                };
                serde_json::to_string(&out)
                    .unwrap_or_else(|_| r#"{"err":"serialize failed"}"#.into())
            })
            .map_err(|e| format!("failed to bind __bebox_host_call: {e}"))?;

            let crypto_bridge =
                Function::new(js.clone(), move |op: String, arg_json: String| -> String {
                    let arg_val: Value = serde_json::from_str(&arg_json).unwrap_or(Value::Null);
                    let out = match dispatch_crypto_op(&op, &arg_val) {
                        Ok(v) => json!({ "ok": v }),
                        Err(e) => json!({ "err": e }),
                    };
                    serde_json::to_string(&out)
                        .unwrap_or_else(|_| r#"{"err":"crypto serialize failed"}"#.into())
                })
                .map_err(|e| format!("failed to bind __bebox_crypto_op: {e}"))?;

            globals
                .set("__bebox_host_call", bridge)
                .map_err(|e| format!("failed to register host bridge: {e}"))?;
            globals
                .set("__bebox_crypto_op", crypto_bridge)
                .map_err(|e| format!("failed to register crypto bridge: {e}"))?;

            if let Err(e) = js.eval::<(), _>(bootstrap) {
                let detail = format_js_error(&js, e, &registry_ref);
                return Err(format!("JS bootstrap failed for `{module_path}`: {detail}"));
            }

            let bind_fn: Function = globals
                .get("__bebox_bind_exports")
                .map_err(|e| format!("missing `__bebox_bind_exports`: {e}"))?;

            if loaded.is_cjs_fallback {
                let cjs_wrapper = format!(
                    "(function(){{\nconst exports = {{}};\nconst module = {{ exports }};\n{}\nreturn module.exports || exports;\n}})()",
                    loaded.js_source
                );
                let ns: JsValue = match js.eval(cjs_wrapper) {
                    Ok(v) => v,
                    Err(e) => {
                        let detail = format_js_error(&js, e, &registry_ref);
                        return Err(format!("JS module `{module_path}` init failed: {detail}"));
                    }
                };
                if let Err(e) = bind_fn.call::<(JsValue,), ()>((ns,)) {
                    let detail = format_js_error(&js, e, &registry_ref);
                    return Err(format!("JS module `{module_path}` bind failed: {detail}"));
                }
            } else {
                let declared = match Module::declare(js.clone(), module_path, loaded.js_source.as_bytes()) {
                    Ok(m) => m,
                    Err(e) => {
                        let detail = format_js_error(&js, e, &registry_ref);
                        return Err(format!("JS module `{module_path}` compile failed: {detail}"));
                    }
                };
                let (evaluated, eval_promise) = match declared.eval() {
                    Ok(pair) => pair,
                    Err(e) => {
                        let detail = format_js_error(&js, e, &registry_ref);
                        return Err(format!("JS module `{module_path}` eval failed: {detail}"));
                    }
                };
                if let Err(e) = eval_promise.finish::<()>() {
                    let detail = format_js_error(&js, e, &registry_ref);
                    return Err(format!("JS module `{module_path}` init failed: {detail}"));
                }
                let ns: Object = match evaluated.namespace() {
                    Ok(n) => n,
                    Err(e) => {
                        let detail = format_js_error(&js, e, &registry_ref);
                        return Err(format!(
                            "JS module `{module_path}` namespace error: {detail}"
                        ));
                    }
                };
                if let Err(e) = bind_fn.call::<(Object,), ()>((ns,)) {
                    let detail = format_js_error(&js, e, &registry_ref);
                    return Err(format!("JS module `{module_path}` bind failed: {detail}"));
                }
            }

            let freeze_fn: Function = globals
                .get("__bebox_freeze_intrinsics")
                .map_err(|e| format!("missing `__bebox_freeze_intrinsics`: {e}"))?;
            freeze_fn
                .call::<(), ()>(())
                .map_err(|e| format!("failed freezing JS intrinsics: {e}"))?;
            let _ = globals.remove("__bebox_bind_exports");
            let _ = globals.remove("__bebox_freeze_intrinsics");

            Ok(())
        });
        deadline_ns.store(0, Ordering::Relaxed);
        init_res?;

        Ok(PooledIsolate {
            ctx,
            rt,
            host_slot,
            epoch,
            deadline_ns,
            uses: 0,
            pooled_bytes: 0,
        })
    }

    /// Executes `handler_name` exported by `module_path` inside a warm pooled
    /// QuickJS isolate wired to `host`.
    pub fn invoke(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
    ) -> Result<HandlerResponse, String> {
        self.invoke_with_pool_and_timeout(module_path, handler_name, req, host, None, None)
    }

    /// Executes `handler_name` inside either the Cartridge's shared warm pool
    /// (`branch_pool == None`) or an isolated per-branch [`BranchJsPool`]
    /// (`branch_pool == Some((slot_version, pool))`).
    pub fn invoke_with_pool(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
        branch_pool: Option<(u64, &BranchJsPool)>,
    ) -> Result<HandlerResponse, String> {
        self.invoke_with_pool_and_timeout(module_path, handler_name, req, host, branch_pool, None)
    }

    /// Executes `handler_name` with an optional per-invocation execution deadline (`timeout_ms`).
    pub fn invoke_with_pool_and_timeout(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
        branch_pool: Option<(u64, &BranchJsPool)>,
        timeout_ms: Option<u64>,
    ) -> Result<HandlerResponse, String> {
        #[cfg(feature = "js")]
        {
            const MAX_BRANCH_POOLED_ISOLATES: usize = 4;

            let norm_path = module_path
                .trim_start_matches("./")
                .trim_start_matches('/')
                .replace('\\', "/");
            let loaded = {
                let map = self.modules.read().unwrap();
                map.get(module_path)
                    .or_else(|| map.get(&norm_path))
                    .cloned()
            }
            .ok_or_else(|| format!("JS/TS handler `{module_path}` not loaded"))?;

            let req_json = serde_json::to_string(req).map_err(|e| e.to_string())?;

            let popped = match branch_pool {
                Some((ver, bp)) => bp
                    .pools
                    .lock()
                    .unwrap()
                    .get_mut(&(ver, norm_path.clone()))
                    .and_then(Vec::pop),
                None => loaded.pool.lock().unwrap().pop().map(|mut iso| {
                    let prev = std::mem::take(&mut iso.pooled_bytes);
                    self.pooled_bytes.fetch_sub(prev, Ordering::Relaxed);
                    iso
                }),
            };
            let mut isolate = match popped {
                Some(iso) => {
                    *iso.host_slot.lock().unwrap() = Some(host);
                    iso
                }
                None => self.create_isolate(&norm_path, &loaded, Some(host))?,
            };

            let effective_ms = timeout_ms.unwrap_or(self.config.max_exec_ms).max(10);
            let registry_ref = Arc::clone(&self.modules);
            let call_res: Result<String, String> = {
                let call_dl = isolate
                    .epoch
                    .elapsed()
                    .saturating_add(Duration::from_millis(effective_ms))
                    .as_nanos() as u64;
                isolate.deadline_ns.store(call_dl.max(1), Ordering::Relaxed);
                let _guard = HostSlotGuard {
                    slot: &isolate.host_slot,
                    deadline_ns: &isolate.deadline_ns,
                };
                isolate.ctx.with(|js| -> Result<String, String> {
                    let dispatch: Function = js.globals().get("__bebox_dispatch").map_err(|e| {
                        format!("missing `__bebox_dispatch` in `{module_path}`: {e}")
                    })?;
                    let raw_val: JsValue = match dispatch.call((handler_name, &req_json)) {
                        Ok(v) => v,
                        Err(e) => {
                            let detail = format_js_error(&js, e, &registry_ref);
                            return Err(format!(
                                "JS handler `{module_path}#{handler_name}` failed: {detail}"
                            ));
                        }
                    };
                    match MaybePromise::from_value(raw_val).finish::<String>() {
                        Ok(s) => Ok(s),
                        Err(e) => {
                            let detail = format_js_error(&js, e, &registry_ref);
                            Err(format!(
                                "JS handler `{module_path}#{handler_name}` failed: {detail}"
                            ))
                        }
                    }
                })
            };

            match call_res {
                Ok(result_str) => {
                    let parsed = serde_json::from_str::<HandlerResponse>(&result_str)
                        .map_err(|e| format!("invalid JSON response from JS handler: {e}"))?;
                    isolate.uses += 1;
                    if isolate.uses.is_multiple_of(256)
                        && isolate.rt.memory_usage().memory_used_size > (2 << 20)
                    {
                        isolate.rt.run_gc();
                    }
                    match branch_pool {
                        Some((ver, bp)) => {
                            let cap = self
                                .config
                                .max_pooled_isolates
                                .min(MAX_BRANCH_POOLED_ISOLATES);
                            let mut pools = bp.pools.lock().unwrap();
                            let entry = pools.entry((ver, norm_path)).or_default();
                            if entry.len() < cap {
                                entry.push(isolate);
                            }
                        }
                        None => {
                            const MAX_SLOT_POOL_BYTES: usize = 256 * 1024 * 1024;
                            let iso_bytes =
                                isolate.rt.memory_usage().memory_used_size.max(0) as usize;
                            let cur_bytes = self.pooled_bytes.load(Ordering::Relaxed);
                            let mut pool = loaded.pool.lock().unwrap();
                            if pool.len() < self.config.max_pooled_isolates
                                && cur_bytes.saturating_add(iso_bytes) <= MAX_SLOT_POOL_BYTES
                            {
                                isolate.pooled_bytes = iso_bytes;
                                self.pooled_bytes.fetch_add(iso_bytes, Ordering::Relaxed);
                                pool.push(isolate);
                            }
                        }
                    }
                    Ok(parsed)
                }
                Err(e) => {
                    // Drop faulted isolate so subsequent calls start from pristine module state.
                    Err(e)
                }
            }
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = (req, host, branch_pool, timeout_ms);
            Err(format!(
                "cannot invoke `{module_path}#{handler_name}`: binary was built without `js` feature"
            ))
        }
    }
}

#[cfg(feature = "js")]
fn detect_cjs_fallback(src: &str) -> bool {
    let has_esm = src.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with("export ")
            || t.starts_with("export{")
            || t.starts_with("import ")
            || t.starts_with("import\"")
            || t.starts_with("import'")
    });
    !has_esm && (src.contains("module.exports") || src.contains("exports."))
}

#[cfg(feature = "js")]
fn format_js_error(js: &Ctx<'_>, err: JsError, registry: &ModuleRegistry) -> String {
    let raw = js
        .catch()
        .as_exception()
        .map(|ex| {
            let msg = ex.message().unwrap_or_default();
            let stack = ex.stack().unwrap_or_default();
            if stack.trim().is_empty() {
                format!("{ex}")
            } else if msg.is_empty() {
                format!("{ex}\n{stack}")
            } else {
                format!("{msg}\n{stack}")
            }
        })
        .unwrap_or_else(|| err.to_string());
    remap_stack_trace(&raw, registry)
}

#[cfg(feature = "js")]
fn remap_stack_trace(trace: &str, registry: &ModuleRegistry) -> String {
    let map = registry.read().unwrap();
    let mut out = String::with_capacity(trace.len());
    for (idx, line) in trace.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(remapped) = remap_stack_line(line, &map) {
            out.push_str(&remapped);
        } else {
            out.push_str(line);
        }
    }
    out
}

#[cfg(feature = "js")]
fn remap_stack_line(line: &str, map: &HashMap<String, Arc<LoadedJsModule>>) -> Option<String> {
    // QuickJS stack frames look like: `    at fnName (handlers/foo.ts:12:5)` or `    at handlers/foo.ts:12:5`
    let open_paren = line.rfind('(');
    let close_paren = line.rfind(')');
    let (prefix, loc, suffix) = match (open_paren, close_paren) {
        (Some(o), Some(c)) if c > o => (&line[..=o], &line[o + 1..c], &line[c..]),
        _ => {
            let at_pos = line.find("at ")?;
            (&line[..at_pos + 3], &line[at_pos + 3..], "")
        }
    };
    let mut parts = loc.rsplitn(3, ':');
    let last = parts.next()?;
    let second = parts.next()?;
    let (file, js_line, col_suffix) = if let Some(file_part) = parts.next() {
        (file_part, second.parse::<usize>().ok()?, format!(":{last}"))
    } else {
        (second, last.parse::<usize>().ok()?, String::new())
    };
    let loaded = map.get(file)?;
    if loaded.line_map.is_empty() || js_line == 0 {
        return None;
    }
    let idx = js_line.saturating_sub(1);
    let orig_line = loaded
        .line_map
        .get(idx)
        .copied()
        .filter(|&l| l > 0)
        .or_else(|| {
            // Fall back to nearest preceding mapped line.
            (0..idx)
                .rev()
                .find_map(|i| loaded.line_map.get(i).copied().filter(|&l| l > 0))
        })?;
    Some(format!("{prefix}{file}:{orig_line}{col_suffix}{suffix}"))
}

#[cfg(feature = "js")]
fn dispatch_crypto_op(op: &str, arg: &Value) -> Result<Value, String> {
    use ring::{digest, hmac};
    match op {
        "digest" => {
            let alg_name = arg
                .get("alg")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.digest requires string `alg`".to_string())?;
            let data_b64 = arg
                .get("data_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.digest requires string `data_base64`".to_string())?;
            let data = decode_base64(data_b64)?;
            let alg = match alg_name.to_ascii_uppercase().as_str() {
                "SHA-256" | "SHA256" => &digest::SHA256,
                "SHA-384" | "SHA384" => &digest::SHA384,
                "SHA-512" | "SHA512" => &digest::SHA512,
                other => return Err(format!("unsupported digest algorithm `{other}`")),
            };
            let d = digest::digest(alg, &data);
            Ok(Value::String(encode_base64(d.as_ref())))
        }
        "hmac_sign" => {
            let alg_name = arg
                .get("alg")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_sign requires string `alg`".to_string())?;
            let key_b64 = arg
                .get("key_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_sign requires string `key_base64`".to_string())?;
            let data_b64 = arg
                .get("data_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_sign requires string `data_base64`".to_string())?;
            let key_bytes = decode_base64(key_b64)?;
            let data = decode_base64(data_b64)?;
            let alg = match alg_name.to_ascii_uppercase().as_str() {
                "SHA-256" | "SHA256" => hmac::HMAC_SHA256,
                "SHA-384" | "SHA384" => hmac::HMAC_SHA384,
                "SHA-512" | "SHA512" => hmac::HMAC_SHA512,
                other => return Err(format!("unsupported HMAC hash algorithm `{other}`")),
            };
            let key = hmac::Key::new(alg, &key_bytes);
            let tag = hmac::sign(&key, &data);
            Ok(Value::String(encode_base64(tag.as_ref())))
        }
        "hmac_verify" => {
            let alg_name = arg
                .get("alg")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_verify requires string `alg`".to_string())?;
            let key_b64 = arg
                .get("key_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_verify requires string `key_base64`".to_string())?;
            let sig_b64 = arg
                .get("sig_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_verify requires string `sig_base64`".to_string())?;
            let data_b64 = arg
                .get("data_base64")
                .and_then(Value::as_str)
                .ok_or_else(|| "crypto.hmac_verify requires string `data_base64`".to_string())?;
            let key_bytes = decode_base64(key_b64)?;
            let sig_bytes = decode_base64(sig_b64)?;
            let data = decode_base64(data_b64)?;
            let alg = match alg_name.to_ascii_uppercase().as_str() {
                "SHA-256" | "SHA256" => hmac::HMAC_SHA256,
                "SHA-384" | "SHA384" => hmac::HMAC_SHA384,
                "SHA-512" | "SHA512" => hmac::HMAC_SHA512,
                other => return Err(format!("unsupported HMAC hash algorithm `{other}`")),
            };
            let key = hmac::Key::new(alg, &key_bytes);
            Ok(Value::Bool(hmac::verify(&key, &data, &sig_bytes).is_ok()))
        }
        "timing_safe_equal" => {
            let a = decode_base64(
                arg.get("a_base64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "timing_safe_equal requires `a_base64`".to_string())?,
            )?;
            let b = decode_base64(
                arg.get("b_base64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "timing_safe_equal requires `b_base64`".to_string())?,
            )?;
            if a.len() != b.len() {
                return Ok(Value::Bool(false));
            }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            Ok(Value::Bool(diff == 0))
        }
        other => Err(format!("unknown crypto op `{other}`")),
    }
}

#[cfg(feature = "js")]
fn build_bootstrap_script() -> String {
    let bebox_version_json =
        serde_json::to_string(crate::BEBOX_VERSION).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"
(function() {{
  const __rawHostCall = globalThis.__bebox_host_call;
  const __rawCryptoOp = globalThis.__bebox_crypto_op;
  delete globalThis.__bebox_host_call;
  delete globalThis.__bebox_crypto_op;
  const __beboxVersion = {bebox_version_json};

  function hostCall(op, arg) {{
    const raw = __rawHostCall(op, JSON.stringify(arg === undefined ? null : arg));
    const parsed = JSON.parse(raw);
    if (parsed && parsed.err !== undefined) {{
      throw new Error(String(parsed.err));
    }}
    return parsed ? parsed.ok : null;
  }}

  function cryptoCall(op, arg) {{
    const raw = __rawCryptoOp(op, JSON.stringify(arg));
    const parsed = JSON.parse(raw);
    if (parsed && parsed.err !== undefined) {{
      throw new Error(String(parsed.err));
    }}
    return parsed ? parsed.ok : null;
  }}

  // --- Base64 + UTF-8 helpers ---
  const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_LOOKUP = new Uint8Array(128).fill(255);
  for (let i = 0; i < B64_CHARS.length; i++) B64_LOOKUP[B64_CHARS.charCodeAt(i)] = i;
  B64_LOOKUP[45] = 62; // '-'
  B64_LOOKUP[95] = 63; // '_'

  function bytesToBase64(u8) {{
    let out = "";
    const len = u8.length;
    for (let i = 0; i < len; i += 3) {{
      const b0 = u8[i];
      const b1 = i + 1 < len ? u8[i + 1] : 0;
      const b2 = i + 2 < len ? u8[i + 2] : 0;
      const n = (b0 << 16) | (b1 << 8) | b2;
      out += B64_CHARS[(n >> 18) & 63];
      out += B64_CHARS[(n >> 12) & 63];
      out += i + 1 < len ? B64_CHARS[(n >> 6) & 63] : "=";
      out += i + 2 < len ? B64_CHARS[n & 63] : "=";
    }}
    return out;
  }}

  function base64ToBytes(str) {{
    const s = String(str);
    const out = [];
    let buf = 0;
    let bits = 0;
    for (let i = 0; i < s.length; i++) {{
      const c = s.charCodeAt(i);
      if (c === 61) break; // '='
      if (c === 32 || c === 10 || c === 13 || c === 9) continue;
      const v = c < 128 ? B64_LOOKUP[c] : 255;
      if (v === 255) throw new Error("Invalid base64 character");
      buf = (buf << 6) | v;
      bits += 6;
      if (bits >= 8) {{
        bits -= 8;
        out.push((buf >> bits) & 255);
        buf &= (1 << bits) - 1;
      }}
    }}
    return new Uint8Array(out);
  }}

  function toUint8Array(input) {{
    if (input instanceof Uint8Array) return input;
    if (ArrayBuffer.isView(input)) {{
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }}
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (typeof input === "string") return new TextEncoder().encode(input);
    throw new TypeError("expected Uint8Array, ArrayBuffer, or string");
  }}

  // --- Standard Web Globals ---
  class TextEncoder {{
    constructor() {{ this.encoding = "utf-8"; }}
    encode(str = "") {{
      const s = String(str);
      const out = [];
      for (let i = 0; i < s.length; i++) {{
        let cp = s.charCodeAt(i);
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.length) {{
          const next = s.charCodeAt(i + 1);
          if (next >= 0xDC00 && next <= 0xDFFF) {{
            cp = 0x10000 + ((cp - 0xD800) << 10) + (next - 0xDC00);
            i++;
          }}
        }}
        if (cp < 0x80) {{
          out.push(cp);
        }} else if (cp < 0x800) {{
          out.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
        }} else if (cp < 0x10000) {{
          out.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
        }} else {{
          out.push(
            0xF0 | (cp >> 18),
            0x80 | ((cp >> 12) & 0x3F),
            0x80 | ((cp >> 6) & 0x3F),
            0x80 | (cp & 0x3F)
          );
        }}
      }}
      return new Uint8Array(out);
    }}
  }}

  class TextDecoder {{
    constructor(label = "utf-8") {{ this.encoding = String(label).toLowerCase(); }}
    decode(input) {{
      if (input === undefined || input === null) return "";
      const bytes = toUint8Array(input);
      let out = "";
      let i = 0;
      while (i < bytes.length) {{
        const b0 = bytes[i++];
        if (b0 < 0x80) {{
          out += String.fromCharCode(b0);
        }} else if ((b0 & 0xE0) === 0xC0 && i < bytes.length) {{
          const b1 = bytes[i++];
          out += String.fromCharCode(((b0 & 0x1F) << 6) | (b1 & 0x3F));
        }} else if ((b0 & 0xF0) === 0xE0 && i + 1 < bytes.length) {{
          const b1 = bytes[i++];
          const b2 = bytes[i++];
          out += String.fromCharCode(((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F));
        }} else if ((b0 & 0xF8) === 0xF0 && i + 2 < bytes.length) {{
          const b1 = bytes[i++];
          const b2 = bytes[i++];
          const b3 = bytes[i++];
          let cp = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
          cp -= 0x10000;
          out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
        }} else {{
          out += "\uFFFD";
        }}
      }}
      return out;
    }}
  }}

  function btoa(str) {{
    const s = String(str);
    const bytes = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) {{
      const c = s.charCodeAt(i);
      if (c > 255) throw new Error("btoa: character out of Latin1 range");
      bytes[i] = c;
    }}
    return bytesToBase64(bytes);
  }}

  function atob(str) {{
    const bytes = base64ToBytes(str);
    let out = "";
    for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return out;
  }}

  function safeDecodeURIComponent(str) {{
    try {{
      return decodeURIComponent(str);
    }} catch (_) {{
      return str.replace(/%([0-9A-Fa-f]{{2}})|%/g, (m, hex) => {{
        if (!hex) return m;
        try {{
          return decodeURIComponent(m);
        }} catch (_e) {{
          return m;
        }}
      }});
    }}
  }}

  class URLSearchParams {{
    constructor(init = "") {{
      this._entries = [];
      if (typeof init === "string") {{
        const s = init.startsWith("?") ? init.slice(1) : init;
        if (s.length > 0) {{
          for (const part of s.split("&")) {{
            if (!part) continue;
            const eq = part.indexOf("=");
            const rawK = eq >= 0 ? part.slice(0, eq) : part;
            const rawV = eq >= 0 ? part.slice(eq + 1) : "";
            this._entries.push([
              safeDecodeURIComponent(rawK.replace(/\+/g, " ")),
              safeDecodeURIComponent(rawV.replace(/\+/g, " ")),
            ]);
          }}
        }}
      }} else if (Array.isArray(init)) {{
        for (const pair of init) {{
          this._entries.push([String(pair[0]), String(pair[1])]);
        }}
      }} else if (init && typeof init === "object") {{
        for (const [k, v] of Object.entries(init)) {{
          this._entries.push([String(k), String(v)]);
        }}
      }}
    }}
    append(k, v) {{ this._entries.push([String(k), String(v)]); }}
    delete(k) {{
      const key = String(k);
      this._entries = this._entries.filter(([ek]) => ek !== key);
    }}
    get(k) {{
      const key = String(k);
      for (const [ek, ev] of this._entries) if (ek === key) return ev;
      return null;
    }}
    getAll(k) {{
      const key = String(k);
      return this._entries.filter(([ek]) => ek === key).map(([, ev]) => ev);
    }}
    has(k) {{
      const key = String(k);
      return this._entries.some(([ek]) => ek === key);
    }}
    set(k, v) {{
      const key = String(k);
      const val = String(v);
      let replaced = false;
      const next = [];
      for (const pair of this._entries) {{
        if (pair[0] === key) {{
          if (!replaced) {{
            next.push([key, val]);
            replaced = true;
          }}
        }} else {{
          next.push(pair);
        }}
      }}
      if (!replaced) next.push([key, val]);
      this._entries = next;
    }}
    keys() {{ return this._entries.map(([k]) => k)[Symbol.iterator](); }}
    values() {{ return this._entries.map(([, v]) => v)[Symbol.iterator](); }}
    entries() {{ return this._entries.map(([k, v]) => [k, v])[Symbol.iterator](); }}
    forEach(cb, thisArg) {{
      for (const [k, v] of this._entries) cb.call(thisArg, v, k, this);
    }}
    [Symbol.iterator]() {{ return this.entries(); }}
    toString() {{
      return this._entries
        .map(([k, v]) => encodeURIComponent(k).replace(/%20/g, "+") + "=" + encodeURIComponent(v).replace(/%20/g, "+"))
        .join("&");
    }}
  }}

  class URL {{
    constructor(input, base) {{
      let raw = String(input);
      if (base !== undefined) {{
        const b = base instanceof URL ? base : new URL(String(base));
        if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) {{
          if (raw.startsWith("//")) {{
            raw = b.protocol + raw;
          }} else if (raw.startsWith("/")) {{
            raw = b.origin + raw;
          }} else {{
            const dir = b.pathname.slice(0, b.pathname.lastIndexOf("/") + 1);
            raw = b.origin + dir + raw;
          }}
        }}
      }}
      const m = /^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/.exec(raw);
      if (!m) throw new TypeError("Invalid URL: " + input);
      this.protocol = m[1].toLowerCase();
      const authority = m[2];
      let hostPort = authority;
      this.username = "";
      this.password = "";
      const at = authority.lastIndexOf("@");
      if (at >= 0) {{
        const creds = authority.slice(0, at);
        hostPort = authority.slice(at + 1);
        const col = creds.indexOf(":");
        if (col >= 0) {{
          this.username = creds.slice(0, col);
          this.password = creds.slice(col + 1);
        }} else {{
          this.username = creds;
        }}
      }}
      const colon = hostPort.startsWith("[") ? hostPort.indexOf("]:") : hostPort.lastIndexOf(":");
      if (colon >= 0) {{
        const idx = hostPort.startsWith("[") ? colon + 1 : colon;
        this.hostname = hostPort.slice(0, idx).toLowerCase();
        this.port = hostPort.slice(idx + 1);
      }} else {{
        this.hostname = hostPort.toLowerCase();
        this.port = "";
      }}
      this.host = this.port ? this.hostname + ":" + this.port : this.hostname;
      this.origin = this.protocol + "//" + this.host;
      this.pathname = m[3] || "/";
      this.searchParams = new URLSearchParams(m[4] || "");
      this.hash = m[5] || "";
    }}
    get search() {{
      const s = this.searchParams.toString();
      return s ? "?" + s : "";
    }}
    set search(v) {{
      this.searchParams = new URLSearchParams(String(v));
    }}
    get href() {{
      return this.origin + this.pathname + this.search + this.hash;
    }}
    toString() {{ return this.href; }}
    toJSON() {{ return this.href; }}
  }}

  function structuredClone(val) {{
    if (val === null || typeof val !== "object") return val;
    if (val instanceof Date) return new Date(val.getTime());
    if (val instanceof Uint8Array) return new Uint8Array(val);
    if (Array.isArray(val)) return val.map(structuredClone);
    const out = {{}};
    for (const k of Object.keys(val)) out[k] = structuredClone(val[k]);
    return out;
  }}

  function fillRandomBytes(u8) {{
    let offset = 0;
    while (offset < u8.length) {{
      const take = Math.min(65536, u8.length - offset);
      const b64 = hostCall("rand_bytes", {{ len: take }});
      const chunk = base64ToBytes(b64);
      u8.set(chunk.subarray(0, take), offset);
      offset += take;
    }}
    return u8;
  }}

  const subtleCrypto = Object.freeze({{
    async digest(algorithm, data) {{
      const alg = typeof algorithm === "string" ? algorithm : algorithm && algorithm.name;
      const b64 = cryptoCall("digest", {{ alg: String(alg), data_base64: bytesToBase64(toUint8Array(data)) }});
      return base64ToBytes(b64).buffer;
    }},
    async importKey(format, keyData, algorithm, extractable, usages) {{
      if (format !== "raw") throw new Error("crypto.subtle.importKey only supports `raw` format");
      const name = typeof algorithm === "string" ? algorithm : algorithm && algorithm.name;
      const hash = algorithm && algorithm.hash
        ? (typeof algorithm.hash === "string" ? algorithm.hash : algorithm.hash.name)
        : "SHA-256";
      return Object.freeze({{
        type: "secret",
        extractable: Boolean(extractable),
        algorithm: Object.freeze({{ name: String(name || "HMAC"), hash: Object.freeze({{ name: String(hash) }}) }}),
        usages: Object.freeze(Array.isArray(usages) ? usages.slice() : []),
        _raw_base64: bytesToBase64(toUint8Array(keyData)),
      }});
    }},
    async sign(algorithm, key, data) {{
      const algName = (key && key.algorithm && key.algorithm.hash && key.algorithm.hash.name)
        || (algorithm && algorithm.hash && (typeof algorithm.hash === "string" ? algorithm.hash : algorithm.hash.name))
        || "SHA-256";
      const b64 = cryptoCall("hmac_sign", {{
        alg: String(algName),
        key_base64: key._raw_base64,
        data_base64: bytesToBase64(toUint8Array(data)),
      }});
      return base64ToBytes(b64).buffer;
    }},
    async verify(algorithm, key, signature, data) {{
      const algName = (key && key.algorithm && key.algorithm.hash && key.algorithm.hash.name)
        || (algorithm && algorithm.hash && (typeof algorithm.hash === "string" ? algorithm.hash : algorithm.hash.name))
        || "SHA-256";
      return Boolean(cryptoCall("hmac_verify", {{
        alg: String(algName),
        key_base64: key._raw_base64,
        sig_base64: bytesToBase64(toUint8Array(signature)),
        data_base64: bytesToBase64(toUint8Array(data)),
      }}));
    }},
  }});

  const cryptoObj = Object.freeze({{
    subtle: subtleCrypto,
    getRandomValues(typedArray) {{
      if (!ArrayBuffer.isView(typedArray)) throw new TypeError("expected TypedArray");
      const view = new Uint8Array(typedArray.buffer, typedArray.byteOffset, typedArray.byteLength);
      fillRandomBytes(view);
      return typedArray;
    }},
    randomUUID() {{
      const b = fillRandomBytes(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const hex = [];
      for (let i = 0; i < 16; i++) hex.push(b[i].toString(16).padStart(2, "0"));
      return (
        hex.slice(0, 4).join("") + "-" +
        hex.slice(4, 6).join("") + "-" +
        hex.slice(6, 8).join("") + "-" +
        hex.slice(8, 10).join("") + "-" +
        hex.slice(10, 16).join("")
      );
    }},
    timingSafeEqual(a, b) {{
      return Boolean(cryptoCall("timing_safe_equal", {{
        a_base64: bytesToBase64(toUint8Array(a)),
        b_base64: bytesToBase64(toUint8Array(b)),
      }}));
    }},
  }});

  function fmtConsoleArgs(args) {{
    return args.map((a) => {{
      if (typeof a === "string") return a;
      try {{ return JSON.stringify(a); }} catch (_) {{ return String(a); }}
    }}).join(" ");
  }}

  const consoleObj = Object.freeze({{
    log: (...args) => hostCall("log", {{ level: "info", message: fmtConsoleArgs(args) }}),
    info: (...args) => hostCall("log", {{ level: "info", message: fmtConsoleArgs(args) }}),
    warn: (...args) => hostCall("log", {{ level: "warn", message: fmtConsoleArgs(args) }}),
    error: (...args) => hostCall("log", {{ level: "error", message: fmtConsoleArgs(args) }}),
    debug: (...args) => hostCall("log", {{ level: "debug", message: fmtConsoleArgs(args) }}),
  }});

  function defineLockedGlobal(name, value) {{
    Object.defineProperty(globalThis, name, {{
      value,
      writable: false,
      configurable: false,
      enumerable: true,
    }});
  }}

  defineLockedGlobal("TextEncoder", TextEncoder);
  defineLockedGlobal("TextDecoder", TextDecoder);
  defineLockedGlobal("btoa", btoa);
  defineLockedGlobal("atob", atob);
  defineLockedGlobal("URL", URL);
  defineLockedGlobal("URLSearchParams", URLSearchParams);
  defineLockedGlobal("structuredClone", structuredClone);
  defineLockedGlobal("crypto", cryptoObj);
  defineLockedGlobal("console", consoleObj);
  defineLockedGlobal("defineHandler", (fn) => fn);

  Date.now = function() {{ return hostCall("now_ms", {{}}); }};
  Math.random = function() {{
    const b = fillRandomBytes(new Uint8Array(8));
    const lo = (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
    const hi = (b[4] | (b[5] << 8) | (b[6] << 16)) & 0x1fffff;
    return (hi * 4294967296 + lo) / 9007199254740992;
  }};

  const nowMsFn = () => hostCall("now_ms", {{}});
  const randFn = () => hostCall("rand_u64", {{}});
  const logFn = (level, message) => hostCall("log", {{ level: String(level), message: String(message) }});
  const stateApi = {{
    get: (table, key) => hostCall("state.get", {{ table, key }}),
    list: (table, opts) => {{
      const o = opts || {{}};
      return hostCall("state.list", {{ table, after: o.after !== undefined ? o.after : null, limit: o.limit || 100 }});
    }},
    find: (table, index, value, limit) => hostCall("state.find", {{ table, index, value, limit: limit || 100 }}),
    call: (command, requestId, args) => hostCall("state.call", {{ command, request_id: requestId, args: args || {{}} }}),
    lookup: (requestId) => hostCall("state.lookup", {{ request_id: requestId }}),
  }};
  function parseDurMs(v) {{
    if (v === undefined || v === null) return 0;
    if (typeof v === "number") return Math.max(0, Math.floor(v));
    const s = String(v).trim();
    if (s.endsWith("ms")) return Math.max(0, Math.floor(Number(s.slice(0, -2))));
    if (s.endsWith("s")) return Math.max(0, Math.floor(Number(s.slice(0, -1)) * 1000));
    if (s.endsWith("m")) return Math.max(0, Math.floor(Number(s.slice(0, -1)) * 60000));
    if (s.endsWith("h")) return Math.max(0, Math.floor(Number(s.slice(0, -1)) * 3600000));
    if (s.endsWith("d")) return Math.max(0, Math.floor(Number(s.slice(0, -1)) * 86400000));
    return Math.max(0, Math.floor(Number(s)));
  }}

  const sqlApi = {{
    query: (sql, params) => hostCall("sql.query", {{ sql: String(sql), params: params || [] }}),
    exec: (sql, params) => hostCall("sql.exec", {{ sql: String(sql), params: params || [] }}),
    tx: (fn) => {{
      for (let attempt = 0; attempt < 8; attempt++) {{
        const txId = hostCall("sql.tx.begin", {{}});
        const txHandle = {{
          query: (sql, params) => hostCall("sql.tx.query", {{ tx_id: txId, sql: String(sql), params: params || [] }}),
          exec: (sql, params) => hostCall("sql.tx.query", {{ tx_id: txId, sql: String(sql), params: params || [] }}),
          enqueue: (queue, payload, opts) => {{
            const o = opts || {{}};
            const delayMs = o.delayMs !== undefined ? parseDurMs(o.delayMs) : (o.delay !== undefined ? parseDurMs(o.delay) : 0);
            return hostCall("sql.tx.enqueue", {{
              tx_id: txId,
              queue: String(queue),
              payload: payload !== undefined ? payload : null,
              delay_ms: delayMs,
              dedupe_key: o.dedupeKey || o.dedupe_key || null,
            }});
          }},
        }};
        try {{
          const out = fn(txHandle);
          hostCall("sql.tx.commit", {{ tx_id: txId }});
          return out;
        }} catch (e) {{
          try {{ hostCall("sql.tx.rollback", {{ tx_id: txId }}); }} catch (_) {{}}
          const msg = String(e && e.message ? e.message : e).toLowerCase();
          if (msg.includes("[ssi_conflict]") && attempt < 7) {{
            continue;
          }}
          throw e;
        }}
      }}
    }},
  }};
  const jobsApi = {{
    enqueue: (queue, payload, opts) => {{
      const o = opts || {{}};
      const delayMs = o.delayMs !== undefined ? parseDurMs(o.delayMs) : (o.delay !== undefined ? parseDurMs(o.delay) : 0);
      return hostCall("jobs.enqueue", {{
        queue: String(queue),
        payload: payload !== undefined ? payload : null,
        delay_ms: delayMs,
        dedupe_key: o.dedupeKey || o.dedupe_key || null,
      }});
    }},
    get: (id) => hostCall("jobs.get", {{ id: String(id) }}),
    cancel: (id) => hostCall("jobs.cancel", {{ id: String(id) }}),
  }};
  const workflowsApi = {{
    start: (name, input, opts) => {{
      const o = opts || {{}};
      return hostCall("workflows.start", {{
        name: String(name),
        input: input !== undefined ? input : null,
        id: o.id || o.runId || null,
      }});
    }},
    get: (id) => hostCall("workflows.get", {{ id: String(id) }}),
    signal: (id, event, payload) => hostCall("workflows.signal", {{
      id: String(id),
      event: String(event),
      payload: payload !== undefined ? payload : null,
    }}),
    cancel: (id) => hostCall("workflows.cancel", {{ id: String(id) }}),
  }};
  const workflowApi = {{
    sleep: (step, duration) => hostCall("workflow.sleep", {{
      step: String(step),
      duration_ms: parseDurMs(duration),
    }}),
    waitEvent: (event, opts) => {{
      const o = opts || {{}};
      const hasTimeout = o.timeoutMs !== undefined || o.timeout !== undefined;
      const timeoutMs = o.timeoutMs !== undefined ? parseDurMs(o.timeoutMs) : (o.timeout !== undefined ? parseDurMs(o.timeout) : null);
      return hostCall("workflow.wait_event", {{
        event: String(event),
        timeout_ms: hasTimeout ? timeoutMs : null,
      }});
    }},
  }};

  function normalizeOutboundReq(service, method, path, opts) {{
    let svc = service;
    let meth = method;
    let p = path;
    let o = opts || {{}};
    if (service && typeof service === "object") {{
      svc = service.service;
      meth = service.method || "GET";
      p = service.path || "/";
      o = service;
    }}
    const req = {{
      service: String(svc || ""),
      method: String(meth || "GET"),
      path: String(p || "/"),
      headers: o.headers || {{}},
      body: null,
    }};
    if (o.bytes !== undefined && o.bytes !== null) {{
      req.body_base64 = bytesToBase64(toUint8Array(o.bytes));
    }} else if (o.body_base64 !== undefined && o.body_base64 !== null) {{
      req.body_base64 = String(o.body_base64);
    }} else if (o.bodyText !== undefined && o.bodyText !== null) {{
      req.body_text = String(o.bodyText);
    }} else if (o.body_text !== undefined && o.body_text !== null) {{
      req.body_text = String(o.body_text);
    }} else if (o.body !== undefined) {{
      if (o.body instanceof Uint8Array || o.body instanceof ArrayBuffer || ArrayBuffer.isView(o.body)) {{
        req.body_base64 = bytesToBase64(toUint8Array(o.body));
      }} else {{
        req.body = o.body;
      }}
    }}
    return req;
  }}

  function wrapOutboundResp(resp) {{
    if (resp && resp.body_base64) {{
      Object.defineProperty(resp, "bytes", {{
        get() {{ return base64ToBytes(resp.body_base64); }},
        enumerable: true,
        configurable: true,
      }});
    }}
    return resp;
  }}

  const fetchFn = (service, method, path, opts) => {{
    return wrapOutboundResp(hostCall("fetch", normalizeOutboundReq(service, method, path, opts)));
  }};
  const fetchAllFn = (requests) => {{
    const norm = (Array.isArray(requests) ? requests : []).map((r) =>
      normalizeOutboundReq(r.service, r.method, r.path, r)
    );
    return hostCall("fetch_all", {{ requests: norm }}).map(wrapOutboundResp);
  }};
  const fetchStreamFn = (service, method, path, opts, onChunk) => {{
    const meta = hostCall("fetch.stream.open", normalizeOutboundReq(service, method, path, opts));
    const streamId = meta.stream_id;
    const decoder = new TextDecoder();
    const handle = {{
      status: meta.status,
      headers: meta.headers || {{}},
      read(maxBytes = 65536) {{
        const res = hostCall("fetch.stream.read", {{ stream_id: streamId, max_bytes: maxBytes }});
        if (!res || res.done) return null;
        return base64ToBytes(res.chunk_base64);
      }},
      readText(maxBytes = 65536) {{
        const chunk = this.read(maxBytes);
        return chunk === null ? null : decoder.decode(chunk);
      }},
      close() {{ hostCall("fetch.stream.close", {{ stream_id: streamId }}); }},
      [Symbol.iterator]() {{
        return {{
          next() {{
            const chunk = handle.read();
            if (chunk === null) {{
              handle.close();
              return {{ done: true, value: undefined }};
            }}
            return {{ done: false, value: chunk }};
          }},
        }};
      }},
    }};
    if (typeof onChunk === "function") {{
      try {{
        while (true) {{
          const chunk = handle.read();
          if (chunk === null) break;
          onChunk(chunk, decoder.decode(chunk));
        }}
      }} finally {{
        handle.close();
      }}
      return {{ status: handle.status, headers: handle.headers }};
    }}
    return handle;
  }};

  const streamApi = Object.freeze({{
    start: (status = 200, headers = {{}}) => hostCall("stream.start", {{ status, headers }}),
    sse: (headers = {{}}) => hostCall("stream.start", {{
      status: 200,
      headers: Object.assign({{
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
      }}, headers || {{}}),
    }}),
    write: (chunk) => {{
      if (chunk instanceof Uint8Array || chunk instanceof ArrayBuffer || ArrayBuffer.isView(chunk)) {{
        return hostCall("stream.write", {{ chunk_base64: bytesToBase64(toUint8Array(chunk)) }});
      }}
      return hostCall("stream.write", {{ chunk: String(chunk) }});
    }},
    event: (eventName, data) => {{
      const payload = typeof data === "string" ? data : JSON.stringify(data);
      const prefix = eventName ? ("event: " + String(eventName) + "\n") : "";
      const body = payload.split("\n").map((l) => "data: " + l).join("\n");
      return hostCall("stream.write", {{ chunk: prefix + body + "\n\n" }});
    }},
    close: () => hostCall("stream.close", {{}}),
  }});

  const blobsApi = {{
    put: (bucket, key, data, opts) => {{
      const o = typeof opts === "string" ? {{ contentType: opts }} : (opts || {{}});
      const bytes = toUint8Array(data);
      const res = hostCall("blobs.put", {{
        bucket: String(bucket),
        key: String(key),
        data_base64: bytesToBase64(bytes),
        content_type: o.contentType || o.content_type || null,
      }});
      if (res && res.content_type !== undefined) res.contentType = res.content_type;
      return res;
    }},
    get: (bucket, key) => {{
      const res = hostCall("blobs.get", {{ bucket: String(bucket), key: String(key) }});
      if (!res) return null;
      let cachedBytes = null;
      const obj = {{
        bucket: res.bucket,
        key: res.key,
        size: res.size,
        contentType: res.content_type || "application/octet-stream",
        content_type: res.content_type || "application/octet-stream",
        body_base64: res.body_base64,
        get bytes() {{
          if (cachedBytes === null) cachedBytes = base64ToBytes(res.body_base64);
          return cachedBytes;
        }},
        text() {{
          return new TextDecoder().decode(this.bytes);
        }},
        json() {{
          return JSON.parse(this.text());
        }},
      }};
      return obj;
    }},
    head: (bucket, key) => {{
      const res = hostCall("blobs.head", {{ bucket: String(bucket), key: String(key) }});
      if (res && res.content_type !== undefined) res.contentType = res.content_type;
      return res;
    }},
    delete: (bucket, key) => Boolean(hostCall("blobs.delete", {{ bucket: String(bucket), key: String(key) }})),
    list: (bucket, prefix = "") => hostCall("blobs.list", {{ bucket: String(bucket), prefix: String(prefix || "") }}),
    presign: (bucket, method, key, expiresInSecs = 300) => hostCall("blobs.presign", {{
      bucket: String(bucket),
      method: String(method || "GET"),
      key: String(key),
      expires_in_secs: Math.max(1, Math.floor(Number(expiresInSecs || 300))),
    }}),
    presignGet: (bucket, key, expiresInSecs = 300) => hostCall("blobs.presign", {{
      bucket: String(bucket),
      method: "GET",
      key: String(key),
      expires_in_secs: Math.max(1, Math.floor(Number(expiresInSecs || 300))),
    }}),
    presignPut: (bucket, key, expiresInSecs = 300) => hostCall("blobs.presign", {{
      bucket: String(bucket),
      method: "PUT",
      key: String(key),
      expires_in_secs: Math.max(1, Math.floor(Number(expiresInSecs || 300))),
    }}),
  }};

  function indexOfBytes(haystack, needle, fromIndex) {{
    const hLen = haystack.length;
    const nLen = needle.length;
    if (nLen === 0) return fromIndex;
    outer: for (let i = fromIndex; i <= hLen - nLen; i++) {{
      for (let j = 0; j < nLen; j++) {{
        if (haystack[i + j] !== needle[j]) continue outer;
      }}
      return i;
    }}
    return -1;
  }}

  function parseHeaderParams(raw) {{
    const out = Object.create(null);
    let i = 0;
    const n = raw.length;
    // Skip main media-type / disposition token before first unquoted `;`.
    while (i < n && raw[i] !== ";") i++;
    while (i < n) {{
      if (raw[i] === ";") i++;
      while (i < n && (raw[i] === " " || raw[i] === "\t")) i++;
      const kStart = i;
      while (i < n && raw[i] !== "=" && raw[i] !== ";") i++;
      if (i >= n || raw[i] !== "=") continue;
      const k = raw.slice(kStart, i).trim().toLowerCase();
      i++; // skip `=`
      while (i < n && (raw[i] === " " || raw[i] === "\t")) i++;
      let v = "";
      if (i < n && raw[i] === '"') {{
        i++; // skip opening quote
        while (i < n && raw[i] !== '"') {{
          if (raw[i] === "\\" && i + 1 < n) {{
            i++;
          }}
          v += raw[i++];
        }}
        if (i < n && raw[i] === '"') i++;
        while (i < n && raw[i] !== ";") i++;
      }} else {{
        const vStart = i;
        while (i < n && raw[i] !== ";") i++;
        v = raw.slice(vStart, i).trim();
      }}
      if (k) out[k] = v;
    }}
    return out;
  }}

  function isValidBoundaryTerminator(buf, pos) {{
    if (pos >= buf.length) return true;
    // Closing `--`
    if (pos + 1 < buf.length && buf[pos] === 45 && buf[pos + 1] === 45) return true;
    // Optional linear whitespace before CRLF/LF (RFC 2046)
    let j = pos;
    while (j < buf.length && (buf[j] === 32 || buf[j] === 9)) j++;
    if (j + 1 < buf.length && buf[j] === 13 && buf[j + 1] === 10) return true;
    if (j < buf.length && buf[j] === 10) return true;
    return false;
  }}

  function findBoundary(haystack, delim, fromIndex) {{
    let idx = indexOfBytes(haystack, delim, fromIndex);
    while (idx >= 0) {{
      if (isValidBoundaryTerminator(haystack, idx + delim.length)) {{
        return idx;
      }}
      idx = indexOfBytes(haystack, delim, idx + 1);
    }}
    return -1;
  }}

  function parseRequestFormData(reqObj) {{
    const headers = reqObj.headers || {{}};
    let contentType = "";
    for (const k of Object.keys(headers)) {{
      if (k.toLowerCase() === "content-type") {{
        contentType = String(headers[k] || "");
        break;
      }}
    }}
    const lowerCt = contentType.toLowerCase();
    const fields = Object.create(null);
    const allEntries = [];
    const files = [];

    function makeResult() {{
      return {{
        fields,
        files,
        get(name) {{
          const key = String(name);
          for (const [k, v] of allEntries) if (k === key) return v;
          return null;
        }},
        getAll(name) {{
          const key = String(name);
          return allEntries.filter(([k]) => k === key).map(([, v]) => v);
        }},
        getFile(name) {{
          const key = String(name);
          for (const f of files) if (f.name === key) return f;
          return null;
        }},
        entries() {{
          return allEntries.slice();
        }},
      }};
    }}

    if (lowerCt.includes("application/x-www-form-urlencoded")) {{
      const params = new URLSearchParams(reqObj.rawBodyText());
      for (const [k, v] of params.entries()) {{
        fields[k] = v;
        allEntries.push([k, v]);
      }}
      return makeResult();
    }}

    if (!lowerCt.includes("multipart/form-data")) {{
      throw new Error("req.formData() requires Content-Type: multipart/form-data or application/x-www-form-urlencoded");
    }}
    const ctParams = parseHeaderParams(contentType);
    const boundary = ctParams.boundary;
    if (!boundary) {{
      throw new Error("multipart/form-data Content-Type missing boundary parameter");
    }}

    const raw = reqObj.rawBody;
    const enc = new TextEncoder();
    const dec = new TextDecoder();
    const delim = enc.encode("--" + boundary);
    const crlfcrlf = new Uint8Array([13, 10, 13, 10]);
    const lflf = new Uint8Array([10, 10]);

    let pos = findBoundary(raw, delim, 0);
    if (pos < 0) return makeResult();

    while (pos >= 0) {{
      pos += delim.length;
      if (pos + 1 < raw.length && raw[pos] === 45 && raw[pos + 1] === 45) {{
        break; // closing `--`
      }}
      while (pos < raw.length && (raw[pos] === 32 || raw[pos] === 9)) pos++;
      if (pos + 1 < raw.length && raw[pos] === 13 && raw[pos + 1] === 10) {{
        pos += 2;
      }} else if (pos < raw.length && raw[pos] === 10) {{
        pos += 1;
      }} else {{
        break;
      }}

      const nextDelim = findBoundary(raw, delim, pos);
      if (nextDelim < 0) break;

      let partEnd = nextDelim;
      if (partEnd >= 2 && raw[partEnd - 2] === 13 && raw[partEnd - 1] === 10) {{
        partEnd -= 2;
      }} else if (partEnd >= 1 && raw[partEnd - 1] === 10) {{
        partEnd -= 1;
      }}

      let headerEnd = indexOfBytes(raw, crlfcrlf, pos);
      let bodyStart = headerEnd >= 0 ? headerEnd + 4 : -1;
      if (headerEnd < 0 || headerEnd >= partEnd) {{
        headerEnd = indexOfBytes(raw, lflf, pos);
        bodyStart = headerEnd >= 0 ? headerEnd + 2 : -1;
      }}
      if (headerEnd >= 0 && bodyStart <= partEnd) {{
        const headerText = dec.decode(raw.subarray(pos, headerEnd));
        const partHeaders = Object.create(null);
        for (const line of headerText.split(/\r?\n/)) {{
          const colon = line.indexOf(":");
          if (colon > 0) {{
            partHeaders[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
          }}
        }}
        const disp = partHeaders["content-disposition"] || "";
        const dispParams = parseHeaderParams(disp);
        const fieldName = dispParams.name || "";
        const partBytes = raw.slice(bodyStart, partEnd);
        if (dispParams.filename !== undefined) {{
          const fileObj = {{
            name: fieldName,
            filename: dispParams.filename,
            contentType: partHeaders["content-type"] || "application/octet-stream",
            size: partBytes.length,
            bytes: partBytes,
            text() {{ return dec.decode(this.bytes); }},
            base64() {{ return bytesToBase64(this.bytes); }},
          }};
          files.push(fileObj);
          allEntries.push([fieldName, fileObj]);
        }} else {{
          const val = dec.decode(partBytes);
          fields[fieldName] = val;
          allEntries.push([fieldName, val]);
        }}
      }}
      pos = nextDelim;
    }}

    return makeResult();
  }}

  function normalizeWsPayload(data) {{
    if (data instanceof Uint8Array || data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {{
      return {{ is_binary: true, data: bytesToBase64(toUint8Array(data)) }};
    }}
    return {{ is_binary: false, data: data === undefined ? null : data }};
  }}

  const wsApi = {{
    send: (data) => {{
      const p = normalizeWsPayload(data);
      return Boolean(hostCall("ws.send", {{ conn_id: null, data: p.data, is_binary: p.is_binary }}));
    }},
    sendTo: (connId, data) => {{
      const p = normalizeWsPayload(data);
      return Boolean(hostCall("ws.send", {{ conn_id: String(connId), data: p.data, is_binary: p.is_binary }}));
    }},
    broadcast: (room, data, opts) => {{
      const o = opts || {{}};
      const p = normalizeWsPayload(data);
      return Number(hostCall("ws.broadcast", {{
        room: String(room),
        data: p.data,
        is_binary: p.is_binary,
        exclude_self: Boolean(o.excludeSelf || o.exclude_self),
      }}));
    }},
    join: (room) => Boolean(hostCall("ws.join", {{ room: String(room) }})),
    leave: (room) => Boolean(hostCall("ws.leave", {{ room: String(room) }})),
    close: (code = 1000, reason = "") => Boolean(hostCall("ws.close", {{
      code: Math.max(1000, Math.floor(Number(code || 1000))),
      reason: String(reason || ""),
    }})),
  }};

  const callFn = (name, args) => hostCall("call", {{ name, args: args || {{}} }});
  const multiCommitFn = (stateCommand, requestId, stateArgs, sql, sqlParams) =>
    hostCall("multi_commit", {{
      state_command: String(stateCommand),
      request_id: requestId,
      state_args: stateArgs || {{}},
      sql: String(sql),
      sql_params: sqlParams || [],
    }});

  let exported = null;
  const resolvedHandlers = Object.create(null);

  globalThis.__bebox_bind_exports = function(ns) {{
    exported = ns;
  }};

  function resolveExport(name) {{
    let fn = resolvedHandlers[name];
    if (typeof fn === "function") return fn;
    if (exported && typeof exported === "object") {{
      fn = exported[name];
      if (typeof fn !== "function" && name === "default") {{
        fn = typeof exported.default === "function" ? exported.default : exported.handler;
      }}
      if (typeof fn !== "function" && typeof exported.default === "object" && exported.default !== null) {{
        fn = exported.default[name];
      }}
    }}
    if (typeof fn !== "function" && typeof exported === "function") {{
      fn = exported;
    }}
    if (typeof fn === "function") {{
      resolvedHandlers[name] = fn;
    }}
    return fn;
  }}

  function serializeHandlerOutput(out) {{
    if (out === undefined || out === null) {{
      return '{{"status":204}}';
    }}
    if (typeof out === "object" && ("status" in out || "json" in out || "text" in out || "bytes" in out || "body_base64" in out)) {{
      let b64 = null;
      if (out.bytes !== undefined && out.bytes !== null) {{
        b64 = bytesToBase64(toUint8Array(out.bytes));
      }} else if (out.body_base64 !== undefined && out.body_base64 !== null) {{
        b64 = String(out.body_base64);
      }}
      return JSON.stringify({{
        status: out.status || 200,
        headers: out.headers || {{}},
        json: out.json !== undefined ? out.json : null,
        text: out.text !== undefined ? String(out.text) : null,
        body_base64: b64,
      }});
    }}
    return JSON.stringify({{ status: 200, headers: {{}}, json: out }});
  }}

  Object.defineProperty(globalThis, "__bebox_dispatch", {{
    value: function(__handlerName, __reqJson) {{
      const fn = resolveExport(__handlerName);
      if (typeof fn !== "function") {{
        throw new Error("handler export `" + __handlerName + "` not found in module");
      }}
      const __req = JSON.parse(__reqJson);
      if (__req.raw_body_base64) {{
        let cachedRaw = null;
        Object.defineProperty(__req, "rawBody", {{
          get() {{
            if (cachedRaw === null) cachedRaw = base64ToBytes(__req.raw_body_base64);
            return cachedRaw;
          }},
          enumerable: true,
          configurable: true,
        }});
        __req.rawBodyText = function() {{
          return new TextDecoder().decode(this.rawBody);
        }};
      }} else {{
        __req.rawBody = new Uint8Array(0);
        __req.rawBodyText = function() {{ return ""; }};
      }}
      let cachedFormData = null;
      __req.formData = function() {{
        if (cachedFormData === null) cachedFormData = parseRequestFormData(__req);
        return cachedFormData;
      }};
      const __ctx = Object.freeze({{
        requestId: __req.request_id,
        version: __beboxVersion,
        auth: __req.auth,
        nowMs: nowMsFn,
        rand: randFn,
        log: logFn,
        state: stateApi,
        sql: sqlApi,
        blobs: blobsApi,
        ws: wsApi,
        jobs: jobsApi,
        workflows: workflowsApi,
        workflow: workflowApi,
        multiCommit: multiCommitFn,
        fetch: fetchFn,
        fetchAll: fetchAllFn,
        fetchStream: fetchStreamFn,
        stream: streamApi,
        call: callFn,
        journal: (step, stepFn) => {{
          const stepKey = String(step);
          const cached = hostCall("journal.get", {{ request_id: __req.request_id, step: stepKey }});
          if (cached && cached.hit) {{
            return cached.value;
          }}
          const val = stepFn();
          hostCall("journal.put", {{ request_id: __req.request_id, step: stepKey, value: val }});
          return val;
        }},
      }});

      const out = fn(__req, __ctx);
      if (out && typeof out === "object" && typeof out.then === "function") {{
        return out.then(serializeHandlerOutput);
      }}
      return serializeHandlerOutput(out);
    }},
    writable: false,
    configurable: false,
    enumerable: false,
  }});

  globalThis.__bebox_freeze_intrinsics = function() {{
    Object.freeze(stateApi);
    Object.freeze(sqlApi);
    Object.freeze(blobsApi);
    Object.freeze(wsApi);
    Object.freeze(jobsApi);
    Object.freeze(workflowsApi);
    Object.freeze(workflowApi);
    Object.freeze(Object.prototype);
    Object.freeze(Array.prototype);
    Object.freeze(Function.prototype);
    Object.freeze(String.prototype);
    Object.freeze(Number.prototype);
    Object.freeze(RegExp.prototype);
    Object.freeze(Promise.prototype);
    Object.freeze(Uint8Array.prototype);
    Object.freeze(Error.prototype);
    Object.freeze(Map.prototype);
    Object.freeze(Set.prototype);
    Object.freeze(JSON);
    Object.freeze(Math);
    Object.freeze(Date);
  }};
}})();
"#
    )
}
