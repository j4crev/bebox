//! Tier 1B in-process JavaScript/TypeScript handler runtime powered by embedded
//! QuickJS-NG (`rquickjs`).
//!
//! Feature-gated:
//! - `js`: embeds QuickJS-NG (~1 MB).
//! - `ts-compiler`: embeds pure-Rust `oxc` to transpile `.ts`/`.mts` on load.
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
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "js")]
use std::sync::{Mutex, RwLock};
#[cfg(feature = "js")]
use std::time::{Duration, Instant};

#[cfg(feature = "js")]
use bebox_abi::dispatch_host_op;
use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};
#[cfg(feature = "js")]
use rquickjs::{Context, Function, Runtime};
#[cfg(feature = "js")]
use serde_json::{Value, json};

#[cfg(feature = "ts-compiler")]
use crate::ts::transpile_ts;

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
}

#[cfg(feature = "js")]
struct LoadedJsModule {
    init_script: String,
    pool: Mutex<Vec<PooledIsolate>>,
}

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
    modules: RwLock<HashMap<String, Arc<LoadedJsModule>>>,
}

impl JsHandlerRuntime {
    pub fn new(config: JsHandlerConfig) -> Self {
        #[cfg(feature = "js")]
        {
            Self {
                config,
                modules: RwLock::new(HashMap::new()),
            }
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = config;
            Self {}
        }
    }

    /// Registers a `.js`, `.mjs`, `.ts`, or `.mts` handler file, transpiling
    /// TypeScript once at load time (or accepting build-time pre-transpiled JS).
    pub fn register_source(&self, path: &str, source: String) -> Result<(), String> {
        #[cfg(feature = "js")]
        {
            let js_source = if source.starts_with(PRECOMPILED_JS_HEADER) {
                source
            } else if path.ends_with(".ts") || path.ends_with(".mts") {
                #[cfg(feature = "ts-compiler")]
                {
                    transpile_ts(path, &source)?
                }
                #[cfg(not(feature = "ts-compiler"))]
                {
                    return Err(format!(
                        "TypeScript handler `{path}` was not pre-transpiled, and this slim binary was built without `ts-compiler`"
                    ));
                }
            } else {
                source
            };
            let normalized = normalize_esm_exports(&js_source);
            let init_script = build_module_init_script(&normalized);
            self.modules.write().unwrap().insert(
                path.to_string(),
                Arc::new(LoadedJsModule {
                    init_script,
                    pool: Mutex::new(Vec::new()),
                }),
            );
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
            self.modules.read().unwrap().contains_key(path)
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
        init_script: &str,
        initial_host: Option<Arc<dyn BoxHost>>,
    ) -> Result<PooledIsolate, String> {
        let rt = Runtime::new().map_err(|e| format!("QuickJS runtime init failed: {e}"))?;
        rt.set_memory_limit(self.config.memory_limit_bytes);
        rt.set_max_stack_size(self.config.max_stack_bytes);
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

            globals
                .set("__bebox_host_call", bridge)
                .map_err(|e| format!("failed to register host bridge: {e}"))?;

            if let Err(e) = js.eval::<(), _>(init_script) {
                let detail = js
                    .catch()
                    .as_exception()
                    .map(|ex| format!("{ex}"))
                    .unwrap_or_else(|| e.to_string());
                return Err(format!("JS module `{module_path}` init failed: {detail}"));
            }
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
        self.invoke_with_pool(module_path, handler_name, req, host, None)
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
        #[cfg(feature = "js")]
        {
            const MAX_BRANCH_POOLED_ISOLATES: usize = 4;

            let loaded = self
                .modules
                .read()
                .unwrap()
                .get(module_path)
                .cloned()
                .ok_or_else(|| format!("JS/TS handler `{module_path}` not loaded"))?;

            let req_json = serde_json::to_string(req).map_err(|e| e.to_string())?;

            let popped = match branch_pool {
                Some((ver, bp)) => bp
                    .pools
                    .lock()
                    .unwrap()
                    .get_mut(&(ver, module_path.to_string()))
                    .and_then(Vec::pop),
                None => loaded.pool.lock().unwrap().pop(),
            };
            let mut isolate = match popped {
                Some(iso) => {
                    *iso.host_slot.lock().unwrap() = Some(host);
                    iso
                }
                None => self.create_isolate(module_path, &loaded.init_script, Some(host))?,
            };

            let call_res: Result<String, String> = {
                let call_dl = isolate
                    .epoch
                    .elapsed()
                    .saturating_add(Duration::from_millis(self.config.max_exec_ms.max(10)))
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
                    match dispatch.call::<(&str, &str), String>((handler_name, &req_json)) {
                        Ok(s) => Ok(s),
                        Err(e) => {
                            let detail = js
                                .catch()
                                .as_exception()
                                .map(|ex| format!("{ex}"))
                                .unwrap_or_else(|| e.to_string());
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
                            let entry = pools.entry((ver, module_path.to_string())).or_default();
                            if entry.len() < cap {
                                entry.push(isolate);
                            }
                        }
                        None => {
                            let mut pool = loaded.pool.lock().unwrap();
                            if pool.len() < self.config.max_pooled_isolates {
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
            let _ = (req, host, branch_pool);
            Err(format!(
                "cannot invoke `{module_path}#{handler_name}`: binary was built without `js` feature"
            ))
        }
    }
}

#[cfg(feature = "js")]
fn build_module_init_script(transformed: &str) -> String {
    let bebox_version_json =
        serde_json::to_string(crate::BEBOX_VERSION).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"
(function() {{
  const __rawHostCall = globalThis.__bebox_host_call;
  delete globalThis.__bebox_host_call;
  const __beboxVersion = {bebox_version_json};

  function hostCall(op, arg) {{
    const raw = __rawHostCall(op, JSON.stringify(arg === undefined ? null : arg));
    const parsed = JSON.parse(raw);
    if (parsed && parsed.err !== undefined) {{
      throw new Error(String(parsed.err));
    }}
    return parsed ? parsed.ok : null;
  }}

  Date.now = function() {{ return hostCall("now_ms", {{}}); }};
  Math.random = function() {{
    const n = hostCall("rand_u64", {{}});
    return (n % 9007199254740991) / 9007199254740991;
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
          if (msg.includes("conflict") && attempt < 7) {{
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
  const fetchFn = (service, method, path, opts) => {{
    const o = opts || {{}};
    return hostCall("fetch", {{
      service,
      method,
      path,
      headers: o.headers || {{}},
      body: o.body !== undefined ? o.body : null,
    }});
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

  const exports = {{}};
  const module = {{ exports }};
  const defineHandler = (fn) => fn;

  {transformed}

  const exported = module.exports || exports;
  const resolvedHandlers = Object.create(null);

  function resolveExport(name) {{
    let fn = resolvedHandlers[name];
    if (typeof fn === "function") return fn;
    fn = exported[name];
    if (typeof fn !== "function" && name === "default") {{
      fn = typeof exported === "function" ? exported : exported.handler;
    }}
    if (typeof fn !== "function" && typeof exported === "function") {{
      fn = exported;
    }}
    if (typeof fn === "function") {{
      resolvedHandlers[name] = fn;
    }}
    return fn;
  }}

  Object.defineProperty(globalThis, "__bebox_dispatch", {{
    value: function(__handlerName, __reqJson) {{
      const fn = resolveExport(__handlerName);
      if (typeof fn !== "function") {{
        throw new Error("handler export `" + __handlerName + "` not found in module");
      }}
      const __req = JSON.parse(__reqJson);
      const __ctx = Object.freeze({{
        requestId: __req.request_id,
        version: __beboxVersion,
        auth: __req.auth,
        nowMs: nowMsFn,
        rand: randFn,
        log: logFn,
        state: stateApi,
        sql: sqlApi,
        jobs: jobsApi,
        workflows: workflowsApi,
        workflow: workflowApi,
        multiCommit: multiCommitFn,
        fetch: fetchFn,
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
      if (out === undefined || out === null) {{
        return '{{"status":204}}';
      }}
      if (typeof out === "object" && ("status" in out || "json" in out || "text" in out)) {{
        return JSON.stringify({{
          status: out.status || 200,
          headers: out.headers || {{}},
          json: out.json !== undefined ? out.json : null,
          text: out.text !== undefined ? String(out.text) : null,
        }});
      }}
      return JSON.stringify({{ status: 200, headers: {{}}, json: out }});
    }},
    writable: false,
    configurable: false,
    enumerable: false,
  }});

  Object.freeze(stateApi);
  Object.freeze(sqlApi);
  Object.freeze(Object.prototype);
  Object.freeze(Array.prototype);
  Object.freeze(Function.prototype);
  Object.freeze(String.prototype);
  Object.freeze(RegExp.prototype);
  Object.freeze(Promise.prototype);
  Object.freeze(JSON);
  Object.freeze(Math);
  Object.freeze(Date);
}})();
"#
    )
}

#[cfg(feature = "js")]
fn normalize_esm_exports(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 128);
    let mut exported_names: Vec<String> = Vec::new();

    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("import ") && trimmed.contains("@bebox/sdk") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("export function ") {
            if let Some(name) = rest.split('(').next().map(str::trim)
                && !name.is_empty()
            {
                exported_names.push(name.to_string());
            }
            out.push_str("function ");
            out.push_str(rest);
            out.push('\n');
        } else if let Some(rest) = trimmed.strip_prefix("export const ") {
            if let Some(name) = rest.split('=').next().map(str::trim)
                && !name.is_empty()
            {
                exported_names.push(name.to_string());
            }
            out.push_str("const ");
            out.push_str(rest);
            out.push('\n');
        } else if let Some(rest) = trimmed.strip_prefix("export default ") {
            out.push_str("module.exports.default = ");
            out.push_str(rest);
            out.push('\n');
        } else if let Some(rest) = trimmed.strip_prefix("export {") {
            if let Some(inner) = rest.split('}').next() {
                for item in inner.split(',') {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    if let Some((orig, alias)) = item.split_once(" as ") {
                        out.push_str(&format!("exports.{} = {};\n", alias.trim(), orig.trim()));
                    } else {
                        exported_names.push(item.to_string());
                    }
                }
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    for name in exported_names {
        out.push_str(&format!("exports.{name} = {name};\n"));
    }
    out
}
