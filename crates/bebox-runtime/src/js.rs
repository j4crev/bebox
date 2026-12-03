//! Tier 1B in-process JavaScript/TypeScript handler runtime powered by embedded
//! QuickJS-NG (`rquickjs`).
//!
//! Feature-gated:
//! - `js`: embeds QuickJS-NG (~1 MB).
//! - `ts-compiler`: embeds pure-Rust `oxc` to transpile `.ts`/`.mts` on load.
//!   Slim `boxc` binaries disable `ts-compiler` and embed pre-transpiled JS
//!   prefixed with [`PRECOMPILED_JS_HEADER`].

#[cfg(feature = "js")]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "js")]
use std::sync::RwLock;

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};
#[cfg(feature = "js")]
use bebox_abi::dispatch_host_op;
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
}

impl Default for JsHandlerConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: 16 * 1024 * 1024,
            max_stack_bytes: 1024 * 1024,
        }
    }
}

/// Manages in-process QuickJS handler source modules.
pub struct JsHandlerRuntime {
    #[cfg(feature = "js")]
    config: JsHandlerConfig,
    #[cfg(feature = "js")]
    sources: RwLock<HashMap<String, String>>,
}

impl JsHandlerRuntime {
    pub fn new(config: JsHandlerConfig) -> Self {
        #[cfg(feature = "js")]
        {
            Self {
                config,
                sources: RwLock::new(HashMap::new()),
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
            self.sources
                .write()
                .unwrap()
                .insert(path.to_string(), normalized);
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
            self.sources.read().unwrap().contains_key(path)
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = path;
            false
        }
    }

    /// Executes `handler_name` exported by `module_path` inside a fresh,
    /// deterministic QuickJS isolate wired directly to `host`.
    pub fn invoke(
        &self,
        module_path: &str,
        handler_name: &str,
        req: &HandlerRequest,
        host: Arc<dyn BoxHost>,
    ) -> Result<HandlerResponse, String> {
        #[cfg(feature = "js")]
        {
            let transformed = self
                .sources
                .read()
                .unwrap()
                .get(module_path)
                .cloned()
                .ok_or_else(|| format!("JS/TS handler `{module_path}` not loaded"))?;

            let rt = Runtime::new().map_err(|e| format!("QuickJS runtime init failed: {e}"))?;
            rt.set_memory_limit(self.config.memory_limit_bytes);
            rt.set_max_stack_size(self.config.max_stack_bytes);
            let ctx =
                Context::full(&rt).map_err(|e| format!("QuickJS context init failed: {e}"))?;

            let req_json = serde_json::to_string(req).map_err(|e| e.to_string())?;
            let handler_json = serde_json::to_string(handler_name).map_err(|e| e.to_string())?;
            let host_for_js = Arc::clone(&host);

            let result_str: String = ctx.with(|js| -> Result<String, String> {
                let globals = js.globals();
                let bridge =
                    Function::new(js.clone(), move |op: String, arg_json: String| -> String {
                        let arg_val: Value =
                            serde_json::from_str(&arg_json).unwrap_or(Value::Null);
                        let out = match dispatch_host_op(host_for_js.as_ref(), &op, &arg_val) {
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

                let script = format!(
                    r#"
(function() {{
  function hostCall(op, arg) {{
    const raw = __bebox_host_call(op, JSON.stringify(arg === undefined ? null : arg));
    const parsed = JSON.parse(raw);
    if (parsed && parsed.err !== undefined) {{
      throw new Error(String(parsed.err));
    }}
    return parsed ? parsed.ok : null;
  }}

  const __req = {req_json};
  const __handlerName = {handler_json};

  Date.now = function() {{ return hostCall("now_ms", {{}}); }};
  Math.random = function() {{
    const n = hostCall("rand_u64", {{}});
    return (n % 9007199254740991) / 9007199254740991;
  }};

  const __ctx = {{
    requestId: __req.request_id,
    auth: __req.auth,
    nowMs: () => hostCall("now_ms", {{}}),
    rand: () => hostCall("rand_u64", {{}}),
    log: (level, message) => hostCall("log", {{ level: String(level), message: String(message) }}),
    db: {{
      get: (table, key) => hostCall("db.get", {{ table, key }}),
      list: (table, opts) => {{
        const o = opts || {{}};
        return hostCall("db.list", {{ table, after: o.after !== undefined ? o.after : null, limit: o.limit || 100 }});
      }},
      find: (table, index, value, limit) => hostCall("db.find", {{ table, index, value, limit: limit || 100 }}),
      call: (command, requestId, args) => hostCall("db.call", {{ command, request_id: requestId, args: args || {{}} }}),
      lookup: (requestId) => hostCall("db.lookup", {{ request_id: requestId }}),
    }},
    fetch: (service, method, path, opts) => {{
      const o = opts || {{}};
      return hostCall("fetch", {{
        service,
        method,
        path,
        headers: o.headers || {{}},
        body: o.body !== undefined ? o.body : null,
      }});
    }},
    call: (name, args) => hostCall("call", {{ name, args: args || {{}} }}),
    journal: (step, fn) => {{
      const stepKey = String(step);
      const cached = hostCall("journal.get", {{ request_id: __req.request_id, step: stepKey }});
      if (cached && cached.hit) {{
        return cached.value;
      }}
      const val = fn();
      hostCall("journal.put", {{ request_id: __req.request_id, step: stepKey, value: val }});
      return val;
    }},
  }};

  const exports = {{}};
  const module = {{ exports }};
  const defineHandler = (fn) => fn;

  {transformed}

  const exported = module.exports || exports;
  let fn = exported[__handlerName];
  if (typeof fn !== "function" && __handlerName === "default") {{
    fn = typeof exported === "function" ? exported : exported.handler;
  }}
  if (typeof fn !== "function" && typeof exported === "function") {{
    fn = exported;
  }}
  if (typeof fn !== "function") {{
    throw new Error("handler export `" + __handlerName + "` not found in module");
  }}

  const out = fn(__req, __ctx);
  if (out === undefined || out === null) {{
    return JSON.stringify({{ status: 204 }});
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
}})()
"#
                );

                match js.eval::<String, _>(script) {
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
            })?;

            serde_json::from_str(&result_str)
                .map_err(|e| format!("invalid JSON response from JS handler: {e}"))
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = (req, host);
            Err(format!(
                "cannot invoke `{module_path}#{handler_name}`: binary was built without `js` feature"
            ))
        }
    }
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
