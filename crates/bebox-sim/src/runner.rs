//! User-facing deterministic TypeScript/JavaScript simulation test runner (`bebox test`).
//!
//! Discovers `*.test.{ts,mts,js,mjs}` / `*.spec.{ts,js}` files in a `bebox` project,
//! transpiles TypeScript via `oxc`, and executes each test file inside QuickJS with
//! the built-in `@bebox/test` virtual module wired directly to [`SimBox`].

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bebox_abi::{OutboundRequest, OutboundResponse, decode_base64, encode_base64};
use bebox_core::config::{FsSource, ProjectSource};
use bebox_runtime::BoxClock;
use bytes::Bytes;
use rquickjs::loader::{ImportAttributes, Loader, Resolver};
use rquickjs::module::Declared;
use rquickjs::promise::MaybePromise;
use rquickjs::{Context, Ctx, Error as JsError, Function, Module, Runtime, Value as JsValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::SimBox;

/// Configuration for running a `bebox test` suite.
#[derive(Debug, Clone)]
pub struct TestRunOptions {
    pub seed: u64,
    pub filter: Option<String>,
    pub config_file: String,
}

impl Default for TestRunOptions {
    fn default() -> Self {
        Self {
            seed: 42,
            filter: None,
            config_file: "bebox.toml".to_string(),
        }
    }
}

/// One in-memory or on-disk test file passed to [`run_test_files`].
#[derive(Debug, Clone)]
pub struct TestFileInput {
    pub path: String,
    pub source: String,
}

/// Result of a single `test(...)` / `it(...)` case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCaseResult {
    pub file: String,
    pub name: String,
    pub passed: bool,
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// Aggregated results across all executed test files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestSuiteReport {
    pub files_run: usize,
    pub results: Vec<TestCaseResult>,
    pub total_duration_ms: u64,
}

impl TestSuiteReport {
    pub fn passed_count(&self) -> usize {
        self.results.iter().filter(|r| r.passed).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.iter().filter(|r| !r.passed).count()
    }

    pub fn all_passed(&self) -> bool {
        !self.results.is_empty() && self.failed_count() == 0
    }
}

fn is_test_filename(name: &str) -> bool {
    name.ends_with(".test.ts")
        || name.ends_with(".test.mts")
        || name.ends_with(".test.js")
        || name.ends_with(".test.mjs")
        || name.ends_with(".spec.ts")
        || name.ends_with(".spec.js")
}

fn collect_test_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry failed: {e}"))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                "node_modules" | ".git" | ".bebox" | "target" | "dist" | "data"
            ) {
                continue;
            }
            collect_test_files_recursive(&path, out)?;
        } else if is_test_filename(&name) {
            out.push(path);
        }
    }
    Ok(())
}

/// Discovers `*.test.{ts,mts,js,mjs}` / `*.spec.{ts,js}` files in `project_dir` (or explicit `paths`).
pub fn discover_test_files(
    project_dir: &Path,
    explicit: &[PathBuf],
) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    if !explicit.is_empty() {
        for raw in explicit {
            let p = if raw.is_absolute() {
                raw.clone()
            } else {
                project_dir.join(raw)
            };
            if p.is_dir() {
                collect_test_files_recursive(&p, &mut out)?;
            } else if p.is_file() {
                out.push(p);
            } else {
                return Err(format!("test path `{}` does not exist", p.display()));
            }
        }
    } else {
        let tests_dir = project_dir.join("tests");
        if tests_dir.is_dir() {
            collect_test_files_recursive(&tests_dir, &mut out)?;
        }
        // Also pick up top-level `*.test.{ts,js}` files in `project_dir`.
        if let Ok(entries) = std::fs::read_dir(project_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if path.is_file() && is_test_filename(&name) {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Discovers and executes all project `*.test.{ts,js}` files against `FsSource::new(project_dir)`.
pub fn run_project_tests(
    project_dir: &Path,
    explicit: &[PathBuf],
    opts: &TestRunOptions,
) -> Result<TestSuiteReport, String> {
    let paths = discover_test_files(project_dir, explicit)?;
    if paths.is_empty() {
        return Err(format!(
            "no test files found under `{}` (expected `tests/*.test.ts` or `*.test.ts`)",
            project_dir.display()
        ));
    }
    let source = FsSource::new(project_dir.to_path_buf());
    let mut inputs = Vec::with_capacity(paths.len());
    for p in paths {
        let rel = p
            .strip_prefix(project_dir)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&p)
            .map_err(|e| format!("failed to read test file `{}`: {e}", p.display()))?;
        inputs.push(TestFileInput {
            path: rel,
            source: text,
        });
    }
    run_test_files(&source, &inputs, opts)
}

#[derive(Clone)]
struct MockRule {
    service: String,
    method: Option<String>,
    path: Option<String>,
    status: u16,
    headers: BTreeMap<String, String>,
    body: Value,
    body_base64: Option<String>,
}

struct LiveSimEntry {
    sim: SimBox,
    config_file: String,
    seed: u64,
    restarts: u64,
    mocks: Arc<Mutex<Vec<MockRule>>>,
}

struct TestSimHost<'a> {
    source: &'a dyn ProjectSource,
    default_config: String,
    default_seed: u64,
    rt: tokio::runtime::Runtime,
    next_id: AtomicU64,
    sims: Mutex<HashMap<u64, LiveSimEntry>>,
}

impl<'a> TestSimHost<'a> {
    fn new(
        source: &'a dyn ProjectSource,
        default_config: String,
        default_seed: u64,
    ) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create test tokio runtime: {e}"))?;
        Ok(Self {
            source,
            default_config,
            default_seed,
            rt,
            next_id: AtomicU64::new(1),
            sims: Mutex::new(HashMap::new()),
        })
    }

    fn install_mock_responder(sim: &SimBox, mocks: Arc<Mutex<Vec<MockRule>>>) {
        sim.outbound
            .set_responder(move |_url, _hdrs, req: &OutboundRequest| {
                let guard = mocks.lock().unwrap();
                for rule in guard.iter().rev() {
                    if rule.service != req.service {
                        continue;
                    }
                    if let Some(ref m) = rule.method
                        && !m.eq_ignore_ascii_case(&req.method)
                    {
                        continue;
                    }
                    if let Some(ref p) = rule.path
                        && p != &req.path
                    {
                        continue;
                    }
                    return Ok(OutboundResponse {
                        status: rule.status,
                        headers: rule.headers.clone(),
                        multi_headers: Vec::new(),
                        body: rule.body.clone(),
                        body_base64: rule.body_base64.clone(),
                    });
                }
                Ok(OutboundResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    multi_headers: Vec::new(),
                    body: json!({
                        "mock": true,
                        "service": req.service,
                        "method": req.method,
                        "path": req.path,
                    }),
                    body_base64: None,
                })
            });
    }

    fn dispatch(&self, op: &str, arg: &Value) -> Result<Value, String> {
        match op {
            "sim.create" => {
                let seed = arg
                    .get("seed")
                    .and_then(Value::as_u64)
                    .unwrap_or(self.default_seed);
                let config_file = arg
                    .get("config")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| self.default_config.clone());
                let sim = SimBox::start(self.source, &config_file, seed)?;
                let mocks = Arc::new(Mutex::new(Vec::new()));
                Self::install_mock_responder(&sim, Arc::clone(&mocks));
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                self.sims.lock().unwrap().insert(
                    id,
                    LiveSimEntry {
                        sim,
                        config_file,
                        seed,
                        restarts: 0,
                        mocks,
                    },
                );
                Ok(json!({ "sim_id": id }))
            }
            "sim.fetch" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.fetch requires sim_id".to_string())?;
                let method = arg.get("method").and_then(Value::as_str).unwrap_or("GET");
                let path = arg.get("path").and_then(Value::as_str).unwrap_or("/");
                let mut builder = http::Request::builder().method(method).uri(path);
                let mut has_ct = false;
                if let Some(hdrs) = arg.get("headers").and_then(Value::as_object) {
                    for (k, v) in hdrs {
                        if k.eq_ignore_ascii_case("content-type") {
                            has_ct = true;
                        }
                        if let Some(vs) = v.as_str() {
                            builder = builder.header(k.as_str(), vs);
                        }
                    }
                }
                let body_bytes = if let Some(b64) = arg.get("body_base64").and_then(Value::as_str) {
                    Bytes::from(decode_base64(b64)?)
                } else if let Some(txt) = arg.get("text").and_then(Value::as_str) {
                    if !has_ct {
                        builder = builder.header("content-type", "text/plain; charset=utf-8");
                    }
                    Bytes::from(txt.as_bytes().to_vec())
                } else if let Some(jv) = arg.get("json") {
                    if !has_ct {
                        builder = builder.header("content-type", "application/json");
                    }
                    Bytes::from(serde_json::to_vec(jv).map_err(|e| e.to_string())?)
                } else {
                    Bytes::new()
                };
                let req = builder
                    .body(body_bytes)
                    .map_err(|e| format!("invalid request: {e}"))?;

                let engine = {
                    let guard = self.sims.lock().unwrap();
                    let entry = guard
                        .get(&sim_id)
                        .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                    Arc::clone(&entry.sim.engine)
                };
                let resp = self
                    .rt
                    .block_on(engine.handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST)));
                let mut headers_map = serde_json::Map::new();
                for (k, v) in &resp.headers {
                    if let Ok(vs) = v.to_str() {
                        headers_map.insert(k.as_str().to_string(), Value::String(vs.to_string()));
                    }
                }
                Ok(json!({
                    "status": resp.status.as_u16(),
                    "headers": headers_map,
                    "body_base64": encode_base64(&resp.body),
                    "steps": resp.steps,
                }))
            }
            "sim.advance" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.advance requires sim_id".to_string())?;
                let delta_ms = arg.get("delta_ms").and_then(Value::as_u64).unwrap_or(0);
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                let now = entry.sim.advance_ms(delta_ms);
                Ok(json!({ "now_ms": now }))
            }
            "sim.now" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.now requires sim_id".to_string())?;
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                Ok(json!({ "now_ms": entry.sim.clock.now_ms() }))
            }
            "sim.tick" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.tick requires sim_id".to_string())?;
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                let rep = entry.sim.tick()?;
                serde_json::to_value(&rep).map_err(|e| e.to_string())
            }
            "sim.drain" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.drain requires sim_id".to_string())?;
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                let rep = entry.sim.drain_scheduler()?;
                serde_json::to_value(&rep).map_err(|e| e.to_string())
            }
            "sim.mock_outbound" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.mock_outbound requires sim_id".to_string())?;
                let service = arg
                    .get("service")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "mockOutbound requires string `service`".to_string())?
                    .to_string();
                let method = arg
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let path = arg.get("path").and_then(Value::as_str).map(str::to_string);
                let status = arg.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
                let mut headers = BTreeMap::new();
                if let Some(obj) = arg.get("headers").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(vs) = v.as_str() {
                            headers.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                let body_base64 = arg
                    .get("body_base64")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let body = if let Some(txt) = arg.get("body_text").and_then(Value::as_str) {
                    Value::String(txt.to_string())
                } else {
                    arg.get("body").cloned().unwrap_or(Value::Null)
                };
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                entry.mocks.lock().unwrap().push(MockRule {
                    service,
                    method,
                    path,
                    status,
                    headers,
                    body,
                    body_base64,
                });
                Ok(Value::Bool(true))
            }
            "sim.outbound_calls" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.outbound_calls requires sim_id".to_string())?;
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                serde_json::to_value(entry.sim.outbound.calls()).map_err(|e| e.to_string())
            }
            "sim.restart" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.restart requires sim_id".to_string())?;
                let mut guard = self.sims.lock().unwrap();
                let old = guard
                    .remove(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                let dir = old.sim.dir.clone();
                let sys_dir = old.sim.sys_dir.clone();
                let sql_dir = old.sim.sql_dir.clone();
                let clock = Arc::clone(&old.sim.clock);
                let outbound = Arc::clone(&old.sim.outbound);
                let cfg = old.config_file.clone();
                let seed = old.seed;
                let restarts = old.restarts.saturating_add(1);
                let restart_seed = seed.wrapping_add(restarts.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                let mocks = Arc::clone(&old.mocks);
                drop(old);
                let restarted = SimBox::start_with_state(
                    self.source,
                    &cfg,
                    restart_seed,
                    dir,
                    sys_dir,
                    Some(sql_dir),
                    clock,
                    outbound,
                )?;
                Self::install_mock_responder(&restarted, Arc::clone(&mocks));
                guard.insert(
                    sim_id,
                    LiveSimEntry {
                        sim: restarted,
                        config_file: cfg,
                        seed,
                        restarts,
                        mocks,
                    },
                );
                Ok(Value::Bool(true))
            }
            "sim.cache_stats" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.cache_stats requires sim_id".to_string())?;
                let guard = self.sims.lock().unwrap();
                let entry = guard
                    .get(&sim_id)
                    .ok_or_else(|| format!("sim handle {sim_id} is closed"))?;
                let c = &entry.sim.engine.cache;
                Ok(json!({
                    "hits": c.hit_count(),
                    "misses": c.miss_count(),
                    "entries": c.entry_count(),
                    "invalidations": c.invalidation_count(),
                }))
            }
            "sim.close" => {
                let sim_id = arg
                    .get("sim_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "sim.close requires sim_id".to_string())?;
                self.sims.lock().unwrap().remove(&sim_id);
                Ok(Value::Bool(true))
            }
            other => Err(format!("unknown @bebox/test op `{other}`")),
        }
    }
}

struct TestModuleResolver {
    files: Arc<HashMap<String, (String, Option<String>)>>,
}

impl Resolver for TestModuleResolver {
    fn resolve<'js>(
        &mut self,
        _ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        if name == "@bebox/test" || name == "@bebox/sdk" {
            return Ok(name.to_string());
        }
        match bebox_core::resolve_js_module_specifier(
            base,
            name,
            |cand| self.files.contains_key(cand),
            |cand| {
                self.files
                    .get(cand)
                    .map(|(js, raw)| raw.clone().unwrap_or_else(|| js.clone()))
            },
        ) {
            Ok(Some(res)) => Ok(res),
            Ok(None) => Err(JsError::new_resolving_message(
                base,
                name,
                "empty module specifier",
            )),
            Err(msg) => Err(JsError::new_resolving_message(base, name, msg)),
        }
    }
}

struct TestModuleLoader {
    files: Arc<HashMap<String, (String, Option<String>)>>,
}

impl Loader for TestModuleLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, Declared>> {
        if name == "@bebox/test" {
            return Module::declare(ctx.clone(), "@bebox/test", BEBOX_TEST_MODULE_JS);
        }
        if name == "@bebox/sdk" {
            let sdk =
                "export const defineHandler = (fn) => fn;\nexport default { defineHandler };\n";
            return Module::declare(ctx.clone(), "@bebox/sdk", sdk);
        }
        let Some((code, _)) = self.files.get(name) else {
            return Err(JsError::new_loading_message(
                name,
                format!("module `{name}` not found"),
            ));
        };
        Module::declare(ctx.clone(), name, code.clone())
    }
}

/// Runs the provided TypeScript/JavaScript test files against `source` inside deterministic
/// `SimBox` instances, returning structured per-test results.
pub fn run_test_files(
    source: &dyn ProjectSource,
    test_files: &[TestFileInput],
    opts: &TestRunOptions,
) -> Result<TestSuiteReport, String> {
    let suite_start = Instant::now();
    let mut report = TestSuiteReport::default();

    for tf in test_files {
        report.files_run += 1;
        let file_results = run_single_test_file(source, tf, opts)?;
        report.results.extend(file_results);
    }

    report.total_duration_ms = suite_start.elapsed().as_millis() as u64;
    Ok(report)
}

fn transpile_if_needed(path: &str, src: &str) -> Result<(String, Option<String>), String> {
    if path.ends_with(".json") {
        let _: Value =
            serde_json::from_str(src).map_err(|e| format!("invalid JSON `{path}`: {e}"))?;
        Ok((format!("export default {src};\n"), Some(src.to_string())))
    } else if path.ends_with(".ts") || path.ends_with(".mts") {
        let transpiled = bebox_runtime::ts::transpile_ts_with_map(path, src)?;
        Ok((transpiled.code, None))
    } else {
        Ok((src.to_string(), None))
    }
}

fn run_single_test_file(
    source: &dyn ProjectSource,
    tf: &TestFileInput,
    opts: &TestRunOptions,
) -> Result<Vec<TestCaseResult>, String> {
    let norm_path = tf
        .path
        .trim_start_matches("./")
        .trim_start_matches('/')
        .replace('\\', "/");

    // Preload the test file + any transitive local helper imports.
    let mut files_map: HashMap<String, (String, Option<String>)> = HashMap::new();
    let (entry_js, entry_raw) = transpile_if_needed(&norm_path, &tf.source)?;
    files_map.insert(norm_path.clone(), (entry_js, entry_raw));

    let mut queue = std::collections::VecDeque::new();
    queue.push_back((norm_path.clone(), tf.source.clone()));
    while let Some((cur_path, cur_src)) = queue.pop_front() {
        for spec in bebox_core::config::extract_static_esm_specifiers(&cur_src) {
            if spec == "@bebox/test" || spec == "@bebox/sdk" {
                continue;
            }
            let mut manifests = Vec::new();
            if let Ok(Some(target)) = bebox_core::resolve_js_module_specifier(
                &cur_path,
                &spec,
                |p| source.exists(p),
                |p| {
                    let t = source.read_text(p);
                    if t.is_some() {
                        manifests.push(p.trim_start_matches("./").replace('\\', "/"));
                    }
                    t
                },
            ) {
                for m in manifests {
                    if !files_map.contains_key(&m)
                        && let Some(mtxt) = source.read_text(&m)
                        && let Ok(pair) = transpile_if_needed(&m, &mtxt)
                    {
                        files_map.insert(m, pair);
                    }
                }
                if !files_map.contains_key(&target)
                    && let Some(txt) = source.read_text(&target)
                {
                    let pair = transpile_if_needed(&target, &txt)?;
                    files_map.insert(target.clone(), pair);
                    queue.push_back((target, txt));
                }
            }
        }
    }

    let files_arc = Arc::new(files_map);
    let rt = Runtime::new().map_err(|e| format!("QuickJS runtime init failed: {e}"))?;
    rt.set_memory_limit(128 * 1024 * 1024);
    rt.set_max_stack_size(2 * 1024 * 1024);
    rt.set_loader(
        TestModuleResolver {
            files: Arc::clone(&files_arc),
        },
        TestModuleLoader {
            files: Arc::clone(&files_arc),
        },
    );
    let ctx = Context::full(&rt).map_err(|e| format!("QuickJS context init failed: {e}"))?;

    // Build host bridge scoped to this test file execution.
    let sim_host = Box::new(TestSimHost::new(
        source,
        opts.config_file.clone(),
        opts.seed,
    )?);

    // QuickJS callback requires `'static`, so we use a scoped pointer only while `ctx.with` runs.
    // Safety: `sim_host_raw` is only dereferenced synchronously inside `ctx.with(...)` below,
    // and we drop `ctx` and `rt` before `sim_host` drops.
    let sim_host_raw = (&*sim_host as *const TestSimHost<'_>) as usize;

    let filter_json = serde_json::to_string(&opts.filter).unwrap_or_else(|_| "null".to_string());
    let file_json = serde_json::to_string(&norm_path).unwrap_or_else(|_| "\"\"".to_string());

    let results: Result<Vec<TestCaseResult>, String> = ctx.with(|js| {
        let globals = js.globals();
        let bridge_fn = Function::new(js.clone(), move |op: String, arg_json: String| -> String {
            let arg: Value = match serde_json::from_str(&arg_json) {
                Ok(v) => v,
                Err(e) => {
                    return serde_json::to_string(&json!({
                        "ok": false,
                        "error": format!("invalid @bebox/test arg JSON: {e}"),
                    }))
                    .unwrap();
                }
            };
            // SAFETY: `sim_host` stays alive for the entire duration of `ctx.with`.
            let host_ref: &TestSimHost<'_> = unsafe { &*(sim_host_raw as *const TestSimHost<'_>) };
            match host_ref.dispatch(&op, &arg) {
                Ok(val) => serde_json::to_string(&json!({ "ok": true, "value": val })).unwrap(),
                Err(err) => serde_json::to_string(&json!({ "ok": false, "error": err })).unwrap(),
            }
        })
        .map_err(|e| format!("failed to install __bebox_sim_call: {e}"))?;
        globals
            .set("__bebox_sim_call", bridge_fn)
            .map_err(|e| format!("failed to bind __bebox_sim_call: {e}"))?;

        // Install lightweight Web globals + test registry on globalThis.
        let _: JsValue = js
            .eval(TEST_PRELUDE_JS)
            .map_err(|e| format!("test prelude failed: {}", format_js_exc(&js, e)))?;

        // Evaluate the test file as an ES module (which calls `describe(...)` / `test(...)`).
        let (entry_code, _) = files_arc.get(&norm_path).unwrap();
        let declared = Module::declare(js.clone(), norm_path.as_str(), entry_code.clone())
            .map_err(|e| {
                format!(
                    "failed to compile test `{norm_path}`: {}",
                    format_js_exc(&js, e)
                )
            })?;
        let (_module, promise) = declared.eval().map_err(|e| {
            format!(
                "failed to evaluate test `{norm_path}`: {}",
                format_js_exc(&js, e)
            )
        })?;
        let _: JsValue = promise.finish().map_err(|e| {
            format!(
                "top-level error in test `{norm_path}`: {}",
                format_js_exc(&js, e)
            )
        })?;

        // Execute all registered test cases (supporting async tests) and collect JSON results.
        let run_script =
            format!("globalThis.__bebox_run_registered_tests({file_json}, {filter_json})");
        let raw_val: JsValue = js
            .eval(run_script)
            .map_err(|e| format!("test harness error: {}", format_js_exc(&js, e)))?;
        let json_str: String = MaybePromise::from_value(raw_val)
            .finish()
            .map_err(|e| format!("test execution failed: {}", format_js_exc(&js, e)))?;
        serde_json::from_str::<Vec<TestCaseResult>>(&json_str)
            .map_err(|e| format!("invalid test result payload: {e}"))
    });

    drop(ctx);
    drop(rt);
    drop(sim_host);

    results
}

fn format_js_exc(js: &Ctx<'_>, err: JsError) -> String {
    if let Some(exc) = js.catch().as_exception() {
        let msg = exc.message().unwrap_or_else(|| err.to_string());
        if let Some(stack) = exc.stack()
            && !stack.trim().is_empty()
        {
            return format!("{msg}\n{stack}");
        }
        return msg;
    }
    err.to_string()
}

const TEST_PRELUDE_JS: &str = r#"
(() => {
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_REV = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) B64_REV[B64.charCodeAt(i)] = i;

  function bytesToBase64(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i];
      const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
      const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
      const n = (a << 16) | (b << 8) | c;
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63]
        + (i + 1 < bytes.length ? B64[(n >> 6) & 63] : "=")
        + (i + 2 < bytes.length ? B64[n & 63] : "=");
    }
    return out;
  }

  function base64ToBytes(str) {
    const clean = String(str || "").replace(/\s+/g, "");
    const out = [];
    for (let i = 0; i < clean.length; i += 4) {
      const c0 = B64_REV[clean.charCodeAt(i)] & 63;
      const c1 = B64_REV[clean.charCodeAt(i + 1)] & 63;
      const p2 = clean[i + 2] === "=";
      const p3 = clean[i + 3] === "=";
      const c2 = p2 ? 0 : (B64_REV[clean.charCodeAt(i + 2)] & 63);
      const c3 = p3 ? 0 : (B64_REV[clean.charCodeAt(i + 3)] & 63);
      out.push((c0 << 2) | (c1 >> 4));
      if (!p2) out.push(((c1 & 15) << 4) | (c2 >> 2));
      if (!p3) out.push(((c2 & 3) << 6) | c3);
    }
    return new Uint8Array(out);
  }

  function utf8Encode(str) {
    const s = String(str);
    const out = [];
    for (let i = 0; i < s.length; i++) {
      let cp = s.charCodeAt(i);
      if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
        const lo = s.charCodeAt(++i);
        cp = 0x10000 + (((cp - 0xd800) << 10) | (lo - 0xdc00));
      }
      if (cp < 0x80) out.push(cp);
      else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
    return new Uint8Array(out);
  }

  function utf8Decode(bytes) {
    const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let out = "";
    for (let i = 0; i < u.length; ) {
      const b0 = u[i++];
      if (b0 < 0x80) out += String.fromCharCode(b0);
      else if ((b0 & 0xe0) === 0xc0) out += String.fromCharCode(((b0 & 0x1f) << 6) | (u[i++] & 0x3f));
      else if ((b0 & 0xf0) === 0xe0) out += String.fromCharCode(((b0 & 0x0f) << 12) | ((u[i++] & 0x3f) << 6) | (u[i++] & 0x3f));
      else {
        const cp = ((b0 & 0x07) << 18) | ((u[i++] & 0x3f) << 12) | ((u[i++] & 0x3f) << 6) | (u[i++] & 0x3f);
        const off = cp - 0x10000;
        out += String.fromCharCode(0xd800 + (off >> 10), 0xdc00 + (off & 0x3ff));
      }
    }
    return out;
  }

  if (typeof globalThis.TextEncoder === "undefined") {
    globalThis.TextEncoder = class TextEncoder { encode(s = "") { return utf8Encode(s); } };
  }
  if (typeof globalThis.TextDecoder === "undefined") {
    globalThis.TextDecoder = class TextDecoder { decode(b = new Uint8Array(0)) { return utf8Decode(b); } };
  }
  if (typeof globalThis.btoa === "undefined") {
    globalThis.btoa = (s) => bytesToBase64(Uint8Array.from(String(s), (c) => c.charCodeAt(0) & 0xff));
  }
  if (typeof globalThis.atob === "undefined") {
    globalThis.atob = (s) => Array.from(base64ToBytes(s), (b) => String.fromCharCode(b)).join("");
  }

  globalThis.__bebox_test_util = { bytesToBase64, base64ToBytes, utf8Encode, utf8Decode };
  globalThis.__bebox_test_registry = [];
  globalThis.__bebox_test_prefix = [];

  globalThis.__bebox_run_registered_tests = async (file, filter) => {
    const out = [];
    for (const entry of globalThis.__bebox_test_registry) {
      if (filter && !entry.name.toLowerCase().includes(String(filter).toLowerCase())) {
        continue;
      }
      const t0 = Date.now();
      let passed = true;
      let error = null;
      try {
        await entry.fn();
      } catch (err) {
        passed = false;
        error = err && err.stack ? `${err.message || err}\n${err.stack}` : String(err);
      }
      const duration_ms = Math.max(0, Date.now() - t0);
      out.push({ file, name: entry.name, passed, error, duration_ms });
    }
    return JSON.stringify(out);
  };
})();
"#;

const BEBOX_TEST_MODULE_JS: &str = r#"
const { bytesToBase64, base64ToBytes, utf8Decode } = globalThis.__bebox_test_util;

function simCall(op, arg) {
  const raw = globalThis.__bebox_sim_call(op, JSON.stringify(arg || {}));
  const parsed = JSON.parse(raw);
  if (!parsed.ok) {
    throw new Error(parsed.error || `sim op ${op} failed`);
  }
  return parsed.value;
}

function parseDurMs(d) {
  if (typeof d === "number") return Math.max(0, Math.floor(d));
  const s = String(d || "").trim();
  const m = /^(\d+)(ms|s|m|h|d)?$/.exec(s);
  if (!m) throw new Error(`invalid duration: ${d}`);
  const n = Number(m[1]);
  switch (m[2] || "ms") {
    case "ms": return n;
    case "s": return n * 1000;
    case "m": return n * 60_000;
    case "h": return n * 3_600_000;
    case "d": return n * 86_400_000;
    default: return n;
  }
}

function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  throw new Error("expected Uint8Array or ArrayBuffer");
}

function deepEqual(a, b) {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
    return true;
  }
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  if (ka.length !== kb.length) return false;
  for (let i = 0; i < ka.length; i++) {
    if (ka[i] !== kb[i] || !deepEqual(a[ka[i]], b[kb[i]])) return false;
  }
  return true;
}

function makeMatchers(actual, negated) {
  const check = (cond, msg) => {
    const ok = negated ? !cond : cond;
    if (!ok) {
      throw new Error(negated ? `Assertion failed (not): ${msg}` : `Assertion failed: ${msg}`);
    }
  };
  return {
    get not() { return makeMatchers(actual, !negated); },
    toBe(expected) {
      check(Object.is(actual, expected), `expected ${JSON.stringify(actual)} to be ${JSON.stringify(expected)}`);
    },
    toEqual(expected) {
      check(deepEqual(actual, expected), `expected ${JSON.stringify(actual)} to equal ${JSON.stringify(expected)}`);
    },
    toContain(item) {
      const has = typeof actual === "string"
        ? actual.includes(String(item))
        : Array.isArray(actual) && actual.some((x) => deepEqual(x, item));
      check(has, `expected ${JSON.stringify(actual)} to contain ${JSON.stringify(item)}`);
    },
    toMatch(pattern) {
      const s = String(actual);
      const ok = pattern instanceof RegExp ? pattern.test(s) : s.includes(String(pattern));
      check(ok, `expected ${JSON.stringify(s)} to match ${pattern}`);
    },
    toBeTruthy() { check(Boolean(actual), `expected ${JSON.stringify(actual)} to be truthy`); },
    toBeFalsy() { check(!actual, `expected ${JSON.stringify(actual)} to be falsy`); },
    toBeNull() { check(actual === null, `expected ${JSON.stringify(actual)} to be null`); },
    toBeUndefined() { check(actual === undefined, `expected ${JSON.stringify(actual)} to be undefined`); },
    toBeDefined() { check(actual !== undefined, `expected value to be defined`); },
    toBeGreaterThan(n) { check(actual > n, `expected ${actual} > ${n}`); },
    toBeGreaterThanOrEqual(n) { check(actual >= n, `expected ${actual} >= ${n}`); },
    toBeLessThan(n) { check(actual < n, `expected ${actual} < ${n}`); },
    toBeLessThanOrEqual(n) { check(actual <= n, `expected ${actual} <= ${n}`); },
    toHaveLength(n) {
      const len = actual && typeof actual.length === "number" ? actual.length : -1;
      check(len === n, `expected length ${len} to be ${n}`);
    },
    toThrow(expected) {
      let threw = false;
      let errMsg = "";
      try {
        actual();
      } catch (e) {
        threw = true;
        errMsg = e && e.message ? String(e.message) : String(e);
      }
      if (expected !== undefined) {
        const match = expected instanceof RegExp ? expected.test(errMsg) : errMsg.includes(String(expected));
        check(threw && match, `expected function to throw matching ${expected}, got ${threw ? JSON.stringify(errMsg) : "no error"}`);
      } else {
        check(threw, "expected function to throw");
      }
    },
  };
}

export function expect(actual) {
  return makeMatchers(actual, false);
}

export function describe(name, fn) {
  globalThis.__bebox_test_prefix.push(String(name));
  try {
    fn();
  } finally {
    globalThis.__bebox_test_prefix.pop();
  }
}

export function test(name, fn) {
  const fullName = globalThis.__bebox_test_prefix.length > 0
    ? `${globalThis.__bebox_test_prefix.join(" > ")} > ${name}`
    : String(name);
  globalThis.__bebox_test_registry.push({ name: fullName, fn });
}

export const it = test;

export function createSim(opts = {}) {
  const created = simCall("sim.create", {
    seed: opts.seed,
    config: opts.config,
  });
  const simId = created.sim_id;

  const handle = {
    fetch(method, path, fopts = {}) {
      const payload = {
        sim_id: simId,
        method: String(method || "GET").toUpperCase(),
        path: String(path || "/"),
        headers: fopts.headers || {},
      };
      if (fopts.bytes !== undefined && fopts.bytes !== null) {
        payload.body_base64 = bytesToBase64(toBytes(fopts.bytes));
      } else if (fopts.text !== undefined) {
        payload.text = String(fopts.text);
      } else if (fopts.json !== undefined) {
        payload.json = fopts.json;
      }
      const res = simCall("sim.fetch", payload);
      let cachedBytes = null;
      const getBytes = () => {
        if (cachedBytes === null) cachedBytes = base64ToBytes(res.body_base64);
        return cachedBytes;
      };
      return {
        status: res.status,
        headers: res.headers || {},
        steps: res.steps || [],
        bytes: getBytes,
        text() { return utf8Decode(getBytes()); },
        json() { return JSON.parse(utf8Decode(getBytes())); },
      };
    },
    get(path, fopts) { return handle.fetch("GET", path, fopts); },
    post(path, fopts) { return handle.fetch("POST", path, fopts); },
    put(path, fopts) { return handle.fetch("PUT", path, fopts); },
    patch(path, fopts) { return handle.fetch("PATCH", path, fopts); },
    delete(path, fopts) { return handle.fetch("DELETE", path, fopts); },
    advance(duration) {
      return simCall("sim.advance", { sim_id: simId, delta_ms: parseDurMs(duration) }).now_ms;
    },
    nowMs() {
      return simCall("sim.now", { sim_id: simId }).now_ms;
    },
    tick() {
      return simCall("sim.tick", { sim_id: simId });
    },
    drainScheduler() {
      return simCall("sim.drain", { sim_id: simId });
    },
    advanceAndDrain(duration) {
      handle.advance(duration);
      return handle.drainScheduler();
    },
    mockOutbound(rule) {
      const payload = {
        sim_id: simId,
        service: rule.service,
        method: rule.method,
        path: rule.path,
        status: rule.status ?? 200,
        headers: rule.headers || {},
        body: rule.body ?? null,
      };
      if (rule.bytes !== undefined && rule.bytes !== null) {
        payload.body_base64 = bytesToBase64(toBytes(rule.bytes));
      } else if (rule.bodyText !== undefined) {
        payload.body_text = String(rule.bodyText);
      }
      simCall("sim.mock_outbound", payload);
    },
    outboundCalls() {
      return simCall("sim.outbound_calls", { sim_id: simId });
    },
    restart() {
      simCall("sim.restart", { sim_id: simId });
    },
    cacheStats() {
      return simCall("sim.cache_stats", { sim_id: simId });
    },
    close() {
      simCall("sim.close", { sim_id: simId });
    },
  };
  return handle;
}

export default { describe, test, it, expect, createSim };
"#;
