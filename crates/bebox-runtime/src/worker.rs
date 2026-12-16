//! Tier 3 supervised out-of-process worker bridge.
//!
//! Spawns and supervises external language runtimes (Python/PyTorch, Bun/Node,
//! native Go, Ruby, or legacy HTTP apps) configured under `[workers.<name>]` in
//! `bebox.toml`.
//!
//! - **Stdio NDJSON RPC mode** (default when `url` is omitted): maintains a bounded,
//!   lazily-spawned LIFO pool of warm subprocesses communicating over piped stdin/stdout
//!   with bidirectional `host_call` / `host_result` callbacks so external workers retain
//!   full access to `BoxHost` (`db.*`, `fetch`, `journal.*`, `call`, `now_ms`, `rand_u64`)
//!   while scaling across CPU cores under concurrency.
//! - **HTTP proxy mode** (when `url` is configured): spawns the optional subprocess
//!   and forwards matching requests over a shared keep-alive HTTP client to `url`.
//! - Automatically restarts crashed worker processes and cleanly terminates children
//!   on `Drop`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read as _, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const MAX_WORKER_LINE_BYTES: usize = 16 * 1024 * 1024;
const SAFE_INHERITED_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TZ",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "LD_LIBRARY_PATH",
    "SYSTEMROOT",
];

fn apply_sanitized_worker_env(
    cmd: &mut Command,
    worker_name: &str,
    extra: &BTreeMap<String, String>,
) {
    cmd.env_clear();
    for &key in SAFE_INHERITED_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.env("BEBOX_WORKER", worker_name);
}

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse, dispatch_host_op};
use bebox_core::config::WorkerConfig;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HostToWorker<'a> {
    Invoke {
        file: &'a str,
        export: &'a str,
        request: &'a HandlerRequest,
    },
    HostResult {
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        value: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WorkerToHost {
    HostCall {
        op: String,
        #[serde(default)]
        arg: Value,
    },
    Response {
        response: HandlerResponse,
    },
    Error {
        error: String,
    },
}

struct LiveChild {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for LiveChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct StdioPoolState {
    /// LIFO stack of idle warm subprocesses (most-recently-used popped first).
    idle: Vec<LiveChild>,
    /// Number of checked-out subprocesses currently serving an in-flight request.
    in_flight: usize,
}

struct SupervisedWorker {
    name: String,
    cfg: WorkerConfig,
    max_pool_size: usize,
    /// Bounded pool of warm stdio child processes.
    pool: Mutex<StdioPoolState>,
    pool_cv: Condvar,
    /// Optional background HTTP server child when `cfg.url` is set alongside `cfg.command`.
    http_child: Mutex<Option<Child>>,
    /// Shared keep-alive HTTP client for HTTP-mode workers.
    http_client: Client<HttpConnector, Full<Bytes>>,
}

impl Drop for SupervisedWorker {
    fn drop(&mut self) {
        if let Ok(mut st) = self.pool.lock() {
            st.idle.clear();
        }
        if let Ok(mut g) = self.http_child.lock()
            && let Some(mut c) = g.take()
        {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl SupervisedWorker {
    fn new(name: String, cfg: WorkerConfig) -> Self {
        let default_parallelism = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .max(1);
        let max_pool_size = cfg.pool_size.unwrap_or(default_parallelism).max(1);

        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        let http_client = Client::builder(TokioExecutor::new()).build(connector);

        Self {
            name,
            cfg,
            max_pool_size,
            pool: Mutex::new(StdioPoolState {
                idle: Vec::with_capacity(max_pool_size),
                in_flight: 0,
            }),
            pool_cv: Condvar::new(),
            http_child: Mutex::new(None),
            http_client,
        }
    }

    fn spawn_stdio(&self) -> Result<LiveChild, String> {
        let Some((program, args)) = self.cfg.command.split_first() else {
            return Err(format!("worker `{}` has empty `command`", self.name));
        };
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(ref cwd) = self.cfg.cwd {
            cmd.current_dir(cwd);
        }
        apply_sanitized_worker_env(&mut cmd, &self.name, &self.cfg.env);
        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn Tier 3 worker `{}` (`{program}`): {e}",
                self.name
            )
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("worker `{}` missing stdin pipe", self.name))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("worker `{}` missing stdout pipe", self.name))?;
        Ok(LiveChild {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    /// Acquires one warm `LiveChild` slot from the bounded pool (or reserves an
    /// `in_flight` permit to spawn a fresh one outside the pool mutex).
    fn checkout_stdio(&self) -> Result<LiveChild, String> {
        let popped = {
            let mut st = self.pool.lock().unwrap();
            loop {
                while let Some(mut lc) = st.idle.pop() {
                    if matches!(lc.child.try_wait(), Ok(None)) {
                        st.in_flight += 1;
                        return Ok(lc);
                    }
                    // Dead idle process: drop & try next.
                }
                if st.in_flight < self.max_pool_size {
                    st.in_flight += 1;
                    break None;
                }
                let (next_st, wait_res) = self
                    .pool_cv
                    .wait_timeout(st, Duration::from_secs(30))
                    .unwrap();
                st = next_st;
                if wait_res.timed_out() && st.idle.is_empty() && st.in_flight >= self.max_pool_size
                {
                    return Err(format!(
                        "timed out waiting for busy Tier 3 worker pool `{}`",
                        self.name
                    ));
                }
            }
        };

        if let Some(lc) = popped {
            return Ok(lc);
        }

        match self.spawn_stdio() {
            Ok(lc) => Ok(lc),
            Err(e) => {
                self.release_permit_only();
                Err(e)
            }
        }
    }

    fn checkin_stdio(&self, lc: LiveChild) {
        let mut st = self.pool.lock().unwrap();
        st.in_flight = st.in_flight.saturating_sub(1);
        if st.idle.len() < self.max_pool_size {
            st.idle.push(lc);
        }
        self.pool_cv.notify_one();
    }

    fn release_permit_only(&self) {
        let mut st = self.pool.lock().unwrap();
        st.in_flight = st.in_flight.saturating_sub(1);
        self.pool_cv.notify_one();
    }

    fn ensure_http_child(&self) -> Result<(), String> {
        if self.cfg.command.is_empty() {
            return Ok(());
        }
        let mut guard = self.http_child.lock().unwrap();
        let needs_spawn = match guard.as_mut() {
            Some(c) => !matches!(c.try_wait(), Ok(None)),
            None => true,
        };
        if needs_spawn {
            let (program, args) = self.cfg.command.split_first().unwrap();
            let mut cmd = Command::new(program);
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            if let Some(ref cwd) = self.cfg.cwd {
                cmd.current_dir(cwd);
            }
            apply_sanitized_worker_env(&mut cmd, &self.name, &self.cfg.env);
            let child = cmd.spawn().map_err(|e| {
                format!(
                    "failed to spawn HTTP Tier 3 worker `{}` (`{program}`): {e}",
                    self.name
                )
            })?;
            *guard = Some(child);
        }
        Ok(())
    }

    fn invoke(
        &self,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
    ) -> Result<HandlerResponse, String> {
        if let Some(ref url) = self.cfg.url {
            self.ensure_http_child()?;
            return self.invoke_http(url, req);
        }

        // Attempt once with a pooled child, automatically restarting once on broken pipe / crash.
        for attempt in 0..2 {
            let mut lc = self.checkout_stdio()?;
            match self.exchange_stdio(&mut lc, file, export, req, host) {
                Ok(resp) => {
                    self.checkin_stdio(lc);
                    return Ok(resp);
                }
                Err(e) => {
                    // Drop broken child & release its pool permit so next attempt spawns fresh.
                    drop(lc);
                    self.release_permit_only();
                    if attempt == 1 {
                        return Err(format!("Tier 3 worker `{}` failed: {e}", self.name));
                    }
                }
            }
        }
        unreachable!()
    }

    fn exchange_stdio(
        &self,
        lc: &mut LiveChild,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
    ) -> Result<HandlerResponse, String> {
        let msg = HostToWorker::Invoke {
            file,
            export,
            request: req,
        };
        let mut line = serde_json::to_string(&msg).map_err(|e| e.to_string())?;
        line.push('\n');
        lc.stdin
            .write_all(line.as_bytes())
            .and_then(|_| lc.stdin.flush())
            .map_err(|e| format!("write to worker stdin failed: {e}"))?;

        let mut buf = String::new();
        let mut turns = 0usize;
        loop {
            turns += 1;
            if turns > 4096 {
                return Err(format!(
                    "worker `{}` exceeded max host_call round-trips per request",
                    self.name
                ));
            }
            buf.clear();
            let n = (&mut lc.stdout)
                .take((MAX_WORKER_LINE_BYTES + 1) as u64)
                .read_line(&mut buf)
                .map_err(|e| format!("read from worker stdout failed: {e}"))?;
            if n == 0 {
                return Err("worker exited unexpectedly (EOF on stdout)".to_string());
            }
            if n > MAX_WORKER_LINE_BYTES {
                return Err(format!(
                    "worker `{}` IPC message exceeded 16 MiB line limit",
                    self.name
                ));
            }
            let trimmed = buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let incoming: WorkerToHost = serde_json::from_str(trimmed).map_err(|e| {
                format!(
                    "invalid JSON from worker `{}` (`{trimmed}`): {e}",
                    self.name
                )
            })?;
            match incoming {
                WorkerToHost::HostCall { op, arg } => {
                    let reply = match dispatch_host_op(host, &op, &arg) {
                        Ok(val) => HostToWorker::HostResult {
                            ok: true,
                            value: Some(val),
                            error: None,
                        },
                        Err(err) => HostToWorker::HostResult {
                            ok: false,
                            value: None,
                            error: Some(err),
                        },
                    };
                    let mut out = serde_json::to_string(&reply).map_err(|e| e.to_string())?;
                    out.push('\n');
                    lc.stdin
                        .write_all(out.as_bytes())
                        .and_then(|_| lc.stdin.flush())
                        .map_err(|e| format!("write host_result to worker failed: {e}"))?;
                }
                WorkerToHost::Response { response } => return Ok(response),
                WorkerToHost::Error { error } => return Err(error),
            }
        }
    }

    fn invoke_http(&self, base_url: &str, req: &HandlerRequest) -> Result<HandlerResponse, String> {
        let url = format!("{}{}", base_url.trim_end_matches('/'), req.path);
        let body_bytes = if req.body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&req.body).map_err(|e| e.to_string())?
        };
        let method = req.method.clone();
        let headers = req.headers.clone();
        let client = self.http_client.clone();

        let fut = async move {
            let mut b = http::Request::builder().method(method.as_str()).uri(&url);
            for (k, v) in &headers {
                if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length") {
                    b = b.header(k.as_str(), v.as_str());
                }
            }
            if !body_bytes.is_empty() && !headers.contains_key("content-type") {
                b = b.header("content-type", "application/json");
            }
            let hreq = b
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| e.to_string())?;
            let resp = client
                .request(hreq)
                .await
                .map_err(|e| format!("HTTP worker request to `{url}` failed: {e}"))?;
            let status = resp.status().as_u16();
            let mut out_headers = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(s) = v.to_str() {
                    out_headers.insert(k.as_str().to_string(), s.to_string());
                }
            }
            let raw = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            let (json_val, text_val) = if raw.is_empty() {
                (Some(json!({})), None)
            } else if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                (Some(v), None)
            } else {
                (None, Some(String::from_utf8_lossy(&raw).into_owned()))
            };
            Ok::<HandlerResponse, String>(HandlerResponse {
                status,
                headers: out_headers,
                json: json_val,
                text: text_val,
                body_base64: None,
            })
        };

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
                .map_err(|e| e.to_string())?
                .block_on(fut)
        }
    }
}

/// Manages all Tier 3 supervised workers declared in `bebox.toml`.
#[derive(Default)]
pub struct WorkerRuntime {
    workers: BTreeMap<String, Arc<SupervisedWorker>>,
    ext_map: BTreeMap<String, String>,
}

impl WorkerRuntime {
    pub fn from_configs(configs: &BTreeMap<String, WorkerConfig>) -> Self {
        Self::from_configs_with_root(configs, None)
    }

    pub fn from_configs_with_root(
        configs: &BTreeMap<String, WorkerConfig>,
        project_root: Option<&std::path::Path>,
    ) -> Self {
        let mut workers = BTreeMap::new();
        let mut ext_map = BTreeMap::new();
        for (name, cfg) in configs {
            for ext in &cfg.extensions {
                ext_map.insert(ext.clone(), name.clone());
            }
            let mut resolved_cfg = cfg.clone();
            if let Some(root) = project_root {
                resolved_cfg.cwd = Some(match &cfg.cwd {
                    Some(raw) => {
                        let p = std::path::Path::new(raw);
                        if p.is_absolute() {
                            raw.clone()
                        } else {
                            root.join(p).to_string_lossy().into_owned()
                        }
                    }
                    None => root.to_string_lossy().into_owned(),
                });
            }
            workers.insert(
                name.clone(),
                Arc::new(SupervisedWorker::new(name.clone(), resolved_cfg)),
            );
        }
        Self { workers, ext_map }
    }

    /// Returns true if `file` matches any registered Tier 3 worker extension.
    pub fn handles_file(&self, file: &str) -> bool {
        self.worker_for_file(file).is_some()
    }

    fn worker_for_file(&self, file: &str) -> Option<&Arc<SupervisedWorker>> {
        for (ext, wname) in &self.ext_map {
            if file.ends_with(ext) {
                return self.workers.get(wname);
            }
        }
        None
    }

    pub fn invoke(
        &self,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
    ) -> Result<HandlerResponse, String> {
        let worker = self
            .worker_for_file(file)
            .ok_or_else(|| format!("no Tier 3 worker registered for `{file}`"))?;
        worker.invoke(file, export, req, host)
    }
}
