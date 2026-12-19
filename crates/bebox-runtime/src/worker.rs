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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::io::{BufRead, BufReader, Read as _, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct WatchdogTask {
    deadline: Instant,
    seq: u64,
    cancelled: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
    child: Arc<Mutex<Child>>,
}

impl PartialEq for WatchdogTask {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.seq == other.seq
    }
}
impl Eq for WatchdogTask {}
impl PartialOrd for WatchdogTask {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for WatchdogTask {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

struct SharedWatchdog {
    queue: Mutex<BinaryHeap<Reverse<WatchdogTask>>>,
    cv: Condvar,
    next_seq: AtomicU64,
}

fn shared_worker_watchdog() -> &'static Arc<SharedWatchdog> {
    static WD: OnceLock<Arc<SharedWatchdog>> = OnceLock::new();
    WD.get_or_init(|| {
        let wd = Arc::new(SharedWatchdog {
            queue: Mutex::new(BinaryHeap::new()),
            cv: Condvar::new(),
            next_seq: AtomicU64::new(1),
        });
        let bg = Arc::clone(&wd);
        let _ = std::thread::Builder::new()
            .name("bebox-worker-watchdog".to_string())
            .spawn(move || {
                loop {
                    let expired_child: Option<(Arc<AtomicBool>, Arc<Mutex<Child>>)> = {
                        let mut heap = bg.queue.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            let Some(Reverse(top)) = heap.peek() else {
                                heap = bg.cv.wait(heap).unwrap_or_else(|e| e.into_inner());
                                continue;
                            };
                            if top.cancelled.load(Ordering::Acquire) {
                                heap.pop();
                                continue;
                            }
                            let now = Instant::now();
                            if top.deadline <= now {
                                let Reverse(task) = heap.pop().unwrap();
                                break Some((task.timed_out, task.child));
                            }
                            let wait = top.deadline.saturating_duration_since(now);
                            let (next_heap, _) = bg
                                .cv
                                .wait_timeout(heap, wait)
                                .unwrap_or_else(|e| e.into_inner());
                            heap = next_heap;
                        }
                    };
                    if let Some((timed_out, child_mtx)) = expired_child {
                        timed_out.store(true, Ordering::Release);
                        if let Ok(mut child) = child_mtx.lock() {
                            kill_child_tree(&mut child);
                        }
                    }
                }
            });
        wd
    })
}

const DEFAULT_WORKER_TIMEOUT_MS: u64 = 30_000;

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
    child: Arc<Mutex<Child>>,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

fn kill_child_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            // SAFETY: `spawn_stdio` / `ensure_http_child` place each worker in its own
            // process group (`process_group(0)`), so sending SIGKILL to `-pid` kills
            // the worker and any grandchildren that may have inherited its stdout pipe.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

impl Drop for LiveChild {
    fn drop(&mut self) {
        if let Ok(mut c) = self.child.lock() {
            kill_child_tree(&mut c);
            let _ = c.wait();
        }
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
            kill_child_tree(&mut c);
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
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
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
            child: Arc::new(Mutex::new(child)),
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    /// Acquires one warm `LiveChild` slot from the bounded pool (or reserves an
    /// `in_flight` permit to spawn a fresh one outside the pool mutex).
    fn checkout_stdio(&self, timeout_ms: u64) -> Result<LiveChild, String> {
        let wait_limit = Duration::from_millis(timeout_ms.max(50)).min(Duration::from_secs(30));
        let deadline = std::time::Instant::now() + wait_limit;
        let popped = {
            let mut st = self.pool.lock().unwrap();
            loop {
                while let Some(lc) = st.idle.pop() {
                    let alive = lc
                        .child
                        .lock()
                        .ok()
                        .and_then(|mut c| c.try_wait().ok())
                        .is_some_and(|s| s.is_none());
                    if alive {
                        st.in_flight += 1;
                        return Ok(lc);
                    }
                    // Dead idle process: drop & try next.
                }
                if st.in_flight < self.max_pool_size {
                    st.in_flight += 1;
                    break None;
                }
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    return Err(format!(
                        "timed out waiting for busy Tier 3 worker pool `{}`",
                        self.name
                    ));
                }
                let (next_st, wait_res) = self.pool_cv.wait_timeout(st, rem).unwrap();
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
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt as _;
                cmd.process_group(0);
            }
            let child = cmd.spawn().map_err(|e| {
                format!(
                    "failed to spawn HTTP Tier 3 worker `{}` (`{program}`): {e}",
                    self.name
                )
            })?;
            *guard = Some(child);
            if let Some(ref url) = self.cfg.url {
                wait_for_http_worker_ready(
                    &self.name,
                    url,
                    guard.as_mut(),
                    Duration::from_secs(5),
                )?;
            }
        }
        Ok(())
    }

    fn invoke(
        &self,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
        timeout_ms: Option<u64>,
    ) -> Result<HandlerResponse, String> {
        let effective_ms = timeout_ms.unwrap_or(DEFAULT_WORKER_TIMEOUT_MS).max(50);
        if let Some(ref url) = self.cfg.url {
            self.ensure_http_child()?;
            return self.invoke_http(url, req, effective_ms);
        }

        // Attempt once with a pooled child, automatically restarting once on broken pipe / crash
        // (but NEVER retrying a timed-out call!).
        for attempt in 0..2 {
            let mut lc = self.checkout_stdio(timeout_ms.unwrap_or(30_000))?;
            match self.exchange_stdio_with_timeout(&mut lc, file, export, req, host, effective_ms) {
                Ok(resp) => {
                    self.checkin_stdio(lc);
                    return Ok(resp);
                }
                Err((timed_out, e)) => {
                    // Drop broken/killed child & release its pool permit so next call spawns fresh.
                    drop(lc);
                    self.release_permit_only();
                    if timed_out || attempt == 1 {
                        return Err(format!("Tier 3 worker `{}` failed: {e}", self.name));
                    }
                }
            }
        }
        unreachable!()
    }

    fn exchange_stdio_with_timeout(
        &self,
        lc: &mut LiveChild,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
        timeout_ms: u64,
    ) -> Result<HandlerResponse, (bool, String)> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let timed_out = Arc::new(AtomicBool::new(false));
        let wd = shared_worker_watchdog();
        let seq = wd.next_seq.fetch_add(1, Ordering::Relaxed);
        {
            let mut heap = wd.queue.lock().unwrap_or_else(|e| e.into_inner());
            heap.push(Reverse(WatchdogTask {
                deadline: Instant::now() + Duration::from_millis(timeout_ms),
                seq,
                cancelled: Arc::clone(&cancelled),
                timed_out: Arc::clone(&timed_out),
                child: Arc::clone(&lc.child),
            }));
            wd.cv.notify_one();
        }

        let result = self.exchange_stdio(lc, file, export, req, host);

        cancelled.store(true, Ordering::Release);
        wd.cv.notify_one();

        if timed_out.load(Ordering::Acquire) {
            return Err((
                true,
                format!("timed out after {timeout_ms}ms and worker subprocess was killed"),
            ));
        }
        result.map_err(|e| (false, e))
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

    fn invoke_http(
        &self,
        base_url: &str,
        req: &HandlerRequest,
        timeout_ms: u64,
    ) -> Result<HandlerResponse, String> {
        let mut url = format!("{}{}", base_url.trim_end_matches('/'), req.path);
        if !req.query.is_empty() {
            let qs: Vec<String> = req
                .query
                .iter()
                .map(|(k, v)| {
                    let val_s = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    format!("{}={}", percent_encode_qs(k), percent_encode_qs(&val_s))
                })
                .collect();
            url.push('?');
            url.push_str(&qs.join("&"));
        }
        let body_bytes = if let Some(ref b64) = req.raw_body_base64
            && !b64.is_empty()
        {
            bebox_abi::decode_base64(b64)?
        } else if req.body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&req.body).map_err(|e| e.to_string())?
        };
        let method = req.method.clone();
        let headers = req.headers.clone();
        let client = self.http_client.clone();

        let fut = async move {
            let mut b = http::Request::builder().method(method.as_str()).uri(&url);
            let mut has_ct = false;
            for (k, v) in &headers {
                if k.eq_ignore_ascii_case("content-type") {
                    has_ct = true;
                }
                if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length") {
                    b = b.header(k.as_str(), v.as_str());
                }
            }
            if !body_bytes.is_empty() && !has_ct {
                b = b.header("content-type", "application/json");
            }
            let hreq = b
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| e.to_string())?;
            let resp =
                tokio::time::timeout(Duration::from_millis(timeout_ms), client.request(hreq))
                    .await
                    .map_err(|_| {
                        format!("HTTP worker request to `{url}` timed out after {timeout_ms}ms")
                    })?
                    .map_err(|e| format!("HTTP worker request to `{url}` failed: {e}"))?;
            let status = resp.status().as_u16();
            let (out_headers, out_multi_headers) =
                crate::outbound::collect_response_headers(resp.headers());
            let raw = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                http_body_util::Limited::new(resp.into_body(), MAX_WORKER_LINE_BYTES).collect(),
            )
            .await
            .map_err(|_| format!("HTTP worker body read timed out after {timeout_ms}ms"))?
            .map_err(|e| format!("HTTP worker body read failed or exceeded limit: {e}"))?
            .to_bytes();
            let (json_val, text_val, b64_val) = if raw.is_empty() {
                (Some(json!({})), None, None)
            } else if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                (Some(v), None, None)
            } else if let Ok(s) = std::str::from_utf8(&raw) {
                (None, Some(s.to_string()), None)
            } else {
                (None, None, Some(bebox_abi::encode_base64(&raw)))
            };
            Ok::<HandlerResponse, String>(HandlerResponse {
                status,
                headers: out_headers,
                multi_headers: out_multi_headers,
                json: json_val,
                text: text_val,
                body_base64: b64_val,
            })
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| handle.block_on(fut))
            } else {
                std::thread::scope(|s| {
                    s.spawn(move || {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|e| format!("failed to build tokio runtime: {e}"))?
                            .block_on(fut)
                    })
                    .join()
                    .unwrap_or_else(|_| Err("HTTP worker thread panicked".to_string()))
                })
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

fn parse_http_host_port(url: &str) -> Option<(String, u16)> {
    let uri: http::Uri = url.parse().ok()?;
    let host = uri.host()?.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or_else(|| {
        if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        }
    });
    Some((host, port))
}

fn wait_for_http_worker_ready(
    worker_name: &str,
    url: &str,
    child: Option<&mut Child>,
    max_wait: Duration,
) -> Result<(), String> {
    use std::net::{TcpStream, ToSocketAddrs};

    let Some((host, port)) = parse_http_host_port(url) else {
        return Ok(());
    };
    let mut child = child;
    let deadline = Instant::now() + max_wait;
    let mut backoff = Duration::from_millis(20);
    loop {
        if let Some(c) = child.as_deref_mut()
            && let Ok(Some(status)) = c.try_wait()
        {
            return Err(format!(
                "HTTP Tier 3 worker `{worker_name}` exited with {status} before accepting connections on `{url}`"
            ));
        }
        if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
            for addr in addrs {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
                    return Ok(());
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "HTTP Tier 3 worker `{worker_name}` did not become ready on `{url}` within {}ms",
                max_wait.as_millis()
            ));
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(100));
    }
}

fn percent_encode_qs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

/// Manages all Tier 3 supervised workers declared in `bebox.toml`.
#[derive(Default)]
pub struct WorkerRuntime {
    workers: BTreeMap<String, Arc<SupervisedWorker>>,
    ext_map: BTreeMap<String, String>,
}

fn resolve_worker_config(
    cfg: &WorkerConfig,
    project_root: Option<&std::path::Path>,
) -> WorkerConfig {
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
    resolved_cfg
}

impl WorkerRuntime {
    pub fn from_configs(configs: &BTreeMap<String, WorkerConfig>) -> Self {
        Self::from_configs_reusing(configs, None, None)
    }

    pub fn from_configs_with_root(
        configs: &BTreeMap<String, WorkerConfig>,
        project_root: Option<&std::path::Path>,
    ) -> Self {
        Self::from_configs_reusing(configs, project_root, None)
    }

    /// Builds a [`WorkerRuntime`], reusing unchanged HTTP-mode `SupervisedWorker` instances
    /// (live subprocess + keep-alive pool) from `previous` across Cartridge hot-swaps.
    pub fn from_configs_reusing(
        configs: &BTreeMap<String, WorkerConfig>,
        project_root: Option<&std::path::Path>,
        previous: Option<&WorkerRuntime>,
    ) -> Self {
        let mut workers = BTreeMap::new();
        let mut ext_map = BTreeMap::new();
        for (name, cfg) in configs {
            for ext in &cfg.extensions {
                ext_map.insert(ext.clone(), name.clone());
            }
            let resolved_cfg = resolve_worker_config(cfg, project_root);
            let reused = previous
                .and_then(|prev| prev.workers.get(name))
                .filter(|w| resolved_cfg.url.is_some() && w.cfg == resolved_cfg)
                .cloned();
            workers.insert(
                name.clone(),
                reused
                    .unwrap_or_else(|| Arc::new(SupervisedWorker::new(name.clone(), resolved_cfg))),
            );
        }
        Self { workers, ext_map }
    }

    /// Returns true if `file` matches any registered Tier 3 worker extension.
    pub fn handles_file(&self, file: &str) -> bool {
        self.worker_for_file(file).is_some()
    }

    fn worker_for_file(&self, file: &str) -> Option<&Arc<SupervisedWorker>> {
        // Prefer the longest matching extension suffix (e.g. `.worker.js` over `.js`).
        self.ext_map
            .iter()
            .filter(|(ext, _)| file.ends_with(ext.as_str()))
            .max_by_key(|(ext, _)| ext.len())
            .and_then(|(_, wname)| self.workers.get(wname))
    }

    pub fn invoke(
        &self,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
    ) -> Result<HandlerResponse, String> {
        self.invoke_with_timeout(file, export, req, host, None)
    }

    pub fn invoke_with_timeout(
        &self,
        file: &str,
        export: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
        timeout_ms: Option<u64>,
    ) -> Result<HandlerResponse, String> {
        let worker = self
            .worker_for_file(file)
            .ok_or_else(|| format!("no Tier 3 worker registered for `{file}`"))?;
        worker.invoke(file, export, req, host, timeout_ms)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use bebox_abi::{OutboundRequest, OutboundResponse, ReadSet};
    use serde_json::Map;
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
    fn stdio_worker_watchdog_kills_hung_subprocess_on_timeout() {
        let mut cfgs = BTreeMap::new();
        cfgs.insert(
            "hang".to_string(),
            WorkerConfig {
                extensions: vec![".hang".to_string()],
                // Reads one line then sleeps 30s without replying.
                command: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "read line; sleep 30".to_string(),
                ],
                url: None,
                cwd: None,
                env: BTreeMap::new(),
                pool_size: Some(1),
            },
        );
        let rt = WorkerRuntime::from_configs(&cfgs);
        let req = HandlerRequest {
            request_id: "w1".into(),
            method: "GET".into(),
            path: "/hang".into(),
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
            .invoke_with_timeout("test.hang", "run", &req, &NoopHost, Some(150))
            .expect_err("hung worker must be killed on timeout");
        let elapsed = t0.elapsed();
        assert!(
            err.contains("timed out after 150ms"),
            "unexpected worker timeout error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "worker watchdog took too long: {elapsed:?}"
        );
    }

    #[test]
    fn http_worker_reused_when_config_unchanged_and_replaced_when_changed() {
        let mut cfgs = BTreeMap::new();
        cfgs.insert(
            "api".to_string(),
            WorkerConfig {
                extensions: vec![".api".to_string()],
                command: vec!["/bin/true".to_string()],
                url: Some("http://127.0.0.1:18080".to_string()),
                cwd: None,
                env: BTreeMap::new(),
                pool_size: Some(2),
            },
        );
        let rt1 = WorkerRuntime::from_configs_reusing(&cfgs, None, None);
        let rt2 = WorkerRuntime::from_configs_reusing(&cfgs, None, Some(&rt1));
        assert!(
            Arc::ptr_eq(
                rt1.workers.get("api").unwrap(),
                rt2.workers.get("api").unwrap()
            ),
            "unchanged HTTP worker must be reused across hot-swaps"
        );

        let mut changed = cfgs.clone();
        changed.get_mut("api").unwrap().url = Some("http://127.0.0.1:18081".to_string());
        let rt3 = WorkerRuntime::from_configs_reusing(&changed, None, Some(&rt2));
        assert!(
            !Arc::ptr_eq(
                rt2.workers.get("api").unwrap(),
                rt3.workers.get("api").unwrap()
            ),
            "changed HTTP worker config must spawn a new SupervisedWorker"
        );
    }

    #[test]
    fn http_worker_readiness_detects_early_exit() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 1"])
            .spawn()
            .expect("spawn exiting child");
        let err = wait_for_http_worker_ready(
            "bad",
            "http://127.0.0.1:19999",
            Some(&mut child),
            Duration::from_secs(2),
        )
        .expect_err("exiting child must fail readiness check");
        assert!(err.contains("exited"), "unexpected error: {err}");
    }
}
