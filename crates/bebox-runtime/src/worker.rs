//! Tier 3 supervised out-of-process worker bridge.
//!
//! Spawns and supervises external language runtimes (Python/PyTorch, Bun/Node,
//! native Go, Ruby, or legacy HTTP apps) configured under `[workers.<name>]` in
//! `bebox.toml`.
//!
//! - **Stdio NDJSON RPC mode** (default when `url` is omitted): communicates over
//!   piped stdin/stdout with bidirectional `host_call` / `host_result` callbacks so
//!   external workers retain full access to `BoxHost` (`db.*`, `fetch`, `journal.*`,
//!   `call`, `now_ms`, `rand_u64`) including exact ReadSet tracking and PKU secrets.
//! - **HTTP proxy mode** (when `url` is configured): spawns the optional subprocess
//!   and forwards matching requests over HTTP to `url`.
//! - Automatically restarts crashed worker processes and cleanly terminates children
//!   on `Drop`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse, dispatch_host_op};
use bebox_core::config::WorkerConfig;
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

struct SupervisedWorker {
    name: String,
    cfg: WorkerConfig,
    /// Active stdio child (restarted lazily on crash).
    child: Mutex<Option<LiveChild>>,
    /// Optional background HTTP server child when `cfg.url` is set alongside `cfg.command`.
    http_child: Mutex<Option<Child>>,
}

impl Drop for SupervisedWorker {
    fn drop(&mut self) {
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
        Self {
            name,
            cfg,
            child: Mutex::new(None),
            http_child: Mutex::new(None),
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
        for (k, v) in &self.cfg.env {
            cmd.env(k, v);
        }
        cmd.env("BEBOX_WORKER", &self.name);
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
            for (k, v) in &self.cfg.env {
                cmd.env(k, v);
            }
            cmd.env("BEBOX_WORKER", &self.name);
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

        // Attempt once with cached child, automatically restarting once on broken pipe / crash.
        for attempt in 0..2 {
            let mut guard = self.child.lock().unwrap();
            let dead = match guard.as_mut() {
                Some(lc) => !matches!(lc.child.try_wait(), Ok(None)),
                None => true,
            };
            if dead {
                *guard = Some(self.spawn_stdio()?);
            }
            let lc = guard.as_mut().unwrap();
            match self.exchange_stdio(lc, file, export, req, host) {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    // Kill & clear broken child so the next attempt spawns a fresh one.
                    *guard = None;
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
        loop {
            buf.clear();
            let n = lc
                .stdout
                .read_line(&mut buf)
                .map_err(|e| format!("read from worker stdout failed: {e}"))?;
            if n == 0 {
                return Err("worker exited unexpectedly (EOF on stdout)".to_string());
            }
            let trimmed = buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let incoming: WorkerToHost = serde_json::from_str(trimmed).map_err(|e| {
                format!("invalid JSON from worker `{}` (`{trimmed}`): {e}", self.name)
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

        let fut = async move {
            use bytes::Bytes;
            use http_body_util::{BodyExt, Full};
            use hyper_util::client::legacy::Client;
            use hyper_util::client::legacy::connect::HttpConnector;
            use hyper_util::rt::TokioExecutor;

            let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
            let mut b = http::Request::builder()
                .method(method.as_str())
                .uri(&url);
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
            })
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.block_on(fut)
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
        let mut workers = BTreeMap::new();
        let mut ext_map = BTreeMap::new();
        for (name, cfg) in configs {
            for ext in &cfg.extensions {
                ext_map.insert(ext.clone(), name.clone());
            }
            workers.insert(name.clone(), Arc::new(SupervisedWorker::new(name.clone(), cfg.clone())));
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
