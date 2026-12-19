//! Per-request `unsworn_core::pipeline::Host` adapter (`RequestHost`) and `RequestPipelineStore`.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bebox_abi::{BoxHost, HandlerRequest, ReadSet, decode_base64, encode_base64};
use bebox_core::{RequestStore, StoredHttpRow, encode_composite_key};
use bytes::Bytes;
use http::StatusCode;
use serde_json::{Value, json};
use unsworn_core::pipeline::{
    Body, CallError, Deadline, FetchError, Host as PipelineHost, Problem, ProxyRequest, Reply,
    Response as PipelineResponse, StaticRequest, Step,
};
use unsworn_core::policy::HandlerRef;
use unsworn_core::store::{CachedResponse, RateLimiter, ResponseCache, StoreError};
use unsworn_proto::{HeaderValues, Json as ProtoJson};

use crate::branch::{BeboxBranch, BranchOutboundPolicy, CreateBranchRequest};
use crate::sql_bridge::AppTx;
use crate::static_files::{StaticStreamBody, serve_static_asset};

use super::BeboxEngine;
use super::cap_host::RequestCapHost;
use super::dispatch::{
    InflightIdemGuard, PendingIdemStore, ct_eq, parse_json_strict_no_dup_keys,
    presented_principal_scope,
};
use super::state::{BoxClock, CartridgeSlot, HandledResponse, StreamSinkState, run_blocking_io};

/// Per-request adapter implementing `unsworn_core::pipeline::Host`.
///
/// Allocates zero `Arc<Mutex<...>>` or formatted step strings on static routes
/// and `ReadSetCache` hits; lazily initializes handler capability tracking only
/// when a handler actually executes.
pub(super) struct RequestHost {
    pub(super) engine: Arc<BeboxEngine>,
    pub(super) slot: Arc<CartridgeSlot>,
    pub(super) raw_headers: http::HeaderMap,
    pub(super) raw_query: Option<String>,
    pub(super) raw_body_bytes: Bytes,
    pub(super) req_body_hash: Vec<u8>,
    pub(super) seq: u64,
    pub(super) explicit_id: Option<String>,
    pub(super) client_ip: IpAddr,
    pub(super) trusted_peer: bool,
    pub(super) tls: bool,
    pub(super) read_set: OnceLock<Arc<Mutex<ReadSet>>>,
    pub(super) read_seq: AtomicU64,
    pub(super) sql_read_seq: AtomicU64,
    pub(super) steps: Mutex<Vec<String>>,
    #[allow(clippy::type_complexity)]
    pub(super) logs: OnceLock<Arc<Mutex<Vec<(String, String)>>>>,
    pub(super) shadow_mode: bool,
    pub(super) shadow_blocked_by_state: Arc<AtomicBool>,
    pub(super) shadow_tx: Arc<Mutex<Option<AppTx>>>,
    pub(super) branch: Option<Arc<BeboxBranch>>,
    pub(super) executed_version: AtomicU64,
    pub(super) replayed_idem: Mutex<Option<(StoredHttpRow, u64)>>,
    pub(super) pending_idem_store: Mutex<Option<PendingIdemStore>>,
    pub(super) captured_auth: Mutex<Option<Value>>,
    pub(super) stream_sink: Arc<Mutex<StreamSinkState>>,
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
                    if !cfg.mcp.allow_cartridge {
                        if req.cartridge_base64.is_some() || !req.files.is_empty() {
                            return json_reply(
                                403,
                                json!({
                                    "error": "attaching candidate Cartridges over MCP requires `[branches.mcp].allow_cartridge = true`"
                                }),
                            );
                        }
                        if let Some(ref pid) = req.from_branch {
                            let now_ms = self.engine.clock.now_ms();
                            if let Some(parent) = self.engine.branches.get(pid, now_ms) {
                                let tok = req.from_branch_token.as_deref().unwrap_or("");
                                if !parent.verify_token(tok) {
                                    return json_reply(
                                        401,
                                        json!({ "error": "invalid `from_branch_token`" }),
                                    );
                                }
                                if parent.candidate_cartridge().is_some() {
                                    return json_reply(
                                        403,
                                        json!({
                                            "error": "forking a branch with a candidate Cartridge over MCP requires `[branches.mcp].allow_cartridge = true`"
                                        }),
                                    );
                                }
                            }
                        }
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
pub(super) enum RequestPipelineStore {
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
                {
                    let mut inflight = br.inflight_idem.lock().unwrap();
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
                    branch: Some(Arc::clone(br)),
                    key: composite,
                });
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
                    branch: None,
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
                let mut proto_resp = unsworn_proto::Response::new(request.id, 504);
                proto_resp.json = Some(ProtoJson::Value(json!({
                    "error": "request deadline exceeded before handler execution"
                })));
                return Ok(Reply::Response {
                    response: proto_resp,
                    body: Body::Empty,
                });
            }
            Some(
                (rem.as_millis() as u64)
                    .min(js_cap)
                    .clamp(50, js_cap.max(50)),
            )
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
            shadow_tx_checkpoints: Mutex::new(BTreeMap::new()),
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
        let multi_keys: std::collections::BTreeSet<String> = hresp
            .multi_headers
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        for (k, v) in hresp.headers {
            let lower = k.to_ascii_lowercase();
            if lower == "content-type" {
                has_ct = true;
            }
            if !multi_keys.contains(&lower) {
                proto_resp.headers.insert(lower, HeaderValues::One(v));
            }
        }
        let mut grouped_multi: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (k, v) in hresp.multi_headers {
            let lower = k.to_ascii_lowercase();
            if lower == "content-type" {
                has_ct = true;
            }
            grouped_multi.entry(lower).or_default().push(v);
        }
        for (k, vals) in grouped_multi {
            if vals.len() == 1 {
                proto_resp
                    .headers
                    .insert(k, HeaderValues::One(vals.into_iter().next().unwrap()));
            } else {
                proto_resp.headers.insert(k, HeaderValues::Many(vals));
            }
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
        if matches!(
            *self.slot.static_assets,
            crate::static_files::StaticAssetSource::Disk(_)
        ) {
            let assets = Arc::clone(&self.slot.static_assets);
            if let Ok(resp) =
                tokio::task::spawn_blocking(move || serve_static_asset(&assets, request)).await
            {
                return resp;
            }
            return unsworn_core::pipeline::problem_response(Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "static asset task failed",
            ));
        }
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
