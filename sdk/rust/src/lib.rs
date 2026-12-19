//! Ergonomic, safe Rust SDK for writing Tier 1A `bebox` WebAssembly handlers.
//!
//! # Example
//! ```ignore
//! use bebox_sdk::{BeboxContext, HandlerRequest, HandlerResponse, export_handlers, json};
//!
//! fn hello(req: &HandlerRequest, ctx: &BeboxContext) -> HandlerResponse {
//!     HandlerResponse::json(200, json!({
//!         "path": req.path,
//!         "now_ms": ctx.now_ms(),
//!     }))
//! }
//!
//! export_handlers! {
//!     "hello" => hello,
//! }
//! ```

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
pub use serde_json::{self, Map, Value, json};

/// Incoming HTTP/function request delivered to a `bebox` handler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandlerRequest {
    pub request_id: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub params: Map<String, Value>,
    #[serde(default)]
    pub query: Map<String, Value>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_body_base64: Option<String>,
    #[serde(default)]
    pub auth: Value,
    #[serde(default)]
    pub context: Map<String, Value>,
}

impl HandlerRequest {
    /// Decodes the exact unmodified raw request bytes (for webhook HMAC verification and binary uploads).
    pub fn raw_body_bytes(&self) -> Result<Vec<u8>, String> {
        match self.raw_body_base64.as_deref() {
            Some(b64) if !b64.is_empty() => decode_base64(b64),
            _ => Ok(Vec::new()),
        }
    }

    /// Decodes the exact unmodified raw request body as UTF-8 text.
    pub fn raw_body_text(&self) -> Result<String, String> {
        let bytes = self.raw_body_bytes()?;
        String::from_utf8(bytes).map_err(|e| format!("raw request body is not valid UTF-8: {e}"))
    }
}

/// Response returned by a `bebox` handler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandlerResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Multi-value HTTP response headers (e.g. repeated `Set-Cookie` or `Link` headers).
    /// When a header name appears here, its entries supersede the single-value entry in `headers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multi_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

impl HandlerResponse {
    pub fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            json: Some(value),
            text: None,
            body_base64: None,
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            json: None,
            text: Some(body.into()),
            body_base64: None,
        }
    }

    pub fn bytes(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            json: None,
            text: None,
            body_base64: Some(encode_base64(body)),
        }
    }

    pub fn bytes_with_content_type(
        status: u16,
        content_type: impl Into<String>,
        body: &[u8],
    ) -> Self {
        Self::bytes(status, body).header("content-type", content_type)
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Appends a multi-value header (e.g. `Set-Cookie`, `Link`) without overwriting earlier values.
    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.multi_headers.push((name.into(), value.into()));
        self
    }
}

/// Response from a declared `[outbound.<name>]` HTTP service call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboundResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multi_headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

/// Metadata returned when opening a streaming outbound response (`BeboxContext::fetch_stream_open`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundStreamMeta {
    pub stream_id: u64,
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Handle for incrementally reading and closing a streaming outbound HTTP response.
pub struct OutboundByteStream {
    meta: OutboundStreamMeta,
    closed: bool,
}

impl OutboundByteStream {
    pub fn stream_id(&self) -> u64 {
        self.meta.stream_id
    }

    pub fn status(&self) -> u16 {
        self.meta.status
    }

    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.meta.headers
    }

    pub fn meta(&self) -> &OutboundStreamMeta {
        &self.meta
    }

    /// Reads the next chunk (up to `max_bytes`), returning `Ok(None)` at EOF.
    pub fn read(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        if self.closed {
            return Ok(None);
        }
        let v = host_call(
            "fetch.stream.read",
            &json!({
                "stream_id": self.meta.stream_id,
                "max_bytes": max_bytes,
            }),
        )?;
        if v.get("done").and_then(Value::as_bool) == Some(true) {
            self.closed = true;
            return Ok(None);
        }
        let Some(b64) = v.get("chunk_base64").and_then(Value::as_str) else {
            return Err("fetch.stream.read response missing `chunk_base64`".to_string());
        };
        decode_base64(b64).map(Some)
    }

    /// Explicitly closes the upstream response stream.
    pub fn close(&mut self) -> Result<(), String> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let _ = host_call(
            "fetch.stream.close",
            &json!({ "stream_id": self.meta.stream_id }),
        )?;
        Ok(())
    }
}

/// Handle for incrementally streaming an HTTP response body from a handler.
pub struct ResponseStream<'a> {
    _ctx: &'a BeboxContext,
}

impl ResponseStream<'_> {
    /// Begins streaming with the given HTTP status code and response headers.
    pub fn start(&self, status: u16, headers: &BTreeMap<String, String>) -> Result<(), String> {
        let _ = host_call(
            "stream.start",
            &json!({ "status": status, "headers": headers }),
        )?;
        Ok(())
    }

    /// Writes a UTF-8 text chunk to the response stream.
    pub fn write(&self, chunk: &str) -> Result<(), String> {
        let _ = host_call("stream.write", &json!({ "chunk": chunk }))?;
        Ok(())
    }

    /// Writes a raw binary chunk to the response stream.
    pub fn write_bytes(&self, bytes: &[u8]) -> Result<(), String> {
        let _ = host_call(
            "stream.write",
            &json!({ "chunk_base64": encode_base64(bytes) }),
        )?;
        Ok(())
    }

    /// Finishes the response stream.
    pub fn close(&self) -> Result<(), String> {
        let _ = host_call("stream.close", &json!({}))?;
        Ok(())
    }
}

impl OutboundResponse {
    pub fn bytes(&self) -> Result<Option<Vec<u8>>, String> {
        match self.body_base64.as_deref() {
            Some(b64) => decode_base64(b64).map(Some),
            None => Ok(None),
        }
    }
}

/// Capability context injected into every `bebox` Rust Wasm handler.
pub struct BeboxContext {
    request_id: String,
}

impl BeboxContext {
    pub fn new(request_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
        }
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Access embedded `[state]` (`dimedb`) reads and at-most-once transactional commands.
    pub fn state(&self) -> StateClient<'_> {
        StateClient { ctx: self }
    }

    /// Access embedded `[sql]` (`rodedb`) relational, JSONB, BM25 full-text,
    /// and Int8-quantized vector SQL queries and SSI transactions.
    pub fn sql(&self) -> SqlClient<'_> {
        SqlClient { ctx: self }
    }

    /// Access declared `[blobs.<name>]` object storage (LocalFs, S3/R2, CoW branch overlay).
    pub fn blobs(&self) -> BlobsClient<'_> {
        BlobsClient { ctx: self }
    }

    /// Access native `[[ws]]` WebSocket room pub/sub and direct messaging.
    pub fn ws(&self) -> WsClient<'_> {
        WsClient { ctx: self }
    }

    /// Access durable `[[job]]` queues.
    pub fn jobs(&self) -> JobsClient<'_> {
        JobsClient { ctx: self }
    }

    /// Access durable `[[workflow]]` control operations (`start`, `get`, `signal`, `cancel`).
    pub fn workflows(&self) -> WorkflowsClient<'_> {
        WorkflowsClient { ctx: self }
    }

    /// Access in-workflow suspension primitives (`sleep`, `wait_event`) inside a `[[workflow]]` handler.
    pub fn workflow(&self) -> WorkflowRunContext<'_> {
        WorkflowRunContext { ctx: self }
    }

    /// Single-Cluster Mode atomic multi-engine commit using `self.request_id()`:
    /// executes `state_command` in `[state]` and, if accepted, commits BOTH `[state]` and
    /// `sql` in `[sql]` inside one Raft entry.
    pub fn multi_commit(
        &self,
        state_command: &str,
        state_args: &Value,
        sql: &str,
        sql_params: &[Value],
    ) -> Result<Value, String> {
        self.multi_commit_with_id(
            state_command,
            self.request_id(),
            state_args,
            sql,
            sql_params,
        )
    }

    /// Single-Cluster Mode atomic multi-engine commit with an explicit `request_id`.
    pub fn multi_commit_with_id(
        &self,
        state_command: &str,
        request_id: &str,
        state_args: &Value,
        sql: &str,
        sql_params: &[Value],
    ) -> Result<Value, String> {
        host_call(
            "multi_commit",
            &json!({
                "state_command": state_command,
                "request_id": request_id,
                "state_args": state_args,
                "sql": sql,
                "sql_params": sql_params,
            }),
        )
    }

    /// Deterministic host wall clock in milliseconds since Unix epoch.
    pub fn now_ms(&self) -> u64 {
        host_call("now_ms", &json!({}))
            .ok()
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    }

    /// Deterministic host PRNG `u64` (seeded in `bebox sim`).
    pub fn rand_u64(&self) -> u64 {
        host_call("rand_u64", &json!({}))
            .ok()
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    }

    /// Semantic version of the running `bebox` runtime binary (e.g. `"0.3.0"`).
    pub fn version(&self) -> String {
        host_call("version", &json!({}))
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// Calls another declared `[[function]]` in-process (any language, zero IPC).
    pub fn call(&self, name: &str, args: &Value) -> Result<Value, String> {
        host_call("call", &json!({ "name": name, "args": args }))
    }

    /// Calls a declared `[outbound.<service>]` endpoint (host injects credentials).
    pub fn fetch(
        &self,
        service: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<OutboundResponse, String> {
        self.fetch_with_options(service, method, path, &BTreeMap::new(), body, None, None)
    }

    /// Calls a declared `[outbound.<service>]` endpoint with optional custom headers
    /// and JSON, raw text, or base64 binary request body.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_with_options(
        &self,
        service: &str,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&Value>,
        body_text: Option<&str>,
        body_base64: Option<&str>,
    ) -> Result<OutboundResponse, String> {
        let mut req = json!({
            "service": service,
            "method": method,
            "path": path,
            "headers": headers,
            "body": body,
        });
        if let Some(obj) = req.as_object_mut() {
            if let Some(t) = body_text {
                obj.insert("body_text".to_string(), Value::String(t.to_string()));
            }
            if let Some(b64) = body_base64 {
                obj.insert("body_base64".to_string(), Value::String(b64.to_string()));
            }
        }
        let v = host_call("fetch", &req)?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Executes multiple declared `[outbound.<service>]` requests concurrently.
    pub fn fetch_all(&self, requests: &[Value]) -> Result<Vec<OutboundResponse>, String> {
        let v = host_call("fetch_all", &json!({ "requests": requests }))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Opens a streaming response from a declared `[outbound.<service>]` endpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_stream_open(
        &self,
        service: &str,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&Value>,
        body_text: Option<&str>,
        body_base64: Option<&str>,
    ) -> Result<OutboundByteStream, String> {
        let mut req = json!({
            "service": service,
            "method": method,
            "path": path,
            "headers": headers,
            "body": body,
        });
        if let Some(obj) = req.as_object_mut() {
            if let Some(t) = body_text {
                obj.insert("body_text".to_string(), Value::String(t.to_string()));
            }
            if let Some(b64) = body_base64 {
                obj.insert("body_base64".to_string(), Value::String(b64.to_string()));
            }
        }
        let v = host_call("fetch.stream.open", &req)?;
        let meta: OutboundStreamMeta = serde_json::from_value(v).map_err(|e| e.to_string())?;
        Ok(OutboundByteStream {
            meta,
            closed: false,
        })
    }

    /// Returns a handle for streaming incremental HTTP response chunks to the client.
    pub fn stream(&self) -> ResponseStream<'_> {
        ResponseStream { _ctx: self }
    }

    /// Runs a durable execution step journaled durably in `SystemDb` WAL by
    /// `(request_id, step_key)`. On crash/retry, returns the cached result
    /// without re-running `f`.
    pub fn journal<F>(&self, step_key: &str, f: F) -> Result<Value, String>
    where
        F: FnOnce() -> Result<Value, String>,
    {
        let cached = host_call(
            "journal.get",
            &json!({ "request_id": self.request_id, "step": step_key }),
        )?;
        if cached.get("hit").and_then(Value::as_bool) == Some(true) {
            return Ok(cached.get("value").cloned().unwrap_or(Value::Null));
        }
        let val = f()?;
        let _ = host_call(
            "journal.put",
            &json!({ "request_id": self.request_id, "step": step_key, "value": val }),
        );
        Ok(val)
    }

    /// Emits a structured log message captured by the host and `bebox-sim`.
    pub fn log(&self, level: &str, message: &str) {
        let _ = host_call("log", &json!({ "level": level, "message": message }));
    }
}

/// Embedded `[state]` (`dimedb`) client scoped to the current request (tracks exact read sets).
pub struct StateClient<'a> {
    ctx: &'a BeboxContext,
}

impl StateClient<'_> {
    pub fn get(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        let v = host_call("state.get", &json!({ "table": table, "key": key }))?;
        if v.is_null() { Ok(None) } else { Ok(Some(v)) }
    }

    pub fn list(&self, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String> {
        host_call(
            "state.list",
            &json!({ "table": table, "after": after, "limit": limit }),
        )
    }

    pub fn find(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String> {
        host_call(
            "state.find",
            &json!({ "table": table, "index": index, "value": value, "limit": limit }),
        )
    }

    pub fn call(&self, command: &str, args: &Value) -> Result<Value, String> {
        self.call_with_id(command, self.ctx.request_id(), args)
    }

    pub fn call_with_id(
        &self,
        command: &str,
        request_id: &str,
        args: &Value,
    ) -> Result<Value, String> {
        host_call(
            "state.call",
            &json!({ "command": command, "request_id": request_id, "args": args }),
        )
    }

    pub fn lookup(&self, request_id: &str) -> Result<Value, String> {
        host_call("state.lookup", &json!({ "request_id": request_id }))
    }
}

/// Result returned by `[sql]` (`rodedb`) SQL queries and DML statements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlQueryResult {
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub rows: Vec<Value>,
    #[serde(default)]
    pub rows_affected: u64,
    #[serde(default)]
    pub plan: String,
}

/// Embedded `[sql]` (`rodedb`) client scoped to the current request
/// (automatically records surgical `SqlRangeDep` read sets for HTTP cache invalidation).
pub struct SqlClient<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl SqlClient<'_> {
    /// Executes a SQL query against embedded `rodedb`.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<SqlQueryResult, String> {
        let v = host_call("sql.query", &json!({ "sql": sql, "params": params }))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Executes a SQL DML statement (`INSERT` / `UPDATE` / `DELETE`) against embedded `rodedb`.
    pub fn exec(&self, sql: &str, params: &[Value]) -> Result<SqlQueryResult, String> {
        let v = host_call("sql.exec", &json!({ "sql": sql, "params": params }))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Runs a multi-statement interactive SSI transaction (or write-capable CoW shadow overlay),
    /// automatically retrying up to 8 times on SSI OCC conflicts.
    /// Commits if `f` returns `Ok`; automatically rolls back if `f` returns `Err`.
    pub fn tx<T, F>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&SqlTx) -> Result<T, String>,
    {
        for attempt in 0..8 {
            let tx_id = host_call("sql.tx.begin", &json!({}))?
                .as_u64()
                .ok_or_else(|| "sql.tx.begin did not return integer tx_id".to_string())?;
            let handle = SqlTx { tx_id };
            match f(&handle) {
                Ok(out) => match host_call("sql.tx.commit", &json!({ "tx_id": tx_id })) {
                    Ok(_) => return Ok(out),
                    Err(e) => {
                        let _ = host_call("sql.tx.rollback", &json!({ "tx_id": tx_id }));
                        if e.contains("[SSI_CONFLICT]") && attempt < 7 {
                            continue;
                        }
                        return Err(e);
                    }
                },
                Err(e) => {
                    let _ = host_call("sql.tx.rollback", &json!({ "tx_id": tx_id }));
                    if e.contains("[SSI_CONFLICT]") && attempt < 7 {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!()
    }
}

/// Handle to an open interactive `rodedb` SSI transaction created by [`SqlClient::tx`].
pub struct SqlTx {
    tx_id: u64,
}

impl SqlTx {
    /// Executes a SQL query inside this transaction.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<SqlQueryResult, String> {
        let v = host_call(
            "sql.tx.query",
            &json!({ "tx_id": self.tx_id, "sql": sql, "params": params }),
        )?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Executes a SQL DML statement inside this transaction.
    pub fn exec(&self, sql: &str, params: &[Value]) -> Result<SqlQueryResult, String> {
        self.query(sql, params)
    }

    /// Atomic transactional outbox: stages a `[[job]]` enqueue that commits or rolls back
    /// atomically alongside this SQL transaction.
    pub fn enqueue(
        &self,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        host_call(
            "sql.tx.enqueue",
            &json!({
                "tx_id": self.tx_id,
                "queue": queue,
                "payload": payload,
                "delay_ms": delay_ms,
                "dedupe_key": dedupe_key,
            }),
        )
    }
}

/// Durable `[[job]]` queue client.
pub struct JobsClient<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl JobsClient<'_> {
    pub fn enqueue(
        &self,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        host_call(
            "jobs.enqueue",
            &json!({
                "queue": queue,
                "payload": payload,
                "delay_ms": delay_ms,
                "dedupe_key": dedupe_key,
            }),
        )
    }

    pub fn get(&self, id: &str) -> Result<Option<Value>, String> {
        let v = host_call("jobs.get", &json!({ "id": id }))?;
        if v.is_null() { Ok(None) } else { Ok(Some(v)) }
    }

    pub fn cancel(&self, id: &str) -> Result<bool, String> {
        let v = host_call("jobs.cancel", &json!({ "id": id }))?;
        Ok(v.as_bool().unwrap_or(false))
    }
}

/// Durable `[[workflow]]` control client.
pub struct WorkflowsClient<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl WorkflowsClient<'_> {
    pub fn start(&self, name: &str, input: &Value, run_id: Option<&str>) -> Result<Value, String> {
        host_call(
            "workflows.start",
            &json!({ "name": name, "input": input, "id": run_id }),
        )
    }

    pub fn get(&self, id: &str) -> Result<Option<Value>, String> {
        let v = host_call("workflows.get", &json!({ "id": id }))?;
        if v.is_null() { Ok(None) } else { Ok(Some(v)) }
    }

    pub fn signal(&self, id: &str, event: &str, payload: &Value) -> Result<Value, String> {
        host_call(
            "workflows.signal",
            &json!({ "id": id, "event": event, "payload": payload }),
        )
    }

    pub fn cancel(&self, id: &str) -> Result<bool, String> {
        let v = host_call("workflows.cancel", &json!({ "id": id }))?;
        Ok(v.as_bool().unwrap_or(false))
    }
}

/// In-workflow durable suspension helpers (`sleep`, `wait_event`).
pub struct WorkflowRunContext<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl WorkflowRunContext<'_> {
    pub fn sleep(&self, step: &str, duration_ms: u64) -> Result<Value, String> {
        host_call(
            "workflow.sleep",
            &json!({ "step": step, "duration_ms": duration_ms }),
        )
    }

    pub fn wait_event(&self, event: &str, timeout_ms: Option<u64>) -> Result<Value, String> {
        host_call(
            "workflow.wait_event",
            &json!({ "event": event, "timeout_ms": timeout_ms }),
        )
    }
}

/// First-class `[blobs.<name>]` object storage client.
pub struct BlobsClient<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl BlobsClient<'_> {
    pub fn put(
        &self,
        bucket: &str,
        key: &str,
        data: &[u8],
        content_type: Option<&str>,
    ) -> Result<Value, String> {
        host_call(
            "blobs.put",
            &json!({
                "bucket": bucket,
                "key": key,
                "data_base64": encode_base64(data),
                "content_type": content_type,
            }),
        )
    }

    pub fn get(&self, bucket: &str, key: &str) -> Result<Option<Vec<u8>>, String> {
        let v = host_call("blobs.get", &json!({ "bucket": bucket, "key": key }))?;
        if v.is_null() {
            return Ok(None);
        }
        let b64 = v
            .get("body_base64")
            .and_then(Value::as_str)
            .ok_or_else(|| "blobs.get response missing `body_base64`".to_string())?;
        decode_base64(b64).map(Some)
    }

    pub fn head(&self, bucket: &str, key: &str) -> Result<Value, String> {
        host_call("blobs.head", &json!({ "bucket": bucket, "key": key }))
    }

    pub fn delete(&self, bucket: &str, key: &str) -> Result<bool, String> {
        let v = host_call("blobs.delete", &json!({ "bucket": bucket, "key": key }))?;
        Ok(v.as_bool().unwrap_or(false))
    }

    pub fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<String>, String> {
        let v = host_call("blobs.list", &json!({ "bucket": bucket, "prefix": prefix }))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    pub fn presign(
        &self,
        bucket: &str,
        method: &str,
        key: &str,
        expires_in_secs: u64,
    ) -> Result<Value, String> {
        host_call(
            "blobs.presign",
            &json!({
                "bucket": bucket,
                "method": method,
                "key": key,
                "expires_in_secs": expires_in_secs,
            }),
        )
    }

    pub fn presign_get(
        &self,
        bucket: &str,
        key: &str,
        expires_in_secs: u64,
    ) -> Result<Value, String> {
        self.presign(bucket, "GET", key, expires_in_secs)
    }

    pub fn presign_put(
        &self,
        bucket: &str,
        key: &str,
        expires_in_secs: u64,
    ) -> Result<Value, String> {
        self.presign(bucket, "PUT", key, expires_in_secs)
    }
}

/// Native `[[ws]]` WebSocket pub/sub and direct messaging client.
pub struct WsClient<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl WsClient<'_> {
    pub fn send(&self, data: &Value) -> Result<bool, String> {
        let v = host_call(
            "ws.send",
            &json!({ "conn_id": Value::Null, "data": data, "is_binary": false }),
        )?;
        Ok(v.as_bool().unwrap_or(false))
    }

    pub fn send_bytes(&self, bytes: &[u8]) -> Result<bool, String> {
        let v = host_call(
            "ws.send",
            &json!({ "conn_id": Value::Null, "data": encode_base64(bytes), "is_binary": true }),
        )?;
        Ok(v.as_bool().unwrap_or(false))
    }

    pub fn send_to(&self, conn_id: &str, data: &Value) -> Result<bool, String> {
        let v = host_call(
            "ws.send",
            &json!({ "conn_id": conn_id, "data": data, "is_binary": false }),
        )?;
        Ok(v.as_bool().unwrap_or(false))
    }

    pub fn broadcast(&self, room: &str, data: &Value, exclude_self: bool) -> Result<usize, String> {
        let v = host_call(
            "ws.broadcast",
            &json!({
                "room": room,
                "data": data,
                "is_binary": false,
                "exclude_self": exclude_self,
            }),
        )?;
        Ok(v.as_u64().unwrap_or(0) as usize)
    }

    pub fn broadcast_bytes(
        &self,
        room: &str,
        bytes: &[u8],
        exclude_self: bool,
    ) -> Result<usize, String> {
        let v = host_call(
            "ws.broadcast",
            &json!({
                "room": room,
                "data": encode_base64(bytes),
                "is_binary": true,
                "exclude_self": exclude_self,
            }),
        )?;
        Ok(v.as_u64().unwrap_or(0) as usize)
    }

    pub fn join(&self, room: &str) -> Result<bool, String> {
        let v = host_call("ws.join", &json!({ "room": room }))?;
        Ok(v.as_bool().unwrap_or(false))
    }

    pub fn leave(&self, room: &str) -> Result<bool, String> {
        let v = host_call("ws.leave", &json!({ "room": room }))?;
        Ok(v.as_bool().unwrap_or(false))
    }

    pub fn close(&self, code: u16, reason: &str) -> Result<bool, String> {
        let v = host_call("ws.close", &json!({ "code": code, "reason": reason }))?;
        Ok(v.as_bool().unwrap_or(false))
    }
}

pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("invalid base64 byte `0x{b:02x}`")),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Ok(out)
}

#[cfg(target_arch = "wasm32")]
mod ffi {
    #[link(wasm_import_module = "bebox")]
    unsafe extern "C" {
        pub fn host_call(op_ptr: u32, op_len: u32, arg_ptr: u32, arg_len: u32) -> u64;
    }
}

/// Low-level multiplexed host capability invocation.
pub fn host_call(op: &str, arg: &Value) -> Result<Value, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let arg_bytes = serde_json::to_vec(arg).map_err(|e| e.to_string())?;
        let packed = unsafe {
            ffi::host_call(
                op.as_ptr() as u32,
                op.len() as u32,
                arg_bytes.as_ptr() as u32,
                arg_bytes.len() as u32,
            )
        };
        let ptr = (packed >> 32) as u32;
        let len = (packed & 0xFFFF_FFFF) as u32;
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
        let parsed: Value = serde_json::from_slice(slice).map_err(|e| e.to_string())?;
        if let Some(err) = parsed.get("err").and_then(Value::as_str) {
            return Err(err.to_string());
        }
        Ok(parsed.get("ok").cloned().unwrap_or(Value::Null))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (op, arg);
        Err("bebox-sdk host_call is only available on wasm32 targets".to_string())
    }
}

/// Internal runtime helper used by [`export_handlers!`].
#[doc(hidden)]
pub mod __rt {
    use std::cell::RefCell;

    use super::{BeboxContext, HandlerRequest, HandlerResponse, json};

    struct ScratchPool {
        active: Vec<Vec<u8>>,
        free: Vec<Vec<u8>>,
    }

    impl ScratchPool {
        const fn new() -> Self {
            Self {
                active: Vec::new(),
                free: Vec::new(),
            }
        }

        fn alloc(&mut self, len: usize) -> u32 {
            let cap = len.max(1);
            let mut buf = self
                .free
                .pop()
                .map(|mut b| {
                    b.clear();
                    if b.capacity() < cap {
                        b.reserve(cap - b.capacity());
                    }
                    b
                })
                .unwrap_or_else(|| Vec::with_capacity(cap));
            buf.resize(cap, 0);
            let ptr = buf.as_mut_ptr() as u32;
            self.active.push(buf);
            ptr
        }

        fn pin(&mut self, bytes: Vec<u8>) -> (u32, u32) {
            let ptr = bytes.as_ptr() as u32;
            let len = bytes.len() as u32;
            self.active.push(bytes);
            (ptr, len)
        }

        fn reset(&mut self) {
            while let Some(mut buf) = self.active.pop() {
                if self.free.len() < 8 && buf.capacity() <= 64 * 1024 {
                    buf.clear();
                    self.free.push(buf);
                }
            }
        }
    }

    thread_local! {
        static SCRATCH: RefCell<ScratchPool> = const { RefCell::new(ScratchPool::new()) };
    }

    pub fn alloc(len: u32) -> u32 {
        SCRATCH.with(|s| s.borrow_mut().alloc(len as usize))
    }

    pub fn reset() {
        SCRATCH.with(|s| s.borrow_mut().reset());
    }

    pub fn dispatch(
        handler_ptr: u32,
        handler_len: u32,
        req_ptr: u32,
        req_len: u32,
        router: impl FnOnce(&str, &HandlerRequest, &BeboxContext) -> Option<HandlerResponse>,
    ) -> u64 {
        let handler_bytes =
            unsafe { std::slice::from_raw_parts(handler_ptr as *const u8, handler_len as usize) };
        let req_bytes =
            unsafe { std::slice::from_raw_parts(req_ptr as *const u8, req_len as usize) };

        let handler_name = std::str::from_utf8(handler_bytes).unwrap_or("");
        let resp = match serde_json::from_slice::<HandlerRequest>(req_bytes) {
            Ok(req) => {
                let ctx = BeboxContext::new(req.request_id.clone());
                router(handler_name, &req, &ctx).unwrap_or_else(|| {
                    HandlerResponse::json(
                        404,
                        json!({ "error": format!("unknown wasm handler `{handler_name}`") }),
                    )
                })
            }
            Err(e) => HandlerResponse::json(
                400,
                json!({ "error": format!("invalid request envelope: {e}") }),
            ),
        };

        let bytes = serde_json::to_vec(&resp).unwrap_or_default();
        let (ptr, len) = SCRATCH.with(|s| s.borrow_mut().pin(bytes));
        ((ptr as u64) << 32) | (len as u64)
    }
}

/// Generates the `bebox_alloc`, `bebox_reset`, and `bebox_handle` Wasm ABI exports for a table of handlers.
#[macro_export]
macro_rules! export_handlers {
    ($($name:literal => $func:path),* $(,)?) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn bebox_alloc(len: u32) -> u32 {
            $crate::__rt::alloc(len)
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn bebox_reset() {
            $crate::__rt::reset()
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn bebox_handle(
            handler_ptr: u32,
            handler_len: u32,
            req_ptr: u32,
            req_len: u32,
        ) -> u64 {
            $crate::__rt::dispatch(handler_ptr, handler_len, req_ptr, req_len, |name, req, ctx| {
                match name {
                    $(
                        $name => Some($func(req, ctx)),
                    )*
                    _ => None,
                }
            })
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_roundtrip() {
        let raw = json!({
            "request_id": "req-1",
            "method": "POST",
            "path": "/accounts/42",
            "params": { "id": "42" },
            "query": { "expand": "true" },
            "headers": { "x-api-key": "dev" },
            "body": { "balance": 500 },
            "auth": { "sub": "user-1" },
            "context": { "region": "iad" }
        });
        let req: HandlerRequest = serde_json::from_value(raw).expect("deserialize HandlerRequest");
        assert_eq!(req.request_id, "req-1");
        assert_eq!(req.method, "POST");
        assert_eq!(req.params.get("id").and_then(Value::as_str), Some("42"));
        assert_eq!(
            req.headers.get("x-api-key").map(String::as_str),
            Some("dev")
        );

        let resp = HandlerResponse::json(201, json!({ "ok": true })).header("x-trace", "abc");
        let encoded = serde_json::to_value(&resp).expect("serialize HandlerResponse");
        assert_eq!(encoded["status"], 201);
        assert_eq!(encoded["headers"]["x-trace"], "abc");
        assert_eq!(encoded["json"]["ok"], true);
        assert!(encoded.get("text").is_none());

        let text = HandlerResponse::text(200, "hello");
        let text_val = serde_json::to_value(&text).expect("serialize text response");
        assert_eq!(text_val["text"], "hello");
        assert!(text_val.get("json").is_none());
    }

    #[test]
    fn context_preserves_request_id() {
        let ctx = BeboxContext::new("req-xyz");
        assert_eq!(ctx.request_id(), "req-xyz");
    }

    #[test]
    fn binary_request_and_response_base64_roundtrip() {
        let raw_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0x10];
        let encoded = encode_base64(&raw_bytes);
        assert_eq!(decode_base64(&encoded).unwrap(), raw_bytes);

        let req_json = json!({
            "request_id": "req-bin",
            "method": "POST",
            "path": "/upload",
            "raw_body_base64": encoded,
        });
        let req: HandlerRequest = serde_json::from_value(req_json).unwrap();
        assert_eq!(req.raw_body_bytes().unwrap(), raw_bytes);

        let resp = HandlerResponse::bytes(200, &raw_bytes).header("content-type", "image/png");
        let resp_val = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            decode_base64(resp_val["body_base64"].as_str().unwrap()).unwrap(),
            raw_bytes
        );

        let multi = HandlerResponse::text(200, "ok")
            .append_header("set-cookie", "a=1")
            .append_header("set-cookie", "b=2");
        let multi_val = serde_json::to_value(&multi).unwrap();
        assert_eq!(
            multi_val["multi_headers"],
            json!([["set-cookie", "a=1"], ["set-cookie", "b=2"]])
        );
    }
}
