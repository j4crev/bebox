//! Core capability ABI, read-set tracking, and portable Cartridge format for `bebox`.
//!
//! Every execution tier (Tier 0 declarative, Tier 1A Wasm, Tier 1B QuickJS,
//! Tier 2 native, and `bebox-sim` deterministic simulation) communicates through
//! [`BoxHost`]. Keeping this crate pure and dependency-light lets both host
//! runtimes and simulation harnesses share one contract.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Semantic version of the running `bebox` runtime binary (`CARGO_PKG_VERSION`).
pub const BEBOX_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Wasm import module name for `bebox` host capabilities.
pub const WASM_HOST_MODULE: &str = "bebox";
/// Wasm host import: `host_call(op_ptr: u32, op_len: u32, arg_ptr: u32, arg_len: u32) -> u64`.
pub const WASM_HOST_CALL: &str = "host_call";
/// Wasm guest export: `bebox_alloc(len: u32) -> u32`.
pub const WASM_GUEST_ALLOC: &str = "bebox_alloc";
/// Wasm guest export: `bebox_handle(handler_ptr: u32, handler_len: u32, req_ptr: u32, req_len: u32) -> u64`.
pub const WASM_GUEST_HANDLE: &str = "bebox_handle";
/// Optional Wasm guest export: `bebox_reset()` — reclaims per-request arena/buffers so pooled instances run indefinitely with zero memory growth.
pub const WASM_GUEST_RESET: &str = "bebox_reset";
/// Sentinel error marker emitted by `workflow.sleep` / `workflow.wait_event` to unwind a
/// workflow handler cleanly when durably suspending until a timer or external signal fires.
pub const WORKFLOW_SUSPEND_MARKER: &str = "__BEBOX_WORKFLOW_SUSPEND__";

/// Packs `(ptr, len)` into a single `u64` return value for the Wasm ABI.
#[inline]
pub fn pack_ptr_len(ptr: u32, len: u32) -> u64 {
    ((ptr as u64) << 32) | (len as u64)
}

/// Unpacks `(ptr, len)` from a `u64` returned across the Wasm ABI.
#[inline]
pub fn unpack_ptr_len(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
}

/// Canonical string form of a primary key for exact read-set invalidation.
pub fn canonical_key(key: &Value) -> String {
    match key {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        Value::Bool(b) => format!("b:{b}"),
        Value::Null => "null".to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// A single row read performed during a request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ReadKey {
    pub table: String,
    pub key: String,
}

impl ReadKey {
    pub fn new(table: impl Into<String>, key: &Value) -> Self {
        Self {
            table: table.into(),
            key: canonical_key(key),
        }
    }
}

/// Exact key-range bound recorded when a handler queries `[sql]` (`rodedb`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KeyBound {
    Unbounded,
    Included(Vec<u8>),
    Excluded(Vec<u8>),
}

/// Surgical index/primary key-range dependency recorded from a `[sql]` (`rodedb`) query.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SqlRangeDep {
    pub table: String,
    pub index: String,
    pub start: KeyBound,
    pub end: KeyBound,
}

impl SqlRangeDep {
    #[inline]
    pub fn contains(&self, raw_key: &[u8]) -> bool {
        let ge_start = match &self.start {
            KeyBound::Unbounded => true,
            KeyBound::Included(s) => raw_key >= s.as_slice(),
            KeyBound::Excluded(s) => raw_key > s.as_slice(),
        };
        if !ge_start {
            return false;
        }
        match &self.end {
            KeyBound::Unbounded => true,
            KeyBound::Included(e) => raw_key <= e.as_slice(),
            KeyBound::Excluded(e) => raw_key < e.as_slice(),
        }
    }
}

/// Exact set of `[state]` (`dimedb`) rows/table scans AND `[sql]` (`rodedb`) point keys/index ranges
/// read while answering a request.
///
/// Used by `ReadSetCache` to invalidate cached HTTP responses with surgical
/// precision the instant a committed `dimedb` or `rodedb` transaction touches
/// any tracked key or index range.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSet {
    pub rows: BTreeSet<ReadKey>,
    pub table_scans: BTreeSet<String>,
    #[serde(default)]
    pub sql_keys: BTreeSet<Vec<u8>>,
    #[serde(default)]
    pub sql_ranges: Vec<SqlRangeDep>,
}

impl ReadSet {
    pub fn record_row(&mut self, table: impl Into<String>, key: &Value) {
        self.rows.insert(ReadKey::new(table, key));
    }

    pub fn record_table_scan(&mut self, table: impl Into<String>) {
        self.table_scans.insert(table.into());
    }

    pub fn record_sql_key(&mut self, raw_key: Vec<u8>) {
        self.sql_keys.insert(raw_key);
    }

    pub fn record_sql_range(&mut self, dep: SqlRangeDep) {
        self.sql_ranges.push(dep);
    }

    pub fn intersects_sql_keys(&self, touched: &[Vec<u8>]) -> bool {
        if (self.sql_keys.is_empty() && self.sql_ranges.is_empty()) || touched.is_empty() {
            return false;
        }
        for key in touched {
            if self.sql_keys.contains(key) {
                return true;
            }
            for range in &self.sql_ranges {
                if range.contains(key) {
                    return true;
                }
            }
        }
        false
    }

    pub fn merge(&mut self, other: &ReadSet) {
        self.rows.extend(other.rows.iter().cloned());
        self.table_scans.extend(other.table_scans.iter().cloned());
        self.sql_keys.extend(other.sql_keys.iter().cloned());
        self.sql_ranges.extend(other.sql_ranges.iter().cloned());
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
            && self.table_scans.is_empty()
            && self.sql_keys.is_empty()
            && self.sql_ranges.is_empty()
    }
}

/// Encodes raw bytes to standard Base64 (RFC 4648).
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Decodes standard Base64 (ignoring ASCII whitespace, accepting optional padding).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return Err(format!("invalid base64 character `{}`", b as char)),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Ok(out)
}

/// Portable request envelope passed into any Tier 1/2 handler.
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
    /// Exact unmodified raw request bytes encoded as Base64 when a request carries a non-empty
    /// body (enables webhook HMAC signature verification and binary/multipart upload parsing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_body_base64: Option<String>,
    #[serde(default)]
    pub auth: Value,
    #[serde(default)]
    pub context: Map<String, Value>,
}

impl HandlerRequest {
    /// Decodes [`Self::raw_body_base64`] into raw wire bytes when present.
    pub fn raw_body_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        match self.raw_body_base64.as_deref() {
            Some(b64) => decode_base64(b64).map(Some),
            None => Ok(None),
        }
    }
}

/// Portable response envelope returned by any Tier 1/2 handler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandlerResponse {
    #[serde(default = "default_status")]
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
    /// Raw binary response body encoded as Base64 (images, PDFs, protobuf, downloads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

fn default_status() -> u16 {
    200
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

    pub fn bytes(status: u16, content_type: impl Into<String>, body: &[u8]) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), content_type.into());
        Self {
            status,
            headers,
            multi_headers: Vec::new(),
            json: None,
            text: None,
            body_base64: Some(encode_base64(body)),
        }
    }
}

/// Declared outbound service request issued by a handler through `ctx.fetch`.
///
/// The handler never holds outbound credentials; the host resolves `service`,
/// validates allowed methods/paths, injects credentials, and performs the call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboundRequest {
    pub service: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<Value>,
    /// Optional raw UTF-8 body (e.g. `application/x-www-form-urlencoded`, plain text, XML)
    /// sent verbatim without JSON encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    /// Optional raw binary body encoded as Base64 (e.g. file upload, multipart, protobuf)
    /// sent verbatim without JSON encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

/// Response returned to a handler from `ctx.fetch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboundResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Multi-value HTTP response headers (e.g. repeated `Set-Cookie` or `Link` headers).
    /// Populated whenever any response header name occurs more than once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multi_headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Value,
    /// Present when the upstream response carried non-JSON/binary bytes (exact wire bytes in Base64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

/// Metadata returned when opening a streaming outbound response (`ctx.fetchStream`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundStreamMeta {
    pub stream_id: u64,
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Unified capability host exposed to in-process handlers (Wasm, QuickJS, Native).
///
/// Every side effect flows through this trait so production servers and the
/// deterministic simulator (`bebox-sim`) run the exact same handler bytecode.
pub trait BoxHost: Send + Sync {
    fn state_get(&self, table: &str, key: &Value) -> Result<Option<Value>, String>;
    fn state_list(&self, table: &str, after: Option<&Value>, limit: usize)
    -> Result<Value, String>;
    fn state_find(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String>;
    fn state_call(&self, command: &str, request_id: u128, args: &Value) -> Result<Value, String>;
    fn state_lookup(&self, request_id: u128) -> Result<Value, String>;

    // --- General-purpose `[sql]` (`rodedb`) capabilities ---
    fn sql_query(&self, _sql: &str, _params: &[Value]) -> Result<Value, String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    fn sql_exec(&self, _sql: &str, _params: &[Value]) -> Result<Value, String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    fn sql_tx_begin(&self) -> Result<u64, String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    fn sql_tx_query(&self, _tx_id: u64, _sql: &str, _params: &[Value]) -> Result<Value, String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    fn sql_tx_commit(&self, _tx_id: u64) -> Result<Value, String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    fn sql_tx_rollback(&self, _tx_id: u64) -> Result<(), String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    /// Single-Cluster Mode atomic multi-engine commit: executes a `[state]` (`dimedb`) command
    /// and, if accepted, commits BOTH the `[state]` mutation AND a `[sql]` (`rodedb`) SQL
    /// mutation atomically inside one Raft log entry (or atomically in single-node mode).
    fn multi_commit(
        &self,
        _state_command: &str,
        _request_id: u128,
        _state_args: &Value,
        _sql: &str,
        _sql_params: &[Value],
    ) -> Result<Value, String> {
        Err("multi_commit requires both [state] and [sql] configured in bebox.toml".to_string())
    }

    fn fetch(&self, req: OutboundRequest) -> Result<OutboundResponse, String>;
    /// Executes multiple declared outbound requests concurrently (default: sequential fallback
    /// for deterministic hosts).
    fn fetch_all(&self, reqs: Vec<OutboundRequest>) -> Result<Vec<OutboundResponse>, String> {
        let mut out = Vec::with_capacity(reqs.len());
        for req in reqs {
            out.push(self.fetch(req)?);
        }
        Ok(out)
    }
    /// Opens a streaming outbound HTTP response (e.g. upstream LLM SSE / chunked stream).
    fn fetch_stream_open(&self, _req: OutboundRequest) -> Result<OutboundStreamMeta, String> {
        Err("streaming outbound fetch is not supported by this host".to_string())
    }
    /// Reads the next chunk from an open outbound stream (`Ok(None)` on EOF).
    fn fetch_stream_read(
        &self,
        _stream_id: u64,
        _max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        Err("streaming outbound fetch is not supported by this host".to_string())
    }
    /// Closes an open outbound stream and releases its connection resources.
    fn fetch_stream_close(&self, _stream_id: u64) -> Result<(), String> {
        Ok(())
    }

    // --- Handler-driven HTTP / SSE streaming response sink ---
    /// Begins streaming an HTTP response with `status` and `headers`.
    fn stream_start(&self, _status: u16, _headers: BTreeMap<String, String>) -> Result<(), String> {
        Err("streaming responses are not supported by this host".to_string())
    }
    /// Writes a chunk of raw bytes to the active streaming HTTP response.
    fn stream_write(&self, _chunk: &[u8]) -> Result<(), String> {
        Err("streaming responses are not supported by this host".to_string())
    }
    /// Closes the active streaming HTTP response cleanly.
    fn stream_close(&self) -> Result<(), String> {
        Ok(())
    }

    fn call_fn(&self, name: &str, args: &Value) -> Result<Value, String>;

    fn now_ms(&self) -> u64;
    fn rand_u64(&self) -> u64;

    /// Returns the semantic version of the running `bebox` binary (e.g. `"0.3.0"`).
    fn bebox_version(&self) -> &str {
        BEBOX_VERSION
    }

    fn journal_get(&self, request_id: &str, step_key: &str) -> Option<Value>;
    fn journal_put(&self, request_id: &str, step_key: &str, value: &Value);

    // --- Transactional Queues (`[[job]]`) & Durable Workflows (`[[workflow]]`) ---
    fn enqueue_job(
        &self,
        _queue: &str,
        _payload: &Value,
        _delay_ms: u64,
        _dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        Err("jobs are not supported by this host".to_string())
    }
    fn get_job(&self, _job_id: &str) -> Result<Option<Value>, String> {
        Err("jobs are not supported by this host".to_string())
    }
    fn cancel_job(&self, _job_id: &str) -> Result<bool, String> {
        Err("jobs are not supported by this host".to_string())
    }
    /// Atomic transactional outbox: stages a job enqueue inside an open `[sql]` transaction
    /// so it commits or rolls back atomically alongside the SQL writes.
    fn sql_tx_enqueue(
        &self,
        _tx_id: u64,
        _queue: &str,
        _payload: &Value,
        _delay_ms: u64,
        _dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        Err("no [sql] configured in bebox.toml".to_string())
    }
    fn start_workflow(
        &self,
        _name: &str,
        _input: &Value,
        _run_id: Option<&str>,
    ) -> Result<Value, String> {
        Err("workflows are not supported by this host".to_string())
    }
    fn get_workflow(&self, _workflow_id: &str) -> Result<Option<Value>, String> {
        Err("workflows are not supported by this host".to_string())
    }
    fn signal_workflow(
        &self,
        _workflow_id: &str,
        _event: &str,
        _payload: &Value,
    ) -> Result<Value, String> {
        Err("workflows are not supported by this host".to_string())
    }
    fn cancel_workflow(&self, _workflow_id: &str) -> Result<bool, String> {
        Err("workflows are not supported by this host".to_string())
    }
    /// Suspends the current workflow durably for `duration_ms` (deterministic replay via `SystemDb`).
    fn workflow_sleep(&self, _step_key: &str, _duration_ms: u64) -> Result<Value, String> {
        Err("workflow.sleep may only be called inside a [[workflow]] handler".to_string())
    }
    /// Suspends the current workflow durably until `event` is delivered (or optional `timeout_ms` elapses).
    fn workflow_wait_event(&self, _event: &str, _timeout_ms: Option<u64>) -> Result<Value, String> {
        Err("workflow.waitEvent may only be called inside a [[workflow]] handler".to_string())
    }

    /// Stores raw bytes under `(bucket, key)` in declared `[blobs.<bucket>]` storage.
    fn blob_put(
        &self,
        _bucket: &str,
        _key: &str,
        _data: &[u8],
        _content_type: Option<&str>,
    ) -> Result<Value, String> {
        Err("no [blobs] buckets configured in bebox.toml".to_string())
    }
    /// Reads raw bytes from `[blobs.<bucket>]`, returning `{ body_base64, size, content_type }` or `None`.
    fn blob_get(&self, _bucket: &str, _key: &str) -> Result<Option<Value>, String> {
        Err("no [blobs] buckets configured in bebox.toml".to_string())
    }
    /// Checks existence and size of `(bucket, key)` without returning payload bytes.
    fn blob_head(&self, _bucket: &str, _key: &str) -> Result<Value, String> {
        Err("no [blobs] buckets configured in bebox.toml".to_string())
    }
    /// Deletes `(bucket, key)` from `[blobs.<bucket>]`.
    fn blob_delete(&self, _bucket: &str, _key: &str) -> Result<bool, String> {
        Err("no [blobs] buckets configured in bebox.toml".to_string())
    }
    /// Lists object keys matching `prefix` in `[blobs.<bucket>]`.
    fn blob_list(&self, _bucket: &str, _prefix: &str) -> Result<Vec<String>, String> {
        Err("no [blobs] buckets configured in bebox.toml".to_string())
    }
    /// Generates a SigV4 presigned URL (`GET` or `PUT`) for direct client upload/download.
    fn blob_presign(
        &self,
        _bucket: &str,
        _method: &str,
        _key: &str,
        _expires_in_secs: u64,
    ) -> Result<Value, String> {
        Err("no [blobs] buckets configured in bebox.toml".to_string())
    }

    /// Sends a WebSocket frame (`text` or `binary` base64) to `conn_id` (or the current WS connection when `None`).
    fn ws_send(
        &self,
        _conn_id: Option<&str>,
        _data: &Value,
        _is_binary: bool,
    ) -> Result<bool, String> {
        Err("WebSockets are not supported by this host".to_string())
    }
    /// Broadcasts a WebSocket frame to every connection joined to `room`, returning recipient count.
    fn ws_broadcast(
        &self,
        _room: &str,
        _data: &Value,
        _is_binary: bool,
        _exclude_self: bool,
    ) -> Result<usize, String> {
        Err("WebSockets are not supported by this host".to_string())
    }
    /// Joins the active WebSocket connection to `room`.
    fn ws_join(&self, _room: &str) -> Result<bool, String> {
        Err("ws.join may only be called inside a [[ws]] handler".to_string())
    }
    /// Removes the active WebSocket connection from `room`.
    fn ws_leave(&self, _room: &str) -> Result<bool, String> {
        Err("ws.leave may only be called inside a [[ws]] handler".to_string())
    }
    /// Gracefully closes the active WebSocket connection with RFC 6455 close code + reason.
    fn ws_close(&self, _code: u16, _reason: &str) -> Result<bool, String> {
        Err("ws.close may only be called inside a [[ws]] handler".to_string())
    }

    fn log(&self, level: &str, message: &str);
    fn read_set(&self) -> ReadSet;
}

/// Metadata for a versioned, self-contained `bebox` Application Cartridge.
///
/// Cartridges package config, schema lock, and Tier 1 handler artifacts into a
/// single immutable blob that can be embedded in a binary or replicated
/// atomically across a Raft cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CartridgeManifest {
    pub name: String,
    pub version: u64,
    pub created_at_ms: u64,
}

/// Complete deployable application bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cartridge {
    pub manifest: CartridgeManifest,
    pub config_toml: String,
    pub lock_toml: Option<String>,
    /// Relative path (e.g. `"handlers/wallet.ts"`, `"handlers/audit.wasm"`) -> raw bytes.
    pub modules: BTreeMap<String, Vec<u8>>,
}

const CARTRIDGE_MAGIC: &[u8; 8] = b"BEBOXC01";

impl Cartridge {
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::from(&CARTRIDGE_MAGIC[..]);
        let json = serde_json::to_vec(self).map_err(|e| format!("cartridge encode failed: {e}"))?;
        out.extend_from_slice(&json);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let rest = bytes
            .strip_prefix(CARTRIDGE_MAGIC)
            .ok_or_else(|| "invalid cartridge header magic".to_string())?;
        serde_json::from_slice(rest).map_err(|e| format!("cartridge decode failed: {e}"))
    }

    /// Returns `true` when two cartridges carry identical app name, config, lockfile,
    /// and module/static payloads (ignoring `manifest.version` and `manifest.created_at_ms`).
    pub fn same_contents(&self, other: &Self) -> bool {
        self.manifest.name == other.manifest.name
            && self.config_toml == other.config_toml
            && self.lock_toml == other.lock_toml
            && self.modules == other.modules
    }
}

/// Atomic Raft-replicated lifecycle operation carried inside `RaftPayload::AppBlob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CartridgeOp {
    /// Installs a new cartridge version and atomically activates it across the cluster.
    Deploy(Cartridge),
    /// Loads a cartridge version into memory without activating it yet (for live shadow testing).
    Stage(Cartridge),
    /// Atomically switches the active serving version to an already-loaded cartridge (1 ms rollback/promote).
    Activate { version: u64 },
    /// Enables or disables live in-process shadow execution against a staged cartridge version.
    SetShadow { version: Option<u64> },
}

const CARTRIDGE_OP_MAGIC: &[u8; 8] = b"BEBOXOP1";

impl CartridgeOp {
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::from(&CARTRIDGE_OP_MAGIC[..]);
        let json =
            serde_json::to_vec(self).map_err(|e| format!("cartridge op encode failed: {e}"))?;
        out.extend_from_slice(&json);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let rest = bytes
            .strip_prefix(CARTRIDGE_OP_MAGIC)
            .ok_or_else(|| "invalid cartridge op header magic".to_string())?;
        serde_json::from_slice(rest).map_err(|e| format!("cartridge op decode failed: {e}"))
    }
}

/// Comparison record captured when a live request is shadowed against a staged cartridge version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowReport {
    pub method: String,
    pub path: String,
    pub active_version: u64,
    pub shadow_version: u64,
    pub active_status: u16,
    pub shadow_status: u16,
    pub body_match: bool,
}

/// Dispatches a multiplexed JSON capability call (used by the Wasm `host_call`
/// import and test harnesses) against any [`BoxHost`].
pub fn dispatch_host_op(host: &dyn BoxHost, op: &str, arg: &Value) -> Result<Value, String> {
    match op {
        "state.get" => {
            let table = arg
                .get("table")
                .and_then(Value::as_str)
                .ok_or_else(|| "state.get requires string `table`".to_string())?;
            let key = arg
                .get("key")
                .ok_or_else(|| "state.get requires `key`".to_string())?;
            Ok(host.state_get(table, key)?.unwrap_or(Value::Null))
        }
        "state.list" => {
            let table = arg
                .get("table")
                .and_then(Value::as_str)
                .ok_or_else(|| "state.list requires string `table`".to_string())?;
            let after = arg.get("after").filter(|v| !v.is_null());
            let limit = arg.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            host.state_list(table, after, limit)
        }
        "state.find" => {
            let table = arg
                .get("table")
                .and_then(Value::as_str)
                .ok_or_else(|| "state.find requires string `table`".to_string())?;
            let index = arg
                .get("index")
                .and_then(Value::as_str)
                .ok_or_else(|| "state.find requires string `index`".to_string())?;
            let value = arg
                .get("value")
                .ok_or_else(|| "state.find requires `value`".to_string())?;
            let limit = arg.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            host.state_find(table, index, value, limit)
        }
        "state.call" => {
            let command = arg
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| "state.call requires string `command`".to_string())?;
            let request_id = parse_u128_id(
                arg.get("request_id")
                    .ok_or_else(|| "state.call requires `request_id`".to_string())?,
            )?;
            let args = arg
                .get("args")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            host.state_call(command, request_id, &args)
        }
        "state.lookup" => {
            let request_id = parse_u128_id(
                arg.get("request_id")
                    .ok_or_else(|| "state.lookup requires `request_id`".to_string())?,
            )?;
            host.state_lookup(request_id)
        }
        "sql.query" => {
            let sql = arg
                .get("sql")
                .and_then(Value::as_str)
                .ok_or_else(|| "sql.query requires string `sql`".to_string())?;
            let params: Vec<Value> = arg
                .get("params")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            host.sql_query(sql, &params)
        }
        "sql.exec" => {
            let sql = arg
                .get("sql")
                .and_then(Value::as_str)
                .ok_or_else(|| "sql.exec requires string `sql`".to_string())?;
            let params: Vec<Value> = arg
                .get("params")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            host.sql_exec(sql, &params)
        }
        "sql.tx.begin" => Ok(Value::from(host.sql_tx_begin()?)),
        "sql.tx.query" => {
            let tx_id = arg
                .get("tx_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "sql.tx.query requires integer `tx_id`".to_string())?;
            let sql = arg
                .get("sql")
                .and_then(Value::as_str)
                .ok_or_else(|| "sql.tx.query requires string `sql`".to_string())?;
            let params: Vec<Value> = arg
                .get("params")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            host.sql_tx_query(tx_id, sql, &params)
        }
        "sql.tx.commit" => {
            let tx_id = arg
                .get("tx_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "sql.tx.commit requires integer `tx_id`".to_string())?;
            host.sql_tx_commit(tx_id)
        }
        "sql.tx.rollback" => {
            let tx_id = arg
                .get("tx_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "sql.tx.rollback requires integer `tx_id`".to_string())?;
            host.sql_tx_rollback(tx_id)?;
            Ok(Value::Bool(true))
        }
        "sql.tx.enqueue" => {
            let tx_id = arg
                .get("tx_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "sql.tx.enqueue requires integer `tx_id`".to_string())?;
            let queue = arg
                .get("queue")
                .and_then(Value::as_str)
                .ok_or_else(|| "sql.tx.enqueue requires string `queue`".to_string())?;
            let payload = arg.get("payload").cloned().unwrap_or(Value::Null);
            let delay_ms = arg.get("delay_ms").and_then(Value::as_u64).unwrap_or(0);
            let dedupe_key = arg
                .get("dedupe_key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            host.sql_tx_enqueue(tx_id, queue, &payload, delay_ms, dedupe_key)
        }
        "jobs.enqueue" => {
            let queue = arg
                .get("queue")
                .and_then(Value::as_str)
                .ok_or_else(|| "jobs.enqueue requires string `queue`".to_string())?;
            let payload = arg.get("payload").cloned().unwrap_or(Value::Null);
            let delay_ms = arg.get("delay_ms").and_then(Value::as_u64).unwrap_or(0);
            let dedupe_key = arg
                .get("dedupe_key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            host.enqueue_job(queue, &payload, delay_ms, dedupe_key)
        }
        "jobs.get" => {
            let id = arg
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "jobs.get requires string `id`".to_string())?;
            Ok(host.get_job(id)?.unwrap_or(Value::Null))
        }
        "jobs.cancel" => {
            let id = arg
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "jobs.cancel requires string `id`".to_string())?;
            Ok(Value::Bool(host.cancel_job(id)?))
        }
        "workflows.start" => {
            let name = arg
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflows.start requires string `name`".to_string())?;
            let input = arg.get("input").cloned().unwrap_or(Value::Null);
            let run_id = arg
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            host.start_workflow(name, &input, run_id)
        }
        "workflows.get" => {
            let id = arg
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflows.get requires string `id`".to_string())?;
            Ok(host.get_workflow(id)?.unwrap_or(Value::Null))
        }
        "workflows.signal" => {
            let id = arg
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflows.signal requires string `id`".to_string())?;
            let event = arg
                .get("event")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflows.signal requires string `event`".to_string())?;
            let payload = arg.get("payload").cloned().unwrap_or(Value::Null);
            host.signal_workflow(id, event, &payload)
        }
        "workflows.cancel" => {
            let id = arg
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflows.cancel requires string `id`".to_string())?;
            Ok(Value::Bool(host.cancel_workflow(id)?))
        }
        "workflow.sleep" => {
            let step = arg
                .get("step")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflow.sleep requires string `step`".to_string())?;
            let duration_ms = arg
                .get("duration_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| "workflow.sleep requires integer `duration_ms`".to_string())?;
            host.workflow_sleep(step, duration_ms)
        }
        "workflow.wait_event" => {
            let event = arg
                .get("event")
                .and_then(Value::as_str)
                .ok_or_else(|| "workflow.wait_event requires string `event`".to_string())?;
            let timeout_ms = arg.get("timeout_ms").and_then(Value::as_u64);
            host.workflow_wait_event(event, timeout_ms)
        }
        "multi_commit" => {
            let state_command = arg
                .get("state_command")
                .and_then(Value::as_str)
                .ok_or_else(|| "multi_commit requires string `state_command`".to_string())?;
            let request_id = parse_u128_id(
                arg.get("request_id")
                    .ok_or_else(|| "multi_commit requires `request_id`".to_string())?,
            )?;
            let state_args = arg
                .get("state_args")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            let sql = arg
                .get("sql")
                .and_then(Value::as_str)
                .ok_or_else(|| "multi_commit requires string `sql`".to_string())?;
            let sql_params: Vec<Value> = arg
                .get("sql_params")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            host.multi_commit(state_command, request_id, &state_args, sql, &sql_params)
        }
        "fetch" => {
            let req: OutboundRequest = serde_json::from_value(arg.clone())
                .map_err(|e| format!("invalid fetch arg: {e}"))?;
            let resp = host.fetch(req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        "fetch_all" => {
            let reqs_val = arg.get("requests").cloned().unwrap_or_else(|| arg.clone());
            let reqs: Vec<OutboundRequest> = serde_json::from_value(reqs_val)
                .map_err(|e| format!("invalid fetch_all arg: {e}"))?;
            let resps = host.fetch_all(reqs)?;
            serde_json::to_value(resps).map_err(|e| e.to_string())
        }
        "fetch.stream.open" => {
            let req: OutboundRequest = serde_json::from_value(arg.clone())
                .map_err(|e| format!("invalid fetch.stream.open arg: {e}"))?;
            let meta = host.fetch_stream_open(req)?;
            serde_json::to_value(meta).map_err(|e| e.to_string())
        }
        "fetch.stream.read" => {
            let stream_id = arg
                .get("stream_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "fetch.stream.read requires integer `stream_id`".to_string())?;
            let max_bytes = arg
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(64 * 1024) as usize;
            match host.fetch_stream_read(stream_id, max_bytes)? {
                Some(bytes) => Ok(serde_json::json!({
                    "done": false,
                    "chunk_base64": encode_base64(&bytes),
                })),
                None => Ok(serde_json::json!({ "done": true })),
            }
        }
        "fetch.stream.close" => {
            let stream_id = arg
                .get("stream_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "fetch.stream.close requires integer `stream_id`".to_string())?;
            host.fetch_stream_close(stream_id)?;
            Ok(Value::Bool(true))
        }
        "stream.start" => {
            let status = arg.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let headers: BTreeMap<String, String> = arg
                .get("headers")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid stream.start headers: {e}"))?
                .unwrap_or_default();
            host.stream_start(status, headers)?;
            Ok(Value::Bool(true))
        }
        "stream.write" => {
            let bytes = if let Some(b64) = arg.get("chunk_base64").and_then(Value::as_str) {
                decode_base64(b64)?
            } else if let Some(text) = arg.get("chunk").and_then(Value::as_str) {
                text.as_bytes().to_vec()
            } else {
                return Err("stream.write requires string `chunk` or `chunk_base64`".to_string());
            };
            host.stream_write(&bytes)?;
            Ok(Value::Bool(true))
        }
        "stream.close" => {
            host.stream_close()?;
            Ok(Value::Bool(true))
        }
        "blobs.put" => {
            let bucket = arg
                .get("bucket")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.put requires string `bucket`".to_string())?;
            let key = arg
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.put requires string `key`".to_string())?;
            let data = if let Some(b64) = arg.get("data_base64").and_then(Value::as_str) {
                decode_base64(b64)?
            } else if let Some(txt) = arg.get("text").and_then(Value::as_str) {
                txt.as_bytes().to_vec()
            } else {
                return Err("blobs.put requires `data_base64` or `text`".to_string());
            };
            let content_type = arg.get("content_type").and_then(Value::as_str);
            host.blob_put(bucket, key, &data, content_type)
        }
        "blobs.get" => {
            let bucket = arg
                .get("bucket")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.get requires string `bucket`".to_string())?;
            let key = arg
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.get requires string `key`".to_string())?;
            Ok(host.blob_get(bucket, key)?.unwrap_or(Value::Null))
        }
        "blobs.head" => {
            let bucket = arg
                .get("bucket")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.head requires string `bucket`".to_string())?;
            let key = arg
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.head requires string `key`".to_string())?;
            host.blob_head(bucket, key)
        }
        "blobs.delete" => {
            let bucket = arg
                .get("bucket")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.delete requires string `bucket`".to_string())?;
            let key = arg
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.delete requires string `key`".to_string())?;
            Ok(Value::Bool(host.blob_delete(bucket, key)?))
        }
        "blobs.list" => {
            let bucket = arg
                .get("bucket")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.list requires string `bucket`".to_string())?;
            let prefix = arg.get("prefix").and_then(Value::as_str).unwrap_or("");
            let keys = host.blob_list(bucket, prefix)?;
            serde_json::to_value(keys).map_err(|e| e.to_string())
        }
        "blobs.presign" => {
            let bucket = arg
                .get("bucket")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.presign requires string `bucket`".to_string())?;
            let method = arg.get("method").and_then(Value::as_str).unwrap_or("GET");
            let key = arg
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "blobs.presign requires string `key`".to_string())?;
            let expires_in_secs = arg
                .get("expires_in_secs")
                .and_then(Value::as_u64)
                .unwrap_or(900)
                .clamp(1, 7 * 86_400);
            host.blob_presign(bucket, method, key, expires_in_secs)
        }
        "call" => {
            let name = arg
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "call requires string `name`".to_string())?;
            let args = arg
                .get("args")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            host.call_fn(name, &args)
        }
        "now_ms" => Ok(Value::from(host.now_ms())),
        "rand_u64" => Ok(Value::from(host.rand_u64())),
        "rand_bytes" => {
            let len = arg
                .get("len")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing `len`".to_string())?;
            if len > 65_536 {
                return Err("`rand_bytes` len exceeds 65536 bytes".to_string());
            }
            let len = len as usize;
            let mut out = Vec::with_capacity(len);
            while out.len() < len {
                let bytes = host.rand_u64().to_le_bytes();
                let take = (len - out.len()).min(8);
                out.extend_from_slice(&bytes[..take]);
            }
            Ok(Value::String(encode_base64(&out)))
        }
        "version" => Ok(Value::from(host.bebox_version())),
        "journal.get" => {
            let request_id = arg
                .get("request_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "journal.get requires string `request_id`".to_string())?;
            let step_key = arg
                .get("step")
                .and_then(Value::as_str)
                .ok_or_else(|| "journal.get requires string `step`".to_string())?;
            Ok(match host.journal_get(request_id, step_key) {
                Some(v) => serde_json::json!({ "hit": true, "value": v }),
                None => serde_json::json!({ "hit": false }),
            })
        }
        "journal.put" => {
            let request_id = arg
                .get("request_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "journal.put requires string `request_id`".to_string())?;
            let step_key = arg
                .get("step")
                .and_then(Value::as_str)
                .ok_or_else(|| "journal.put requires string `step`".to_string())?;
            let value = arg.get("value").cloned().unwrap_or(Value::Null);
            host.journal_put(request_id, step_key, &value);
            Ok(Value::Bool(true))
        }
        "ws.send" => {
            let conn_id = arg
                .get("conn_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let is_binary = arg
                .get("is_binary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let data = arg.get("data").unwrap_or(&Value::Null);
            Ok(Value::Bool(host.ws_send(conn_id, data, is_binary)?))
        }
        "ws.broadcast" => {
            let room = arg
                .get("room")
                .and_then(Value::as_str)
                .ok_or_else(|| "ws.broadcast requires string `room`".to_string())?;
            let is_binary = arg
                .get("is_binary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exclude_self = arg
                .get("exclude_self")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let data = arg.get("data").unwrap_or(&Value::Null);
            Ok(Value::from(host.ws_broadcast(
                room,
                data,
                is_binary,
                exclude_self,
            )?))
        }
        "ws.join" => {
            let room = arg
                .get("room")
                .and_then(Value::as_str)
                .ok_or_else(|| "ws.join requires string `room`".to_string())?;
            Ok(Value::Bool(host.ws_join(room)?))
        }
        "ws.leave" => {
            let room = arg
                .get("room")
                .and_then(Value::as_str)
                .ok_or_else(|| "ws.leave requires string `room`".to_string())?;
            Ok(Value::Bool(host.ws_leave(room)?))
        }
        "ws.close" => {
            let code = arg
                .get("code")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .min(u16::MAX as u64) as u16;
            let reason = arg.get("reason").and_then(Value::as_str).unwrap_or("");
            Ok(Value::Bool(host.ws_close(code, reason)?))
        }
        "log" => {
            let level = arg.get("level").and_then(Value::as_str).unwrap_or("info");
            let message = arg.get("message").and_then(Value::as_str).unwrap_or("");
            host.log(level, message);
            Ok(Value::Bool(true))
        }
        other => Err(format!("unknown bebox host op `{other}`")),
    }
}

/// Parses a `request_id` from a JSON integer, numeric string, or UUID string into `u128`.
pub fn parse_u128_id(v: &Value) -> Result<u128, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n as u128);
    }
    if let Some(s) = v.as_str() {
        if let Ok(n) = s.parse::<u128>() {
            return Ok(n);
        }
        let hex: String = s.chars().filter(|c| *c != '-').collect();
        if hex.len() == 32
            && let Ok(n) = u128::from_str_radix(&hex, 16)
        {
            return Ok(n);
        }
        // Deterministically hash arbitrary non-numeric idempotency keys (FNV-1a 128-bit)
        // so developers can pass human-readable idempotency keys too.
        let mut hash: u128 = 0x6c62272e07bb0142_62b821756295c58d;
        for b in s.as_bytes() {
            hash ^= *b as u128;
            hash = hash.wrapping_mul(0x0000000001000000_000000000000013b);
        }
        return Ok(hash);
    }
    Err(format!("invalid request_id: {v}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyHost;

    impl BoxHost for DummyHost {
        fn state_get(&self, _table: &str, _key: &Value) -> Result<Option<Value>, String> {
            Ok(None)
        }
        fn state_list(
            &self,
            _table: &str,
            _after: Option<&Value>,
            _limit: usize,
        ) -> Result<Value, String> {
            Ok(Value::Array(vec![]))
        }
        fn state_find(
            &self,
            _table: &str,
            _index: &str,
            _value: &Value,
            _limit: usize,
        ) -> Result<Value, String> {
            Ok(Value::Array(vec![]))
        }
        fn state_call(
            &self,
            _command: &str,
            _request_id: u128,
            _args: &Value,
        ) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn state_lookup(&self, _request_id: u128) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn fetch(&self, _req: OutboundRequest) -> Result<OutboundResponse, String> {
            Err("unused".into())
        }
        fn call_fn(&self, _name: &str, _args: &Value) -> Result<Value, String> {
            Ok(Value::Null)
        }
        fn now_ms(&self) -> u64 {
            0
        }
        fn rand_u64(&self) -> u64 {
            0
        }
        fn journal_get(&self, _request_id: &str, _step_key: &str) -> Option<Value> {
            None
        }
        fn journal_put(&self, _request_id: &str, _step_key: &str, _value: &Value) {}
        fn log(&self, _level: &str, _message: &str) {}
        fn read_set(&self) -> ReadSet {
            ReadSet::default()
        }
    }

    #[test]
    fn dispatch_version_returns_bebox_version() {
        let host = DummyHost;
        assert_eq!(host.bebox_version(), env!("CARGO_PKG_VERSION"));
        let val = dispatch_host_op(&host, "version", &Value::Object(Map::new())).unwrap();
        assert_eq!(val, Value::String(BEBOX_VERSION.to_string()));
    }
}
