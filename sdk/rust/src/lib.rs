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
    #[serde(default)]
    pub auth: Value,
    #[serde(default)]
    pub context: Map<String, Value>,
}

/// Response returned by a `bebox` handler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandlerResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl HandlerResponse {
    pub fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            json: Some(value),
            text: None,
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            json: None,
            text: Some(body.into()),
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }
}

/// Response from a declared `[outbound.<name>]` HTTP service call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboundResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Value,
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

    /// Access embedded `dimedb` reads and at-most-once transactional commands.
    pub fn db(&self) -> DbClient<'_> {
        DbClient { ctx: self }
    }

    /// Access embedded `rodedb` (`[store]`) relational, JSONB, BM25 full-text,
    /// and Int8-quantized vector SQL queries and SSI transactions.
    pub fn store(&self) -> StoreClient<'_> {
        StoreClient { ctx: self }
    }

    /// Single-Cluster Mode atomic multi-engine commit using `self.request_id()`:
    /// executes `db_command` in `[db]` and, if accepted, commits BOTH `[db]` and
    /// `store_sql` in `[store]` inside one Raft entry.
    pub fn multi_commit(
        &self,
        db_command: &str,
        db_args: &Value,
        store_sql: &str,
        store_params: &[Value],
    ) -> Result<Value, String> {
        self.multi_commit_with_id(
            db_command,
            self.request_id(),
            db_args,
            store_sql,
            store_params,
        )
    }

    /// Single-Cluster Mode atomic multi-engine commit with an explicit `request_id`.
    pub fn multi_commit_with_id(
        &self,
        db_command: &str,
        request_id: &str,
        db_args: &Value,
        store_sql: &str,
        store_params: &[Value],
    ) -> Result<Value, String> {
        host_call(
            "multi_commit",
            &json!({
                "db_command": db_command,
                "request_id": request_id,
                "db_args": db_args,
                "store_sql": store_sql,
                "store_params": store_params,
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
        let v = host_call(
            "fetch",
            &json!({
                "service": service,
                "method": method,
                "path": path,
                "headers": {},
                "body": body,
            }),
        )?;
        serde_json::from_value(v).map_err(|e| e.to_string())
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

/// Embedded `dimedb` client scoped to the current request (tracks exact read sets).
pub struct DbClient<'a> {
    ctx: &'a BeboxContext,
}

impl DbClient<'_> {
    pub fn get(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        let v = host_call("db.get", &json!({ "table": table, "key": key }))?;
        if v.is_null() { Ok(None) } else { Ok(Some(v)) }
    }

    pub fn list(&self, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String> {
        host_call(
            "db.list",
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
            "db.find",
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
            "db.call",
            &json!({ "command": command, "request_id": request_id, "args": args }),
        )
    }

    pub fn lookup(&self, request_id: &str) -> Result<Value, String> {
        host_call("db.lookup", &json!({ "request_id": request_id }))
    }
}

/// Result returned by `[store]` (`rodedb`) SQL queries and DML statements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreQueryResult {
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub rows: Vec<Value>,
    #[serde(default)]
    pub rows_affected: u64,
    #[serde(default)]
    pub plan: String,
}

/// Embedded `rodedb` (`[store]`) client scoped to the current request
/// (automatically records surgical `StoreRangeDep` read sets for HTTP cache invalidation).
pub struct StoreClient<'a> {
    #[allow(dead_code)]
    ctx: &'a BeboxContext,
}

impl StoreClient<'_> {
    /// Executes a SQL query against embedded `rodedb`.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<StoreQueryResult, String> {
        let v = host_call("store.query", &json!({ "sql": sql, "params": params }))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Executes a SQL DML statement (`INSERT` / `UPDATE` / `DELETE`) against embedded `rodedb`.
    pub fn exec(&self, sql: &str, params: &[Value]) -> Result<StoreQueryResult, String> {
        let v = host_call("store.exec", &json!({ "sql": sql, "params": params }))?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Runs a multi-statement interactive SSI transaction (or write-capable CoW shadow overlay),
    /// automatically retrying up to 8 times on SSI OCC conflicts.
    /// Commits if `f` returns `Ok`; automatically rolls back if `f` returns `Err`.
    pub fn tx<T, F>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&StoreTx) -> Result<T, String>,
    {
        for attempt in 0..8 {
            let tx_id = host_call("store.tx.begin", &json!({}))?
                .as_u64()
                .ok_or_else(|| "store.tx.begin did not return integer tx_id".to_string())?;
            let handle = StoreTx { tx_id };
            match f(&handle) {
                Ok(out) => match host_call("store.tx.commit", &json!({ "tx_id": tx_id })) {
                    Ok(_) => return Ok(out),
                    Err(e) => {
                        let _ = host_call("store.tx.rollback", &json!({ "tx_id": tx_id }));
                        if e.to_ascii_lowercase().contains("conflict") && attempt < 7 {
                            continue;
                        }
                        return Err(e);
                    }
                },
                Err(e) => {
                    let _ = host_call("store.tx.rollback", &json!({ "tx_id": tx_id }));
                    if e.to_ascii_lowercase().contains("conflict") && attempt < 7 {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!()
    }
}

/// Handle to an open interactive `rodedb` SSI transaction created by [`StoreClient::tx`].
pub struct StoreTx {
    tx_id: u64,
}

impl StoreTx {
    /// Executes a SQL query inside this transaction.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<StoreQueryResult, String> {
        let v = host_call(
            "store.tx.query",
            &json!({ "tx_id": self.tx_id, "sql": sql, "params": params }),
        )?;
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    /// Executes a SQL DML statement inside this transaction.
    pub fn exec(&self, sql: &str, params: &[Value]) -> Result<StoreQueryResult, String> {
        self.query(sql, params)
    }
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
}
