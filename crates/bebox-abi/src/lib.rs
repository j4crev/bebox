//! Core capability ABI, read-set tracking, and portable Cartridge format for `bebox`.
//!
//! Every execution tier (Tier 0 declarative, Tier 1A Wasm, Tier 1B QuickJS,
//! Tier 2 native, and `bebox-sim` deterministic simulation) communicates through
//! [`BoxHost`]. Keeping this crate pure and dependency-light lets both host
//! runtimes and simulation harnesses share one contract.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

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

/// Exact set of `dimedb` rows and table scans read while answering a request.
///
/// Used by `ReadSetCache` to invalidate cached HTTP responses with surgical
/// precision the instant a committed `dimedb` transaction touches any tracked
/// row or scanned table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSet {
    pub rows: BTreeSet<ReadKey>,
    pub table_scans: BTreeSet<String>,
}

impl ReadSet {
    pub fn record_row(&mut self, table: impl Into<String>, key: &Value) {
        self.rows.insert(ReadKey::new(table, key));
    }

    pub fn record_table_scan(&mut self, table: impl Into<String>) {
        self.table_scans.insert(table.into());
    }

    pub fn merge(&mut self, other: &ReadSet) {
        self.rows.extend(other.rows.iter().cloned());
        self.table_scans.extend(other.table_scans.iter().cloned());
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.table_scans.is_empty()
    }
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
    #[serde(default)]
    pub auth: Value,
    #[serde(default)]
    pub context: Map<String, Value>,
}

/// Portable response envelope returned by any Tier 1/2 handler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandlerResponse {
    #[serde(default = "default_status")]
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

fn default_status() -> u16 {
    200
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
}

/// Response returned to a handler from `ctx.fetch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboundResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Value,
}

/// Unified capability host exposed to in-process handlers (Wasm, QuickJS, Native).
///
/// Every side effect flows through this trait so production servers and the
/// deterministic simulator (`bebox-sim`) run the exact same handler bytecode.
pub trait BoxHost: Send + Sync {
    fn db_get(&self, table: &str, key: &Value) -> Result<Option<Value>, String>;
    fn db_list(
        &self,
        table: &str,
        after: Option<&Value>,
        limit: usize,
    ) -> Result<Value, String>;
    fn db_find(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String>;
    fn db_call(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
    ) -> Result<Value, String>;
    fn db_lookup(&self, request_id: u128) -> Result<Value, String>;

    fn fetch(&self, req: OutboundRequest) -> Result<OutboundResponse, String>;
    fn call_fn(&self, name: &str, args: &Value) -> Result<Value, String>;

    fn now_ms(&self) -> u64;
    fn rand_u64(&self) -> u64;

    fn journal_get(&self, request_id: &str, step_key: &str) -> Option<Value>;
    fn journal_put(&self, request_id: &str, step_key: &str, value: &Value);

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
        let json = serde_json::to_vec(self).map_err(|e| format!("cartridge op encode failed: {e}"))?;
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
        "db.get" => {
            let table = arg
                .get("table")
                .and_then(Value::as_str)
                .ok_or_else(|| "db.get requires string `table`".to_string())?;
            let key = arg
                .get("key")
                .ok_or_else(|| "db.get requires `key`".to_string())?;
            Ok(host.db_get(table, key)?.unwrap_or(Value::Null))
        }
        "db.list" => {
            let table = arg
                .get("table")
                .and_then(Value::as_str)
                .ok_or_else(|| "db.list requires string `table`".to_string())?;
            let after = arg.get("after").filter(|v| !v.is_null());
            let limit = arg.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            host.db_list(table, after, limit)
        }
        "db.find" => {
            let table = arg
                .get("table")
                .and_then(Value::as_str)
                .ok_or_else(|| "db.find requires string `table`".to_string())?;
            let index = arg
                .get("index")
                .and_then(Value::as_str)
                .ok_or_else(|| "db.find requires string `index`".to_string())?;
            let value = arg
                .get("value")
                .ok_or_else(|| "db.find requires `value`".to_string())?;
            let limit = arg.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            host.db_find(table, index, value, limit)
        }
        "db.call" => {
            let command = arg
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| "db.call requires string `command`".to_string())?;
            let request_id = parse_u128_id(
                arg.get("request_id")
                    .ok_or_else(|| "db.call requires `request_id`".to_string())?,
            )?;
            let args = arg
                .get("args")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            host.db_call(command, request_id, &args)
        }
        "db.lookup" => {
            let request_id = parse_u128_id(
                arg.get("request_id")
                    .ok_or_else(|| "db.lookup requires `request_id`".to_string())?,
            )?;
            host.db_lookup(request_id)
        }
        "fetch" => {
            let req: OutboundRequest =
                serde_json::from_value(arg.clone()).map_err(|e| format!("invalid fetch arg: {e}"))?;
            let resp = host.fetch(req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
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
