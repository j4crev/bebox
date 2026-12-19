//! Ephemeral Copy-on-Write Branches for `BeboxEngine`.
//!
//! Each [`BeboxBranch`] pins immutable point-in-time snapshots of `[state]`
//! (`dimedb`) and `[sql]` (`rodedb`), pairs them with an active or per-branch
//! candidate [`CartridgeSlot`], enforces outbound isolation (`block`, `mock`,
//! `readonly`, `live`), tracks overlay memory budgets and TTLs, and records
//! job/workflow/outbound side effects in an inspectable branch outbox.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bebox_abi::{Cartridge, OutboundRequest, OutboundResponse};
use bebox_core::config::{BranchesConfig, FsSource, ProjectSource};
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::{DynamicBranch, DynamicRowChange};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use unsworn_core::store::{Bucket, take_token};

use crate::engine::{BoxClock, CartridgeSlot};
use crate::js::BranchJsPool;
use crate::sql_bridge::AppSqlBranch;
use crate::wasm::BranchWasmPool;

const MAX_BRANCH_RATE_LIMIT_BUCKETS: usize = 1_024;

/// Estimates the heap footprint of a JSON value without serializing it.
pub fn json_approx_bytes(v: &Value) -> usize {
    match v {
        Value::Null | Value::Bool(_) => 8,
        Value::Number(_) => 16,
        Value::String(s) => 24usize.saturating_add(s.len()),
        Value::Array(arr) => arr.iter().fold(24usize, |acc, item| {
            acc.saturating_add(json_approx_bytes(item))
        }),
        Value::Object(map) => map.iter().fold(32usize, |acc, (k, val)| {
            acc.saturating_add(32)
                .saturating_add(k.len())
                .saturating_add(json_approx_bytes(val))
        }),
    }
}

/// Trait for Tier 0 statically fused `dimedb` backends (`boxc`) to support
/// ephemeral Copy-on-Write branches alongside `DynamicBranch`.
#[cfg(feature = "state")]
pub trait FusedStateBranch: Send {
    fn base_seq(&self) -> u64;
    fn seq(&self) -> u64;
    fn overlay_rows(&self) -> usize;
    fn overlay_bytes(&self) -> usize;
    fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String>;
    fn list_json(&self, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String>;
    fn find_json(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String>;
    fn call_json_with_changes(
        &mut self,
        command: &str,
        request_id: u128,
        args: &Value,
        now_ms: Option<u64>,
    ) -> Result<(Value, Vec<DynamicRowChange>), String>;
    fn lookup_json(&self, request_id: u128) -> Result<Value, String>;
    fn diff_json(&self) -> Result<Value, String>;
    fn fork(&self) -> Result<Box<dyn FusedStateBranch>, String>;
}

/// Branch-local `[state]` (`dimedb`) overlay handle.
#[cfg(feature = "state")]
pub enum StateBranch {
    Dynamic(Box<DynamicBranch>),
    Fused(Box<dyn FusedStateBranch>),
}

#[cfg(feature = "state")]
impl StateBranch {
    pub fn base_seq(&self) -> u64 {
        match self {
            StateBranch::Dynamic(b) => b.base_seq(),
            StateBranch::Fused(b) => b.base_seq(),
        }
    }

    pub fn seq(&self) -> u64 {
        match self {
            StateBranch::Dynamic(b) => b.seq(),
            StateBranch::Fused(b) => b.seq(),
        }
    }

    pub fn overlay_rows(&self) -> usize {
        match self {
            StateBranch::Dynamic(b) => b.overlay_rows(),
            StateBranch::Fused(b) => b.overlay_rows(),
        }
    }

    pub fn overlay_bytes(&self) -> usize {
        match self {
            StateBranch::Dynamic(b) => b.overlay_bytes(),
            StateBranch::Fused(b) => b.overlay_bytes(),
        }
    }

    pub fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {
        match self {
            StateBranch::Dynamic(b) => b.get_json(table, key),
            StateBranch::Fused(b) => b.get_json(table, key),
        }
    }

    pub fn list_json(
        &self,
        table: &str,
        after: Option<&Value>,
        limit: usize,
    ) -> Result<Value, String> {
        match self {
            StateBranch::Dynamic(b) => b.list_json(table, after, limit),
            StateBranch::Fused(b) => b.list_json(table, after, limit),
        }
    }

    pub fn find_json(
        &self,
        table: &str,
        index: &str,
        value: &Value,
        limit: usize,
    ) -> Result<Value, String> {
        match self {
            StateBranch::Dynamic(b) => b.find_json(table, index, value, limit),
            StateBranch::Fused(b) => b.find_json(table, index, value, limit),
        }
    }

    pub fn call_json_with_changes(
        &mut self,
        command: &str,
        request_id: u128,
        args: &Value,
        now_ms: Option<u64>,
    ) -> Result<(Value, Vec<DynamicRowChange>), String> {
        match self {
            StateBranch::Dynamic(b) => b.call_json_with_changes(command, request_id, args, now_ms),
            StateBranch::Fused(b) => b.call_json_with_changes(command, request_id, args, now_ms),
        }
    }

    pub fn lookup_json(&self, request_id: u128) -> Result<Value, String> {
        match self {
            StateBranch::Dynamic(b) => b.lookup_json(request_id),
            StateBranch::Fused(b) => b.lookup_json(request_id),
        }
    }

    pub fn diff_json(&self) -> Result<Value, String> {
        match self {
            StateBranch::Dynamic(b) => b.diff_json(),
            StateBranch::Fused(b) => b.diff_json(),
        }
    }

    pub fn fork(&self) -> Result<Self, String> {
        match self {
            StateBranch::Dynamic(b) => b.fork().map(|d| StateBranch::Dynamic(Box::new(d))),
            StateBranch::Fused(b) => b.fork().map(StateBranch::Fused),
        }
    }
}

/// One mocked `[outbound.*]` response rule attached to a branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchMockRule {
    pub service: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default = "default_mock_status")]
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Value,
}

fn default_mock_status() -> u16 {
    200
}

impl BranchMockRule {
    pub fn matches(&self, req: &OutboundRequest) -> bool {
        if self.service != req.service {
            return false;
        }
        if let Some(ref m) = self.method
            && !m.eq_ignore_ascii_case(&req.method)
        {
            return false;
        }
        if let Some(ref prefix) = self.path_prefix
            && !req.path.starts_with(prefix)
        {
            return false;
        }
        true
    }

    pub fn to_response(&self) -> OutboundResponse {
        let mut headers = self.headers.clone();
        if !self.body.is_string()
            && !self.body.is_null()
            && !headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            headers.insert("content-type".to_string(), "application/json".to_string());
        }
        OutboundResponse {
            status: self.status,
            headers,
            multi_headers: Vec::new(),
            body: self.body.clone(),
            body_base64: None,
        }
    }
}

/// Policy governing `ctx.fetch(...)` calls executed inside an ephemeral branch.
#[derive(Debug, Clone, Default)]
pub enum BranchOutboundPolicy {
    /// Default safe mode: block all external `ctx.fetch` calls.
    #[default]
    Block,
    /// Serve matching caller-supplied mock rules and reject unmatched calls.
    Mock(Vec<BranchMockRule>),
    /// Allow only `GET`/`HEAD` requests through the declared `[outbound.*]` allowlists.
    ReadOnly,
    /// Allow full declared `[outbound.*]` calls (explicit opt-in).
    Live,
}

impl BranchOutboundPolicy {
    pub fn from_name(name: &str, mocks: Vec<BranchMockRule>) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(BranchOutboundPolicy::Block),
            "mock" => Ok(BranchOutboundPolicy::Mock(mocks)),
            "readonly" | "read_only" => Ok(BranchOutboundPolicy::ReadOnly),
            "live" => Ok(BranchOutboundPolicy::Live),
            other => Err(format!(
                "invalid branch outbound policy `{other}` (expected `block`, `mock`, `readonly`, or `live`)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BranchOutboundPolicy::Block => "block",
            BranchOutboundPolicy::Mock(_) => "mock",
            BranchOutboundPolicy::ReadOnly => "readonly",
            BranchOutboundPolicy::Live => "live",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchRecordedJob {
    pub id: String,
    pub queue: String,
    pub payload: Value,
    pub run_at_ms: u64,
    pub dedupe_key: Option<String>,
    pub recorded_at_ms: u64,
}

impl BranchRecordedJob {
    pub fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.id.len())
            .saturating_add(self.queue.len())
            .saturating_add(self.dedupe_key.as_ref().map_or(0, String::len))
            .saturating_add(json_approx_bytes(&self.payload))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchRecordedWorkflow {
    pub id: String,
    pub name: String,
    pub input: Value,
    pub recorded_at_ms: u64,
}

impl BranchRecordedWorkflow {
    pub fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.id.len())
            .saturating_add(self.name.len())
            .saturating_add(json_approx_bytes(&self.input))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchRecordedOutbound {
    pub service: String,
    pub method: String,
    pub path: String,
    pub mocked: bool,
    pub status: u16,
    pub recorded_at_ms: u64,
}

impl BranchRecordedOutbound {
    pub fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.service.len())
            .saturating_add(self.method.len())
            .saturating_add(self.path.len())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BranchOutbox {
    pub jobs: Vec<BranchRecordedJob>,
    pub workflows: Vec<BranchRecordedWorkflow>,
    pub outbound_calls: Vec<BranchRecordedOutbound>,
}

impl BranchOutbox {
    pub fn approx_bytes(&self) -> usize {
        let j = self
            .jobs
            .iter()
            .fold(0usize, |acc, item| acc.saturating_add(item.approx_bytes()));
        let w = self
            .workflows
            .iter()
            .fold(0usize, |acc, item| acc.saturating_add(item.approx_bytes()));
        let o = self
            .outbound_calls
            .iter()
            .fold(0usize, |acc, item| acc.saturating_add(item.approx_bytes()));
        j.saturating_add(w).saturating_add(o)
    }
}

/// Branch-local stored HTTP idempotency entry (never written to prod `SystemDb`).
#[derive(Debug, Clone)]
pub struct BranchStoredResponse {
    pub body_hash: Vec<u8>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl BranchStoredResponse {
    pub fn approx_bytes(&self, key: &str) -> usize {
        let hdr_bytes = self.headers.iter().fold(0usize, |acc, (k, v)| {
            acc.saturating_add(48)
                .saturating_add(k.len())
                .saturating_add(v.len())
        });
        std::mem::size_of::<Self>()
            .saturating_add(64)
            .saturating_add(key.len())
            .saturating_add(self.body_hash.len())
            .saturating_add(hdr_bytes)
            .saturating_add(self.body.len())
    }
}

/// Request payload for creating one or more ephemeral CoW branches (`POST /_bebox/branches`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CreateBranchRequest {
    /// Optional parent branch ID to fork from (branch-of-a-branch).
    #[serde(default)]
    pub from_branch: Option<String>,
    /// Bearer `branch_token` authorizing access to `from_branch` when forking a child branch.
    #[serde(default)]
    pub from_branch_token: Option<String>,
    /// Number of sibling branches to bulk-fork against one shared snapshot (default: `1`).
    #[serde(default = "default_one")]
    pub count: usize,
    /// Optional branch TTL in seconds (clamped to `[branches].max_ttl_secs`).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Optional per-branch overlay byte cap in MiB (clamped to `[branches].max_overlay_mb`).
    #[serde(default)]
    pub max_overlay_mb: Option<usize>,
    /// Outbound HTTP policy (`"block"`, `"mock"`, `"readonly"`, `"live"`).
    #[serde(default)]
    pub outbound: Option<String>,
    /// Mock rules when `outbound == "mock"`.
    #[serde(default)]
    pub mocks: Vec<BranchMockRule>,
    /// Opt-in flag allowing Tier 3 subprocess workers inside this branch (default: `false`).
    #[serde(default)]
    pub allow_workers: bool,
    /// Pin an existing loaded Cartridge version (e.g. a staged shadow version).
    #[serde(default)]
    pub cartridge_version: Option<u64>,
    /// Base64-encoded `.cartridge` bundle to compile exclusively for this branch.
    #[serde(default)]
    pub cartridge_base64: Option<String>,
    /// Inline file overrides (e.g. `{ "handlers/wallet.ts": "..." }`) layered over
    /// the active project/cartridge to compile a candidate Cartridge for this branch.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Allow breaking `[sql]` DDL when applying candidate Cartridge schema changes on this branch.
    #[serde(default)]
    pub allow_breaking_ddl: bool,
}

fn default_one() -> usize {
    1
}

/// Public summary metadata returned for an active branch.
#[derive(Debug, Clone, Serialize)]
pub struct BranchSummary {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_branch_id: Option<String>,
    pub cartridge: String,
    pub has_candidate_cartridge: bool,
    pub outbound: String,
    pub allow_workers: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub clock_offset_ms: i64,
    pub request_count: u64,
    pub state_base_seq: Option<u64>,
    pub state_seq: Option<u64>,
    pub sql_base_seq: Option<u64>,
    pub sql_seq: Option<u64>,
    pub overlay_bytes: usize,
    pub max_overlay_bytes: usize,
}

/// Copy-on-Write per-branch blob overlay: `(bucket, key) -> Some(bytes) | None (tombstone)`.
pub type BlobOverlayMap = BTreeMap<(String, String), Option<Vec<u8>>>;

/// Bundled Cartridge slot, label, and optional candidate source swapped atomically.
pub struct BranchCartridgeState {
    pub slot: Arc<CartridgeSlot>,
    pub label: String,
    pub candidate: Option<Cartridge>,
}

/// One live ephemeral Copy-on-Write branch managed by [`BranchManager`].
pub struct BeboxBranch {
    pub id: String,
    pub token: String,
    pub parent_branch_id: Option<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: AtomicU64,
    pub clock_offset_ms: AtomicI64,
    pub max_overlay_bytes: usize,
    pub outbound: BranchOutboundPolicy,
    pub allow_workers: bool,
    pub cartridge: RwLock<BranchCartridgeState>,
    pub js_pool: BranchJsPool,
    pub wasm_pool: BranchWasmPool,
    #[cfg(feature = "state")]
    pub state: Option<Mutex<StateBranch>>,
    pub sql: Option<Mutex<AppSqlBranch>>,
    pub outbox: Mutex<BranchOutbox>,
    pub idempotency: Mutex<BTreeMap<String, BranchStoredResponse>>,
    pub inflight_idem: Mutex<HashSet<String>>,
    pub rate_limits: Mutex<HashMap<String, Bucket>>,
    /// CoW overlay for `[blobs]` (`Some(bytes)` = branch write, `None` = branch delete tombstone).
    pub blob_overlay: Mutex<BlobOverlayMap>,
    /// CoW overlay MIME content types for `[blobs]` written on this branch.
    pub blob_content_types: Mutex<BTreeMap<(String, String), String>>,
    pub state_overlay_bytes: AtomicUsize,
    pub sql_overlay_bytes: AtomicUsize,
    pub outbox_bytes: AtomicUsize,
    pub idempotency_bytes: AtomicUsize,
    pub rate_limit_bytes: AtomicUsize,
    pub blob_overlay_bytes: AtomicUsize,
    pub request_count: AtomicU64,
}

impl BeboxBranch {
    pub fn cartridge_slot(&self) -> Arc<CartridgeSlot> {
        Arc::clone(&self.cartridge.read().unwrap().slot)
    }

    pub fn cartridge_label(&self) -> String {
        self.cartridge.read().unwrap().label.clone()
    }

    pub fn set_cartridge(
        &self,
        slot: Arc<CartridgeSlot>,
        label: String,
        candidate: Option<Cartridge>,
    ) {
        *self.cartridge.write().unwrap() = BranchCartridgeState {
            slot,
            label,
            candidate,
        };
        // Drop warm isolates/instances compiled against the previous cartridge slot.
        self.js_pool.clear();
        self.wasm_pool.clear();
    }

    pub fn candidate_cartridge(&self) -> Option<Cartridge> {
        self.cartridge.read().unwrap().candidate.clone()
    }

    /// Returns the branch's effective current timestamp (real clock + optional virtual offset).
    pub fn now_ms(&self, clock: &dyn BoxClock) -> u64 {
        let base = clock.now_ms() as i128;
        let off = self.clock_offset_ms.load(Ordering::Relaxed) as i128;
        (base + off).max(0) as u64
    }

    /// Advances this branch's virtual clock by `delta_ms` milliseconds.
    pub fn advance_clock(&self, delta_ms: i64) -> i64 {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::Relaxed) + delta_ms
    }

    /// Updates the cached `[state]` overlay byte counter.
    #[inline]
    pub fn set_state_overlay_bytes(&self, bytes: usize) {
        self.state_overlay_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Updates the cached `[sql]` overlay byte counter.
    #[inline]
    pub fn set_sql_overlay_bytes(&self, bytes: usize) {
        self.sql_overlay_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Updates the cached outbox byte counter.
    #[inline]
    pub fn set_outbox_bytes(&self, bytes: usize) {
        self.outbox_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Updates the cached idempotency map byte counter.
    #[inline]
    pub fn add_idempotency_bytes(&self, delta: usize) {
        self.idempotency_bytes.fetch_add(delta, Ordering::Relaxed);
    }

    /// Updates the cached `[blobs]` overlay byte counter.
    #[inline]
    pub fn set_blob_overlay_bytes(&self, bytes: usize) {
        self.blob_overlay_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Updates the branch-local rate-limit bucket for `key` using the branch's
    /// effective timestamp (`now_ms`), never touching production rate-limit state.
    pub fn take_rate_limit(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
        now_ms: u64,
    ) -> Option<Duration> {
        let now = Duration::from_millis(now_ms);
        let mut buckets = self.rate_limits.lock().unwrap();
        let entry_size = |k: &str| {
            k.len()
                .saturating_add(std::mem::size_of::<Bucket>())
                .saturating_add(64)
        };
        let sub_sat = |sz: usize| {
            let mut cur = self.rate_limit_bytes.load(Ordering::Relaxed);
            while self
                .rate_limit_bytes
                .compare_exchange_weak(
                    cur,
                    cur.saturating_sub(sz),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                cur = self.rate_limit_bytes.load(Ordering::Relaxed);
            }
        };
        if buckets.len() >= MAX_BRANCH_RATE_LIMIT_BUCKETS && !buckets.contains_key(key) {
            // Evict expired buckets first; if all are still active, evict the single oldest
            // bucket rather than clearing every active limiter on the branch.
            let expired_keys: Vec<String> = buckets
                .iter()
                .filter(|(_, b)| now.saturating_sub(b.last) >= per)
                .map(|(k, _)| k.clone())
                .collect();
            if !expired_keys.is_empty() {
                for ek in expired_keys {
                    if buckets.remove(&ek).is_some() {
                        sub_sat(entry_size(&ek));
                    }
                }
            } else if let Some(oldest_k) = buckets
                .iter()
                .min_by_key(|(_, b)| b.last)
                .map(|(k, _)| k.clone())
                && buckets.remove(&oldest_k).is_some()
            {
                sub_sat(entry_size(&oldest_k));
            }
        }
        let is_new = !buckets.contains_key(key);
        let prev = buckets.get(key).copied();
        let (next, wait) = take_token(prev, now, requests, per);
        buckets.insert(key.to_string(), next);
        if is_new {
            self.rate_limit_bytes
                .fetch_add(entry_size(key), Ordering::Relaxed);
        }
        wait
    }

    /// Approximate total in-memory bytes currently consumed by this branch
    /// (`[state]` overlay + `[sql]` overlay + outbox + idempotency + rate-limit buckets).
    ///
    /// Lock-free (`O(1)`) so budget checks never contend with or deadlock against
    /// branch storage locks.
    pub fn overlay_bytes(&self) -> usize {
        self.state_overlay_bytes
            .load(Ordering::Relaxed)
            .saturating_add(self.sql_overlay_bytes.load(Ordering::Relaxed))
            .saturating_add(self.outbox_bytes.load(Ordering::Relaxed))
            .saturating_add(self.idempotency_bytes.load(Ordering::Relaxed))
            .saturating_add(self.rate_limit_bytes.load(Ordering::Relaxed))
            .saturating_add(self.blob_overlay_bytes.load(Ordering::Relaxed))
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms.load(Ordering::Relaxed)
    }

    pub fn verify_token(&self, presented: &str) -> bool {
        let a = self.token.as_bytes();
        let b = presented.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    pub fn summary(&self, include_token: bool) -> BranchSummary {
        #[cfg(feature = "state")]
        let (state_base_seq, state_seq) = match &self.state {
            Some(m) => {
                let g = m.lock().unwrap();
                (Some(g.base_seq()), Some(g.seq()))
            }
            None => (None, None),
        };
        #[cfg(not(feature = "state"))]
        let (state_base_seq, state_seq): (Option<u64>, Option<u64>) = (None, None);
        let (sql_base_seq, sql_seq) = match &self.sql {
            Some(m) => {
                let g = m.lock().unwrap();
                (Some(g.base_seq()), Some(g.seq()))
            }
            None => (None, None),
        };
        let (cartridge_label, has_candidate_cartridge) = {
            let g = self.cartridge.read().unwrap();
            (g.label.clone(), g.candidate.is_some())
        };
        BranchSummary {
            id: self.id.clone(),
            token: include_token.then(|| self.token.clone()),
            parent_branch_id: self.parent_branch_id.clone(),
            cartridge: cartridge_label,
            has_candidate_cartridge,
            outbound: self.outbound.as_str().to_string(),
            allow_workers: self.allow_workers,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms.load(Ordering::Relaxed),
            clock_offset_ms: self.clock_offset_ms.load(Ordering::Relaxed),
            request_count: self.request_count.load(Ordering::Relaxed),
            state_base_seq,
            state_seq,
            sql_base_seq,
            sql_seq,
            overlay_bytes: self.overlay_bytes(),
            max_overlay_bytes: self.max_overlay_bytes,
        }
    }

    pub fn diff_json(&self) -> Result<Value, String> {
        #[cfg(feature = "state")]
        let state_diff = match &self.state {
            Some(m) => m.lock().unwrap().diff_json()?,
            None => Value::Null,
        };
        #[cfg(not(feature = "state"))]
        let state_diff = Value::Null;
        let sql_diff = match &self.sql {
            Some(m) => m.lock().unwrap().diff_json(),
            None => Value::Null,
        };
        let outbox = self.outbox.lock().unwrap().clone();
        Ok(json!({
            "id": self.id,
            "parent_branch_id": self.parent_branch_id,
            "cartridge": self.cartridge_label(),
            "overlay_bytes": self.overlay_bytes(),
            "state": state_diff,
            "sql": sql_diff,
            "outbox": outbox,
        }))
    }
}

/// Manages the lifecycle, TTL reaping, and aggregate memory caps of all active
/// [`BeboxBranch`]es on this node.
pub struct BranchManager {
    branches: RwLock<BTreeMap<String, Arc<BeboxBranch>>>,
    next_slot_version: AtomicU64,
    node_prefix: RwLock<Option<u64>>,
    budget_lock: Mutex<()>,
    rng: SystemRandom,
}

impl Default for BranchManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BranchManager {
    pub fn new() -> Self {
        BranchManager {
            branches: RwLock::new(BTreeMap::new()),
            next_slot_version: AtomicU64::new(1_000_000),
            node_prefix: RwLock::new(None),
            budget_lock: Mutex::new(()),
            rng: SystemRandom::new(),
        }
    }

    pub fn set_node_id(&self, node_id: u64) {
        *self.node_prefix.write().unwrap() = Some(node_id);
    }

    pub fn alloc_candidate_slot_version(&self) -> u64 {
        self.next_slot_version.fetch_add(1, Ordering::Relaxed)
    }

    pub fn generate_branch_id(&self) -> Result<String, String> {
        let mut bytes = [0u8; 8];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| "CSPRNG failure generating branch id".to_string())?;
        let hex = hex_encode(&bytes);
        Ok(match *self.node_prefix.read().unwrap() {
            Some(nid) => format!("n{nid}_{hex}"),
            None => format!("br_{hex}"),
        })
    }

    pub fn generate_branch_token(&self) -> Result<String, String> {
        let mut bytes = [0u8; 24];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| "CSPRNG failure generating branch token".to_string())?;
        Ok(format!("bbx_br_{}", hex_encode(&bytes)))
    }

    /// Parses the owning cluster node ID from a cluster-prefixed branch ID (`n{id}_{hex}`).
    pub fn parse_owner_node_id(branch_id: &str) -> Option<u64> {
        let rest = branch_id.strip_prefix('n')?;
        let (nid_str, _) = rest.split_once('_')?;
        nid_str.parse::<u64>().ok()
    }

    /// Removes any branches whose TTL has elapsed and returns the number reaped.
    pub fn reap_expired(&self, now_ms: u64) -> usize {
        // Avoid taking a write lock on the hot path (`list`, `active_count` / metrics scrapes)
        // when no branch has expired.
        let any_expired = self
            .branches
            .read()
            .unwrap()
            .values()
            .any(|b| b.is_expired(now_ms));
        if !any_expired {
            return 0;
        }
        let mut guard = self.branches.write().unwrap();
        let before = guard.len();
        guard.retain(|_, b| !b.is_expired(now_ms));
        before - guard.len()
    }

    pub fn insert_batch(
        &self,
        new_branches: Vec<Arc<BeboxBranch>>,
        cfg: &BranchesConfig,
        now_ms: u64,
    ) -> Result<(), String> {
        let mut guard = self.branches.write().unwrap();
        guard.retain(|_, b| !b.is_expired(now_ms));
        if guard.len() + new_branches.len() > cfg.max_active {
            return Err(format!(
                "branch limit exceeded ({} active + {} requested > max_active {})",
                guard.len(),
                new_branches.len(),
                cfg.max_active
            ));
        }
        let mut batch_bytes = 0usize;
        for b in &new_branches {
            let b_bytes = b.overlay_bytes();
            if b_bytes > b.max_overlay_bytes {
                return Err(format!(
                    "branch `{}` overlay memory cap exceeded ({b_bytes} > {} bytes)",
                    b.id, b.max_overlay_bytes
                ));
            }
            batch_bytes = batch_bytes.saturating_add(b_bytes);
        }
        let max_total = cfg.max_total_overlay_mb.saturating_mul(1024 * 1024);
        if max_total > 0 && batch_bytes > 0 {
            let cur_total = guard
                .values()
                .fold(0usize, |acc, b| acc.saturating_add(b.overlay_bytes()));
            let projected = cur_total.saturating_add(batch_bytes);
            if projected > max_total {
                return Err(format!(
                    "node-wide branch overlay cap exceeded ({projected} > {max_total} bytes)"
                ));
            }
        }
        for b in new_branches {
            guard.insert(b.id.clone(), b);
        }
        Ok(())
    }

    pub fn get(&self, id: &str, now_ms: u64) -> Option<Arc<BeboxBranch>> {
        let found = self.branches.read().unwrap().get(id).cloned()?;
        if found.is_expired(now_ms) {
            let mut w = self.branches.write().unwrap();
            if w.get(id).is_some_and(|b| b.is_expired(now_ms)) {
                w.remove(id);
            }
            return None;
        }
        Some(found)
    }

    pub fn remove(&self, id: &str) -> Option<Arc<BeboxBranch>> {
        self.branches.write().unwrap().remove(id)
    }

    pub fn list(&self, now_ms: u64) -> Vec<BranchSummary> {
        let _ = self.reap_expired(now_ms);
        self.branches
            .read()
            .unwrap()
            .values()
            .map(|b| b.summary(false))
            .collect()
    }

    pub fn active_count(&self, now_ms: u64) -> usize {
        let _ = self.reap_expired(now_ms);
        self.branches.read().unwrap().len()
    }

    pub fn total_overlay_bytes(&self) -> usize {
        self.branches
            .read()
            .unwrap()
            .values()
            .fold(0usize, |acc, b| acc.saturating_add(b.overlay_bytes()))
    }

    /// Checks both the branch's individual overlay cap and the node-wide
    /// aggregate overlay cap (with an optional proposed `delta_bytes` addition).
    pub fn check_overlay_budget(
        &self,
        branch: &BeboxBranch,
        cfg: &BranchesConfig,
    ) -> Result<(), String> {
        self.check_overlay_budget_for_delta(branch, cfg, 0)
    }

    /// Checks whether adding `delta_bytes` to `branch` stays within both
    /// `branch.max_overlay_bytes` and the node-wide `max_total_overlay_mb` cap.
    pub fn check_overlay_budget_for_delta(
        &self,
        branch: &BeboxBranch,
        cfg: &BranchesConfig,
        delta_bytes: usize,
    ) -> Result<(), String> {
        let _guard = self.budget_lock.lock().unwrap_or_else(|e| e.into_inner());
        let projected_branch = branch.overlay_bytes().saturating_add(delta_bytes);
        if projected_branch > branch.max_overlay_bytes {
            return Err(format!(
                "branch `{}` overlay memory cap exceeded ({projected_branch} > {} bytes)",
                branch.id, branch.max_overlay_bytes
            ));
        }
        let max_total = cfg.max_total_overlay_mb.saturating_mul(1024 * 1024);
        if max_total > 0 {
            let projected_total = self.total_overlay_bytes().saturating_add(delta_bytes);
            if projected_total > max_total {
                return Err(format!(
                    "node-wide branch overlay cap exceeded ({projected_total} > {max_total} bytes)"
                ));
            }
        }
        Ok(())
    }
}

/// Overlay `ProjectSource` layering caller-provided inline file overrides
/// (e.g. a modified TS handler or `bebox.toml`) over a base filesystem root,
/// packed [`Cartridge`], or in-memory file map so agents can test code edits
/// inside a single branch.
pub struct OverlayProjectSource {
    base_fs: Option<FsSource>,
    base_cartridge: Option<Cartridge>,
    base_memory: BTreeMap<String, Vec<u8>>,
    overrides: BTreeMap<String, Vec<u8>>,
    env_fallback: HashMap<String, String>,
}

impl OverlayProjectSource {
    pub fn from_fs(
        root: PathBuf,
        overrides: BTreeMap<String, Vec<u8>>,
        env_fallback: HashMap<String, String>,
    ) -> Self {
        OverlayProjectSource {
            base_fs: Some(FsSource::new(root)),
            base_cartridge: None,
            base_memory: BTreeMap::new(),
            overrides,
            env_fallback,
        }
    }

    pub fn from_cartridge(
        cartridge: Cartridge,
        overrides: BTreeMap<String, Vec<u8>>,
        env_fallback: HashMap<String, String>,
    ) -> Self {
        OverlayProjectSource {
            base_fs: None,
            base_cartridge: Some(cartridge),
            base_memory: BTreeMap::new(),
            overrides,
            env_fallback,
        }
    }

    pub fn from_memory(
        base_memory: BTreeMap<String, Vec<u8>>,
        overrides: BTreeMap<String, Vec<u8>>,
        env_fallback: HashMap<String, String>,
    ) -> Self {
        OverlayProjectSource {
            base_fs: None,
            base_cartridge: None,
            base_memory,
            overrides,
            env_fallback,
        }
    }

    fn normalize(path: &str) -> String {
        path.trim_start_matches("./").replace('\\', "/")
    }

    fn read_cartridge_bytes(c: &Cartridge, norm: &str) -> Option<Vec<u8>> {
        if norm == "bebox.toml" {
            return Some(c.config_toml.as_bytes().to_vec());
        }
        if norm == "bebox.lock"
            && let Some(ref l) = c.lock_toml
        {
            return Some(l.as_bytes().to_vec());
        }
        c.modules.get(norm).cloned()
    }
}

impl ProjectSource for OverlayProjectSource {
    fn read_text(&self, path: &str) -> Option<String> {
        self.read_bytes(path)
            .and_then(|b| String::from_utf8(b).ok())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let norm = Self::normalize(path);
        if let Some(bytes) = self.overrides.get(&norm) {
            return Some(bytes.clone());
        }
        if let Some(bytes) = self.base_memory.get(&norm) {
            return Some(bytes.clone());
        }
        if let Some(ref c) = self.base_cartridge
            && let Some(bytes) = Self::read_cartridge_bytes(c, &norm)
        {
            return Some(bytes);
        }
        if let Some(ref fs) = self.base_fs {
            return fs.read_bytes(&norm);
        }
        None
    }

    fn exists(&self, path: &str) -> bool {
        let norm = Self::normalize(path);
        if self.overrides.contains_key(&norm) || self.base_memory.contains_key(&norm) {
            return true;
        }
        if let Some(ref c) = self.base_cartridge
            && Self::read_cartridge_bytes(c, &norm).is_some()
        {
            return true;
        }
        if let Some(ref fs) = self.base_fs {
            return fs.exists(&norm);
        }
        false
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let mut set = std::collections::BTreeSet::new();
        if let Some(ref fs) = self.base_fs
            && let Ok(items) = fs.list(dir)
        {
            set.extend(items);
        }
        let norm_dir = Self::normalize(dir);
        let prefix = if norm_dir.is_empty() || norm_dir == "." {
            String::new()
        } else {
            format!("{}/", norm_dir.trim_end_matches('/'))
        };
        if let Some(ref c) = self.base_cartridge {
            if prefix.is_empty() {
                set.insert("bebox.toml".to_string());
                if c.lock_toml.is_some() {
                    set.insert("bebox.lock".to_string());
                }
            }
            for key in c.modules.keys() {
                if let Some(rest) = key.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    set.insert(rest.to_string());
                }
            }
        }
        for key in self.base_memory.keys().chain(self.overrides.keys()) {
            if let Some(rest) = key.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                set.insert(rest.to_string());
            }
        }
        Ok(set.into_iter().collect())
    }

    fn env(&self, key: &str) -> Option<String> {
        std::env::var(key)
            .ok()
            .or_else(|| self.env_fallback.get(key).cloned())
            .or_else(|| self.base_fs.as_ref().and_then(|fs| fs.env(key)))
    }

    fn env_fallback_map(&self) -> HashMap<String, String> {
        self.env_fallback.clone()
    }

    fn fs_root(&self) -> Option<&Path> {
        self.base_fs.as_ref().and_then(|fs| fs.fs_root())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Re-exported standard/URL-safe RFC 4648 base64 decoder.
pub use bebox_abi::decode_base64;
