//! Exact Read-Set HTTP Cache Invalidation & Deterministic Rate Limiter.
//!
//! Implements `unsworn_core::store::ResponseCache` and `RateLimiter` directly
//! in-process. Whenever a handler reads `dimedb` rows during a cacheable `GET`,
//! its [`ReadSet`] is indexed beside the cached HTTP response. When `dimedb`'s
//! flusher commits a mutation, [`ReadSetCache::invalidate_change`] surgically
//! evicts only the cached HTTP responses whose read-set intersects that commit.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bebox_abi::{ReadKey, ReadSet};
use dimedb_wasm::dynamic::DynamicChangeEvent;
use serde_json::Value;
use unsworn_core::store::{Bucket, CachedResponse, RateLimiter, ResponseCache, StoreError, take_token};

#[derive(Default)]
struct CacheState {
    entries: HashMap<String, CachedResponse>,
    /// `(table, canonical_key)` -> cache keys that depended on this row.
    row_deps: HashMap<ReadKey, HashSet<String>>,
    /// `table` -> cache keys that performed a `list`/`find` scan on this table.
    scan_deps: HashMap<String, HashSet<String>>,
    /// Reverse index: `cache_key` -> its tracked `ReadSet`.
    entry_deps: HashMap<String, ReadSet>,
    /// Token bucket state for rate limiting.
    buckets: HashMap<String, Bucket>,
    /// Metrics: total invalidations triggered by `dimedb` commits.
    invalidations: u64,
}

use crate::system_db::SystemDb;

/// Shared in-process response cache + rate limiter with exact `dimedb` read-set tracking.
///
/// When `system_db` is attached, `rate_limit` token buckets are persisted durably
/// inside `SystemDb` (zero Redis required, survives process restarts).
pub struct ReadSetCache {
    state: Mutex<CacheState>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    system_db: Option<Arc<SystemDb>>,
}

impl ReadSetCache {
    /// Creates a cache using the system wall clock.
    pub fn new_system() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CacheState::default()),
            clock_ms: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0)
            }),
            system_db: None,
        })
    }

    /// Creates a cache driven by a deterministic virtual clock (for `bebox-sim`).
    pub fn new_with_clock(clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CacheState::default()),
            clock_ms,
            system_db: None,
        })
    }

    /// Creates a cache driven by `clock_ms` whose rate-limit buckets are backed
    /// durably by [`SystemDb`] (zero Redis).
    pub fn new_with_system_db(
        clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
        system_db: Arc<SystemDb>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CacheState::default()),
            clock_ms,
            system_db: Some(system_db),
        })
    }

    /// Creates a per-request store handle that automatically attaches `read_set`
    /// when `unsworn-core` caches the response.
    pub fn for_request(self: &Arc<Self>, read_set: Arc<Mutex<ReadSet>>) -> RequestStore {
        RequestStore {
            cache: Arc::clone(self),
            read_set,
        }
    }

    pub fn get_entry(&self, key: &str) -> Option<CachedResponse> {
        self.state.lock().unwrap().entries.get(key).cloned()
    }

    pub fn put_entry(&self, key: String, value: CachedResponse, deps: ReadSet) {
        let mut st = self.state.lock().unwrap();
        Self::remove_deps_locked(&mut st, &key);
        if !deps.is_empty() {
            for row in &deps.rows {
                st.row_deps.entry(row.clone()).or_default().insert(key.clone());
            }
            for tbl in &deps.table_scans {
                st.scan_deps
                    .entry(tbl.clone())
                    .or_default()
                    .insert(key.clone());
            }
            st.entry_deps.insert(key.clone(), deps);
        }
        st.entries.insert(key, value);
    }

    /// Surgically evicts every cached HTTP response that depended on any row or
    /// table mutated in `event`. Returns the number of invalidated cache entries.
    pub fn invalidate_change(&self, event: &DynamicChangeEvent) -> usize {
        let mut st = self.state.lock().unwrap();
        let mut doomed: HashSet<String> = HashSet::new();
        for ch in &event.changes {
            let rk = ReadKey::new(&ch.table, &ch.key);
            if let Some(keys) = st.row_deps.get(&rk) {
                doomed.extend(keys.iter().cloned());
            }
            if let Some(keys) = st.scan_deps.get(&ch.table) {
                doomed.extend(keys.iter().cloned());
            }
        }
        let count = doomed.len();
        for key in doomed {
            st.entries.remove(&key);
            Self::remove_deps_locked(&mut st, &key);
        }
        st.invalidations += count as u64;
        count
    }

    /// Invalidates all cached entries depending on a specific `(table, key)`.
    pub fn invalidate_row(&self, table: &str, key: &Value) -> usize {
        let mut st = self.state.lock().unwrap();
        let mut doomed: HashSet<String> = HashSet::new();
        let rk = ReadKey::new(table, key);
        if let Some(keys) = st.row_deps.get(&rk) {
            doomed.extend(keys.iter().cloned());
        }
        if let Some(keys) = st.scan_deps.get(table) {
            doomed.extend(keys.iter().cloned());
        }
        let count = doomed.len();
        for k in doomed {
            st.entries.remove(&k);
            Self::remove_deps_locked(&mut st, &k);
        }
        st.invalidations += count as u64;
        count
    }

    pub fn entry_count(&self) -> usize {
        self.state.lock().unwrap().entries.len()
    }

    pub fn invalidation_count(&self) -> u64 {
        self.state.lock().unwrap().invalidations
    }

    fn take_rate_limit(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
    ) -> Result<Option<Duration>, StoreError> {
        let now_ms = (self.clock_ms)();
        if let Some(sys) = &self.system_db {
            match sys.take_rate_limit(key, requests, per, now_ms) {
                Ok(wait) => return Ok(wait),
                Err(e) if e.contains("not leader") || e.contains("NotLeader") => {
                    // Follower serving a local read: enforce local token bucket fallback
                    // rather than rejecting the read; leader traffic updates the replicated bucket.
                }
                Err(e) => return Err(StoreError(e)),
            }
        }
        let now = Duration::from_millis(now_ms);
        let mut st = self.state.lock().unwrap();
        let prev = st.buckets.get(key).copied();
        let (next, wait) = take_token(prev, now, requests, per);
        st.buckets.insert(key.to_string(), next);
        Ok(wait)
    }

    fn remove_deps_locked(st: &mut CacheState, cache_key: &str) {
        if let Some(old) = st.entry_deps.remove(cache_key) {
            for row in old.rows {
                if let Some(set) = st.row_deps.get_mut(&row) {
                    set.remove(cache_key);
                    if set.is_empty() {
                        st.row_deps.remove(&row);
                    }
                }
            }
            for tbl in old.table_scans {
                if let Some(set) = st.scan_deps.get_mut(&tbl) {
                    set.remove(cache_key);
                    if set.is_empty() {
                        st.scan_deps.remove(&tbl);
                    }
                }
            }
        }
    }
}

/// Per-request `unsworn-core` store handle that binds the request's [`ReadSet`]
/// to any response cached during that request.
#[derive(Clone)]
pub struct RequestStore {
    cache: Arc<ReadSetCache>,
    read_set: Arc<Mutex<ReadSet>>,
}

impl RateLimiter for RequestStore {
    async fn take(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
    ) -> Result<Option<Duration>, StoreError> {
        self.cache.take_rate_limit(key, requests, per)
    }
}

impl ResponseCache for RequestStore {
    async fn get(&self, key: &str) -> Result<Option<CachedResponse>, StoreError> {
        Ok(self.cache.get_entry(key))
    }

    async fn put(&self, key: &str, value: CachedResponse) -> Result<(), StoreError> {
        let deps = self.read_set.lock().unwrap().clone();
        self.cache.put_entry(key.to_string(), value, deps);
        Ok(())
    }
}
