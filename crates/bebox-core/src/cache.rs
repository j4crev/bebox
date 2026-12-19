//! Exact Read-Set HTTP Cache Invalidation & Deterministic Rate Limiter.
//!
//! Implements `unsworn_core::store::ResponseCache` and `RateLimiter` directly
//! in-process. Whenever a handler reads `dimedb` rows during a cacheable `GET`,
//! its [`ReadSet`] is indexed beside the cached HTTP response. When `dimedb`'s
//! flusher commits a mutation, [`ReadSetCache::invalidate_change`] surgically
//! evicts only the cached HTTP responses whose read-set intersects that commit.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bebox_abi::{ReadKey, ReadSet};
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::DynamicChangeEvent;
use serde_json::Value;
use unsworn_core::store::{
    Bucket, CachedResponse, RateLimiter, ResponseCache, StoreError, take_token,
};

use crate::system_db::SystemDb;

const CACHE_SHARDS: usize = 64;
const MAX_SHARD_ENTRIES: usize = 512;
const MAX_LOCAL_BUCKETS: usize = 16_384;
#[cfg(feature = "state")]
const MAX_SEQ_HISTORY: usize = 32_768;
const MAX_SQL_HISTORY: usize = 1024;

#[repr(align(64))]
#[derive(Default)]
struct CacheShard {
    entries: RwLock<HashMap<String, Arc<CachedResponse>>>,
}

#[repr(align(64))]
#[derive(Default)]
struct BucketShard {
    entries: Mutex<HashMap<String, Bucket>>,
}

#[derive(Default)]
struct DepState {
    /// `(table, canonical_key)` -> cache keys that depended on this row.
    row_deps: HashMap<ReadKey, HashSet<String>>,
    /// `table` -> cache keys that performed a `list`/`find` scan on this table.
    scan_deps: HashMap<String, HashSet<String>>,
    /// Reverse index: `cache_key` -> `(state_read_seq, sql_read_seq, ReadSet)`.
    entry_deps: HashMap<String, (u64, u64, ReadSet)>,
    /// Inverted index: raw `[sql]` (`rodedb`) point key -> cache keys depending on it.
    sql_key_deps: HashMap<Vec<u8>, HashSet<String>>,
    /// Cache keys that depend on `[sql]` (`rodedb`) `SqlRangeDep` intervals (must be scanned).
    sql_range_dep_entries: HashSet<String>,
    /// Highest committed `dimedb` `seq` observed per `(table, key)` on the change feed.
    row_last_seq: HashMap<ReadKey, u64>,
    /// Insertion order for smooth FIFO eviction of `row_last_seq` without wiping all entries.
    #[cfg(feature = "state")]
    row_seq_order: VecDeque<ReadKey>,
    /// Conservative floor for `row_last_seq` entries evicted on cap overflow.
    #[cfg(feature = "state")]
    row_min_history_seq: u64,
    /// Highest committed `dimedb` `seq` observed per `table` on the change feed.
    table_last_seq: HashMap<String, u64>,
    /// Insertion order for smooth FIFO eviction of `table_last_seq` without wiping all entries.
    #[cfg(feature = "state")]
    table_seq_order: VecDeque<String>,
    /// Conservative floor for `table_last_seq` entries evicted on cap overflow.
    #[cfg(feature = "state")]
    table_min_history_seq: u64,
    /// Bounded recent committed `rodedb` `(seq, touched_raw_keys)` log used to reject
    /// stale HTTP cache writes from in-flight reads that started before a concurrent commit.
    sql_history: VecDeque<(u64, Vec<Vec<u8>>)>,
    /// Highest `rodedb` commit `seq` evicted from `sql_history` (conservative floor).
    sql_min_history_seq: u64,
}

#[inline]
fn shard_index(key: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    ((h ^ (h >> 32)) as usize) & (CACHE_SHARDS - 1)
}

/// Shared in-process response cache + rate limiter with exact `dimedb` read-set tracking.
///
/// Uses 64 cache-line-aligned `RwLock` shards storing `Arc<CachedResponse>` so
/// concurrent HTTP cache hits scale lock-free across cores without cloning strings
/// under a global mutex.
///
/// Rate-limit token buckets default to 64 cache-line-aligned in-memory shards for
/// zero-`fsync` hot-path performance, and can optionally be switched to synchronous
/// durable [`SystemDb`] storage via [`ReadSetCache::set_durable_rate_limits`].
pub struct ReadSetCache {
    shards: Box<[CacheShard; CACHE_SHARDS]>,
    deps: Mutex<DepState>,
    bucket_shards: Box<[BucketShard; CACHE_SHARDS]>,
    entry_count: AtomicUsize,
    dep_count: AtomicUsize,
    max_entries_per_shard: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    invalidations: AtomicU64,
    durable_rate_limits: AtomicBool,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    system_db: Option<Arc<SystemDb>>,
}

impl ReadSetCache {
    fn make_shards() -> Box<[CacheShard; CACHE_SHARDS]> {
        std::array::from_fn(|_| CacheShard::default()).into()
    }

    fn make_bucket_shards() -> Box<[BucketShard; CACHE_SHARDS]> {
        std::array::from_fn(|_| BucketShard::default()).into()
    }

    /// Creates a cache using the system wall clock.
    pub fn new_system() -> Arc<Self> {
        Arc::new(Self {
            shards: Self::make_shards(),
            deps: Mutex::new(DepState::default()),
            bucket_shards: Self::make_bucket_shards(),
            entry_count: AtomicUsize::new(0),
            dep_count: AtomicUsize::new(0),
            max_entries_per_shard: AtomicUsize::new(MAX_SHARD_ENTRIES),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            durable_rate_limits: AtomicBool::new(false),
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
            shards: Self::make_shards(),
            deps: Mutex::new(DepState::default()),
            bucket_shards: Self::make_bucket_shards(),
            entry_count: AtomicUsize::new(0),
            dep_count: AtomicUsize::new(0),
            max_entries_per_shard: AtomicUsize::new(MAX_SHARD_ENTRIES),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            durable_rate_limits: AtomicBool::new(false),
            clock_ms,
            system_db: None,
        })
    }

    /// Creates a cache driven by `clock_ms` attached to [`SystemDb`].
    ///
    /// Rate-limit token buckets default to fast lock-sharded in-memory accounting;
    /// call [`Self::set_durable_rate_limits`] to opt into synchronous durable `SystemDb` buckets.
    pub fn new_with_system_db(
        clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
        system_db: Arc<SystemDb>,
    ) -> Arc<Self> {
        Arc::new(Self {
            shards: Self::make_shards(),
            deps: Mutex::new(DepState::default()),
            bucket_shards: Self::make_bucket_shards(),
            entry_count: AtomicUsize::new(0),
            dep_count: AtomicUsize::new(0),
            max_entries_per_shard: AtomicUsize::new(MAX_SHARD_ENTRIES),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            durable_rate_limits: AtomicBool::new(false),
            clock_ms,
            system_db: Some(system_db),
        })
    }

    /// Configures the maximum number of cached HTTP responses retained per shard
    /// (total capacity is `64 * per_shard`). Default: `512` (32,768 entries total).
    pub fn set_max_entries_per_shard(&self, per_shard: usize) {
        self.max_entries_per_shard
            .store(per_shard.max(1), Ordering::Release);
    }

    #[inline]
    pub fn max_entries_per_shard(&self) -> usize {
        self.max_entries_per_shard.load(Ordering::Acquire)
    }

    /// Toggles whether `rate_limit` token buckets persist synchronously to `SystemDb`
    /// (`true`) or run on lock-sharded in-memory buckets (`false`, default).
    pub fn set_durable_rate_limits(&self, durable: bool) {
        self.durable_rate_limits.store(durable, Ordering::Release);
    }

    #[inline]
    pub fn durable_rate_limits(&self) -> bool {
        self.durable_rate_limits.load(Ordering::Acquire)
    }

    /// Creates a per-request store handle that automatically attaches `read_set`
    /// when `unsworn-core` caches the response.
    pub fn for_request(self: &Arc<Self>, read_set: Arc<Mutex<ReadSet>>) -> RequestStore {
        RequestStore {
            cache: Arc::clone(self),
            read_set: Some(read_set),
            read_seq: 0,
            sql_read_seq: 0,
        }
    }

    /// Creates a lightweight per-request store handle with an optional [`ReadSet`]
    /// and the `dimedb` `published_seq` observed before handler execution.
    pub fn for_request_opt(
        self: &Arc<Self>,
        read_set: Option<Arc<Mutex<ReadSet>>>,
        read_seq: u64,
    ) -> RequestStore {
        self.for_request_opt_seqs(read_set, read_seq, 0)
    }

    /// Creates a lightweight per-request store handle carrying BOTH the `[state]` (`dimedb`)
    /// `read_seq` AND the `[sql]` (`rodedb`) `sql_read_seq` observed before handler execution.
    pub fn for_request_opt_seqs(
        self: &Arc<Self>,
        read_set: Option<Arc<Mutex<ReadSet>>>,
        read_seq: u64,
        sql_read_seq: u64,
    ) -> RequestStore {
        RequestStore {
            cache: Arc::clone(self),
            read_set,
            read_seq,
            sql_read_seq,
        }
    }

    #[inline]
    pub fn get_entry(&self, key: &str) -> Option<CachedResponse> {
        if self.entry_count.load(Ordering::Acquire) == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let arc_val = {
            let guard = self.shards[shard_index(key)].entries.read().unwrap();
            match guard.get(key).cloned() {
                Some(v) => v,
                None => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        };
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some((*arc_val).clone())
    }

    pub fn put_entry(&self, key: String, value: CachedResponse, deps: ReadSet) {
        self.put_entry_at_seq(key, value, deps, 0);
    }

    pub fn put_entry_at_seq(
        &self,
        key: String,
        value: CachedResponse,
        deps: ReadSet,
        read_seq: u64,
    ) {
        self.put_entry_at_seqs(key, value, deps, read_seq, 0);
    }

    pub fn put_entry_at_seqs(
        &self,
        key: String,
        value: CachedResponse,
        deps: ReadSet,
        read_seq: u64,
        sql_read_seq: u64,
    ) {
        let arc_val = Arc::new(value);
        let idx = shard_index(&key);

        // Lock order is strictly `self.deps` -> `self.shards[idx].entries` across all
        // cache mutators (`put_entry_at_seqs`, `invalidate_*`, `clear`). Holding `self.deps`
        // across the staleness check, dep update, eviction, and shard insert makes cache
        // population linearizable with invalidations (and `get_entry` never touches `deps`).
        let mut st = self.deps.lock().unwrap();
        if read_seq > 0 && !deps.is_empty() {
            #[cfg(feature = "state")]
            let floor_stale = (!deps.rows.is_empty() && read_seq < st.row_min_history_seq)
                || (!deps.table_scans.is_empty() && read_seq < st.table_min_history_seq);
            #[cfg(not(feature = "state"))]
            let floor_stale = false;
            let stale_row = deps
                .rows
                .iter()
                .any(|rk| st.row_last_seq.get(rk).copied().unwrap_or(0) > read_seq);
            let stale_tbl = deps
                .table_scans
                .iter()
                .any(|t| st.table_last_seq.get(t).copied().unwrap_or(0) > read_seq);
            if floor_stale || stale_row || stale_tbl {
                return;
            }
        }
        let has_sql_deps = !deps.sql_keys.is_empty() || !deps.sql_ranges.is_empty();
        if sql_read_seq > 0 && has_sql_deps {
            if sql_read_seq < st.sql_min_history_seq {
                return;
            }
            let stale_sql = st
                .sql_history
                .iter()
                .any(|(cseq, touched)| *cseq > sql_read_seq && deps.intersects_sql_keys(touched));
            if stale_sql {
                return;
            }
        }
        Self::remove_deps_locked(&mut st, &key);
        if !deps.is_empty() {
            for row in &deps.rows {
                st.row_deps
                    .entry(row.clone())
                    .or_default()
                    .insert(key.clone());
            }
            for tbl in &deps.table_scans {
                st.scan_deps
                    .entry(tbl.clone())
                    .or_default()
                    .insert(key.clone());
            }
            for raw_k in &deps.sql_keys {
                st.sql_key_deps
                    .entry(raw_k.clone())
                    .or_default()
                    .insert(key.clone());
            }
            if !deps.sql_ranges.is_empty() {
                st.sql_range_dep_entries.insert(key.clone());
            }
            st.entry_deps
                .insert(key.clone(), (read_seq, sql_read_seq, deps));
        }

        let max_per_shard = self.max_entries_per_shard.load(Ordering::Relaxed);
        let mut shard = self.shards[idx].entries.write().unwrap();
        if !shard.contains_key(&key)
            && shard.len() >= max_per_shard
            && let Some(evict_key) = shard.keys().next().cloned()
        {
            shard.remove(&evict_key);
            self.entry_count.fetch_sub(1, Ordering::Release);
            Self::remove_deps_locked(&mut st, &evict_key);
        }
        self.dep_count.store(st.entry_deps.len(), Ordering::Release);
        let prev = shard.insert(key, arc_val);
        if prev.is_none() {
            self.entry_count.fetch_add(1, Ordering::Release);
        }
    }

    /// Surgically evicts every cached HTTP response that depended on any row or
    /// table mutated in `event` whose `read_seq < event.seq`.
    #[cfg(feature = "state")]
    pub fn invalidate_change(&self, event: &DynamicChangeEvent) -> usize {
        let mut st = self.deps.lock().unwrap();
        let mut candidates: HashSet<String> = HashSet::new();
        for ch in &event.changes {
            let rk = ReadKey::new(&ch.table, &ch.key);
            if let Some(s) = st.row_last_seq.get_mut(&rk) {
                *s = (*s).max(event.seq);
            } else {
                while st.row_last_seq.len() >= MAX_SEQ_HISTORY {
                    let Some(oldest_rk) = st.row_seq_order.pop_front() else {
                        break;
                    };
                    if let Some(evicted_seq) = st.row_last_seq.remove(&oldest_rk) {
                        st.row_min_history_seq = st.row_min_history_seq.max(evicted_seq);
                    }
                }
                st.row_seq_order.push_back(rk.clone());
                st.row_last_seq.insert(rk.clone(), event.seq);
            }
            if let Some(s) = st.table_last_seq.get_mut(&ch.table) {
                *s = (*s).max(event.seq);
            } else {
                while st.table_last_seq.len() >= MAX_SEQ_HISTORY {
                    let Some(oldest_tbl) = st.table_seq_order.pop_front() else {
                        break;
                    };
                    if let Some(evicted_seq) = st.table_last_seq.remove(&oldest_tbl) {
                        st.table_min_history_seq = st.table_min_history_seq.max(evicted_seq);
                    }
                }
                st.table_seq_order.push_back(ch.table.clone());
                st.table_last_seq.insert(ch.table.clone(), event.seq);
            }

            if !st.entry_deps.is_empty() {
                if let Some(keys) = st.row_deps.get(&rk) {
                    candidates.extend(keys.iter().cloned());
                }
                if let Some(keys) = st.scan_deps.get(&ch.table) {
                    candidates.extend(keys.iter().cloned());
                }
            }
        }
        if candidates.is_empty() {
            return 0;
        }
        let mut doomed = Vec::new();
        for k in candidates {
            let is_older = st
                .entry_deps
                .get(&k)
                .map(|(rseq, _, _)| *rseq == 0 || *rseq < event.seq)
                .unwrap_or(true);
            if is_older {
                Self::remove_deps_locked(&mut st, &k);
                doomed.push(k);
            }
        }
        if doomed.is_empty() {
            return 0;
        }
        self.dep_count.store(st.entry_deps.len(), Ordering::Release);

        let mut removed = 0usize;
        for key in &doomed {
            if self.shards[shard_index(key)]
                .entries
                .write()
                .unwrap()
                .remove(key)
                .is_some()
            {
                removed += 1;
            }
        }
        if removed > 0 {
            self.entry_count.fetch_sub(removed, Ordering::Release);
        }
        let count = doomed.len();
        self.invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    /// Surgically evicts cached HTTP responses whose `[sql]` (`rodedb`) `ReadSet` (`sql_keys`
    /// or `SqlRangeDep` intervals) intersects `touched_raw_keys`.
    pub fn invalidate_sql_change(&self, touched_raw_keys: &[Vec<u8>]) -> usize {
        self.invalidate_sql_change_at_seq(0, touched_raw_keys)
    }

    /// Surgically evicts cached HTTP responses whose `[sql]` (`rodedb`) `ReadSet` intersects
    /// `touched_raw_keys` (guarding against stale concurrent `put_entry_at_seqs` using `seq`).
    pub fn invalidate_sql_change_at_seq(&self, seq: u64, touched_raw_keys: &[Vec<u8>]) -> usize {
        if touched_raw_keys.is_empty() {
            return 0;
        }
        if seq == 0 && self.dep_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut st = self.deps.lock().unwrap();
        if seq > 0 {
            st.sql_history.push_back((seq, touched_raw_keys.to_vec()));
            while st.sql_history.len() > MAX_SQL_HISTORY {
                if let Some((evicted_seq, _)) = st.sql_history.pop_front() {
                    st.sql_min_history_seq = st.sql_min_history_seq.max(evicted_seq);
                }
            }
        }
        if st.sql_key_deps.is_empty() && st.sql_range_dep_entries.is_empty() {
            return 0;
        }
        let mut candidates: HashSet<String> = HashSet::new();
        for raw_k in touched_raw_keys {
            if let Some(keys) = st.sql_key_deps.get(raw_k) {
                candidates.extend(keys.iter().cloned());
            }
        }
        let mut doomed: Vec<String> = Vec::new();
        for cache_key in candidates {
            if let Some((_, sql_rseq, _)) = st.entry_deps.get(&cache_key)
                && (seq == 0 || *sql_rseq == 0 || *sql_rseq < seq)
            {
                doomed.push(cache_key);
            }
        }
        let doomed_set: HashSet<String> = doomed.iter().cloned().collect();
        for cache_key in &st.sql_range_dep_entries {
            if doomed_set.contains(cache_key) {
                continue;
            }
            if let Some((_, sql_rseq, rs)) = st.entry_deps.get(cache_key)
                && (seq == 0 || *sql_rseq == 0 || *sql_rseq < seq)
                && rs.intersects_sql_keys(touched_raw_keys)
            {
                doomed.push(cache_key.clone());
            }
        }
        if doomed.is_empty() {
            return 0;
        }
        for k in &doomed {
            Self::remove_deps_locked(&mut st, k);
        }
        self.dep_count.store(st.entry_deps.len(), Ordering::Release);

        let mut removed = 0usize;
        for key in &doomed {
            if self.shards[shard_index(key)]
                .entries
                .write()
                .unwrap()
                .remove(key)
                .is_some()
            {
                removed += 1;
            }
        }
        if removed > 0 {
            self.entry_count.fetch_sub(removed, Ordering::Release);
        }
        let count = doomed.len();
        self.invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    /// Invalidates all cached entries depending on a specific `(table, key)`.
    #[inline]
    pub fn invalidate_row(&self, table: &str, key: &Value) -> usize {
        if self.dep_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut st = self.deps.lock().unwrap();
        if st.entry_deps.is_empty() {
            return 0;
        }
        let rk = ReadKey::new(table, key);
        let mut doomed: HashSet<String> = HashSet::new();
        if let Some(keys) = st.row_deps.get(&rk) {
            doomed.extend(keys.iter().cloned());
        }
        if let Some(keys) = st.scan_deps.get(table) {
            doomed.extend(keys.iter().cloned());
        }
        if doomed.is_empty() {
            return 0;
        }
        for k in &doomed {
            Self::remove_deps_locked(&mut st, k);
        }
        self.dep_count.store(st.entry_deps.len(), Ordering::Release);

        let mut removed = 0usize;
        for k in &doomed {
            if self.shards[shard_index(k)]
                .entries
                .write()
                .unwrap()
                .remove(k)
                .is_some()
            {
                removed += 1;
            }
        }
        if removed > 0 {
            self.entry_count.fetch_sub(removed, Ordering::Release);
        }
        let count = doomed.len();
        self.invalidations
            .fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    #[inline]
    pub fn entry_count(&self) -> usize {
        self.entry_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_tracked_deps(&self) -> bool {
        self.dep_count.load(Ordering::Acquire) > 0
    }

    pub fn hit_count(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn miss_count(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    pub fn invalidation_count(&self) -> u64 {
        self.invalidations.load(Ordering::Relaxed)
    }

    /// Flushes all cached HTTP responses and dependency state (invoked after Raft
    /// `InstallSnapshot` or change-feed lag recovery so stale entries cannot linger).
    pub fn clear(&self) {
        let mut st = self.deps.lock().unwrap();
        *st = DepState::default();
        self.dep_count.store(0, Ordering::Release);
        let mut cleared = 0usize;
        for shard in self.shards.iter() {
            let mut g = shard.entries.write().unwrap();
            cleared += g.len();
            g.clear();
        }
        self.entry_count.store(0, Ordering::Release);
        if cleared > 0 {
            self.invalidations
                .fetch_add(cleared as u64, Ordering::Relaxed);
        }
    }

    fn take_rate_limit(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
    ) -> Result<Option<Duration>, StoreError> {
        let now_ms = (self.clock_ms)();
        if self.durable_rate_limits.load(Ordering::Acquire)
            && let Some(sys) = &self.system_db
        {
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
        let shard = &self.bucket_shards[shard_index(key)];
        let mut buckets = shard.entries.lock().unwrap();
        let shard_cap = (MAX_LOCAL_BUCKETS / CACHE_SHARDS).max(64);
        if buckets.len() >= shard_cap && !buckets.contains_key(key) {
            // Evict oldest bucket in this shard rather than clearing all active buckets.
            if let Some(oldest_k) = buckets
                .iter()
                .min_by_key(|(_, b)| b.last)
                .map(|(k, _)| k.clone())
            {
                buckets.remove(&oldest_k);
            }
        }
        let prev = buckets.get(key).copied();
        let (next, wait) = take_token(prev, now, requests, per);
        buckets.insert(key.to_string(), next);
        Ok(wait)
    }

    fn remove_deps_locked(st: &mut DepState, cache_key: &str) {
        if let Some((_, _, old)) = st.entry_deps.remove(cache_key) {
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
            for raw_k in old.sql_keys {
                if let Some(set) = st.sql_key_deps.get_mut(&raw_k) {
                    set.remove(cache_key);
                    if set.is_empty() {
                        st.sql_key_deps.remove(&raw_k);
                    }
                }
            }
            st.sql_range_dep_entries.remove(cache_key);
        }
    }
}

/// Per-request `unsworn-core` store handle that binds the request's [`ReadSet`]
/// to any response cached during that request.
#[derive(Clone)]
pub struct RequestStore {
    cache: Arc<ReadSetCache>,
    read_set: Option<Arc<Mutex<ReadSet>>>,
    read_seq: u64,
    sql_read_seq: u64,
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
        let deps = self
            .read_set
            .as_ref()
            .map(|rs| rs.lock().unwrap().clone())
            .unwrap_or_default();
        self.cache.put_entry_at_seqs(
            key.to_string(),
            value,
            deps,
            self.read_seq,
            self.sql_read_seq,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_resp(body: &str) -> CachedResponse {
        CachedResponse {
            status: 200,
            headers: Vec::new(),
            body: body.as_bytes().to_vec().into(),
            stored_ms: 0,
            ttl: Duration::from_secs(60),
        }
    }

    #[test]
    fn sql_inverted_index_invalidates_only_matching_keys() {
        let cache = ReadSetCache::new_system();
        let mut rs_a = ReadSet::default();
        rs_a.record_sql_key(b"tbl:1".to_vec());
        let mut rs_b = ReadSet::default();
        rs_b.record_sql_key(b"tbl:2".to_vec());

        cache.put_entry_at_seqs("k_a".into(), dummy_resp("a"), rs_a, 0, 1);
        cache.put_entry_at_seqs("k_b".into(), dummy_resp("b"), rs_b, 0, 1);

        let evicted = cache.invalidate_sql_change_at_seq(2, &[b"tbl:1".to_vec()]);
        assert_eq!(evicted, 1);
        assert!(cache.get_entry("k_a").is_none());
        assert!(cache.get_entry("k_b").is_some());

        // Stale concurrent insert at sql_read_seq = 1 for mutated key must be rejected.
        let mut rs_stale = ReadSet::default();
        rs_stale.record_sql_key(b"tbl:1".to_vec());
        cache.put_entry_at_seqs("k_stale".into(), dummy_resp("stale"), rs_stale, 0, 1);
        assert!(cache.get_entry("k_stale").is_none());

        cache.clear();
        assert_eq!(cache.entry_count.load(Ordering::Acquire), 0);
        assert_eq!(cache.dep_count.load(Ordering::Acquire), 0);
    }
}
