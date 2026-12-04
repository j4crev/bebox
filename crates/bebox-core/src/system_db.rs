//! Native Rust `dimedb` system state engine (`SystemDb`) for `bebox`.
//!
//! Stores infrastructure state durably in-process with zero Redis dependency:
//! - `rate_limits`: durable token buckets (integer milli-token arithmetic)
//! - `idempotency`: router-level HTTP `Idempotency-Key` response envelopes
//! - `journal`: durable execution step outputs keyed by `(request_id, step)`
//! - `revoked`: instant wait-free API key / token revocation table
//!
//! Works identically on real disk ([`dimedb::disk::FileDir`]) and in-memory
//! simulated disks (`SimDir` in `bebox-sim`), so every primitive survives crashes
//! and restarts cleanly.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use dimedb::disk::{Dir, FileDir};
use dimedb::program::{Program, Verdict};
use dimedb::table::{Row, Table};
use dimedb::{Decode, Encode, Engine, Options, Outcome, Tables};
use serde_json::Value;

/// Fixed-point rate-limit token bucket (tokens scaled by 1,000 for exact
/// deterministic integer arithmetic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub struct RateBucketRow {
    pub tokens_milli: u64,
    pub last_ms: u64,
}

/// Durable HTTP response stored for router-level `Idempotency-Key` short-circuiting.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct StoredHttpRow {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub stored_at_ms: u64,
    pub req_body_hash: Vec<u8>,
}

const MAX_SYSTEM_ROWS: usize = 16_384;

/// Unambiguous length-prefixed composite key encoder (immune to NUL/delimiter injection).
pub fn encode_composite_key(parts: &[&str]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(parts.iter().map(|p| p.len() + 6).sum());
    for part in parts {
        let _ = write!(out, "{}:{part};", part.len());
    }
    out
}

/// Revoked API key or token record.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct RevocationRow {
    pub revoked_at_ms: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Tables)]
#[dimedb(writes = SystemWrite)]
pub struct SystemState {
    #[dimedb(table = 1)]
    pub rate_limits: Table<String, RateBucketRow>,
    #[dimedb(table = 2)]
    pub idempotency: Table<String, StoredHttpRow>,
    #[dimedb(table = 3)]
    pub journal: Table<String, Vec<u8>>,
    #[dimedb(table = 4)]
    pub revoked: Table<String, RevocationRow>,
    #[dimedb(table = 5)]
    pub meta: Table<(), u64>,
    /// Pins each in-flight workflow (`request_id`) to the Cartridge version that started it.
    #[dimedb(table = 6)]
    pub workflow_versions: Table<String, u64>,
    /// Durably persisted App Cartridge bundles keyed by version (survives restarts & Raft snapshots).
    #[dimedb(table = 7)]
    pub cartridges: Table<u64, Vec<u8>>,
    /// Currently active persisted Cartridge version.
    #[dimedb(table = 8)]
    pub active_cartridge: Table<(), u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum SystemCommand {
    #[dimedb(tag = 1)]
    TakeRateLimit {
        key: String,
        requests: u32,
        per_ms: u64,
        at_ms: u64,
    },
    #[dimedb(tag = 2)]
    PutIdempotent { key: String, row: StoredHttpRow },
    #[dimedb(tag = 3)]
    PutJournal { key: String, value: Vec<u8> },
    #[dimedb(tag = 4)]
    RevokeKey {
        key: String,
        at_ms: u64,
        reason: String,
    },
    #[dimedb(tag = 5)]
    UnrevokeKey { key: String },
    #[dimedb(tag = 6)]
    PinWorkflowVersion { request_id: String, version: u64 },
    #[dimedb(tag = 7)]
    StoreCartridge {
        version: u64,
        bytes: Vec<u8>,
        activate: bool,
    },
    #[dimedb(tag = 8)]
    ActivateCartridge { version: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum SystemReply {
    #[dimedb(tag = 1)]
    Ok,
    #[dimedb(tag = 2)]
    RateLimit { wait_ms: u64 },
    #[dimedb(tag = 3)]
    AlreadyStored,
    #[dimedb(tag = 4)]
    PinnedVersion(u64),
}

pub struct SystemProgram;

impl Program for SystemProgram {
    const VERSION: u32 = 1;
    type State = SystemState;
    type Command = SystemCommand;
    type Reply = SystemReply;

    fn check(
        state: &Self::State,
        cmd: &Self::Command,
        _now_ms: u64,
    ) -> Verdict<SystemWrite, Self::Reply> {
        let next_seq = state.meta.get(&()).copied().unwrap_or(0).saturating_add(1);
        let meta_write = SystemWrite::Meta(Row::Put((), next_seq));

        match cmd {
            SystemCommand::TakeRateLimit {
                key,
                requests,
                per_ms,
                at_ms,
            } => {
                let cap_milli = u64::from(*requests).saturating_mul(1_000);
                let per = (*per_ms).max(1);
                let prev = state
                    .rate_limits
                    .get(key)
                    .copied()
                    .unwrap_or(RateBucketRow {
                        tokens_milli: cap_milli,
                        last_ms: *at_ms,
                    });
                let elapsed = at_ms.saturating_sub(prev.last_ms);
                let refill =
                    ((elapsed as u128).saturating_mul(cap_milli as u128) / (per as u128)) as u64;
                let mut tokens = prev.tokens_milli.saturating_add(refill).min(cap_milli);

                let wait_ms = if tokens >= 1_000 {
                    tokens -= 1_000;
                    0
                } else {
                    let deficit = 1_000 - tokens;
                    let w = ((deficit as u128)
                        .saturating_mul(per as u128)
                        .saturating_add(cap_milli.max(1) as u128 - 1)
                        / (cap_milli.max(1) as u128)) as u64;
                    w.max(1)
                };

                let row = RateBucketRow {
                    tokens_milli: tokens,
                    last_ms: *at_ms,
                };
                let mut writes = vec![meta_write];
                if !state.rate_limits.contains_key(key)
                    && state.rate_limits.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) =
                        state.rate_limits.iter().min_by_key(|(_, v)| v.last_ms)
                {
                    writes.push(SystemWrite::RateLimits(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::RateLimits(Row::Put(key.clone(), row)));
                Verdict::Accept(writes, SystemReply::RateLimit { wait_ms })
            }
            SystemCommand::PutIdempotent { key, row } => {
                if state.idempotency.get(key).is_some() {
                    return Verdict::Accept(vec![meta_write], SystemReply::AlreadyStored);
                }
                let mut writes = vec![meta_write];
                if state.idempotency.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) =
                        state.idempotency.iter().min_by_key(|(_, v)| v.stored_at_ms)
                {
                    writes.push(SystemWrite::Idempotency(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::Idempotency(Row::Put(key.clone(), row.clone())));
                Verdict::Accept(writes, SystemReply::Ok)
            }
            SystemCommand::PutJournal { key, value } => {
                let mut writes = vec![meta_write];
                if !state.journal.contains_key(key)
                    && state.journal.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) = state.journal.iter().next()
                {
                    writes.push(SystemWrite::Journal(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::Journal(Row::Put(key.clone(), value.clone())));
                Verdict::Accept(writes, SystemReply::Ok)
            }
            SystemCommand::RevokeKey { key, at_ms, reason } => Verdict::Accept(
                vec![
                    meta_write,
                    SystemWrite::Revoked(Row::Put(
                        key.clone(),
                        RevocationRow {
                            revoked_at_ms: *at_ms,
                            reason: reason.clone(),
                        },
                    )),
                ],
                SystemReply::Ok,
            ),
            SystemCommand::UnrevokeKey { key } => Verdict::Accept(
                vec![meta_write, SystemWrite::Revoked(Row::Delete(key.clone()))],
                SystemReply::Ok,
            ),
            SystemCommand::PinWorkflowVersion {
                request_id,
                version,
            } => {
                if let Some(&existing) = state.workflow_versions.get(request_id) {
                    return Verdict::Accept(vec![meta_write], SystemReply::PinnedVersion(existing));
                }
                let mut writes = vec![meta_write];
                if state.workflow_versions.len() >= MAX_SYSTEM_ROWS
                    && let Some((evict_k, _)) = state.workflow_versions.iter().next()
                {
                    writes.push(SystemWrite::WorkflowVersions(Row::Delete(evict_k.clone())));
                }
                writes.push(SystemWrite::WorkflowVersions(Row::Put(
                    request_id.clone(),
                    *version,
                )));
                Verdict::Accept(writes, SystemReply::PinnedVersion(*version))
            }
            SystemCommand::StoreCartridge {
                version,
                bytes,
                activate,
            } => {
                let mut writes = vec![
                    meta_write,
                    SystemWrite::Cartridges(Row::Put(*version, bytes.clone())),
                ];
                if *activate {
                    writes.push(SystemWrite::ActiveCartridge(Row::Put((), *version)));
                }
                Verdict::Accept(writes, SystemReply::Ok)
            }
            SystemCommand::ActivateCartridge { version } => Verdict::Accept(
                vec![
                    meta_write,
                    SystemWrite::ActiveCartridge(Row::Put((), *version)),
                ],
                SystemReply::Ok,
            ),
        }
    }
}

enum SystemBackend {
    Local(Engine<SystemProgram>),
    #[cfg(feature = "cluster")]
    Cluster(Arc<dimedb_consensus::ConsensusNode<SystemProgram>>),
}

/// High-speed native Rust `dimedb` engine holding durable `bebox` system state
/// (either single-node local WAL or RPO=0 multi-host TCP Raft `ConsensusNode`).
pub struct SystemDb {
    backend: SystemBackend,
    node_id: u64,
    next_op_id: AtomicU64,
    /// Authoritative fast-path flag for `SystemBackend::Local` when zero keys are revoked.
    local_has_revocations: AtomicBool,
}

impl SystemDb {
    /// Opens `SystemDb` on the real filesystem (single-node mode).
    pub fn open(dir: &Path) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create system db dir `{}`: {e}", dir.display()))?;
        let fd = FileDir::open(dir).map_err(|e| e.to_string())?;
        Self::start(fd)
    }

    /// Starts `SystemDb` on any [`Dir`] backend (real disk or in-memory `SimDir`).
    pub fn start<D>(dir: D) -> Result<Arc<Self>, String>
    where
        D: Dir + Clone + Send + Sync + 'static,
        D::File: Send,
    {
        let opts = Options {
            log_size: 4 << 20, // compact 4 MiB WAL segments for system metadata
            abort_on_writer_panic: true,
            ..Options::default()
        };
        let engine = Engine::<SystemProgram>::start(dir, opts).map_err(|e| e.to_string())?;
        let (recovered_seq, has_revoked) =
            engine.read(|s| (s.meta.get(&()).copied().unwrap_or(0), !s.revoked.is_empty()));
        Ok(Arc::new(Self {
            backend: SystemBackend::Local(engine),
            node_id: 0,
            next_op_id: AtomicU64::new(recovered_seq.saturating_add(1)),
            local_has_revocations: AtomicBool::new(has_revoked),
        }))
    }

    /// Attaches `SystemDb` directly to a live multi-host TCP Raft `ConsensusNode<SystemProgram>`
    /// so rate limits, idempotency, journals, revocations, workflow pins, and Cartridges
    /// replicate with RPO=0 across every host in the cluster!
    #[cfg(feature = "cluster")]
    pub fn from_consensus(node: Arc<dimedb_consensus::ConsensusNode<SystemProgram>>) -> Arc<Self> {
        let node_id = node.node_id();
        let recovered_seq = node.read_local(|s| s.meta.get(&()).copied().unwrap_or(0));
        Arc::new(Self {
            backend: SystemBackend::Cluster(node),
            node_id,
            next_op_id: AtomicU64::new(recovered_seq.saturating_add(1)),
            local_has_revocations: AtomicBool::new(true),
        })
    }

    fn read_state<R>(&self, f: impl FnOnce(&SystemState) -> R) -> R {
        match &self.backend {
            SystemBackend::Local(engine) => engine.read(f),
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(node) => node.read_local(f),
        }
    }

    fn call_cmd(&self, cmd: SystemCommand) -> Result<SystemReply, String> {
        let seq = self.next_op_id.fetch_add(1, Ordering::SeqCst);
        // Partition request_id space by `node_id` so failover leaders never collide.
        let id = ((self.node_id as u128) << 64) | (seq as u128);
        let outcome = match &self.backend {
            SystemBackend::Local(engine) => engine.call(id, cmd).map_err(|e| e.to_string())?,
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(node) => node.call(id, cmd).map_err(|e| e.to_string())?,
        };
        match outcome {
            Outcome::Done(reply) | Outcome::Rejected(reply) => Ok(reply),
            other => Err(format!("system db command failed: {other:?}")),
        }
    }

    /// Durable token-bucket check replacing Redis for `rate_limit` policies.
    pub fn take_rate_limit(
        &self,
        key: &str,
        requests: u32,
        per: Duration,
        at_ms: u64,
    ) -> Result<Option<Duration>, String> {
        let per_ms = per.as_millis().max(1) as u64;
        match self.call_cmd(SystemCommand::TakeRateLimit {
            key: key.to_string(),
            requests,
            per_ms,
            at_ms,
        })? {
            SystemReply::RateLimit { wait_ms: 0 } => Ok(None),
            SystemReply::RateLimit { wait_ms } => Ok(Some(Duration::from_millis(wait_ms))),
            other => Err(format!("unexpected rate limit reply: {other:?}")),
        }
    }

    /// Wait-free principal-scoped lookup for a previously committed HTTP `Idempotency-Key` response.
    pub fn get_idempotent_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
    ) -> Option<StoredHttpRow> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.read_state(|s| s.idempotency.get(&composite).cloned())
    }

    /// Wait-free lookup for a previously committed HTTP `Idempotency-Key` response.
    pub fn get_idempotent(&self, method: &str, path: &str, key: &str) -> Option<StoredHttpRow> {
        self.get_idempotent_scoped("default", method, path, key)
    }

    /// Durably stores a principal-scoped HTTP response for router-level `Idempotency-Key` short-circuiting.
    pub fn put_idempotent_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
        row: StoredHttpRow,
    ) -> Result<(), String> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.call_cmd(SystemCommand::PutIdempotent {
            key: composite,
            row,
        })?;
        Ok(())
    }

    /// Durably stores an HTTP response for router-level `Idempotency-Key` short-circuiting.
    pub fn put_idempotent(
        &self,
        method: &str,
        path: &str,
        key: &str,
        row: StoredHttpRow,
    ) -> Result<(), String> {
        self.put_idempotent_scoped("default", method, path, key, row)
    }

    /// Wait-free lookup of a durable execution step journal entry.
    pub fn journal_get(&self, request_id: &str, step_key: &str) -> Option<Value> {
        let composite = encode_composite_key(&[request_id, step_key]);
        let bytes = self.read_state(|s| s.journal.get(&composite).cloned())?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Durably writes a completed execution step to the `SystemDb` WAL.
    pub fn journal_put(
        &self,
        request_id: &str,
        step_key: &str,
        value: &Value,
    ) -> Result<(), String> {
        let composite = encode_composite_key(&[request_id, step_key]);
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        self.call_cmd(SystemCommand::PutJournal {
            key: composite,
            value: bytes,
        })?;
        Ok(())
    }

    /// Wait-free check whether an API key or token identifier has been revoked.
    #[inline]
    pub fn is_revoked(&self, key: &str) -> Option<RevocationRow> {
        if matches!(self.backend, SystemBackend::Local(_))
            && !self.local_has_revocations.load(Ordering::Acquire)
        {
            return None;
        }
        self.read_state(|s| {
            if s.revoked.is_empty() {
                None
            } else {
                s.revoked.get(&key.to_string()).cloned()
            }
        })
    }

    /// Durably revokes an API key or token identifier (takes effect immediately across the box).
    pub fn revoke_key(
        &self,
        key: &str,
        at_ms: u64,
        reason: impl Into<String>,
    ) -> Result<(), String> {
        self.local_has_revocations.store(true, Ordering::Release);
        self.call_cmd(SystemCommand::RevokeKey {
            key: key.to_string(),
            at_ms,
            reason: reason.into(),
        })?;
        self.local_has_revocations.store(true, Ordering::Release);
        Ok(())
    }

    /// Re-enables a previously revoked API key or token identifier.
    pub fn unrevoke_key(&self, key: &str) -> Result<(), String> {
        self.call_cmd(SystemCommand::UnrevokeKey {
            key: key.to_string(),
        })?;
        match &self.backend {
            SystemBackend::Local(engine) => {
                let any_left = engine.read(|s| !s.revoked.is_empty());
                self.local_has_revocations
                    .store(any_left, Ordering::Release);
            }
            #[cfg(feature = "cluster")]
            SystemBackend::Cluster(_) => {}
        }
        Ok(())
    }

    /// Wait-free lookup of the Cartridge version pinned to a scoped workflow key.
    pub fn get_workflow_version_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
    ) -> Option<u64> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.read_state(|s| s.workflow_versions.get(&composite).copied())
    }

    /// Durably pins `(scope, method, path, key)` to `version` if not already pinned.
    pub fn pin_workflow_version_scoped(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        key: &str,
        version: u64,
    ) -> Result<u64, String> {
        let composite = encode_composite_key(&[scope, method, path, key]);
        self.pin_workflow_version(&composite, version)
    }

    /// Wait-free lookup of the Cartridge version pinned to `request_id`.
    pub fn get_workflow_version(&self, request_id: &str) -> Option<u64> {
        self.read_state(|s| s.workflow_versions.get(&request_id.to_string()).copied())
    }

    /// Durably pins `request_id` to `version` if not already pinned, returning the
    /// authoritative pinned version (existing version wins on retry!).
    pub fn pin_workflow_version(&self, request_id: &str, version: u64) -> Result<u64, String> {
        match self.call_cmd(SystemCommand::PinWorkflowVersion {
            request_id: request_id.to_string(),
            version,
        })? {
            SystemReply::PinnedVersion(v) => Ok(v),
            other => Err(format!("unexpected pin reply: {other:?}")),
        }
    }

    /// Durably persists a Cartridge blob in `SystemDb` WAL/snapshots so restarts
    /// and Raft followers automatically restore all deployed Cartridge versions.
    pub fn store_cartridge(
        &self,
        version: u64,
        bytes: Vec<u8>,
        activate: bool,
    ) -> Result<(), String> {
        self.call_cmd(SystemCommand::StoreCartridge {
            version,
            bytes,
            activate,
        })?;
        Ok(())
    }

    /// Durably records the active Cartridge version.
    pub fn set_active_cartridge(&self, version: u64) -> Result<(), String> {
        self.call_cmd(SystemCommand::ActivateCartridge { version })?;
        Ok(())
    }

    /// Wait-free read of all persisted Cartridge versions and the last active version.
    pub fn load_persisted_cartridges(&self) -> (Option<u64>, Vec<(u64, Vec<u8>)>) {
        self.read_state(|s| {
            let active = s.active_cartridge.get(&()).copied();
            let list = s
                .cartridges
                .iter()
                .map(|(ver, bytes)| (*ver, bytes.clone()))
                .collect();
            (active, list)
        })
    }
}
