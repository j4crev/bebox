//! Real multi-host TCP Raft consensus integration powered by `dimedb-consensus`
//! and `dimedb_wasm::dynamic::DynamicClusterNode`.
//!
//! Unifies:
//! 1. **System & Cartridge Raft (`ConsensusNode<SystemProgram>`)** on `[cluster].listen`:
//!    replicates `rate_limits`, `idempotency`, `journal`, `revoked`, `workflow_versions`,
//!    `cartridges`, and atomic `CartridgeOp` deploys (`RaftPayload::AppBlob`) with RPO=0.
//!    When `[sql]` is configured without `[state]`, `sys_consensus` also replicates `[sql]`
//!    (`rodedb`) `ReplicationFrame`s and `InstallSnapshot` state.
//! 2. **App Single-Cluster Raft (`DynamicClusterNode`)** on `[cluster].effective_state_listen()`:
//!    when `[state]` is configured, replicates BOTH `[state]` (`dimedb`) AND `[sql]` (`rodedb`)
//!    inside ONE Raft group (`RaftPayload::MultiCommit` + `AppBlob` + bundled `InstallSnapshot`)
//!    with RPO=0, unified leader election, and unified `ReadIndex`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use bebox_abi::CartridgeOp;
use bebox_core::config::{ClusterConfig, ProjectSource};
use bebox_core::{SystemDb, SystemProgram};
use dimedb::Options;
use dimedb_consensus::{
    CallError, ClusterConfig as RaftClusterConfig, ConsensusNode, NodeId, ReadConsistency, Role,
};
#[cfg(feature = "state")]
use dimedb_wasm::WasmConfig;
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::{DynamicClusterConfig, DynamicClusterNode};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(feature = "state")]
use crate::engine::{AppState, run_cluster_fut};
use crate::engine::{BeboxEngine, BoxClock, BoxRng, DeployReceipt, OutboundExecutor};
use crate::sql_bridge::{AppSql, SqlReplicator};

#[cfg(feature = "state")]
struct AppClusterSqlReplicator {
    cluster: Weak<DynamicClusterNode>,
}

#[cfg(feature = "state")]
impl SqlReplicator for AppClusterSqlReplicator {
    fn read_barrier(&self) -> Result<(), String> {
        let cluster = self
            .cluster
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        run_cluster_fut(cluster.read_barrier_async()).map_err(|e| e.to_string())
    }

    fn propose_sql_frame(&self, frame: Vec<u8>) -> Result<u64, String> {
        let cluster = self
            .cluster
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        cluster.propose_app_blob(frame).map_err(|e| e.to_string())
    }

    fn propose_multi_commit(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
        sql_frame: Vec<u8>,
    ) -> Result<(u64, Value), String> {
        let cluster = self
            .cluster
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        cluster
            .propose_multi_commit(command, request_id, args, sql_frame)
            .map_err(|e| e.to_string())
    }
}

struct SysClusterSqlReplicator {
    consensus: Weak<ConsensusNode<SystemProgram>>,
    read_consistency: ReadConsistency,
}

impl SqlReplicator for SysClusterSqlReplicator {
    fn read_barrier(&self) -> Result<(), String> {
        if self.read_consistency != ReadConsistency::Linearizable {
            return Ok(());
        }
        let consensus = self
            .consensus
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        consensus.read(|_| ()).map_err(|e| e.to_string())
    }

    fn propose_sql_frame(&self, frame: Vec<u8>) -> Result<u64, String> {
        let consensus = self
            .consensus
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        consensus.propose_app_blob(frame).map_err(|e| e.to_string())
    }

    fn propose_multi_commit(
        &self,
        _command: &str,
        _request_id: u128,
        _args: &Value,
        _sql_frame: Vec<u8>,
    ) -> Result<(u64, Value), String> {
        Err("multi_commit requires [state] configured in bebox.toml".to_string())
    }
}

struct AlignThreadGuard {
    stop: Arc<AtomicBool>,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AlignThreadGuard {
    fn stop_and_join(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut h) = self.handle.lock()
            && let Some(handle) = h.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for AlignThreadGuard {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Live multi-host TCP Raft controller managing System/Cartridge Raft, App `[state]` Raft,
/// and `[sql]` (`rodedb`) Single-Cluster replication for a [`BeboxEngine`].
pub struct BeboxClusterNode {
    node_id: NodeId,
    forward_to_leader: bool,
    forward_hmac_key: Option<[u8; 32]>,
    forward_replay: Mutex<HashMap<String, u64>>,
    peer_urls: HashMap<NodeId, String>,
    sys_consensus: Arc<ConsensusNode<SystemProgram>>,
    #[cfg(feature = "state")]
    app_cluster: Option<Arc<DynamicClusterNode>>,
    has_sql: bool,
    apply_failed: Arc<AtomicBool>,
    last_applied: Arc<Mutex<Vec<DeployReceipt>>>,
    align_guard: AlignThreadGuard,
}

impl BeboxClusterNode {
    /// Starts a complete clustered `bebox` node (System/Cartridge Raft + App `[state]`/`[sql]`
    /// Single-Cluster Raft + live `BeboxEngine`) wired over real TCP sockets.
    #[allow(clippy::too_many_arguments)]
    pub fn start_node(
        source: &dyn ProjectSource,
        config_file: &str,
        base_dir: &Path,
        cfg: &ClusterConfig,
        clock: Arc<dyn BoxClock>,
        rng: Arc<dyn BoxRng>,
        outbound: Arc<dyn OutboundExecutor>,
        dev: bool,
    ) -> Result<(Arc<BeboxEngine>, Arc<Self>), String> {
        // Compile initial config first so we know whether `[state]` and/or `[sql]` are configured
        // and can open the per-node `rodedb` database BEFORE Raft starts replaying committed entries.
        let compiled = bebox_core::compile_project(source, config_file)?;
        let state_listen = cfg.effective_state_listen();
        if let Some(ref raw_tok) = cfg.auth_token
            && raw_tok.trim().is_empty()
        {
            return Err(
                "`[cluster].auth_token` resolved to an empty value; refusing to start with an empty cluster secret"
                    .to_string(),
            );
        }
        if (!is_strict_loopback(&cfg.listen) || !is_strict_loopback(&state_listen))
            && cfg
                .auth_token
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(format!(
                "[cluster] binds non-loopback address (`listen = {}`, `state_listen = {state_listen}`) without `[cluster].auth_token`",
                cfg.listen
            ));
        }
        let forward_hmac_key = derive_forward_hmac_key(cfg);
        for peer in &cfg.peers {
            let trimmed = peer.url.trim().to_ascii_lowercase();
            if let Some(rest) = trimmed.strip_prefix("http://") {
                let host = rest
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
                if !is_loopback {
                    tracing::warn!(
                        peer_id = peer.id,
                        peer_url = %peer.url,
                        "non-loopback cluster peer URL uses plaintext http://; configure https:// to protect forwarded traffic"
                    );
                }
            }
        }
        let read_consistency = match cfg.read_consistency.as_str() {
            "local" => ReadConsistency::Local,
            _ => ReadConsistency::Linearizable,
        };
        #[cfg(feature = "state")]
        let has_app_state = compiled.state_config.is_some() && compiled.state_schema.is_some();
        #[cfg(not(feature = "state"))]
        let has_app_state = false;

        let app_sql: Option<Arc<AppSql>> = match &compiled.sql_config {
            Some(scfg) => {
                let sql_dir = base_dir.join(format!("sql_raft_{}", cfg.node_id));
                std::fs::create_dir_all(&sql_dir).map_err(|e| {
                    format!("failed to create sql raft dir `{}`: {e}", sql_dir.display())
                })?;
                Some(Arc::new(AppSql::open_file(
                    &sql_dir,
                    scfg.memory_limit_mb,
                    compiled.sql_schema_sql.as_deref(),
                )?))
            }
            None => None,
        };

        let sys_raft_dir = base_dir.join(format!("sys_raft_{}", cfg.node_id));
        std::fs::create_dir_all(&sys_raft_dir).map_err(|e| {
            format!(
                "failed to create system raft dir `{}`: {e}",
                sys_raft_dir.display()
            )
        })?;

        let mut sys_peer_addrs = HashMap::new();
        #[cfg(feature = "state")]
        let mut state_peer_addrs = HashMap::new();
        let mut peer_urls = HashMap::new();
        for p in &cfg.peers {
            if p.id == cfg.node_id {
                continue;
            }
            sys_peer_addrs.insert(p.id, p.addr.clone());
            #[cfg(feature = "state")]
            state_peer_addrs.insert(p.id, p.effective_state_addr());
            peer_urls.insert(p.id, p.url.clone());
        }

        // Deferred weak engine link (avoids reference cycle with `ConsensusNode`)
        // so `on_app_blob` applies Raft-committed Cartridges directly to the live `BeboxEngine`.
        let engine_slot: Arc<OnceLock<Weak<BeboxEngine>>> = Arc::new(OnceLock::new());
        let engine_slot_cb = Arc::clone(&engine_slot);
        let apply_failed = Arc::new(AtomicBool::new(false));
        let apply_failed_sys = Arc::clone(&apply_failed);
        let last_applied = Arc::new(Mutex::new(Vec::new()));
        let last_applied_cb = Arc::clone(&last_applied);

        let mut sys_raft_cfg = RaftClusterConfig::<SystemProgram>::new(
            cfg.node_id,
            cfg.listen.clone(),
            sys_peer_addrs,
        );
        sys_raft_cfg.auth_token = cfg.auth_token.clone();
        if let Some(ct) = cfg.compact_threshold {
            sys_raft_cfg.compact_threshold = ct;
        }
        sys_raft_cfg.options = SystemDb::default_options();

        // When `[sql]` is configured without `[state]`, `sys_consensus` owns `[sql]` replication
        // and bundles `rodedb` CoW snapshots into Raft `InstallSnapshot`.
        let sys_sql_for_blob = if !has_app_state {
            app_sql.clone()
        } else {
            None
        };
        if !has_app_state && let Some(ref st) = app_sql {
            let st_exp = Arc::clone(st);
            sys_raft_cfg.on_export_app_snapshot =
                Some(Arc::new(move || st_exp.export_snapshot_bytes()));
            let st_ins = Arc::clone(st);
            sys_raft_cfg.on_install_app_snapshot = Some(Arc::new(move |bytes: &[u8]| {
                st_ins.install_snapshot_bytes(bytes).map(|_| ())
            }));
        }

        sys_raft_cfg.on_app_blob_fallible = Some(Arc::new(move |raft_index: u64, bytes: &[u8]| {
            if BeboxEngine::is_sql_raft_blob(bytes) {
                if let Some(ref st) = sys_sql_for_blob {
                    if let Err(e) = st.apply_replication_frame(raft_index, bytes) {
                        apply_failed_sys.store(true, Ordering::Release);
                        tracing::error!(
                            raft_index,
                            error = %e,
                            "failed to apply Raft rodedb ReplicationFrame on sys_consensus"
                        );
                        return Err(e);
                    }
                    if let Some(eng) = engine_slot_cb.get().and_then(Weak::upgrade) {
                        eng.record_sql_wal_from_raft(raft_index, bytes);
                    }
                    return Ok(());
                }
                if let Some(eng) = engine_slot_cb.get().and_then(Weak::upgrade) {
                    if let Err(e) = eng.apply_sql_raft_frame(raft_index, bytes) {
                        apply_failed_sys.store(true, Ordering::Release);
                        tracing::error!(
                            raft_index,
                            error = %e,
                            "failed to apply Raft rodedb ReplicationFrame"
                        );
                        return Err(e);
                    }
                    eng.record_sql_wal_from_raft(raft_index, bytes);
                }
                return Ok(());
            }
            if let Some(eng) = engine_slot_cb.get().and_then(Weak::upgrade) {
                match eng.apply_raft_blob(raft_index, bytes) {
                    Ok(receipt) => {
                        tracing::info!(
                            raft_index,
                            active_version = receipt.active_version,
                            compile_us = receipt.compile_us,
                            "applied Raft-replicated CartridgeOp"
                        );
                        last_applied_cb.lock().unwrap().push(receipt);
                    }
                    Err(e) => {
                        apply_failed_sys.store(true, Ordering::Release);
                        tracing::error!(raft_index, error = %e, "failed to apply Raft AppBlob");
                        return Err(e);
                    }
                }
            }
            Ok(())
        }));

        let engine_slot_sys_snap = Arc::clone(&engine_slot);
        sys_raft_cfg.on_snapshot_installed = Some(Arc::new(move |_idx| {
            if let Some(eng) = engine_slot_sys_snap.get().and_then(Weak::upgrade) {
                eng.cache.clear();
                eng.reconcile_mirrors_now();
            }
        }));

        let sys_consensus = Arc::new(
            ConsensusNode::open(&sys_raft_dir, sys_raft_cfg)
                .map_err(|e| format!("failed to start SystemDb Raft ConsensusNode: {e}"))?,
        );
        let system_db = SystemDb::from_consensus(Arc::clone(&sys_consensus));

        // When `[state]` is configured, `app_cluster` owns BOTH `[state]` and `[sql]`
        // (Single-Cluster Mode: shared Raft log, atomic `MultiCommit`, bundled `InstallSnapshot`).
        #[cfg(feature = "state")]
        let app_cluster = match (&compiled.state_config, &compiled.state_schema) {
            (Some(state_cfg), Some(schema)) => {
                let state_raft_dir = base_dir.join(format!("state_raft_{}", cfg.node_id));
                std::fs::create_dir_all(&state_raft_dir).map_err(|e| {
                    format!(
                        "failed to create state raft dir `{}`: {e}",
                        state_raft_dir.display()
                    )
                })?;
                let mut opts = Options::default();
                opts.limits.retry_window_ms = state_cfg.retry_window_ms;
                opts.limits.lookup_window_ms = state_cfg.lookup_window_ms;
                opts.abort_on_writer_panic = true;

                let (on_app_blob_fallible, on_export_app_snapshot, on_install_app_snapshot) =
                    match &app_sql {
                        Some(st) => {
                            let st_blob = Arc::clone(st);
                            let engine_slot_sql_blob = Arc::clone(&engine_slot);
                            let apply_failed_app = Arc::clone(&apply_failed);
                            let blob_cb: dimedb_consensus::FallibleAppBlobHandler = Arc::new(
                                move |raft_index: u64, bytes: &[u8]| {
                                    if BeboxEngine::is_sql_raft_blob(bytes) {
                                        if let Err(e) =
                                            st_blob.apply_replication_frame(raft_index, bytes)
                                        {
                                            apply_failed_app.store(true, Ordering::Release);
                                            tracing::error!(
                                                raft_index,
                                                error = %e,
                                                "failed to apply Single-Cluster rodedb ReplicationFrame"
                                            );
                                            return Err(e);
                                        }
                                        if let Some(eng) =
                                            engine_slot_sql_blob.get().and_then(Weak::upgrade)
                                        {
                                            eng.record_sql_wal_from_raft(raft_index, bytes);
                                        }
                                    }
                                    Ok(())
                                },
                            );
                            let st_exp = Arc::clone(st);
                            let exp_cb: dimedb_consensus::AppSnapshotExporter =
                                Arc::new(move || st_exp.export_snapshot_bytes());
                            let st_ins = Arc::clone(st);
                            let ins_cb: dimedb_consensus::AppSnapshotInstaller =
                                Arc::new(move |bytes: &[u8]| {
                                    st_ins.install_snapshot_bytes(bytes).map(|_| ())
                                });
                            (Some(blob_cb), Some(exp_cb), Some(ins_cb))
                        }
                        None => (None, None, None),
                    };

                let engine_slot_app_snap = Arc::clone(&engine_slot);
                let on_snapshot_installed: dimedb_consensus::SnapshotInstalledHandler =
                    Arc::new(move |_idx| {
                        if let Some(eng) = engine_slot_app_snap.get().and_then(Weak::upgrade) {
                            eng.cache.clear();
                            eng.reconcile_mirrors_now();
                        }
                    });

                let dyn_cfg = DynamicClusterConfig {
                    node_id: cfg.node_id,
                    listen_addr: cfg.effective_state_listen(),
                    peers: state_peer_addrs,
                    auth_token: cfg.auth_token.clone(),
                    tick_interval: Duration::from_millis(20),
                    election_timeout_ticks: 15,
                    heartbeat_interval_ticks: 3,
                    read_consistency,
                    compact_threshold: cfg.compact_threshold,
                    on_app_blob: None,
                    on_app_blob_fallible,
                    on_export_app_snapshot,
                    on_install_app_snapshot,
                    on_snapshot_installed: Some(on_snapshot_installed),
                };
                let node = DynamicClusterNode::open_with_rules(
                    &state_raft_dir,
                    schema.clone(),
                    compiled.state_rules_wasm.as_deref(),
                    opts,
                    WasmConfig::default(),
                    dyn_cfg,
                )?;
                Some(Arc::new(node))
            }
            _ => None,
        };

        let has_sql = app_sql.is_some();
        #[cfg(feature = "state")]
        let engine = {
            let app_state = app_cluster
                .as_ref()
                .map(|c| AppState::Cluster(Arc::clone(c)));
            BeboxEngine::from_parts_with_sql(
                source,
                config_file,
                app_state,
                app_sql,
                system_db,
                clock,
                rng,
                outbound,
                dev,
            )?
        };
        #[cfg(not(feature = "state"))]
        let engine = BeboxEngine::from_parts_without_state(
            source,
            config_file,
            app_sql,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )?;
        if has_sql {
            #[cfg(feature = "state")]
            let rep: Arc<dyn SqlReplicator> = match &app_cluster {
                Some(c) => Arc::new(AppClusterSqlReplicator {
                    cluster: Arc::downgrade(c),
                }),
                None => Arc::new(SysClusterSqlReplicator {
                    consensus: Arc::downgrade(&sys_consensus),
                    read_consistency,
                }),
            };
            #[cfg(not(feature = "state"))]
            let rep: Arc<dyn SqlReplicator> = Arc::new(SysClusterSqlReplicator {
                consensus: Arc::downgrade(&sys_consensus),
                read_consistency,
            });
            engine.set_sql_replicator(rep);
        }
        let _ = engine_slot.set(Arc::downgrade(&engine));
        engine.branches.set_node_id(cfg.node_id);

        let align_stop = Arc::new(AtomicBool::new(false));
        #[cfg(feature = "state")]
        let align_handle = if let Some(ref app) = app_cluster {
            let stop_bg = Arc::clone(&align_stop);
            let sys_weak = Arc::downgrade(&sys_consensus);
            let app_weak = Arc::downgrade(app);
            let my_id = cfg.node_id;
            std::thread::Builder::new()
                .name(format!("bebox-leader-align-{my_id}"))
                .spawn(move || {
                    let mut last_transfer: Option<Instant> = None;
                    while !stop_bg.load(Ordering::Acquire) {
                        let (Some(sys), Some(app)) = (sys_weak.upgrade(), app_weak.upgrade())
                        else {
                            break;
                        };
                        if sys.is_leader()
                            && let Some(app_leader) = app.leader_id()
                            && app_leader != my_id
                        {
                            let due = last_transfer
                                .is_none_or(|t| t.elapsed() >= Duration::from_millis(150));
                            if due {
                                tracing::info!(
                                    node_id = my_id,
                                    target = app_leader,
                                    "co-locating sys_consensus leadership onto app_cluster leader"
                                );
                                sys.transfer_leadership(Some(app_leader));
                                last_transfer = Some(Instant::now());
                            }
                        } else {
                            last_transfer = None;
                        }
                        std::thread::sleep(Duration::from_millis(40));
                    }
                })
                .ok()
        } else {
            None
        };
        #[cfg(not(feature = "state"))]
        let align_handle: Option<std::thread::JoinHandle<()>> = None;

        let cluster_node = Arc::new(Self {
            node_id: cfg.node_id,
            forward_to_leader: cfg.forward_to_leader,
            forward_hmac_key,
            forward_replay: Mutex::new(HashMap::new()),
            peer_urls,
            sys_consensus,
            #[cfg(feature = "state")]
            app_cluster,
            has_sql,
            apply_failed,
            last_applied,
            align_guard: AlignThreadGuard {
                stop: align_stop,
                handle: Mutex::new(align_handle),
            },
        });
        Ok((engine, cluster_node))
    }

    /// Maximum allowed clock skew (in seconds) for signed follower -> leader
    /// forwarded-IP headers (`x-bebox-forwarded-ts`).
    pub const FORWARD_SIG_MAX_SKEW_SECS: u64 = 30;

    /// Computes a short-lived HMAC-SHA256 tag binding
    /// `(scope, method, path, query, client_ip, ts_secs, optional body SHA-256)`
    /// using `[cluster].auth_token`, so external clients cannot spoof
    /// `x-bebox-forwarded` or forge client IP headers across follower -> leader forwarding.
    ///
    /// Returns `None` when `[cluster].auth_token` is unset (never derives a key from
    /// public or guessable metadata).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_forward_header(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        query: &str,
        client_ip: IpAddr,
        body: Option<&[u8]>,
        ts_secs: u64,
    ) -> Option<(String, String)> {
        let key = self.forward_hmac_key.as_ref()?;
        let ip_s = client_ip.to_string();
        let ts_s = ts_secs.to_string();
        let body_digest: [u8; 32] = match body {
            Some(b) => Sha256::digest(b).into(),
            None => [0u8; 32],
        };
        let has_body: &[u8] = if body.is_some() { b"1" } else { b"0" };
        let mac = hmac_sha256(
            key,
            &[
                scope.as_bytes(),
                b"\n",
                method.as_bytes(),
                b"\n",
                path.as_bytes(),
                b"\n",
                query.as_bytes(),
                b"\n",
                ip_s.as_bytes(),
                b"\n",
                ts_s.as_bytes(),
                b"\n",
                has_body,
                b"\n",
                &body_digest,
            ],
        );
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in mac {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Some((ts_s, out))
    }

    /// Verifies `x-bebox-forwarded-sig` + `x-bebox-forwarded-ts` + `x-bebox-client-ip`
    /// in constant time, returning the original client `IpAddr` when valid and fresh.
    ///
    /// Always returns `None` when `[cluster].auth_token` is unset.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_forward_header(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        now_secs: u64,
    ) -> Option<IpAddr> {
        self.forward_hmac_key.as_ref()?;
        let sig = headers.get("x-bebox-forwarded-sig")?.to_str().ok()?;
        let ts_str = headers.get("x-bebox-forwarded-ts")?.to_str().ok()?;
        let ts: u64 = ts_str.parse().ok()?;
        if now_secs.abs_diff(ts) > Self::FORWARD_SIG_MAX_SKEW_SECS {
            return None;
        }
        let ip_str = headers.get("x-bebox-client-ip")?.to_str().ok()?;
        let parsed_ip: IpAddr = ip_str.parse().ok()?;
        let (_, expected) =
            self.sign_forward_header(scope, method, path, query, parsed_ip, body, ts)?;
        if sig.len() != expected.len() {
            return None;
        }
        let mut diff = 0u8;
        for (&a, &b) in sig.as_bytes().iter().zip(expected.as_bytes().iter()) {
            diff |= a ^ b;
        }
        (diff == 0).then_some(parsed_ip)
    }

    /// Signs a follower -> leader admin forward binding `(scope, method, path, query, client_ip,
    /// ts_secs, nonce, body SHA-256)`. Returns `(ts, nonce, sig)`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_admin_forward(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        query: &str,
        client_ip: IpAddr,
        body: &[u8],
        ts_secs: u64,
    ) -> Option<(String, String, String)> {
        use ring::rand::SecureRandom;
        let key = self.forward_hmac_key.as_ref()?;
        let mut nonce_bytes = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut nonce_bytes)
            .ok()?;
        let nonce = hex_bytes(&nonce_bytes);
        let ts_s = ts_secs.to_string();
        let sig = compute_admin_forward_sig(
            key, scope, method, path, query, client_ip, body, &ts_s, &nonce,
        );
        Some((ts_s, nonce, sig))
    }

    /// Verifies a follower -> leader admin forward signature bound to the request body
    /// and rejects replayed nonces within the freshness window.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_admin_forward(
        &self,
        scope: &str,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        body: &[u8],
        now_secs: u64,
    ) -> Option<IpAddr> {
        let key = self.forward_hmac_key.as_ref()?;
        let sig = headers.get("x-bebox-forwarded-sig")?.to_str().ok()?;
        let ts_str = headers.get("x-bebox-forwarded-ts")?.to_str().ok()?;
        let nonce = headers.get("x-bebox-forwarded-nonce")?.to_str().ok()?;
        if nonce.len() < 16 || nonce.len() > 128 {
            return None;
        }
        let ts: u64 = ts_str.parse().ok()?;
        if now_secs.abs_diff(ts) > Self::FORWARD_SIG_MAX_SKEW_SECS {
            return None;
        }
        let ip_str = headers.get("x-bebox-client-ip")?.to_str().ok()?;
        let parsed_ip: IpAddr = ip_str.parse().ok()?;
        let expected = compute_admin_forward_sig(
            key, scope, method, path, query, parsed_ip, body, ts_str, nonce,
        );
        if sig.len() != expected.len() {
            return None;
        }
        let mut diff = 0u8;
        for (&a, &b) in sig.as_bytes().iter().zip(expected.as_bytes().iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return None;
        }
        // Reject nonce replays within the freshness window.
        let mut replay = self
            .forward_replay
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cutoff = now_secs.saturating_sub(Self::FORWARD_SIG_MAX_SKEW_SECS.saturating_mul(2));
        replay.retain(|_, &mut seen_ts| seen_ts >= cutoff);
        if replay.contains_key(nonce) {
            return None;
        }
        if replay.len() >= 16_384 {
            return None;
        }
        replay.insert(nonce.to_string(), now_secs);
        Some(parsed_ip)
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Role of this node in the System/Cartridge Raft group.
    pub fn role(&self) -> Role {
        self.sys_consensus.role()
    }

    /// Leader ID of the System/Cartridge Raft group.
    pub fn leader_id(&self) -> Option<NodeId> {
        self.sys_consensus.leader_id()
    }

    /// Role of this node in the App `[state]` Raft group (if `[state]` is configured).
    pub fn state_role(&self) -> Option<Role> {
        #[cfg(feature = "state")]
        {
            self.app_cluster.as_ref().map(|c| c.role())
        }
        #[cfg(not(feature = "state"))]
        {
            None
        }
    }

    /// Leader ID of the App `[state]` Raft group (if `[state]` is configured).
    pub fn state_leader_id(&self) -> Option<NodeId> {
        #[cfg(feature = "state")]
        {
            self.app_cluster.as_ref().and_then(|c| c.leader_id())
        }
        #[cfg(not(feature = "state"))]
        {
            None
        }
    }

    /// Role of this node in the Raft group owning `[sql]` (`rodedb`), if configured.
    pub fn sql_role(&self) -> Option<Role> {
        if !self.has_sql {
            return None;
        }
        #[cfg(feature = "state")]
        {
            Some(
                self.app_cluster
                    .as_ref()
                    .map(|c| c.role())
                    .unwrap_or_else(|| self.sys_consensus.role()),
            )
        }
        #[cfg(not(feature = "state"))]
        {
            Some(self.sys_consensus.role())
        }
    }

    /// Leader ID of the Raft group owning `[sql]` (`rodedb`), if configured.
    pub fn sql_leader_id(&self) -> Option<NodeId> {
        if !self.has_sql {
            return None;
        }
        #[cfg(feature = "state")]
        {
            match &self.app_cluster {
                Some(c) => c.leader_id(),
                None => self.sys_consensus.leader_id(),
            }
        }
        #[cfg(not(feature = "state"))]
        {
            self.sys_consensus.leader_id()
        }
    }

    pub fn forward_to_leader(&self) -> bool {
        self.forward_to_leader
    }

    /// Returns the HTTP URL of a specific cluster peer if it is another node.
    pub fn peer_url(&self, id: NodeId) -> Option<String> {
        if id == self.node_id {
            return None;
        }
        self.peer_urls.get(&id).cloned()
    }

    /// Returns the HTTP URL of the current System/Cartridge Raft leader if it is another peer.
    pub fn leader_url(&self) -> Option<String> {
        let lid = self.leader_id()?;
        if lid == self.node_id {
            return None;
        }
        self.peer_urls.get(&lid).cloned()
    }

    /// Returns the HTTP URL of the current App `[state]` Raft leader if it is another peer.
    pub fn state_leader_url(&self) -> Option<String> {
        let lid = self.state_leader_id()?;
        if lid == self.node_id {
            return None;
        }
        self.peer_urls.get(&lid).cloned()
    }

    /// Returns the HTTP URL of the current `[sql]` Raft leader if it is another peer.
    pub fn sql_leader_url(&self) -> Option<String> {
        let lid = self.sql_leader_id()?;
        if lid == self.node_id {
            return None;
        }
        self.peer_urls.get(&lid).cloned()
    }

    /// Proposes a [`CartridgeOp`] onto the live TCP Raft log, returning the
    /// committed `raft_index` once a quorum has persisted and applied it.
    pub fn propose_cartridge_op(&self, op: &CartridgeOp) -> Result<u64, CallError> {
        let bytes = op.to_bytes().map_err(CallError::InvalidRules)?;
        self.sys_consensus.propose_app_blob(bytes)
    }

    /// Proposes a prepared `rodedb` `ReplicationFrame` onto the owning Raft group.
    pub fn propose_sql_frame(&self, frame: Vec<u8>) -> Result<u64, String> {
        if !self.has_sql {
            return Err("no [sql] configured in bebox.toml".to_string());
        }
        #[cfg(feature = "state")]
        if let Some(c) = &self.app_cluster {
            return c.propose_app_blob(frame).map_err(|e| e.to_string());
        }
        self.sys_consensus
            .propose_app_blob(frame)
            .map_err(|e| e.to_string())
    }

    /// Single-Cluster Mode: commits BOTH a `[state]` (`dimedb`) command AND a prepared `[sql]`
    /// (`rodedb`) `ReplicationFrame` atomically inside one `RaftPayload::MultiCommit` entry.
    pub fn propose_multi_commit(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
        sql_frame: Vec<u8>,
    ) -> Result<(u64, Value), String> {
        #[cfg(feature = "state")]
        {
            let app = self.app_cluster.as_ref().ok_or_else(|| {
                "multi_commit requires [state] configured in bebox.toml".to_string()
            })?;
            app.propose_multi_commit(command, request_id, args, sql_frame)
                .map_err(|e| e.to_string())
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (command, request_id, args, sql_frame);
            Err("multi_commit requires the `state` Cargo feature and `[state]` configured in bebox.toml".to_string())
        }
    }

    /// Returns `true` when both `sys_consensus` and `app_cluster` are active and
    /// currently led by different nodes (or only one group has an elected leader).
    pub fn is_split_leader(&self) -> bool {
        #[cfg(feature = "state")]
        if let Some(ref app) = self.app_cluster {
            let sys_l = self.sys_consensus.leader_id();
            let app_l = app.leader_id();
            return match (sys_l, app_l) {
                (Some(s), Some(a)) => s != a,
                (None, Some(_)) | (Some(_), None) => true,
                (None, None) => false,
            };
        }
        false
    }

    /// Returns `true` if any Raft `on_app_blob` apply callback failed on this node.
    pub fn has_apply_failed(&self) -> bool {
        self.apply_failed.load(Ordering::Acquire)
    }

    /// Triggers a one-shot leadership transfer of `sys_consensus` onto `app_cluster`'s
    /// leader if this node currently holds `sys_consensus` leadership while another node
    /// leads `app_cluster`. Anchoring on the data-plane `app_cluster` avoids stepping down
    /// active `[state]`/`[sql]` writers during alignment. Returns `true` if a transfer was initiated.
    pub fn align_leadership_once(&self) -> bool {
        #[cfg(feature = "state")]
        if let Some(ref app) = self.app_cluster
            && self.sys_consensus.is_leader()
            && let Some(app_leader) = app.leader_id()
            && app_leader != self.node_id
        {
            self.sys_consensus.transfer_leadership(Some(app_leader));
            return true;
        }
        false
    }

    /// Waits up to `timeout` for `sys_consensus` and (when configured) `app_cluster`
    /// to converge on the same elected leader `NodeId`.
    pub fn wait_for_aligned_leader(&self, timeout: Duration) -> Option<NodeId> {
        let deadline = Instant::now() + timeout;
        loop {
            let sys_l = self.sys_consensus.leader_id();
            #[cfg(feature = "state")]
            let app_l = self.app_cluster.as_ref().map(|c| c.leader_id());
            #[cfg(not(feature = "state"))]
            let app_l: Option<Option<NodeId>> = None;

            match (sys_l, app_l) {
                (Some(s), None) => return Some(s),
                (Some(s), Some(Some(a))) if s == a => return Some(s),
                _ => {
                    self.align_leadership_once();
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Returns receipts of all Raft-replicated CartridgeOps applied on this node.
    pub fn applied_receipts(&self) -> Vec<DeployReceipt> {
        self.last_applied.lock().unwrap().clone()
    }

    /// Stops the background leadership-alignment thread immediately (safe to call on `&self`
    /// during graceful shutdown before releasing the final `Arc<BeboxClusterNode>`).
    pub fn stop_alignment(&self) {
        self.align_guard.stop_and_join();
    }

    /// Gracefully stops the leadership-alignment thread and both the App `[state]`/`[sql]`
    /// and System/Cartridge Raft nodes.
    pub fn close(self) {
        self.align_guard.stop_and_join();
        #[cfg(feature = "state")]
        if let Some(app) = self.app_cluster
            && let Ok(inner) = Arc::try_unwrap(app)
        {
            inner.close();
        }
        if let Ok(inner) = Arc::try_unwrap(self.sys_consensus) {
            inner.close();
        }
    }
}

fn is_strict_loopback(addr: &str) -> bool {
    let trimmed = addr.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return sa.ip().to_canonical().is_loopback();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && port.parse::<u16>().is_ok()
    {
        let host_clean = host.trim_start_matches('[').trim_end_matches(']');
        if host_clean.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = host_clean.parse::<IpAddr>() {
            return ip.to_canonical().is_loopback();
        }
    }
    false
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_admin_forward_sig(
    key: &[u8; 32],
    scope: &str,
    method: &str,
    path: &str,
    query: &str,
    client_ip: IpAddr,
    body: &[u8],
    ts_s: &str,
    nonce: &str,
) -> String {
    let ip_s = client_ip.to_string();
    let body_digest: [u8; 32] = Sha256::digest(body).into();
    let mac = hmac_sha256(
        key,
        &[
            scope.as_bytes(),
            b"\n",
            method.as_bytes(),
            b"\n",
            path.as_bytes(),
            b"\n",
            query.as_bytes(),
            b"\n",
            ip_s.as_bytes(),
            b"\n",
            ts_s.as_bytes(),
            b"\n",
            nonce.as_bytes(),
            b"\n",
            &body_digest,
        ],
    );
    hex_bytes(&mac)
}

fn derive_forward_hmac_key(cfg: &ClusterConfig) -> Option<[u8; 32]> {
    let tok = cfg
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let mut hasher = Sha256::new();
    hasher.update(b"bebox-cluster-forward-v2:");
    hasher.update(tok.as_bytes());
    Some(hasher.finalize().into())
}

fn hmac_sha256(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 32] {
    let mac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&mac_key);
    for c in chunks {
        ctx.update(c);
    }
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}
