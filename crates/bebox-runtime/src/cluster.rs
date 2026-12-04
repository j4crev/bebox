//! Real multi-host TCP Raft consensus integration powered by `dimedb-consensus`
//! and `dimedb_wasm::dynamic::DynamicClusterNode`.
//!
//! Unifies:
//! 1. **System & Cartridge Raft (`ConsensusNode<SystemProgram>`)** on `[cluster].listen`:
//!    replicates `rate_limits`, `idempotency`, `journal`, `revoked`, `workflow_versions`,
//!    `cartridges`, and atomic `CartridgeOp` deploys (`RaftPayload::AppBlob`) with RPO=0.
//!    When `[store]` is configured without `[db]`, `sys_consensus` also replicates `[store]`
//!    (`rodedb`) `ReplicationFrame`s and `InstallSnapshot` state.
//! 2. **App Single-Cluster Raft (`DynamicClusterNode`)** on `[cluster].effective_db_listen()`:
//!    when `[db]` is configured, replicates BOTH `[db]` (`dimedb`) AND `[store]` (`rodedb`)
//!    inside ONE Raft group (`RaftPayload::MultiCommit` + `AppBlob` + bundled `InstallSnapshot`)
//!    with RPO=0, unified leader election, and unified `ReadIndex`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use bebox_abi::CartridgeOp;
use bebox_core::config::{ClusterConfig, ProjectSource};
use bebox_core::{SystemDb, SystemProgram};
use dimedb::Options;
use dimedb_consensus::{
    CallError, ClusterConfig as RaftClusterConfig, ConsensusNode, NodeId, ReadConsistency, Role,
};
use dimedb_wasm::WasmConfig;
use dimedb_wasm::dynamic::{DynamicClusterConfig, DynamicClusterNode};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::engine::{
    AppDb, BeboxEngine, BoxClock, BoxRng, DeployReceipt, OutboundExecutor, run_cluster_fut,
};
use crate::store_bridge::{AppStore, StoreReplicator};

struct AppClusterStoreReplicator {
    cluster: Weak<DynamicClusterNode>,
}

impl StoreReplicator for AppClusterStoreReplicator {
    fn read_barrier(&self) -> Result<(), String> {
        let cluster = self
            .cluster
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        run_cluster_fut(cluster.read_barrier_async()).map_err(|e| e.to_string())
    }

    fn propose_store_frame(&self, frame: Vec<u8>) -> Result<u64, String> {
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
        store_frame: Vec<u8>,
    ) -> Result<(u64, Value), String> {
        let cluster = self
            .cluster
            .upgrade()
            .ok_or_else(|| "cluster node has stopped".to_string())?;
        cluster
            .propose_multi_commit(command, request_id, args, store_frame)
            .map_err(|e| e.to_string())
    }
}

struct SysClusterStoreReplicator {
    consensus: Weak<ConsensusNode<SystemProgram>>,
    read_consistency: ReadConsistency,
}

impl StoreReplicator for SysClusterStoreReplicator {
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

    fn propose_store_frame(&self, frame: Vec<u8>) -> Result<u64, String> {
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
        _store_frame: Vec<u8>,
    ) -> Result<(u64, Value), String> {
        Err("multi_commit requires [db] configured in bebox.toml".to_string())
    }
}

/// Live multi-host TCP Raft controller managing System/Cartridge Raft, App `[db]` Raft,
/// and `[store]` (`rodedb`) Single-Cluster replication for a [`BeboxEngine`].
pub struct BeboxClusterNode {
    node_id: NodeId,
    forward_to_leader: bool,
    forward_hmac_key: [u8; 32],
    peer_urls: HashMap<NodeId, String>,
    sys_consensus: Arc<ConsensusNode<SystemProgram>>,
    app_cluster: Option<Arc<DynamicClusterNode>>,
    has_store: bool,
    last_applied: Arc<Mutex<Vec<DeployReceipt>>>,
}

impl BeboxClusterNode {
    /// Starts a complete clustered `bebox` node (System/Cartridge Raft + App `[db]`/`[store]`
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
        // Compile initial config first so we know whether `[db]` and/or `[store]` are configured
        // and can open the per-node `rodedb` store BEFORE Raft starts replaying committed entries.
        let compiled = bebox_core::compile_project(source, config_file)?;
        let db_listen = cfg.effective_db_listen();
        if (!is_strict_loopback(&cfg.listen) || !is_strict_loopback(&db_listen))
            && cfg.auth_token.as_deref().unwrap_or("").is_empty()
        {
            return Err(format!(
                "[cluster] binds non-loopback address (`listen = {}`, `db_listen = {db_listen}`) without `[cluster].auth_token`",
                cfg.listen
            ));
        }
        let forward_hmac_key = derive_forward_hmac_key(cfg, &compiled.app.name);
        let read_consistency = match cfg.read_consistency.as_str() {
            "local" => ReadConsistency::Local,
            _ => ReadConsistency::Linearizable,
        };
        let has_app_db = compiled.db_config.is_some() && compiled.db_schema.is_some();

        let app_store: Option<Arc<AppStore>> = match &compiled.store_config {
            Some(scfg) => {
                let store_dir = base_dir.join(format!("store_raft_{}", cfg.node_id));
                std::fs::create_dir_all(&store_dir).map_err(|e| {
                    format!(
                        "failed to create store raft dir `{}`: {e}",
                        store_dir.display()
                    )
                })?;
                Some(Arc::new(AppStore::open_file(
                    &store_dir,
                    scfg.memory_limit_mb,
                    compiled.store_schema_sql.as_deref(),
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
        let mut db_peer_addrs = HashMap::new();
        let mut peer_urls = HashMap::new();
        for p in &cfg.peers {
            if p.id == cfg.node_id {
                continue;
            }
            sys_peer_addrs.insert(p.id, p.addr.clone());
            db_peer_addrs.insert(p.id, p.effective_db_addr());
            peer_urls.insert(p.id, p.url.clone());
        }

        // Deferred weak engine link (avoids reference cycle with `ConsensusNode`)
        // so `on_app_blob` applies Raft-committed Cartridges directly to the live `BeboxEngine`.
        let engine_slot: Arc<OnceLock<Weak<BeboxEngine>>> = Arc::new(OnceLock::new());
        let engine_slot_cb = Arc::clone(&engine_slot);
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
        sys_raft_cfg.options = Options {
            log_size: 4 << 20,
            abort_on_writer_panic: true,
            ..Options::default()
        };

        // When `[store]` is configured without `[db]`, `sys_consensus` owns `[store]` replication
        // and bundles `rodedb` CoW snapshots into Raft `InstallSnapshot`.
        let sys_store_for_blob = if !has_app_db { app_store.clone() } else { None };
        if !has_app_db && let Some(ref st) = app_store {
            let st_exp = Arc::clone(st);
            sys_raft_cfg.on_export_app_snapshot =
                Some(Arc::new(move || st_exp.export_snapshot_bytes()));
            let st_ins = Arc::clone(st);
            sys_raft_cfg.on_install_app_snapshot = Some(Arc::new(move |bytes: &[u8]| {
                st_ins.install_snapshot_bytes(bytes).map(|_| ())
            }));
        }

        sys_raft_cfg.on_app_blob = Some(Arc::new(move |raft_index: u64, bytes: &[u8]| {
            if BeboxEngine::is_store_raft_blob(bytes) {
                if let Some(ref st) = sys_store_for_blob {
                    if let Err(e) = st.apply_replication_frame(raft_index, bytes) {
                        tracing::error!(
                            raft_index,
                            error = %e,
                            "failed to apply Raft rodedb ReplicationFrame on sys_consensus"
                        );
                    }
                    return;
                }
                if let Some(eng) = engine_slot_cb.get().and_then(Weak::upgrade)
                    && let Err(e) = eng.apply_store_raft_frame(raft_index, bytes)
                {
                    tracing::error!(
                        raft_index,
                        error = %e,
                        "failed to apply Raft rodedb ReplicationFrame"
                    );
                }
                return;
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
                        tracing::error!(raft_index, error = %e, "failed to apply Raft AppBlob");
                    }
                }
            }
        }));

        let engine_slot_sys_snap = Arc::clone(&engine_slot);
        sys_raft_cfg.on_snapshot_installed = Some(Arc::new(move |_idx| {
            if let Some(eng) = engine_slot_sys_snap.get().and_then(Weak::upgrade) {
                eng.cache.clear();
                eng.reconcile_projections_now();
            }
        }));

        let sys_consensus = Arc::new(
            ConsensusNode::open(&sys_raft_dir, sys_raft_cfg)
                .map_err(|e| format!("failed to start SystemDb Raft ConsensusNode: {e}"))?,
        );
        let system_db = SystemDb::from_consensus(Arc::clone(&sys_consensus));

        // When `[db]` is configured, `app_cluster` owns BOTH `[db]` and `[store]`
        // (Single-Cluster Mode: shared Raft log, atomic `MultiCommit`, bundled `InstallSnapshot`).
        let app_cluster = match (&compiled.db_config, &compiled.db_schema) {
            (Some(db_cfg), Some(schema)) => {
                let db_raft_dir = base_dir.join(format!("db_raft_{}", cfg.node_id));
                std::fs::create_dir_all(&db_raft_dir).map_err(|e| {
                    format!(
                        "failed to create db raft dir `{}`: {e}",
                        db_raft_dir.display()
                    )
                })?;
                let mut opts = Options::default();
                opts.limits.retry_window_ms = db_cfg.retry_window_ms;
                opts.limits.lookup_window_ms = db_cfg.lookup_window_ms;
                opts.abort_on_writer_panic = true;

                let (on_app_blob, on_export_app_snapshot, on_install_app_snapshot) =
                    match &app_store {
                        Some(st) => {
                            let st_blob = Arc::clone(st);
                            let blob_cb: dimedb_consensus::AppBlobHandler =
                                Arc::new(move |raft_index: u64, bytes: &[u8]| {
                                    if BeboxEngine::is_store_raft_blob(bytes)
                                        && let Err(e) =
                                            st_blob.apply_replication_frame(raft_index, bytes)
                                    {
                                        tracing::error!(
                                            raft_index,
                                            error = %e,
                                            "failed to apply Single-Cluster rodedb ReplicationFrame"
                                        );
                                    }
                                });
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
                            eng.reconcile_projections_now();
                        }
                    });

                let dyn_cfg = DynamicClusterConfig {
                    node_id: cfg.node_id,
                    listen_addr: cfg.effective_db_listen(),
                    peers: db_peer_addrs,
                    auth_token: cfg.auth_token.clone(),
                    tick_interval: Duration::from_millis(20),
                    election_timeout_ticks: 15,
                    heartbeat_interval_ticks: 3,
                    read_consistency,
                    compact_threshold: cfg.compact_threshold,
                    on_app_blob,
                    on_export_app_snapshot,
                    on_install_app_snapshot,
                    on_snapshot_installed: Some(on_snapshot_installed),
                };
                let node = DynamicClusterNode::open_with_rules(
                    &db_raft_dir,
                    schema.clone(),
                    compiled.db_rules_wasm.as_deref(),
                    opts,
                    WasmConfig::default(),
                    dyn_cfg,
                )?;
                Some(Arc::new(node))
            }
            _ => None,
        };

        let has_store = app_store.is_some();
        let app_db = app_cluster.as_ref().map(|c| AppDb::Cluster(Arc::clone(c)));
        let engine = BeboxEngine::from_parts_with_store(
            source,
            config_file,
            app_db,
            app_store,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )?;
        if has_store {
            let rep: Arc<dyn StoreReplicator> = match &app_cluster {
                Some(c) => Arc::new(AppClusterStoreReplicator {
                    cluster: Arc::downgrade(c),
                }),
                None => Arc::new(SysClusterStoreReplicator {
                    consensus: Arc::downgrade(&sys_consensus),
                    read_consistency,
                }),
            };
            engine.set_store_replicator(rep);
        }
        let _ = engine_slot.set(Arc::downgrade(&engine));

        let cluster_node = Arc::new(Self {
            node_id: cfg.node_id,
            forward_to_leader: cfg.forward_to_leader,
            forward_hmac_key,
            peer_urls,
            sys_consensus,
            app_cluster,
            has_store,
            last_applied,
        });
        Ok((engine, cluster_node))
    }

    /// Computes an HMAC-SHA256 tag binding `(method, path, query, client_ip)` so
    /// external clients cannot spoof `x-bebox-forwarded` or forge client IP headers
    /// across follower -> leader forwarding.
    pub fn sign_forward_header(
        &self,
        method: &str,
        path: &str,
        query: &str,
        client_ip: IpAddr,
    ) -> String {
        let ip_s = client_ip.to_string();
        let mac = hmac_sha256(
            &self.forward_hmac_key,
            &[
                method.as_bytes(),
                b"\n",
                path.as_bytes(),
                b"\n",
                query.as_bytes(),
                b"\n",
                ip_s.as_bytes(),
            ],
        );
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in mac {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Verifies `x-bebox-forwarded-sig` + `x-bebox-client-ip` in constant time,
    /// returning the original client `IpAddr` when valid.
    pub fn verify_forward_header(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
    ) -> Option<IpAddr> {
        let sig = headers.get("x-bebox-forwarded-sig")?.to_str().ok()?;
        let ip_str = headers.get("x-bebox-client-ip")?.to_str().ok()?;
        let parsed_ip: IpAddr = ip_str.parse().ok()?;
        let expected = self.sign_forward_header(method, path, query, parsed_ip);
        if sig.len() != expected.len() {
            return None;
        }
        let mut diff = 0u8;
        for (&a, &b) in sig.as_bytes().iter().zip(expected.as_bytes().iter()) {
            diff |= a ^ b;
        }
        (diff == 0).then_some(parsed_ip)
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

    /// Role of this node in the App `[db]` Raft group (if `[db]` is configured).
    pub fn db_role(&self) -> Option<Role> {
        self.app_cluster.as_ref().map(|c| c.role())
    }

    /// Leader ID of the App `[db]` Raft group (if `[db]` is configured).
    pub fn db_leader_id(&self) -> Option<NodeId> {
        self.app_cluster.as_ref().and_then(|c| c.leader_id())
    }

    /// Role of this node in the Raft group owning `[store]` (`rodedb`), if configured.
    pub fn store_role(&self) -> Option<Role> {
        if !self.has_store {
            return None;
        }
        Some(
            self.app_cluster
                .as_ref()
                .map(|c| c.role())
                .unwrap_or_else(|| self.sys_consensus.role()),
        )
    }

    /// Leader ID of the Raft group owning `[store]` (`rodedb`), if configured.
    pub fn store_leader_id(&self) -> Option<NodeId> {
        if !self.has_store {
            return None;
        }
        match &self.app_cluster {
            Some(c) => c.leader_id(),
            None => self.sys_consensus.leader_id(),
        }
    }

    pub fn forward_to_leader(&self) -> bool {
        self.forward_to_leader
    }

    /// Returns the HTTP URL of the current System/Cartridge Raft leader if it is another peer.
    pub fn leader_url(&self) -> Option<String> {
        let lid = self.leader_id()?;
        if lid == self.node_id {
            return None;
        }
        self.peer_urls.get(&lid).cloned()
    }

    /// Returns the HTTP URL of the current App `[db]` Raft leader if it is another peer.
    pub fn db_leader_url(&self) -> Option<String> {
        let lid = self.db_leader_id()?;
        if lid == self.node_id {
            return None;
        }
        self.peer_urls.get(&lid).cloned()
    }

    /// Returns the HTTP URL of the current `[store]` Raft leader if it is another peer.
    pub fn store_leader_url(&self) -> Option<String> {
        let lid = self.store_leader_id()?;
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
    pub fn propose_store_frame(&self, frame: Vec<u8>) -> Result<u64, String> {
        if !self.has_store {
            return Err("no [store] configured in bebox.toml".to_string());
        }
        match &self.app_cluster {
            Some(c) => c.propose_app_blob(frame).map_err(|e| e.to_string()),
            None => self
                .sys_consensus
                .propose_app_blob(frame)
                .map_err(|e| e.to_string()),
        }
    }

    /// Single-Cluster Mode: commits BOTH a `dimedb` command AND a prepared `rodedb`
    /// `ReplicationFrame` atomically inside one `RaftPayload::MultiCommit` entry.
    pub fn propose_multi_commit(
        &self,
        command: &str,
        request_id: u128,
        args: &Value,
        store_frame: Vec<u8>,
    ) -> Result<(u64, Value), String> {
        let app = self
            .app_cluster
            .as_ref()
            .ok_or_else(|| "multi_commit requires [db] configured in bebox.toml".to_string())?;
        app.propose_multi_commit(command, request_id, args, store_frame)
            .map_err(|e| e.to_string())
    }

    /// Returns receipts of all Raft-replicated CartridgeOps applied on this node.
    pub fn applied_receipts(&self) -> Vec<DeployReceipt> {
        self.last_applied.lock().unwrap().clone()
    }

    /// Gracefully stops both the App `[db]`/`[store]` and System/Cartridge Raft nodes.
    pub fn close(self) {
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

fn derive_forward_hmac_key(cfg: &ClusterConfig, app_name: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"bebox-cluster-forward-v1:");
    if let Some(tok) = cfg.auth_token.as_deref().filter(|s| !s.is_empty()) {
        hasher.update(tok.as_bytes());
    } else {
        hasher.update(app_name.as_bytes());
        let mut peers: Vec<(u64, &str, &str)> = cfg
            .peers
            .iter()
            .map(|p| (p.id, p.addr.as_str(), p.url.as_str()))
            .collect();
        peers.sort_unstable();
        for (id, addr, url) in peers {
            hasher.update(b"|");
            hasher.update(&id.to_le_bytes());
            hasher.update(addr.as_bytes());
            hasher.update(url.as_bytes());
        }
    }
    hasher.finalize().into()
}

fn hmac_sha256(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    for c in chunks {
        inner.update(c);
    }
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_digest);
    outer.finalize().into()
}
