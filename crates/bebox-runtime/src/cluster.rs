//! Real multi-host TCP Raft consensus integration powered by `dimedb-consensus`
//! and `dimedb_wasm::dynamic::DynamicClusterNode`.
//!
//! Unifies BOTH:
//! 1. **System & Cartridge Raft (`ConsensusNode<SystemProgram>`)** on `[cluster].listen`:
//!    replicates `rate_limits`, `idempotency`, `journal`, `revoked`, `workflow_versions`,
//!    `cartridges`, and atomic `CartridgeOp` deploys (`RaftPayload::AppBlob`) with RPO=0.
//! 2. **App `[db]` Raft (`DynamicClusterNode`)** on `[cluster].effective_db_listen()`:
//!    replicates all user `[db]` tables, transactional commands, and Wasm rules with RPO=0.

use std::collections::HashMap;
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

use crate::engine::{AppDb, BeboxEngine, BoxClock, BoxRng, DeployReceipt, OutboundExecutor};

/// Live multi-host TCP Raft controller managing both System/Cartridge Raft and
/// App `[db]` Raft for a [`BeboxEngine`].
pub struct BeboxClusterNode {
    node_id: NodeId,
    forward_to_leader: bool,
    peer_urls: HashMap<NodeId, String>,
    sys_consensus: Arc<ConsensusNode<SystemProgram>>,
    app_cluster: Option<Arc<DynamicClusterNode>>,
    last_applied: Arc<Mutex<Vec<DeployReceipt>>>,
}

impl BeboxClusterNode {
    /// Starts a complete clustered `bebox` node (System/Cartridge Raft + App `[db]`
    /// Raft + live `BeboxEngine`) wired over real TCP sockets.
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
        sys_raft_cfg.options = Options {
            log_size: 4 << 20,
            abort_on_writer_panic: true,
            ..Options::default()
        };
        sys_raft_cfg.on_app_blob = Some(Arc::new(move |raft_index: u64, bytes: &[u8]| {
            if let Some(eng) = engine_slot_cb.get().and_then(Weak::upgrade) {
                if BeboxEngine::is_store_raft_blob(bytes) {
                    if let Err(e) = eng.apply_store_raft_frame(raft_index, bytes) {
                        tracing::error!(
                            raft_index,
                            error = %e,
                            "failed to apply Raft rodedb ReplicationFrame"
                        );
                    }
                    return;
                }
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

        let sys_consensus = Arc::new(
            ConsensusNode::open(&sys_raft_dir, sys_raft_cfg)
                .map_err(|e| format!("failed to start SystemDb Raft ConsensusNode: {e}"))?,
        );
        let system_db = SystemDb::from_consensus(Arc::clone(&sys_consensus));

        // Compile initial config to check if `[db]` is declared.
        let compiled = bebox_core::compile_project(source, config_file)?;
        let read_consistency = match cfg.read_consistency.as_str() {
            "local" => ReadConsistency::Local,
            _ => ReadConsistency::Linearizable,
        };

        let app_cluster = match (&compiled.db_config, &compiled.db_schema) {
            (Some(db_cfg), Some(schema)) => {
                let db_raft_dir = base_dir.join(format!("db_raft_{}", cfg.node_id));
                std::fs::create_dir_all(&db_raft_dir).map_err(|e| {
                    format!("failed to create db raft dir `{}`: {e}", db_raft_dir.display())
                })?;
                let mut opts = Options::default();
                opts.limits.retry_window_ms = db_cfg.retry_window_ms;
                opts.limits.lookup_window_ms = db_cfg.lookup_window_ms;
                opts.abort_on_writer_panic = true;

                let dyn_cfg = DynamicClusterConfig {
                    node_id: cfg.node_id,
                    listen_addr: cfg.effective_db_listen(),
                    peers: db_peer_addrs,
                    auth_token: cfg.auth_token.clone(),
                    tick_interval: Duration::from_millis(20),
                    election_timeout_ticks: 15,
                    heartbeat_interval_ticks: 3,
                    read_consistency,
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

        let app_db = app_cluster.as_ref().map(|c| AppDb::Cluster(Arc::clone(c)));
        let engine = BeboxEngine::from_parts(
            source,
            config_file,
            app_db,
            system_db,
            clock,
            rng,
            outbound,
            dev,
        )?;
        let _ = engine_slot.set(Arc::downgrade(&engine));

        let cluster_node = Arc::new(Self {
            node_id: cfg.node_id,
            forward_to_leader: cfg.forward_to_leader,
            peer_urls,
            sys_consensus,
            app_cluster,
            last_applied,
        });
        Ok((engine, cluster_node))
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

    /// Proposes a [`CartridgeOp`] onto the live TCP Raft log, returning the
    /// committed `raft_index` once a quorum has persisted and applied it.
    pub fn propose_cartridge_op(&self, op: &CartridgeOp) -> Result<u64, CallError> {
        let bytes = op.to_bytes().map_err(CallError::InvalidRules)?;
        self.sys_consensus.propose_app_blob(bytes)
    }

    /// Returns receipts of all Raft-replicated CartridgeOps applied on this node.
    pub fn applied_receipts(&self) -> Vec<DeployReceipt> {
        self.last_applied.lock().unwrap().clone()
    }

    /// Gracefully stops both the App `[db]` and System/Cartridge Raft nodes.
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
