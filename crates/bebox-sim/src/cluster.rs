//! Deterministic multi-node Raft cluster simulator powered by `dimedb_consensus::RaftCore`.
//!
//! Models a 3–5 node `bebox` cluster where every node runs its own `RaftCore<SimDir>`
//! and live stateful `BeboxEngine`. App Cartridge deployments (`Deploy`, `Stage`,
//! `Activate`, `SetShadow`) are proposed as `RaftPayload::AppBlob` entries on the
//! leader, replicated via `AppendEntries`, and applied atomically across all nodes
//! at the exact same Raft log index—including partition/heal catch-up!

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bebox_abi::CartridgeOp;
use bebox_core::config::ProjectSource;
use dimedb_consensus::{Message, NodeId, RaftConfig, RaftCore, RaftPayload, Ready, Role};

use crate::{SimBox, SimDir};

/// One simulated cluster node pairing a sans-I/O `RaftCore<SimDir>` with a live `SimBox`.
pub struct SimNode {
    pub id: NodeId,
    pub raft: RaftCore<SimDir>,
    pub box_node: SimBox,
    /// History of `(raft_index, active_version)` applied on this node.
    pub applied_ops: Vec<(u64, u64)>,
}

/// Deterministic multi-node Raft cluster for testing atomic Cartridge deploys,
/// network partitions, follower catch-up, live shadow testing, and rollback.
pub struct SimCluster {
    pub nodes: BTreeMap<NodeId, SimNode>,
    in_flight: VecDeque<(NodeId, NodeId, Message)>,
    partitioned: BTreeSet<NodeId>,
}

impl SimCluster {
    /// Boots an `n`-node Raft cluster (IDs `1..=n`) deterministically from `seed`.
    pub fn start(
        source: &dyn ProjectSource,
        config_file: &str,
        node_count: u64,
        seed: u64,
    ) -> Result<Self, String> {
        assert!(node_count >= 1, "cluster must have at least 1 node");
        let all_ids: Vec<NodeId> = (1..=node_count).collect();
        let mut nodes = BTreeMap::new();

        for &id in &all_ids {
            let peers: Vec<NodeId> = all_ids.iter().copied().filter(|&p| p != id).collect();
            let mut cfg = RaftConfig::new(id, peers);
            cfg.election_timeout_ticks = 6;
            cfg.heartbeat_interval_ticks = 2;

            let raft_dir = SimDir::new(seed.wrapping_add(id.wrapping_mul(0x9E37_79B9)));
            let raft = RaftCore::open(raft_dir, cfg, seed.wrapping_add(id * 131))
                .map_err(|e| format!("failed to open RaftCore for node {id}: {e}"))?;

            let box_node = SimBox::start(source, config_file, seed.wrapping_add(id * 17))?;
            nodes.insert(
                id,
                SimNode {
                    id,
                    raft,
                    box_node,
                    applied_ops: Vec::new(),
                },
            );
        }

        let mut cluster = Self {
            nodes,
            in_flight: VecDeque::new(),
            partitioned: BTreeSet::new(),
        };
        cluster.elect_leader()?;
        Ok(cluster)
    }

    /// Isolates `node_id` from all Raft RPCs (simulating a network partition).
    pub fn partition(&mut self, node_id: NodeId) {
        self.partitioned.insert(node_id);
    }

    /// Heals all network partitions so lagging nodes catch up via Raft `AppendEntries`.
    pub fn heal(&mut self) {
        self.partitioned.clear();
    }

    /// Returns the ID of the currently elected Raft leader, if any.
    pub fn leader_id(&self) -> Option<NodeId> {
        self.nodes
            .values()
            .find(|n| n.raft.role() == Role::Leader && !self.partitioned.contains(&n.id))
            .map(|n| n.id)
    }

    /// Returns a reference to node `id`.
    pub fn node(&self, id: NodeId) -> &SimNode {
        self.nodes.get(&id).expect("unknown cluster node id")
    }

    /// Advances Raft ticks and delivers all in-flight RPCs until a leader is elected
    /// and its initial no-op barrier has committed.
    pub fn elect_leader(&mut self) -> Result<NodeId, String> {
        for _ in 0..200 {
            self.tick_all()?;
            self.deliver_all()?;
            if let Some(lid) = self.leader_id() {
                // Pump a few heartbeat rounds so the leader's no-op entry commits cleanly.
                for _ in 0..10 {
                    self.tick_all()?;
                    self.deliver_all()?;
                }
                return Ok(lid);
            }
        }
        Err("Raft cluster failed to elect a leader within 200 ticks".to_string())
    }

    /// Proposes a [`CartridgeOp`] on the Raft leader as a `RaftPayload::AppBlob`,
    /// pumps Raft replication until quorum commits, and returns the committed Raft index.
    pub fn propose_op(&mut self, op: CartridgeOp) -> Result<u64, String> {
        let leader_id = self
            .leader_id()
            .ok_or_else(|| "no active Raft leader".to_string())?;
        let bytes = op.to_bytes()?;
        let (raft_idx_opt, ready) = self
            .nodes
            .get_mut(&leader_id)
            .unwrap()
            .raft
            .propose(RaftPayload::AppBlob(bytes))
            .map_err(|e| format!("raft propose failed: {e}"))?;
        let raft_idx = raft_idx_opt.ok_or_else(|| "leader refused proposal".to_string())?;
        self.handle_ready(leader_id, ready)?;

        // Drive replication & commit broadcasts until all connected nodes apply `raft_idx`.
        for _ in 0..40 {
            self.deliver_all()?;
            self.tick_all()?;
            self.deliver_all()?;
            let all_connected_applied = self.nodes.values().all(|n| {
                self.partitioned.contains(&n.id)
                    || n.applied_ops.iter().any(|&(idx, _)| idx == raft_idx)
            });
            if all_connected_applied {
                return Ok(raft_idx);
            }
        }
        Err(format!(
            "CartridgeOp at raft_index={raft_idx} did not commit across connected nodes"
        ))
    }

    /// Pumps `rounds` of Raft heartbeats + RPC delivery (used after [`Self::heal`] so
    /// partitioned followers catch up and apply any missed Cartridge deploys).
    pub fn pump(&mut self, rounds: usize) -> Result<(), String> {
        for _ in 0..rounds {
            self.tick_all()?;
            self.deliver_all()?;
        }
        Ok(())
    }

    fn tick_all(&mut self) -> Result<(), String> {
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            let ready = self
                .nodes
                .get_mut(&id)
                .unwrap()
                .raft
                .tick()
                .map_err(|e| format!("raft tick failed on node {id}: {e}"))?;
            self.handle_ready(id, ready)?;
        }
        Ok(())
    }

    fn deliver_all(&mut self) -> Result<(), String> {
        while let Some((from, to, msg)) = self.in_flight.pop_front() {
            if self.partitioned.contains(&from) || self.partitioned.contains(&to) {
                continue;
            }
            if let Some(node) = self.nodes.get_mut(&to) {
                let ready = node
                    .raft
                    .step(msg)
                    .map_err(|e| format!("raft step failed on node {to}: {e}"))?;
                self.handle_ready(to, ready)?;
            }
        }
        Ok(())
    }

    fn handle_ready(&mut self, node_id: NodeId, ready: Ready) -> Result<(), String> {
        for (dest, msg) in ready.messages {
            self.in_flight.push_back((node_id, dest, msg));
        }
        if !ready.committed.is_empty() {
            let node = self.nodes.get_mut(&node_id).unwrap();
            for entry in ready.committed {
                if let RaftPayload::AppBlob(bytes) = entry.payload {
                    let receipt = node.box_node.engine.apply_raft_blob(entry.index, &bytes)?;
                    node.applied_ops.push((entry.index, receipt.active_version));
                }
            }
        }
        Ok(())
    }
}
