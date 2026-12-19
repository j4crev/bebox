//! Native WebSocket connection registry & in-process room pub/sub broker (`BeboxWsHub`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::mpsc;

/// Global upper bound on concurrent live WebSocket connections per process.
pub const MAX_ACTIVE_WS_CONNECTIONS: usize = 8_192;
/// Default per-IP concurrent WebSocket connection cap.
pub const DEFAULT_MAX_WS_CONNECTIONS_PER_IP: usize = 64;
/// Global upper bound on distinct active WebSocket rooms.
pub const MAX_WS_ROOMS: usize = 16_384;
/// Maximum number of rooms a single connection may join concurrently.
pub const MAX_WS_ROOMS_PER_CONN: usize = 128;
/// Maximum number of connections allowed in a single room.
pub const MAX_WS_ROOM_MEMBERS: usize = 4_096;
/// Per-connection outbound frame queue capacity (prevents slow consumers from exhausting RAM).
pub const WS_OUTBOUND_QUEUE_CAP: usize = 256;

/// Outbound command queued for a live WebSocket connection task.
#[derive(Debug, Clone)]
pub enum WsOutboundCommand {
    Text(Arc<str>),
    Binary(Bytes),
    Close { code: u16, reason: Arc<str> },
}

#[derive(Default)]
struct WsHubState {
    connections: BTreeMap<String, mpsc::Sender<WsOutboundCommand>>,
    conn_rooms: BTreeMap<String, BTreeSet<String>>,
    rooms: BTreeMap<String, BTreeSet<String>>,
    total_conns: usize,
    per_ip: BTreeMap<IpAddr, usize>,
}

/// RAII connection permit automatically releasing global + per-IP counters on drop.
pub struct WsPermit {
    hub: Arc<BeboxWsHub>,
    ip: IpAddr,
}

impl Drop for WsPermit {
    fn drop(&mut self) {
        let mut st = self.hub.state.lock().unwrap();
        st.total_conns = st.total_conns.saturating_sub(1);
        if let Some(count) = st.per_ip.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.per_ip.remove(&self.ip);
            }
        }
    }
}

/// Live in-process WebSocket connection & room pub/sub broker.
///
/// Survives Cartridge hot-swaps because it lives on `BeboxEngine` outside `CartridgeSlot`.
#[derive(Default)]
pub struct BeboxWsHub {
    state: Mutex<WsHubState>,
    next_conn_id: AtomicU64,
}

impl BeboxWsHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_connection_id(&self) -> String {
        use ring::rand::SecureRandom;
        let mut bytes = [0u8; 12];
        if ring::rand::SystemRandom::new().fill(&mut bytes).is_ok() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(27);
            out.push_str("ws_");
            for b in bytes {
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            return out;
        }
        let seq = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        format!("ws_{seq}")
    }

    /// Atomically acquires global and per-IP WebSocket connection slots.
    pub fn try_acquire_permit(
        self: &Arc<Self>,
        client_ip: IpAddr,
        per_ip_limit: usize,
    ) -> Result<WsPermit, (u16, String)> {
        let canonical = client_ip.to_canonical();
        let cap = per_ip_limit.clamp(1, MAX_ACTIVE_WS_CONNECTIONS);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.total_conns >= MAX_ACTIVE_WS_CONNECTIONS {
            return Err((
                503,
                "maximum concurrent WebSocket connections reached".to_string(),
            ));
        }
        let ip_count = st.per_ip.get(&canonical).copied().unwrap_or(0);
        if ip_count >= cap {
            return Err((
                429,
                format!("maximum concurrent WebSocket connections per IP ({cap}) reached"),
            ));
        }
        st.total_conns += 1;
        *st.per_ip.entry(canonical).or_insert(0) += 1;
        Ok(WsPermit {
            hub: Arc::clone(self),
            ip: canonical,
        })
    }

    /// Registers an upgraded WebSocket connection and returns its outbound command receiver.
    pub fn register(&self, conn_id: &str) -> mpsc::Receiver<WsOutboundCommand> {
        let (tx, rx) = mpsc::channel(WS_OUTBOUND_QUEUE_CAP);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.connections.insert(conn_id.to_string(), tx);
        st.conn_rooms.entry(conn_id.to_string()).or_default();
        rx
    }

    /// Unregisters a disconnected WebSocket connection and removes it from every room.
    pub fn unregister(&self, conn_id: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.connections.remove(conn_id);
        if let Some(joined) = st.conn_rooms.remove(conn_id) {
            for room in joined {
                if let Some(members) = st.rooms.get_mut(&room) {
                    members.remove(conn_id);
                    if members.is_empty() {
                        st.rooms.remove(&room);
                    }
                }
            }
        }
    }

    /// Joins `conn_id` to `room`, enforcing global/per-connection/per-room caps.
    pub fn join(&self, conn_id: &str, room: &str) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.connections.contains_key(conn_id) {
            return false;
        }
        let already_in = st
            .conn_rooms
            .get(conn_id)
            .is_some_and(|rooms| rooms.contains(room));
        if already_in {
            return true;
        }
        let conn_room_count = st.conn_rooms.get(conn_id).map_or(0, BTreeSet::len);
        if conn_room_count >= MAX_WS_ROOMS_PER_CONN {
            return false;
        }
        if let Some(members) = st.rooms.get(room) {
            if members.len() >= MAX_WS_ROOM_MEMBERS {
                return false;
            }
        } else if st.rooms.len() >= MAX_WS_ROOMS {
            return false;
        }
        st.conn_rooms
            .entry(conn_id.to_string())
            .or_default()
            .insert(room.to_string());
        st.rooms
            .entry(room.to_string())
            .or_default()
            .insert(conn_id.to_string());
        true
    }

    /// Removes `conn_id` from `room`.
    pub fn leave(&self, conn_id: &str, room: &str) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = false;
        if let Some(rooms) = st.conn_rooms.get_mut(conn_id) {
            removed |= rooms.remove(room);
        }
        if let Some(members) = st.rooms.get_mut(room) {
            removed |= members.remove(conn_id);
            if members.is_empty() {
                st.rooms.remove(room);
            }
        }
        removed
    }

    /// Sends a single command to `conn_id` without blocking.
    pub fn send(&self, conn_id: &str, cmd: WsOutboundCommand) -> bool {
        let tx = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.connections.get(conn_id).cloned()
        };
        tx.is_some_and(|sender| sender.try_send(cmd).is_ok())
    }

    /// Broadcasts `cmd` to every connection currently in `room`, optionally excluding `exclude_conn_id`.
    pub fn broadcast(
        &self,
        room: &str,
        cmd: WsOutboundCommand,
        exclude_conn_id: Option<&str>,
    ) -> usize {
        let recipients: Vec<mpsc::Sender<WsOutboundCommand>> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(members) = st.rooms.get(room) else {
                return 0;
            };
            members
                .iter()
                .filter(|id| exclude_conn_id != Some(id.as_str()))
                .filter_map(|id| st.connections.get(id).cloned())
                .collect()
        };
        let mut delivered = 0usize;
        let mut lagged = 0usize;
        for tx in recipients {
            match tx.try_send(cmd.clone()) {
                Ok(()) => delivered += 1,
                Err(mpsc::error::TrySendError::Full(_)) => lagged += 1,
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if lagged > 0 {
            tracing::warn!(
                room,
                lagged,
                delivered,
                "WebSocket broadcast dropped frames for slow consumer(s)"
            );
        }
        delivered
    }

    /// Returns the number of active upgraded WebSocket connections.
    pub fn active_connections(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_conns
    }

    /// Returns the number of members in `room`.
    pub fn room_size(&self, room: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rooms
            .get(room)
            .map_or(0, BTreeSet::len)
    }
}
