//! Ephemeral Copy-on-Write branch creation, candidate Cartridge hot-swapping, and branch request dispatch.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bebox_abi::{Cartridge, decode_base64};
#[cfg(feature = "sql")]
use bebox_core::config::check_sql_schema_safety;
use bebox_core::config::{BranchesConfig, CartridgeSource, pack_cartridge};
use bytes::Bytes;
use http::StatusCode;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::branch::{
    BeboxBranch, BranchCartridgeState, BranchOutboundPolicy, BranchOutbox, BranchSummary,
    CreateBranchRequest, OverlayProjectSource,
};
use crate::js::BranchJsPool;
use crate::wasm::BranchWasmPool;

use super::BeboxEngine;
use super::dispatch::{json_handled_error, revoked_handled_response};
use super::state::{CartridgeSlot, HandledResponse, MAX_IDEMPOTENCY_KEY_LEN};

impl BeboxEngine {
    /// Compiles a branch-scoped candidate [`CartridgeSlot`] from either a packed
    /// `.cartridge` bundle or inline file overrides layered over the active project/cartridge,
    /// and retains a promotable self-contained [`Cartridge`] bundle.
    ///
    /// Uses a dedicated high slot version (`>= 1_000_000`) and `seal_unversioned = false`
    /// so branch cartridges never overwrite production PKU vault secrets or active slots.
    #[allow(clippy::type_complexity)]
    fn compile_branch_cartridge(
        &self,
        cartridge_bytes: Option<&[u8]>,
        files: &BTreeMap<String, String>,
    ) -> Result<
        (
            Arc<CartridgeSlot>,
            String,
            Option<String>,
            Option<Cartridge>,
        ),
        String,
    > {
        let cfg = &self.compiled().branches;
        if !cfg.allow_candidate_cartridge {
            return Err("per-branch candidate cartridges are disabled in `[branches]`".to_string());
        }
        let branch_ver = self.branches.alloc_candidate_slot_version();
        let now_ms = self.clock.now_ms();
        let dev_env = self.dev_env.load().as_ref().clone();
        let (slot, label, packed_candidate) = if let Some(raw) = cartridge_bytes {
            let cart = Cartridge::from_bytes(raw)?;
            let orig_ver = cart.manifest.version;
            if files.is_empty() {
                let src = CartridgeSource::new(&cart).with_env_fallback(dev_env);
                let slot = CartridgeSlot::build_from_source(
                    &src,
                    "bebox.toml",
                    branch_ver,
                    0,
                    Arc::clone(&self.keys),
                    &self.pku,
                    false,
                )?;
                (slot, format!("candidate:cartridge-v{orig_ver}"), Some(cart))
            } else {
                let overrides: BTreeMap<String, Vec<u8>> = files
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.trim_start_matches("./").replace('\\', "/"),
                            v.as_bytes().to_vec(),
                        )
                    })
                    .collect();
                let src = OverlayProjectSource::from_cartridge(cart, overrides, dev_env);
                let slot = CartridgeSlot::build_from_source(
                    &src,
                    "bebox.toml",
                    branch_ver,
                    0,
                    Arc::clone(&self.keys),
                    &self.pku,
                    false,
                )?;
                let packed = pack_cartridge(&src, "bebox.toml", branch_ver, now_ms)?;
                (
                    slot,
                    format!("candidate:cartridge-v{orig_ver}+patch"),
                    Some(packed),
                )
            }
        } else {
            let overrides: BTreeMap<String, Vec<u8>> = files
                .iter()
                .map(|(k, v)| {
                    (
                        k.trim_start_matches("./").replace('\\', "/"),
                        v.as_bytes().to_vec(),
                    )
                })
                .collect();
            let active_ver = self.active_version();
            let persisted_cart = match self.system_db.load_active_cartridge() {
                (Some((v, bytes)), _) if v == active_ver => Cartridge::from_bytes(&bytes).ok(),
                _ => None,
            };
            let (src, cfg_file) = if let Some(cart) = persisted_cart {
                (
                    OverlayProjectSource::from_cartridge(cart, overrides, dev_env),
                    "bebox.toml".to_string(),
                )
            } else if let Some(ref root) = self.project_root {
                (
                    OverlayProjectSource::from_fs(root.clone(), overrides, dev_env),
                    self.config_file.clone(),
                )
            } else {
                let base_mem = self.base_memory_files.read().unwrap().clone();
                (
                    OverlayProjectSource::from_memory(base_mem, overrides, dev_env),
                    self.config_file.clone(),
                )
            };
            let slot = CartridgeSlot::build_from_source(
                &src,
                &cfg_file,
                branch_ver,
                0,
                Arc::clone(&self.keys),
                &self.pku,
                false,
            )?;
            let packed = pack_cartridge(&src, &cfg_file, branch_ver, now_ms)?;
            (slot, format!("candidate:patch-b{branch_ver}"), Some(packed))
        };

        if !self.startup_admin.allow_dynamic_workers
            && slot.compiled.workers != self.startup_workers
        {
            return Err(
                "branch candidate cartridge may not add or modify `[workers.*]` unless `[admin].allow_dynamic_workers = true`"
                    .to_string(),
            );
        }
        let sql_ddl = slot.compiled.sql_schema_sql.clone();
        Ok((slot, label, sql_ddl, packed_candidate))
    }

    /// Creates one or more isolated Ephemeral CoW Branches (`count >= 1`, sharing
    /// a single base snapshot when bulk-forked).
    pub fn create_branches(&self, req: CreateBranchRequest) -> Result<Vec<BranchSummary>, String> {
        let gen_snap = self.generations.load();
        let cfg = &gen_snap.active_slot.compiled.branches;
        if !cfg.enabled {
            return Err("ephemeral branches are disabled (`[branches].enabled = false`)".into());
        }
        let count = req.count.max(1);
        if count > cfg.max_active {
            return Err(format!(
                "requested branch count ({count}) exceeds `[branches].max_active` ({})",
                cfg.max_active
            ));
        }

        let now_ms = self.clock.now_ms();
        let ttl_secs = req
            .ttl_secs
            .unwrap_or(cfg.default_ttl_secs)
            .clamp(1, cfg.max_ttl_secs);
        let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        let max_overlay_mb = req
            .max_overlay_mb
            .unwrap_or(cfg.max_overlay_mb)
            .clamp(1, cfg.max_overlay_mb);
        let max_overlay_bytes = max_overlay_mb.saturating_mul(1024 * 1024);

        let outbound_name = req.outbound.as_deref().unwrap_or(&cfg.default_outbound);
        let outbound_policy = BranchOutboundPolicy::from_name(outbound_name, req.mocks)?;

        // Resolve optional parent branch (for nested branch-of-a-branch) and verify its token.
        let parent_branch = match &req.from_branch {
            Some(pid) => {
                let parent = self
                    .branches
                    .get(pid, now_ms)
                    .ok_or_else(|| format!("parent branch `{pid}` not found or expired"))?;
                let tok = req.from_branch_token.as_deref().ok_or_else(|| {
                    "forking from `from_branch` requires `from_branch_token`".to_string()
                })?;
                if !parent.verify_token(tok) {
                    return Err("invalid `from_branch_token` for parent branch".to_string());
                }
                Some(parent)
            }
            None => None,
        };

        // Resolve branch CartridgeSlot (candidate bundle/patch, loaded version, parent, or active).
        let (slot, cartridge_label, candidate_sql_ddl, candidate_cartridge) =
            if req.cartridge_base64.is_some() || !req.files.is_empty() {
                let raw_bytes = match &req.cartridge_base64 {
                    Some(b64) => Some(decode_base64(b64)?),
                    None => None,
                };
                self.compile_branch_cartridge(raw_bytes.as_deref(), &req.files)?
            } else if let Some(ver) = req.cartridge_version {
                let s = gen_snap
                    .slots
                    .get(&ver)
                    .cloned()
                    .ok_or_else(|| format!("cartridge version {ver} is not loaded"))?;
                (s, format!("version:v{ver}"), None, None)
            } else if let Some(ref parent) = parent_branch {
                let g = parent.cartridge.read().unwrap();
                (
                    Arc::clone(&g.slot),
                    g.label.clone(),
                    None,
                    g.candidate.clone(),
                )
            } else {
                (
                    Arc::clone(&gen_snap.active_slot),
                    format!("active:v{}", gen_snap.active_version),
                    None,
                    None,
                )
            };

        // Check SQL schema safety if a candidate cartridge supplies modified SQL DDL.
        #[cfg(feature = "sql")]
        if let Some(ref new_cat) = slot.compiled.sql_catalog
            && let Some(ref cur_cat) = gen_snap.active_slot.compiled.sql_catalog
            && candidate_sql_ddl.is_some()
        {
            let _ = check_sql_schema_safety(Some(cur_cat), Some(new_cat), req.allow_breaking_ddl)?;
        }

        // Capture shared base snapshots ONCE so bulk-forked branches pin one epoch.
        #[cfg(feature = "state")]
        let shared_state_snap = if parent_branch.is_none() {
            self.state.as_ref().and_then(|s| s.snapshot_for_branch())
        } else {
            None
        };
        let shared_sql_snap = if parent_branch.is_none() {
            self.sql.as_ref().map(|s| s.snapshot_for_branch())
        } else {
            None
        };

        let mut created = Vec::with_capacity(count);
        let mut summaries = Vec::with_capacity(count);
        for _ in 0..count {
            #[cfg(feature = "state")]
            let state_branch = if let Some(ref parent) = parent_branch {
                match &parent.state {
                    Some(m) => Some(Mutex::new(m.lock().unwrap().fork()?)),
                    None => None,
                }
            } else if let Some(ref app_state) = self.state {
                Some(Mutex::new(
                    app_state.fork_branch_from_snapshot(shared_state_snap.as_deref())?,
                ))
            } else {
                None
            };

            let mut sql_branch = if let Some(ref parent) = parent_branch {
                parent.sql.as_ref().map(|m| m.lock().unwrap().fork())
            } else if let Some(ref app_sql) = self.sql {
                match &shared_sql_snap {
                    Some(snap) => Some(app_sql.fork_branch_from_snapshot(snap)?),
                    None => Some(app_sql.fork_branch()),
                }
            } else {
                None
            };

            if let (Some(sb), Some(ddl)) = (&mut sql_branch, &candidate_sql_ddl) {
                sb.exec_ddl(ddl)?;
            }

            #[cfg(feature = "state")]
            let init_state_bytes = state_branch
                .as_ref()
                .map_or(0, |m| m.lock().unwrap().overlay_bytes());
            #[cfg(not(feature = "state"))]
            let init_state_bytes = 0usize;
            let init_sql_bytes = sql_branch.as_ref().map_or(0, |s| s.overlay_bytes());

            if init_state_bytes.saturating_add(init_sql_bytes) > max_overlay_bytes {
                return Err(format!(
                    "initial branch overlay exceeds max_overlay_mb ({} > {max_overlay_bytes} bytes)",
                    init_state_bytes.saturating_add(init_sql_bytes)
                ));
            }
            let max_total_bytes = cfg.max_total_overlay_mb.saturating_mul(1024 * 1024);
            if max_total_bytes > 0 {
                let projected_total = self
                    .branches
                    .total_overlay_bytes()
                    .saturating_add(init_state_bytes)
                    .saturating_add(init_sql_bytes);
                if projected_total > max_total_bytes {
                    return Err(format!(
                        "node-wide branch overlay cap exceeded ({projected_total} > {max_total_bytes} bytes)"
                    ));
                }
            }

            let id = self.branches.generate_branch_id()?;
            let token = self.branches.generate_branch_token()?;
            let clock_off = parent_branch
                .as_ref()
                .map_or(0, |p| p.clock_offset_ms.load(Ordering::Relaxed));

            let (init_blob_overlay, init_blob_cts, init_blob_bytes) = match &parent_branch {
                Some(p) => {
                    let map = p.blob_overlay.lock().unwrap().clone();
                    let cts = p.blob_content_types.lock().unwrap().clone();
                    let bytes = p.blob_overlay_bytes.load(Ordering::Relaxed);
                    (map, cts, bytes)
                }
                None => (BTreeMap::new(), BTreeMap::new(), 0),
            };

            let branch = Arc::new(BeboxBranch {
                id,
                token,
                parent_branch_id: parent_branch.as_ref().map(|p| p.id.clone()),
                created_at_ms: now_ms,
                expires_at_ms: AtomicU64::new(expires_at_ms),
                clock_offset_ms: AtomicI64::new(clock_off),
                max_overlay_bytes,
                outbound: outbound_policy.clone(),
                allow_workers: req.allow_workers,
                cartridge: RwLock::new(BranchCartridgeState {
                    slot: Arc::clone(&slot),
                    label: cartridge_label.clone(),
                    candidate: candidate_cartridge.clone(),
                }),
                js_pool: BranchJsPool::new(),
                wasm_pool: BranchWasmPool::new(),
                #[cfg(feature = "state")]
                state: state_branch,
                sql: sql_branch.map(Mutex::new),
                outbox: Mutex::new(BranchOutbox::default()),
                idempotency: Mutex::new(BTreeMap::new()),
                inflight_idem: Mutex::new(HashSet::new()),
                rate_limits: Mutex::new(HashMap::new()),
                blob_overlay: Mutex::new(init_blob_overlay),
                blob_content_types: Mutex::new(init_blob_cts),
                state_overlay_bytes: AtomicUsize::new(init_state_bytes),
                sql_overlay_bytes: AtomicUsize::new(init_sql_bytes),
                outbox_bytes: AtomicUsize::new(0),
                idempotency_bytes: AtomicUsize::new(0),
                rate_limit_bytes: AtomicUsize::new(0),
                blob_overlay_bytes: AtomicUsize::new(init_blob_bytes),
                request_count: AtomicU64::new(0),
            });
            summaries.push(branch.summary(true));
            created.push(branch);
        }

        self.branches.insert_batch(created, cfg, now_ms)?;
        Ok(summaries)
    }

    /// Hot-swaps a per-branch candidate Cartridge (from raw `.cartridge` bytes
    /// and/or inline file overrides) on one existing branch without affecting
    /// production or any other branch.
    pub fn update_branch_cartridge(
        &self,
        branch_id: &str,
        cartridge_bytes: Option<&[u8]>,
        files: &BTreeMap<String, String>,
        allow_breaking_ddl: bool,
    ) -> Result<BranchSummary, String> {
        let now_ms = self.clock.now_ms();
        let branch = self
            .branches
            .get(branch_id, now_ms)
            .ok_or_else(|| format!("branch `{branch_id}` not found or expired"))?;
        let (slot, label, sql_ddl, candidate_cart) =
            self.compile_branch_cartridge(cartridge_bytes, files)?;
        #[cfg(feature = "sql")]
        if let Some(ref new_cat) = slot.compiled.sql_catalog
            && let Some(ref cur_cat) = branch.cartridge_slot().compiled.sql_catalog
            && sql_ddl.is_some()
        {
            let _ = check_sql_schema_safety(Some(cur_cat), Some(new_cat), allow_breaking_ddl)?;
        }
        #[cfg(not(feature = "sql"))]
        let _ = allow_breaking_ddl;
        if let (Some(sql_mtx), Some(ddl)) = (&branch.sql, &sql_ddl) {
            let mut sql_guard = sql_mtx.lock().unwrap();
            let old_sql_bytes = branch.sql_overlay_bytes.load(Ordering::Relaxed);
            let sql_ckpt = sql_guard.fork();
            if let Err(e) = sql_guard.exec_ddl(ddl) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            let new_sql_bytes = sql_guard.overlay_bytes();
            let delta = new_sql_bytes.saturating_sub(old_sql_bytes);
            if let Err(e) = self.branches.check_overlay_budget_for_delta(
                &branch,
                &self.branches_config(),
                delta,
            ) {
                *sql_guard = sql_ckpt;
                return Err(e);
            }
            branch.set_sql_overlay_bytes(new_sql_bytes);
        }
        branch.set_cartridge(slot, label, candidate_cart);
        Ok(branch.summary(false))
    }

    /// Reaps any expired ephemeral branches and returns the number removed.
    pub fn reap_expired_branches(&self) -> usize {
        self.branches.reap_expired(self.clock.now_ms())
    }

    /// Returns the active `[branches]` configuration.
    pub fn branches_config(&self) -> BranchesConfig {
        self.active_slot().compiled.branches.clone()
    }

    /// Executes one HTTP request isolated inside an ephemeral Copy-on-Write branch.
    pub async fn handle_request_on_branch(
        self: &Arc<Self>,
        branch: Arc<BeboxBranch>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> HandledResponse {
        let branch_slot = branch.cartridge_slot();
        let client_ip = branch_slot.client_ip.resolve(peer_ip, req.headers());
        let trusted_peer = branch_slot.client_ip.trusts(peer_ip);
        let raw_query = req.uri().query().map(String::from);

        if let Some(revoked) =
            self.check_revoked_credential(&branch_slot, req.headers(), raw_query.as_deref())
        {
            return revoked_handled_response(
                revoked,
                req.uri().path().to_string(),
                branch_slot.version,
                self.dev,
            );
        }

        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let is_mutating = matches!(req.method().as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

        let idempotency_hdr = match req.headers().get("idempotency-key") {
            None => None,
            Some(raw_val) => match raw_val.to_str() {
                Ok("") => None,
                Ok(s)
                    if s.len() <= MAX_IDEMPOTENCY_KEY_LEN
                        && !s.bytes().any(|b| b < 0x20 || b == 0x7f) =>
                {
                    Some(s.to_string())
                }
                _ => {
                    return json_handled_error(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": format!(
                                "invalid `Idempotency-Key` header (must be valid ASCII/UTF-8 without control characters and <= {MAX_IDEMPOTENCY_KEY_LEN} bytes)"
                            )
                        }),
                        req.uri().path().to_string(),
                        branch_slot.version,
                    );
                }
            },
        };

        let req_body_hash = if is_mutating && idempotency_hdr.is_some() {
            Sha256::digest(req.body()).to_vec()
        } else {
            Vec::new()
        };

        branch.request_count.fetch_add(1, Ordering::Relaxed);
        let raw_headers = req.headers().clone();
        let (mut handled_resp, _, _) = self
            .run_on_slot(
                &branch_slot,
                req,
                raw_headers,
                raw_query,
                req_body_hash,
                client_ip,
                trusted_peer,
                tls,
                seq,
                idempotency_hdr,
                false,
                None,
                Some(Arc::clone(&branch)),
                None,
            )
            .await;

        if let Ok(hv) = http::HeaderValue::from_str(&branch.id) {
            handled_resp.headers.insert("x-bebox-branch", hv);
        }
        handled_resp
    }
}
