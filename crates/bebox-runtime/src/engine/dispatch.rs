//! HTTP, SSE, WebSocket, and background job/cron/workflow request dispatch and auth/JSON helpers.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse, ReadSet, ShadowReport};
#[cfg(feature = "state")]
use bebox_core::config::SqlMirrorConfig;
use bebox_core::config::{StreamRoute, split_handler_ref};
use bebox_core::{
    JobRow, JobStatus, StoredHttpRow, WorkflowRow, WorkflowStatus, encode_composite_key,
};
use bytes::Bytes;
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::DynamicChangeEvent;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
#[cfg(feature = "state")]
use tokio::sync::broadcast;
use unsworn_core::pipeline::{Body, CallError};
use unsworn_core::policy::HandlerRef;

use crate::branch::{BeboxBranch, BranchStoredResponse};
#[cfg(feature = "state")]
use crate::sql_bridge::AppSql;
use crate::sql_bridge::{AppTx, OutboxEntry};
use crate::static_files::StaticStreamBody;

use super::BeboxEngine;
use super::cap_host::RequestCapHost;
use super::pipeline_host::RequestHost;
#[cfg(feature = "state")]
use super::state::AppState;
use super::state::{
    CartridgeSlot, DEFAULT_MAX_SSE_STREAMS_PER_IP, HandledResponse, LiveHandledResponse,
    LiveStreamResponse, MAX_ACTIVE_SSE_STREAMS, MAX_IDEMPOTENCY_KEY_LEN, MAX_SHADOW_REPORTS,
    StreamPermit, StreamSinkState, run_blocking_io,
};

impl BeboxEngine {
    /// Subscribes to live `dimedb` change events (used by reactive `[[stream]]` SSE routes).
    /// Connections stay alive across Cartridge hot-swaps!
    #[cfg(feature = "state")]
    pub fn subscribe_changes(&self) -> broadcast::Receiver<DynamicChangeEvent> {
        self.change_tx.subscribe()
    }

    /// Returns the total number of active SSE stream connections across all clients.
    pub fn active_stream_count(&self) -> usize {
        self.stream_tracker.lock().unwrap().total
    }

    /// Returns the number of active SSE stream connections for a single client IP.
    pub fn active_stream_count_for_ip(&self, ip: IpAddr) -> usize {
        self.stream_tracker
            .lock()
            .unwrap()
            .per_ip
            .get(&ip.to_canonical())
            .copied()
            .unwrap_or(0)
    }

    #[allow(clippy::result_large_err)]
    fn try_acquire_stream_permit(
        self: &Arc<Self>,
        client_ip: IpAddr,
        per_ip_limit: usize,
        route_path: &str,
        slot_version: u64,
    ) -> Result<StreamPermit, HandledResponse> {
        let canonical_ip = client_ip.to_canonical();
        let mut tracker = self.stream_tracker.lock().unwrap();
        if tracker.total >= MAX_ACTIVE_SSE_STREAMS {
            return Err(json_handled_error(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": "maximum concurrent SSE stream connections reached" }),
                route_path.to_string(),
                slot_version,
            ));
        }
        let ip_count = tracker.per_ip.get(&canonical_ip).copied().unwrap_or(0);
        if ip_count >= per_ip_limit {
            return Err(json_handled_error(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": "maximum concurrent SSE stream connections per IP reached",
                    "limit": per_ip_limit,
                }),
                route_path.to_string(),
                slot_version,
            ));
        }
        tracker.total += 1;
        *tracker.per_ip.entry(canonical_ip).or_insert(0) += 1;
        Ok(StreamPermit {
            engine: Arc::clone(self),
            ip: canonical_ip,
        })
    }

    /// Runs full `unsworn` gateway authentication, IP/CORS/rate-limit checks, credential
    /// revocation, URL-decoded `key_query`, `key_claim` enforcement, and atomic global +
    /// per-IP concurrent connection caps for `[[stream]]` SSE (`BBX-01`).
    #[allow(clippy::result_large_err)]
    pub async fn authorize_stream_request(
        self: &Arc<Self>,
        stream_cfg: &StreamRoute,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        is_tls: bool,
    ) -> Result<(Option<String>, http::HeaderMap, StreamPermit), HandledResponse> {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let raw_query = req.uri().query().map(String::from);
        let route_path = req.uri().path().to_string();
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let canonical_ip = client_ip.to_canonical();
        let per_ip_limit = stream_cfg
            .max_connections_per_ip
            .unwrap_or(DEFAULT_MAX_SSE_STREAMS_PER_IP)
            .clamp(1, MAX_ACTIVE_SSE_STREAMS);

        // Fast-reject before running preflight if global or per-IP concurrent caps are full.
        {
            let tracker = self.stream_tracker.lock().unwrap();
            if tracker.total >= MAX_ACTIVE_SSE_STREAMS {
                return Err(json_handled_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "maximum concurrent SSE stream connections reached" }),
                    route_path,
                    active_slot.version,
                ));
            }
            if tracker.per_ip.get(&canonical_ip).copied().unwrap_or(0) >= per_ip_limit {
                return Err(json_handled_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "error": "maximum concurrent SSE stream connections per IP reached",
                        "limit": per_ip_limit,
                    }),
                    route_path,
                    active_slot.version,
                ));
            }
        }

        if let Some(revoked) =
            self.check_revoked_credential(active_slot, req.headers(), raw_query.as_deref())
        {
            return Err(revoked_handled_response(
                revoked,
                route_path,
                active_slot.version,
                self.dev,
            ));
        }

        let trusted_peer = active_slot.client_ip.trusts(peer_ip);
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let raw_headers = req.headers().clone();

        let (preflight_resp, _, captured_auth) = self
            .run_on_slot(
                active_slot,
                req,
                raw_headers,
                raw_query.clone(),
                Vec::new(),
                client_ip,
                trusted_peer,
                is_tls,
                seq,
                None,
                false,
                None,
                None,
                None,
            )
            .await;

        if preflight_resp.status != StatusCode::OK {
            return Err(preflight_resp);
        }

        let decoded_pairs = decode_query_pairs(raw_query.as_deref());
        let mut filter_key: Option<String> = None;

        if let Some(ref param) = stream_cfg.key_query {
            let found = decoded_pairs
                .iter()
                .find(|(k, _)| k == param)
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty());
            match found {
                Some(v) => filter_key = Some(v),
                None => {
                    return Err(json_handled_error(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": format!("missing required stream query parameter `{param}`")
                        }),
                        route_path,
                        active_slot.version,
                    ));
                }
            }
        }

        if let Some(ref claim_name) = stream_cfg.key_claim {
            let auth_val = captured_auth.unwrap_or(Value::Null);
            let claim_val = auth_val
                .get(claim_name)
                .or_else(|| auth_val.get("claims").and_then(|c| c.get(claim_name)));
            let claim_str = match claim_val {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => {
                    return Err(json_handled_error(
                        StatusCode::FORBIDDEN,
                        json!({
                            "error": format!("authenticated principal missing required stream claim `{claim_name}`")
                        }),
                        route_path,
                        active_slot.version,
                    ));
                }
            };
            if let Some(ref fk) = filter_key
                && fk != &claim_str
            {
                return Err(json_handled_error(
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": format!("stream key `{fk}` does not match authenticated `{claim_name}` claim")
                    }),
                    route_path,
                    active_slot.version,
                ));
            }
            filter_key = Some(claim_str);
        }

        // Atomically acquire both global and per-IP concurrent SSE slots (no TOCTOU race).
        let permit = self.try_acquire_stream_permit(
            client_ip,
            per_ip_limit,
            &route_path,
            active_slot.version,
        )?;

        Ok((filter_key, preflight_resp.headers, permit))
    }

    /// Runs full `unsworn` gateway authentication, IP/CORS/rate-limit checks, credential
    /// revocation, and atomic global + per-IP concurrent WebSocket caps before upgrading
    /// a `[[ws]]` connection to RFC 6455 WebSockets.
    #[allow(clippy::result_large_err)]
    pub async fn authorize_ws_request(
        self: &Arc<Self>,
        ws_cfg: &bebox_core::WsRoute,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        is_tls: bool,
    ) -> Result<(Value, http::HeaderMap, crate::ws::WsPermit), HandledResponse> {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let raw_query = req.uri().query().map(String::from);
        let route_path = req.uri().path().to_string();
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let per_ip_limit = ws_cfg
            .max_connections_per_ip
            .unwrap_or(crate::ws::DEFAULT_MAX_WS_CONNECTIONS_PER_IP);

        if let Some(revoked) =
            self.check_revoked_credential(active_slot, req.headers(), raw_query.as_deref())
        {
            return Err(revoked_handled_response(
                revoked,
                route_path,
                active_slot.version,
                self.dev,
            ));
        }

        let trusted_peer = active_slot.client_ip.trusts(peer_ip);
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let raw_headers = req.headers().clone();

        let (preflight_resp, _, captured_auth) = self
            .run_on_slot(
                active_slot,
                req,
                raw_headers,
                raw_query,
                Vec::new(),
                client_ip,
                trusted_peer,
                is_tls,
                seq,
                None,
                false,
                None,
                None,
                None,
            )
            .await;

        if preflight_resp.status != StatusCode::OK {
            return Err(preflight_resp);
        }

        let permit = self
            .ws_hub
            .try_acquire_permit(client_ip, per_ip_limit)
            .map_err(|(code, msg)| {
                json_handled_error(
                    StatusCode::from_u16(code).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
                    json!({ "error": msg }),
                    route_path.clone(),
                    active_slot.version,
                )
            })?;

        Ok((
            captured_auth.unwrap_or(Value::Null),
            preflight_resp.headers,
            permit,
        ))
    }

    /// Dispatches one WebSocket lifecycle event (`onConnect`, `onMessage`, `onClose`) against
    /// the active Cartridge slot's handler module with full `ctx.*` (`sql`, `state`, `blobs`,
    /// `jobs`, `ws`, `fetch`) capabilities.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_ws_event(
        self: &Arc<Self>,
        ws_cfg: &bebox_core::WsRoute,
        conn_id: &str,
        event: &str,
        body: Value,
        raw_body_base64: Option<String>,
        auth: Value,
        params: BTreeMap<String, String>,
        query: Map<String, Value>,
        headers: BTreeMap<String, String>,
    ) -> Result<Option<HandlerResponse>, String> {
        let slot = self.active_slot();
        let (file, explicit_export) = match ws_cfg.handler.split_once('#') {
            Some((f, e)) => (
                f.trim_start_matches("./").replace('\\', "/"),
                Some(e.trim().to_string()),
            ),
            None => (
                ws_cfg.handler.trim_start_matches("./").replace('\\', "/"),
                None,
            ),
        };
        let export_name = explicit_export.clone().unwrap_or_else(|| event.to_string());
        let href = unsworn_core::policy::HandlerRef {
            raw: format!("{file}#{export_name}"),
            file,
            name: Some(export_name),
            runtime: String::new(),
        };
        let mut param_map = Map::new();
        for (k, v) in params {
            param_map.insert(k, Value::String(v));
        }
        let mut ctx_map = Map::new();
        ctx_map.insert("conn_id".to_string(), Value::String(conn_id.to_string()));
        ctx_map.insert("ws_event".to_string(), Value::String(event.to_string()));
        let req = HandlerRequest {
            request_id: self.next_unique_id("ws"),
            method: "WS".to_string(),
            path: ws_cfg.path.clone(),
            params: param_map,
            query,
            headers,
            body,
            raw_body_base64,
            auth,
            context: ctx_map,
        };
        let shadow_blocked = Arc::new(AtomicBool::new(false));
        let cap_host: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(self),
            slot: Arc::clone(&slot),
            request_id: req.request_id.clone(),
            journal_scope: None,
            ephemeral_journal: Arc::new(Mutex::new(BTreeMap::new())),
            call_depth: 0,
            read_set: Arc::new(Mutex::new(ReadSet::default())),
            logs: Arc::new(Mutex::new(Vec::new())),
            shadow_mode: false,
            shadow_blocked_by_state: Arc::clone(&shadow_blocked),
            open_txs: Mutex::new(BTreeMap::new()),
            staged_outbox: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::new(Mutex::new(None)),
            shadow_tx_checkpoints: Mutex::new(BTreeMap::new()),
            next_tx_id: AtomicU64::new(1),
            branch: None,
            workflow_id: None,
            workflow_suspend: Arc::new(Mutex::new(None)),
            open_outbound_streams: Mutex::new(BTreeMap::new()),
            next_outbound_stream_id: AtomicU64::new(1),
            stream_sink: None,
            ws_conn_id: Some(conn_id.to_string()),
            exec_timeout_ms: Some(slot.js.max_exec_ms()),
        });
        match slot.dispatch_handler_sync(
            &href,
            &req,
            cap_host,
            &self.native,
            &self.pku,
            false,
            true,
            None,
            &shadow_blocked,
            Some(slot.js.max_exec_ms()),
        ) {
            Ok(resp) => Ok(Some(resp)),
            Err(CallError::Handler(msg))
                if explicit_export.is_none()
                    && matches!(event, "onConnect" | "onClose")
                    && msg.contains("not found in module") =>
            {
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Handles one HTTP request through the full `unsworn-core` pipeline,
    /// `SystemDb` revocation, post-auth scoped idempotency, version-pinned
    /// durable workflows, and optional live shadow execution.
    pub async fn handle_request(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
    ) -> HandledResponse {
        self.handle_request_with_tls(req, peer_ip, false).await
    }

    /// Handles one HTTP/HTTPS request, returning immediately with [`LiveHandledResponse::Stream`]
    /// if the handler starts a live response stream (`ctx.stream.start` / `ctx.stream.sse`) while
    /// continuing to drive the handler in the background, or [`LiveHandledResponse::Buffered`]
    /// for standard buffered/static responses.
    pub async fn handle_request_live(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> LiveHandledResponse {
        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<LiveStreamResponse>();
        let eng = Arc::clone(self);
        let mut handle = tokio::spawn(async move {
            eng.handle_request_with_tls_inner(req, peer_ip, tls, Some(head_tx))
                .await
        });
        tokio::select! {
            biased;
            Ok(live_stream) = head_rx => LiveHandledResponse::Stream(live_stream),
            res = &mut handle => {
                match res {
                    Ok(resp) => LiveHandledResponse::Buffered(resp),
                    Err(e) => LiveHandledResponse::Buffered(json_handled_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": format!("request task failed: {e}") }),
                        String::new(),
                        self.active_version(),
                    )),
                }
            }
        }
    }

    /// Handles one HTTP/HTTPS request, resolving `[server].trusted_proxies` (`X-Forwarded-For`)
    /// from `peer_ip` and propagating `tls` into proxy forwarding headers.
    pub async fn handle_request_with_tls(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
    ) -> HandledResponse {
        self.handle_request_with_tls_inner(req, peer_ip, tls, None)
            .await
    }

    async fn handle_request_with_tls_inner(
        self: &Arc<Self>,
        req: http::Request<Bytes>,
        peer_ip: IpAddr,
        tls: bool,
        live_stream_tx: Option<tokio::sync::oneshot::Sender<LiveStreamResponse>>,
    ) -> HandledResponse {
        let snap = self.generations.load();
        let active_slot = &snap.active_slot;
        let client_ip = active_slot.client_ip.resolve(peer_ip, req.headers());
        let trusted_peer = active_slot.client_ip.trusts(peer_ip);
        let raw_query = req.uri().query().map(String::from);

        // 1. Instant wait-free API key / bearer token revocation check across ALL
        //    configured credential headers & query parameters (`BBX-05`).
        if let Some(revoked) =
            self.check_revoked_credential(active_slot, req.headers(), raw_query.as_deref())
        {
            return revoked_handled_response(
                revoked,
                req.uri().path().to_string(),
                active_slot.version,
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
                        active_slot.version,
                    );
                }
            },
        };

        // Read-only pre-router slot lookup for already-pinned durable workflows (zero pre-auth writes,
        // authenticated principals only — never lookup by anonymous shared scope).
        let selected_slot = if is_mutating
            && snap.slots.len() > 1
            && let Some(ref idem_key) = idempotency_hdr
            && let Some(provisional_scope) = presented_principal_scope(
                active_slot,
                req.headers(),
                raw_query.as_deref(),
                &Value::Null,
            ) {
            self.system_db
                .get_workflow_version_scoped(
                    &provisional_scope,
                    req.method().as_str(),
                    req.uri().path(),
                    idem_key,
                )
                .and_then(|pinned| snap.slots.get(&pinned).cloned())
                .unwrap_or_else(|| Arc::clone(active_slot))
        } else {
            Arc::clone(active_slot)
        };

        let req_body_hash = if is_mutating && idempotency_hdr.is_some() {
            Sha256::digest(req.body()).to_vec()
        } else {
            Vec::new()
        };

        // Keep a copy of requests when live shadow execution is active.
        // Read-only requests always shadow; mutating requests also shadow when `[sql]`
        // (`rodedb`) is configured because `rodedb` provides a discardable CoW write-overlay.
        // Pin `rodedb`'s MVCC shadow snapshot BEFORE live execution mutates `[sql]` so
        // shadow v2 runs against the exact same pre-request database state as live v1!
        let shadow_pair = if (!is_mutating || self.sql.is_some())
            && let Some(ref sh_slot) = snap.shadow_slot
        {
            let pre_shadow_tx = self.sql.as_ref().map(|s| s.begin_tx(true));
            Some((
                Arc::clone(sh_slot),
                req.method().as_str().to_string(),
                req.uri().path().to_string(),
                req.clone(),
                pre_shadow_tx,
            ))
        } else {
            None
        };

        let raw_headers = req.headers().clone();
        let (handled_resp, _, _) = self
            .run_on_slot(
                &selected_slot,
                req,
                raw_headers,
                raw_query.clone(),
                req_body_hash,
                client_ip,
                trusted_peer,
                tls,
                seq,
                idempotency_hdr,
                false,
                None,
                None,
                live_stream_tx,
            )
            .await;

        // Live in-process shadow execution against staged Cartridge version
        // (read-only for `[state]`, write-capable CoW overlay for `[sql]`, Tier 3 blocked).
        if let Some((shadow, m_str, p_str, s_req, pre_shadow_tx)) = shadow_pair {
            let shadow_id = Some(format!("shadow-{seq}"));
            let s_headers = s_req.headers().clone();
            let (s_resp, blocked_by_db, _) = self
                .run_on_slot(
                    &shadow,
                    s_req,
                    s_headers,
                    raw_query,
                    Vec::new(),
                    client_ip,
                    trusted_peer,
                    tls,
                    seq,
                    shadow_id,
                    true,
                    pre_shadow_tx,
                    None,
                    None,
                )
                .await;
            if !blocked_by_db {
                let report = ShadowReport {
                    method: m_str,
                    path: p_str,
                    active_version: handled_resp.cartridge_version,
                    shadow_version: shadow.version,
                    active_status: handled_resp.status.as_u16(),
                    shadow_status: s_resp.status.as_u16(),
                    body_match: handled_resp.body == s_resp.body,
                };
                let mut reports = self.shadow_reports.lock().unwrap();
                if reports.len() >= MAX_SHADOW_REPORTS {
                    reports.remove(0);
                }
                reports.push(report);
            }
        }

        handled_resp
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_on_slot(
        self: &Arc<Self>,
        slot: &Arc<CartridgeSlot>,
        req: http::Request<Bytes>,
        raw_headers: http::HeaderMap,
        raw_query: Option<String>,
        req_body_hash: Vec<u8>,
        client_ip: IpAddr,
        trusted_peer: bool,
        tls: bool,
        seq: u64,
        explicit_id: Option<String>,
        shadow_mode: bool,
        pre_shadow_tx: Option<AppTx>,
        branch: Option<Arc<BeboxBranch>>,
        live_stream_tx: Option<tokio::sync::oneshot::Sender<LiveStreamResponse>>,
    ) -> (HandledResponse, bool, Option<Value>) {
        let shadow_blocked_by_state = Arc::new(AtomicBool::new(false));
        let raw_body_bytes = req.body().clone();
        let stream_sink = Arc::new(Mutex::new(StreamSinkState {
            live_head_tx: live_stream_tx,
            ..Default::default()
        }));
        let host = RequestHost {
            engine: Arc::clone(self),
            slot: Arc::clone(slot),
            raw_headers,
            raw_query,
            raw_body_bytes,
            req_body_hash,
            seq,
            explicit_id,
            client_ip,
            trusted_peer,
            tls,
            read_set: OnceLock::new(),
            read_seq: AtomicU64::new(0),
            sql_read_seq: AtomicU64::new(0),
            steps: Mutex::new(Vec::new()),
            logs: OnceLock::new(),
            shadow_mode,
            shadow_blocked_by_state: Arc::clone(&shadow_blocked_by_state),
            shadow_tx: Arc::new(Mutex::new(pre_shadow_tx)),
            branch: branch.clone(),
            executed_version: AtomicU64::new(slot.version),
            replayed_idem: Mutex::new(None),
            pending_idem_store: Mutex::new(None),
            captured_auth: Mutex::new(None),
            stream_sink: Arc::clone(&stream_sink),
        };

        let handled = slot.router.handle(&host, req, client_ip).await;
        // Close any active response stream sink so live clients receive clean EOF.
        stream_sink.lock().unwrap().close();
        let steps_out = if self.dev {
            std::mem::take(&mut *host.steps.lock().unwrap())
        } else {
            Vec::new()
        };
        let captured_auth = host.captured_auth.lock().unwrap().take();

        if let Some((stored, ver)) = host.replayed_idem.lock().unwrap().take() {
            let mut headers = http::HeaderMap::new();
            for (k, v) in stored.headers {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    http::HeaderValue::from_str(&v),
                ) {
                    headers.insert(hn, hv);
                }
            }
            headers.insert(
                "x-bebox-idempotent-replay",
                http::HeaderValue::from_static("true"),
            );
            return (
                HandledResponse {
                    status: StatusCode::from_u16(stored.status).unwrap_or(StatusCode::OK),
                    headers,
                    body: Bytes::from(stored.body),
                    disk_stream: None,
                    route: handled.route,
                    steps: steps_out,
                    read_set: ReadSet::default(),
                    logs: Vec::new(),
                    cartridge_version: ver,
                },
                shadow_blocked_by_state.load(Ordering::Acquire),
                captured_auth,
            );
        }

        let (mut resp_parts, resp_body) = handled.response.into_parts();
        let (mut body_out, disk_stream) = match resp_body {
            Body::Empty => (Bytes::new(), None),
            Body::Bytes(b) => (b, None),
            Body::Host(StaticStreamBody::Bytes(b)) => (b, None),
            Body::Host(StaticStreamBody::DiskFile { path, start, len }) => {
                (Bytes::new(), Some((path, start, len)))
            }
        };
        // When a handler used `ctx.stream.start` / `ctx.stream.write` in buffered mode (`bebox-sim`),
        // apply its streamed status, headers, and buffered bytes onto the returned `HandledResponse`.
        {
            let mut sink = stream_sink.lock().unwrap();
            if sink.started {
                if let Ok(st) = StatusCode::from_u16(sink.status) {
                    resp_parts.status = st;
                }
                for (k, v) in &sink.headers {
                    if let (Ok(hn), Ok(hv)) = (
                        http::header::HeaderName::from_bytes(k.as_bytes()),
                        http::HeaderValue::from_str(v),
                    ) {
                        resp_parts.headers.insert(hn, hv);
                    }
                }
                body_out = Bytes::from(std::mem::take(&mut sink.buffered));
            }
        }
        let exec_ver = host.executed_version.load(Ordering::Acquire);

        if !shadow_mode && let Some(pending) = host.pending_idem_store.lock().unwrap().take() {
            let status_code = resp_parts.status.as_u16();
            if status_code < 500 && !matches!(status_code, 401 | 403 | 408 | 429) {
                let mut hdr_pairs = Vec::new();
                for (k, v) in &resp_parts.headers {
                    if let Ok(s) = v.to_str() {
                        hdr_pairs.push((k.as_str().to_string(), s.to_string()));
                    }
                }
                if let Some(ref br) = branch {
                    let composite = encode_composite_key(&[
                        &pending.principal_scope,
                        &pending.method,
                        &pending.path,
                        &pending.idem_key,
                    ]);
                    let stored = BranchStoredResponse {
                        body_hash: pending.req_body_hash,
                        status: status_code,
                        headers: hdr_pairs,
                        body: body_out.to_vec(),
                    };
                    let mut idem_guard = br.idempotency.lock().unwrap();
                    let new_bytes = stored.approx_bytes(&composite);
                    let prev_bytes = idem_guard
                        .get(&composite)
                        .map_or(0, |old| old.approx_bytes(&composite));
                    let delta = new_bytes.saturating_sub(prev_bytes);
                    if self
                        .branches
                        .check_overlay_budget_for_delta(br, &self.branches_config(), delta)
                        .is_ok()
                    {
                        idem_guard.insert(composite, stored);
                        if new_bytes >= prev_bytes {
                            br.add_idempotency_bytes(new_bytes - prev_bytes);
                        } else {
                            br.idempotency_bytes
                                .fetch_sub(prev_bytes - new_bytes, Ordering::Relaxed);
                        }
                    } else {
                        tracing::warn!(
                            branch = %br.id,
                            delta,
                            "branch idempotency entry skipped: overlay budget exceeded"
                        );
                    }
                } else {
                    let row = StoredHttpRow {
                        status: status_code,
                        headers: hdr_pairs,
                        body: body_out.to_vec(),
                        stored_at_ms: self.clock.now_ms(),
                        req_body_hash: pending.req_body_hash,
                    };
                    let sys = Arc::clone(&self.system_db);
                    if let Err(e) = run_blocking_io(move || {
                        sys.put_idempotent_scoped(
                            &pending.principal_scope,
                            &pending.method,
                            &pending.path,
                            &pending.idem_key,
                            row,
                        )
                    }) {
                        tracing::warn!(
                            error = %e,
                            "failed to persist Idempotency-Key response in SystemDb"
                        );
                    }
                }
            }
        }

        let read_set_out = host
            .read_set
            .get()
            .map(|rs| rs.lock().unwrap().clone())
            .unwrap_or_default();
        let logs_out = host
            .logs
            .get()
            .map(|l| l.lock().unwrap().clone())
            .unwrap_or_default();

        (
            HandledResponse {
                status: resp_parts.status,
                headers: resp_parts.headers,
                body: body_out,
                disk_stream,
                route: handled.route,
                steps: steps_out,
                read_set: read_set_out,
                logs: logs_out,
                cartridge_version: exec_ver,
            },
            shadow_blocked_by_state.load(Ordering::Acquire),
            captured_auth,
        )
    }

    #[inline]
    pub(super) fn check_revoked_credential(
        &self,
        slot: &CartridgeSlot,
        headers: &http::HeaderMap,
        raw_query: Option<&str>,
    ) -> Option<bebox_core::RevocationRow> {
        let decoded_pairs = decode_query_pairs(raw_query);
        for cred in slot
            .compiled
            .unsworn_project
            .presented_credentials(headers, &decoded_pairs)
        {
            if let Some(row) = self.system_db.is_revoked(&cred) {
                return Some(row);
            }
        }
        for val in headers.get_all("x-api-key") {
            if let Ok(s) = val.to_str()
                && let Some(row) = self.system_db.is_revoked(s.trim())
            {
                return Some(row);
            }
        }
        for val in headers.get_all("authorization") {
            if let Ok(auth) = val.to_str() {
                let token = extract_bearer_token(auth).unwrap_or_else(|| auth.trim());
                if let Some(row) = self.system_db.is_revoked(token) {
                    return Some(row);
                }
            }
        }
        None
    }

    pub(super) fn check_revoked_auth_claims(
        &self,
        auth: &Value,
    ) -> Option<bebox_core::RevocationRow> {
        for key in ["jti", "sub", "key"] {
            if let Some(s) = auth.get(key).and_then(Value::as_str)
                && !s.is_empty()
                && let Some(row) = self.system_db.is_revoked(s)
            {
                return Some(row);
            }
            if let Some(s) = auth
                .get("claims")
                .and_then(|c| c.get(key))
                .and_then(Value::as_str)
                && !s.is_empty()
                && let Some(row) = self.system_db.is_revoked(s)
            {
                return Some(row);
            }
        }
        None
    }
}

pub(super) fn extract_bearer_token(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = rest.trim();
        (!tok.is_empty()).then_some(tok)
    } else {
        None
    }
}

fn url_decode_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn decode_query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(q) = query.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (url_decode_component(k), url_decode_component(v)),
            None => (url_decode_component(pair), String::new()),
        })
        .collect()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn presented_principal_scope(
    slot: &CartridgeSlot,
    headers: &http::HeaderMap,
    raw_query: Option<&str>,
    auth: &Value,
) -> Option<String> {
    let decoded_pairs = decode_query_pairs(raw_query);
    let creds = slot
        .compiled
        .unsworn_project
        .presented_credentials(headers, &decoded_pairs);
    if !creds.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(b"bebox-principal-cred-v1:");
        for val in creds {
            hasher.update((val.len() as u32).to_le_bytes());
            hasher.update(val.as_bytes());
        }
        return Some(bytes_to_hex(&hasher.finalize()));
    }
    if !auth.is_null()
        && let Ok(encoded) = serde_json::to_vec(auth)
    {
        let mut hasher = Sha256::new();
        hasher.update(b"bebox-principal-auth-v1:");
        hasher.update(&encoded);
        return Some(bytes_to_hex(&hasher.finalize()));
    }
    None
}

pub(super) fn json_handled_error(
    status: StatusCode,
    payload: Value,
    route: String,
    cartridge_version: u64,
) -> HandledResponse {
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "content-type",
        http::HeaderValue::from_static("application/json"),
    );
    HandledResponse {
        status,
        headers,
        body: Bytes::from(body),
        disk_stream: None,
        route,
        steps: Vec::new(),
        read_set: ReadSet::default(),
        logs: Vec::new(),
        cartridge_version,
    }
}

pub(super) fn revoked_handled_response(
    revoked: bebox_core::RevocationRow,
    route: String,
    cartridge_version: u64,
    dev: bool,
) -> HandledResponse {
    let mut resp = json_handled_error(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": "credential revoked",
            "reason": revoked.reason,
            "revoked_at_ms": revoked.revoked_at_ms,
        }),
        route,
        cartridge_version,
    );
    if dev {
        resp.steps.push("Revoked".to_string());
    }
    resp
}

pub(super) struct InflightIdemGuard {
    pub(super) engine: Arc<BeboxEngine>,
    pub(super) branch: Option<Arc<BeboxBranch>>,
    pub(super) key: String,
}

impl Drop for InflightIdemGuard {
    fn drop(&mut self) {
        if let Some(ref br) = self.branch {
            br.inflight_idem.lock().unwrap().remove(&self.key);
        } else {
            self.engine.inflight_idem.lock().unwrap().remove(&self.key);
        }
    }
}

pub(super) struct PendingIdemStore {
    pub(super) principal_scope: String,
    pub(super) method: String,
    pub(super) path: String,
    pub(super) idem_key: String,
    pub(super) req_body_hash: Vec<u8>,
}

pub(super) fn parse_json_strict_no_dup_keys(raw: &[u8]) -> Result<Value, String> {
    struct StrictVal(Value);

    impl<'de> Deserialize<'de> for StrictVal {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct StrictVisitor;

            impl<'de> serde::de::Visitor<'de> for StrictVisitor {
                type Value = StrictVal;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any valid JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Bool(v)))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Number(v.into())))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Number(v.into())))
                }

                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| StrictVal(Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite JSON float"))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::String(v.to_string())))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::String(v)))
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Null))
                }

                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(StrictVal(Value::Null))
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut vec = Vec::new();
                    while let Some(elem) = seq.next_element::<StrictVal>()? {
                        vec.push(elem.0);
                    }
                    Ok(StrictVal(Value::Array(vec)))
                }

                fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut map = Map::new();
                    while let Some(key) = map_access.next_key::<String>()? {
                        if map.contains_key(&key) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON object key `{key}` is forbidden"
                            )));
                        }
                        let val = map_access.next_value::<StrictVal>()?;
                        map.insert(key, val.0);
                    }
                    Ok(StrictVal(Value::Object(map)))
                }
            }

            deserializer.deserialize_any(StrictVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(raw);
    let v = StrictVal::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v.0)
}

pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn is_js_or_ts(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
}

#[cfg(feature = "state")]
pub(super) fn reconcile_all_mirrors(state: &AppState, sql: &AppSql, mirrors: &[SqlMirrorConfig]) {
    let target_seq = state.published_seq();
    for mirror in mirrors {
        let mirror_wm_key = format!("dimedb_mirror_seq:{}", mirror.to);
        let mirror_wm = sql.get_watermark(&mirror_wm_key).unwrap_or(0);
        // Reconcile if `[state]` has commits past this mirror's watermark (or on lag/initial sync).
        if target_seq > 0 && mirror_wm >= target_seq {
            continue;
        }
        let mut live_rows: Vec<(Value, Value)> = Vec::new();
        let mut after: Option<Value> = None;
        let mut scan_ok = true;
        loop {
            match state.list_json(&mirror.from, after.as_ref(), 500) {
                Ok(page) => {
                    if let Some(arr) = page.get("rows").and_then(Value::as_array) {
                        for entry in arr {
                            if let (Some(k), Some(r)) = (entry.get("key"), entry.get("row")) {
                                live_rows.push((k.clone(), r.clone()));
                            }
                        }
                    }
                    match page.get("next_cursor") {
                        Some(c) if !c.is_null() => after = Some(c.clone()),
                        _ => break,
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        table = %mirror.from,
                        error = %e,
                        "failed scanning [state] table for [sql] mirror backfill"
                    );
                    scan_ok = false;
                    break;
                }
            }
        }
        if scan_ok
            && (!live_rows.is_empty() || target_seq > 0)
            && let Err(e) = sql.reconcile_mirror_table(mirror, &live_rows, target_seq)
        {
            tracing::warn!(
                to = %mirror.to,
                error = %e,
                "failed reconciling [state] -> [sql] mirror"
            );
        }
    }
}

/// Suspension reason captured when a `[[workflow]]` handler calls `sleep` or `waitEvent`.
#[derive(Debug, Clone)]
pub(crate) enum WorkflowSuspend {
    Sleep { wake_at_ms: u64 },
    WaitEvent { event: String, deadline_ms: u64 },
}

/// Outcome of invoking a background `[[job]]`, `[[cron]]`, or `[[workflow]]` handler.
#[derive(Debug)]
pub(crate) enum BackgroundOutcome {
    Completed(HandlerResponse),
    Suspended(WorkflowSuspend),
}

impl BeboxEngine {
    pub(crate) fn slot_for_version(&self, version: u64) -> Arc<CartridgeSlot> {
        let snap = self.generations.load();
        snap.slots
            .get(&version)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&snap.active_slot))
    }

    /// Generates a deterministic-under-`bebox-sim` unique identifier with `prefix`.
    pub(crate) fn next_unique_id(&self, prefix: &str) -> String {
        let now = self.clock.now_ms();
        let r = self.rng.next_u64();
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}_{now:013x}_{r:016x}_{seq:x}")
    }

    /// Enqueues a durable background job on the active Cartridge generation.
    pub fn enqueue_job(
        &self,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        let slot = self.active_slot();
        self.enqueue_job_for_slot(&slot, queue, payload, delay_ms, dedupe_key)
    }

    pub(crate) fn enqueue_job_for_slot(
        &self,
        slot: &CartridgeSlot,
        queue: &str,
        payload: &Value,
        delay_ms: u64,
        dedupe_key: Option<&str>,
    ) -> Result<Value, String> {
        let jcfg = slot
            .compiled
            .jobs
            .iter()
            .find(|j| j.name == queue)
            .ok_or_else(|| format!("unknown `[[job]]` queue `{queue}`"))?;
        let now_ms = self.clock.now_ms();
        let run_at_ms = now_ms.saturating_add(delay_ms);
        let id = self.next_unique_id("job");
        let payload_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        let row = JobRow {
            id,
            queue: queue.to_string(),
            payload: payload_bytes,
            status: JobStatus::Pending,
            run_at_ms,
            attempts: 0,
            max_retries: jcfg.max_retries,
            backoff_ms: jcfg.backoff_ms,
            max_backoff_ms: jcfg.max_backoff_ms,
            lease_until_ms: 0,
            dedupe_key: dedupe_key.map(str::to_string),
            cartridge_version: slot.version,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            last_error: None,
            result: None,
        };
        let (final_id, deduplicated) = run_blocking_io(|| self.system_db.enqueue_job(row))?;
        Ok(json!({
            "id": final_id,
            "queue": queue,
            "run_at_ms": run_at_ms,
            "deduplicated": deduplicated,
        }))
    }

    /// Flushes committed `[sql]` `__bebox_outbox` entries into `SystemDb` idempotently
    /// and removes the drained rows from `__bebox_outbox`.
    pub(crate) fn flush_outbox_entries(&self, entries: &[OutboxEntry]) -> Result<usize, String> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut drained_ids = Vec::with_capacity(entries.len());
        for entry in entries {
            let slot = self.slot_for_version(entry.cartridge_version);
            let Some(jcfg) = slot.compiled.jobs.iter().find(|j| j.name == entry.queue) else {
                tracing::warn!(
                    queue = %entry.queue,
                    outbox_id = %entry.id,
                    "retaining outbox entry for unknown [[job]] queue (may be registered after deploy/rollback)"
                );
                continue;
            };
            let payload_bytes = serde_json::to_vec(&entry.payload).map_err(|e| e.to_string())?;
            let row = JobRow {
                id: entry.id.clone(),
                queue: entry.queue.clone(),
                payload: payload_bytes,
                status: JobStatus::Pending,
                run_at_ms: entry.run_at_ms,
                attempts: 0,
                max_retries: jcfg.max_retries,
                backoff_ms: jcfg.backoff_ms,
                max_backoff_ms: jcfg.max_backoff_ms,
                lease_until_ms: 0,
                dedupe_key: entry.dedupe_key.clone().or_else(|| Some(entry.id.clone())),
                cartridge_version: entry.cartridge_version,
                created_at_ms: entry.created_at_ms,
                updated_at_ms: entry.created_at_ms,
                last_error: None,
                result: None,
            };
            let _ = run_blocking_io(|| self.system_db.enqueue_job(row))?;
            drained_ids.push(entry.id.clone());
        }
        if let Some(ref app_sql) = self.sql {
            let rep = self.sql_replicator().map(|r| r.as_ref());
            let _ = run_blocking_io(|| app_sql.delete_outbox(&drained_ids, rep));
        }
        Ok(drained_ids.len())
    }

    /// Scans `[sql]` `__bebox_outbox` for any committed-but-unflushed transactional outbox
    /// jobs (e.g. after a crash right between SQL commit and `SystemDb` enqueue) and flushes them.
    pub fn drain_sql_outbox(&self) -> Result<usize, String> {
        let Some(ref app_sql) = self.sql else {
            return Ok(0);
        };
        let entries = run_blocking_io(|| app_sql.list_outbox(128))?;
        self.flush_outbox_entries(&entries)
    }

    /// Starts a durable `[[workflow]]` run on the active Cartridge generation.
    pub fn start_workflow(
        &self,
        name: &str,
        input: &Value,
        run_id: Option<&str>,
    ) -> Result<Value, String> {
        let slot = self.active_slot();
        self.start_workflow_for_slot(&slot, name, input, run_id)
    }

    pub(crate) fn start_workflow_for_slot(
        &self,
        slot: &CartridgeSlot,
        name: &str,
        input: &Value,
        run_id: Option<&str>,
    ) -> Result<Value, String> {
        let wcfg = slot
            .compiled
            .workflows
            .iter()
            .find(|w| w.name == name)
            .ok_or_else(|| format!("unknown `[[workflow]]` `{name}`"))?;
        let now_ms = self.clock.now_ms();
        let id = match run_id.filter(|s| !s.is_empty()) {
            Some(custom) => custom.to_string(),
            None => self.next_unique_id("wf"),
        };
        let input_bytes = serde_json::to_vec(input).map_err(|e| e.to_string())?;
        let row = WorkflowRow {
            id,
            name: name.to_string(),
            input: input_bytes,
            status: WorkflowStatus::Running,
            wake_at_ms: now_ms,
            waiting_event: None,
            attempts: 0,
            max_retries: wcfg.max_retries,
            backoff_ms: wcfg.backoff_ms,
            max_backoff_ms: wcfg.max_backoff_ms,
            lease_until_ms: 0,
            cartridge_version: slot.version,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            output: None,
            last_error: None,
        };
        let (final_id, created) = run_blocking_io(|| self.system_db.start_workflow(row))?;
        Ok(json!({
            "id": final_id,
            "name": name,
            "created": created,
            "cartridge_version": slot.version,
        }))
    }

    /// Delivers an external signal event to a durable workflow (buffering it if the workflow
    /// has not reached `waitEvent` yet, or waking it immediately if it is currently waiting).
    pub fn signal_workflow(
        &self,
        workflow_id: &str,
        event: &str,
        payload: &Value,
    ) -> Result<Value, String> {
        let now_ms = self.clock.now_ms();
        let exists = run_blocking_io(|| {
            self.system_db
                .signal_workflow(workflow_id, event, payload, now_ms)
        })?;
        Ok(json!({
            "delivered": true,
            "workflow_id": workflow_id,
            "event": event,
            "workflow_exists": exists,
        }))
    }

    /// Executes a `[[job]]`, `[[cron]]`, or `[[workflow]]` handler on the specified `CartridgeSlot`.
    pub(crate) fn invoke_background_handler(
        self: &Arc<Self>,
        slot: &Arc<CartridgeSlot>,
        handler_raw: &str,
        req: &HandlerRequest,
        journal_scope: Option<String>,
        workflow_id: Option<String>,
        exec_timeout_ms: Option<u64>,
    ) -> Result<BackgroundOutcome, String> {
        let (file, export) = split_handler_ref(handler_raw)?;
        let href = HandlerRef {
            raw: handler_raw.to_string(),
            file,
            name: Some(export),
            runtime: String::new(),
        };
        let workflow_suspend = Arc::new(Mutex::new(None));
        let shadow_blocked = Arc::new(AtomicBool::new(false));
        let cap_host: Arc<dyn BoxHost> = Arc::new(RequestCapHost {
            engine: Arc::clone(self),
            slot: Arc::clone(slot),
            request_id: req.request_id.clone(),
            journal_scope,
            ephemeral_journal: Arc::new(Mutex::new(BTreeMap::new())),
            call_depth: 0,
            read_set: Arc::new(Mutex::new(ReadSet::default())),
            logs: Arc::new(Mutex::new(Vec::new())),
            shadow_mode: false,
            shadow_blocked_by_state: Arc::clone(&shadow_blocked),
            open_txs: Mutex::new(BTreeMap::new()),
            staged_outbox: Mutex::new(BTreeMap::new()),
            shadow_tx: Arc::new(Mutex::new(None)),
            shadow_tx_checkpoints: Mutex::new(BTreeMap::new()),
            next_tx_id: AtomicU64::new(1),
            branch: None,
            workflow_id,
            workflow_suspend: Arc::clone(&workflow_suspend),
            open_outbound_streams: Mutex::new(BTreeMap::new()),
            next_outbound_stream_id: AtomicU64::new(1),
            stream_sink: None,
            ws_conn_id: None,
            exec_timeout_ms,
        });

        let res = slot.dispatch_handler_sync(
            &href,
            req,
            cap_host,
            &self.native,
            &self.pku,
            false,
            true,
            None,
            &shadow_blocked,
            exec_timeout_ms,
        );

        // If `workflow.sleep` or `workflow.waitEvent` recorded a durable suspension, return it
        // cleanly regardless of the sentinel exception used to unwind the guest VM.
        if let Some(suspend) = workflow_suspend.lock().unwrap().take() {
            return Ok(BackgroundOutcome::Suspended(suspend));
        }

        match res {
            Ok(resp) => Ok(BackgroundOutcome::Completed(resp)),
            Err(e) => Err(e.to_string()),
        }
    }
}
