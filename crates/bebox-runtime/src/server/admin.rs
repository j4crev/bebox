//! Authenticated `/_bebox/*` admin control plane, branch management, and Raft leader forwarding.

use std::net::IpAddr;
use std::sync::Arc;
#[cfg(feature = "cluster")]
use std::time::Duration;

use bebox_abi::{Cartridge, CartridgeOp};
use bytes::Bytes;
use http::StatusCode;
#[cfg(feature = "cluster")]
use http_body_util::Full;
use http_body_util::{BodyExt, LengthLimitError, Limited};

use super::{BoxBody, ServerState, full_body, json_resp};
#[cfg(feature = "tls")]
use crate::acme::AcmeRenewalOutcome;
#[cfg(feature = "cluster")]
use crate::branch::BranchManager;
use crate::branch::{CreateBranchRequest, decode_base64};
use crate::engine::BeboxEngine;
#[cfg(feature = "cluster")]
use crate::outbound::HttpsClient;

pub(crate) fn public_health_payload() -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "status": "ok",
    })
}

pub(crate) fn admin_health_payload(engine: &BeboxEngine) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "status": "ok",
        "app": engine.compiled().app.name,
        "active_version": engine.active_version(),
        "bebox_version": crate::BEBOX_VERSION,
    })
}

pub(super) async fn serve_admin_incoming(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    dedicated_admin_port: bool,
) -> http::Response<BoxBody> {
    let (parts, incoming) = req.into_parts();
    let body_bytes = match Limited::new(incoming, 64 * 1024 * 1024).collect().await {
        Ok(c) => c.to_bytes(),
        Err(err) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                return json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    serde_json::json!({ "error": "admin request body exceeds 64 MiB limit" }),
                );
            }
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "failed to read admin request body" }),
            );
        }
    };
    serve_admin(
        state,
        http::Request::from_parts(parts, body_bytes),
        peer_ip,
        dedicated_admin_port,
    )
    .await
}

pub(super) async fn serve_admin(
    state: Arc<ServerState>,
    req: http::Request<Bytes>,
    peer_ip: IpAddr,
    dedicated_admin_port: bool,
) -> http::Response<BoxBody> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    #[cfg(feature = "cluster")]
    let now_secs = state.engine.clock.now_ms() / 1000;
    #[cfg(feature = "cluster")]
    let has_fwd_sig = req.headers().contains_key("x-bebox-forwarded-sig");
    let check_ip = peer_ip;

    if path == "/_bebox/health"
        && (req.method() == http::Method::GET || req.method() == http::Method::HEAD)
    {
        #[cfg(feature = "cluster")]
        let degraded = state.cluster.as_ref().is_some_and(|c| c.has_apply_failed());
        #[cfg(not(feature = "cluster"))]
        let degraded = false;
        let status = if degraded {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        let is_admin = state
            .engine
            .verify_admin_request_on_port(req.headers(), check_ip, dedicated_admin_port)
            .is_ok();
        let mut payload = if is_admin {
            admin_health_payload(&state.engine)
        } else {
            public_health_payload()
        };
        if degraded {
            payload["ok"] = serde_json::json!(false);
            payload["status"] = serde_json::json!("degraded");
            if is_admin {
                payload["cluster_apply_failed"] = serde_json::json!(true);
            }
        }
        if req.method() == http::Method::HEAD {
            return http::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(full_body(Bytes::new()))
                .unwrap();
        }
        return json_resp(status, payload);
    }

    if let Err((status, msg)) =
        state
            .engine
            .verify_admin_request_on_port(req.headers(), check_ip, dedicated_admin_port)
    {
        return json_resp(status, serde_json::json!({ "error": msg }));
    }

    let method = req.method().clone();
    let headers_clone = req.headers().clone();
    let allow_looser = query.contains("allow_looser=true")
        || headers_clone
            .get("x-bebox-allow-looser")
            .and_then(|v| v.to_str().ok())
            == Some("true");

    if path == "/_bebox/metrics" && method == http::Method::GET {
        let backup_status = state.backup.as_ref().map(|m| m.status());
        #[cfg(feature = "cluster")]
        let cluster_status = state.cluster.as_ref().map(|c| {
            (
                c.node_id(),
                state.engine.is_cluster_leader(),
                c.is_split_leader(),
            )
        });
        #[cfg(not(feature = "cluster"))]
        let cluster_status = None;
        let body = state
            .engine
            .render_prometheus_metrics(backup_status.as_ref(), cluster_status);
        return http::Response::builder()
            .status(StatusCode::OK)
            .header(
                http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .body(full_body(Bytes::from(body)))
            .unwrap();
    }

    if path == "/_bebox/status" && method == http::Method::GET {
        #[cfg(feature = "cluster")]
        let cluster_info = state.cluster.as_ref().map(|c| {
            serde_json::json!({
                "node_id": c.node_id(),
                "role": format!("{:?}", c.role()),
                "leader_id": c.leader_id(),
                "state_role": c.state_role().map(|r| format!("{r:?}")),
                "state_leader_id": c.state_leader_id(),
                "sql_role": c.sql_role().map(|r| format!("{r:?}")),
                "sql_leader_id": c.sql_leader_id(),
                "apply_failed": c.has_apply_failed(),
            })
        });
        #[cfg(not(feature = "cluster"))]
        let cluster_info = serde_json::Value::Null;

        let now_ms = state.engine.clock.now_ms();
        return json_resp(
            StatusCode::OK,
            serde_json::json!({
                "app": state.engine.compiled().app.name,
                "active_version": state.engine.active_version(),
                "bebox_version": crate::BEBOX_VERSION,
                "shadow_version": state.engine.shadow_version(),
                "loaded_versions": state.engine.loaded_versions(),
                "pku_hw": state.engine.pku.status().hardware_enabled,
                "active_branches": state.engine.branches.active_count(now_ms),
                "branch_overlay_bytes": state.engine.branches.total_overlay_bytes(),
                "cluster": cluster_info,
            }),
        );
    }

    let body_bytes = req.into_body();

    #[cfg(feature = "cluster")]
    let verified_forward_ip = if has_fwd_sig {
        let Some(cluster) = state.cluster.as_ref() else {
            return json_resp(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "error": "unexpected forwarded admin header" }),
            );
        };
        let Some(ip) = cluster.verify_admin_forward(
            "admin",
            method.as_str(),
            &path,
            &query,
            &headers_clone,
            &body_bytes,
            now_secs,
        ) else {
            return json_resp(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "error": "invalid or replayed forwarded admin signature" }),
            );
        };
        Some(ip)
    } else {
        None
    };
    #[cfg(feature = "cluster")]
    let check_ip = verified_forward_ip.unwrap_or(check_ip);

    // Ephemeral CoW Branches admin endpoints (`/_bebox/branches*`) are node-local so
    // any cluster node can fork and host isolated branches horizontally. Operations
    // naming a branch owned by another peer (`n{id}_{hex}`) transparently forward there.
    if path == "/_bebox/branches" || path.starts_with("/_bebox/branches/") {
        return serve_branch_admin(
            &state,
            &path,
            &query,
            &method,
            &headers_clone,
            check_ip,
            #[cfg(feature = "cluster")]
            verified_forward_ip.is_some(),
            #[cfg(feature = "cluster")]
            now_secs,
            body_bytes,
        )
        .await;
    }

    // Keep `/_bebox/tls/*` strictly node-local (each node owns its own TLS certificate).
    let is_node_local_admin = path.starts_with("/_bebox/tls/");

    // If clustered and this node is a follower, transparently forward mutating admin calls to leader.
    #[cfg(feature = "cluster")]
    if !is_node_local_admin
        && let Some(cluster) = &state.cluster
        && cluster.forward_to_leader()
        && verified_forward_ip.is_none()
        && let Some(leader_url) = cluster.leader_url()
    {
        let sig = cluster.sign_admin_forward(
            "admin",
            method.as_str(),
            &path,
            &query,
            check_ip,
            &body_bytes,
            now_secs,
        );
        return forward_http_to_leader(
            &state.client,
            &leader_url,
            &path,
            &query,
            &method,
            &headers_clone,
            check_ip,
            sig.as_ref()
                .map(|(ts, nonce, s)| (ts.as_str(), Some(nonce.as_str()), s.as_str())),
            body_bytes,
        )
        .await;
    }
    let _ = is_node_local_admin;

    if path == "/_bebox/deploy" && method == http::Method::POST {
        let op = match CartridgeOp::from_bytes(&body_bytes)
            .or_else(|_| Cartridge::from_bytes(&body_bytes).map(CartridgeOp::Deploy))
        {
            Ok(o) => o,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
        };
        return execute_cartridge_op(&state, op, allow_looser);
    }

    if let Some(ver_str) = path.strip_prefix("/_bebox/rollback/")
        && method == http::Method::POST
        && let Ok(version) = ver_str.parse::<u64>()
    {
        return execute_cartridge_op(&state, CartridgeOp::Activate { version }, allow_looser);
    }

    if let Some(arg) = path.strip_prefix("/_bebox/shadow/")
        && method == http::Method::POST
    {
        let version = if arg == "off" || arg == "none" {
            None
        } else if let Ok(v) = arg.parse::<u64>() {
            Some(v)
        } else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "expected version number or `off`" }),
            );
        };
        return execute_cartridge_op(&state, CartridgeOp::SetShadow { version }, true);
    }

    if path == "/_bebox/revoke" && method == http::Method::POST {
        let v: serde_json::Value = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                );
            }
        };
        let Some(key) = v.get("key").and_then(|x| x.as_str()) else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "missing `key`" }),
            );
        };
        let reason = v
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("revoked via admin API");
        return match state
            .engine
            .system_db
            .revoke_key(key, state.engine.clock.now_ms(), reason)
        {
            Ok(()) => json_resp(StatusCode::OK, serde_json::json!({ "revoked": key })),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": e }),
            ),
        };
    }

    if path == "/_bebox/unrevoke" && method == http::Method::POST {
        let v: serde_json::Value = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                );
            }
        };
        let Some(key) = v.get("key").and_then(|x| x.as_str()) else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "missing `key`" }),
            );
        };
        return match state.engine.system_db.unrevoke_key(key) {
            Ok(()) => json_resp(StatusCode::OK, serde_json::json!({ "unrevoked": key })),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": e }),
            ),
        };
    }

    if path == "/_bebox/jobs" && method == http::Method::GET {
        let jobs: Vec<serde_json::Value> = state
            .engine
            .system_db
            .list_jobs(None, None)
            .into_iter()
            .map(|j| j.to_json())
            .collect();
        return json_resp(StatusCode::OK, serde_json::json!({ "jobs": jobs }));
    }

    if let Some(rest) = path.strip_prefix("/_bebox/jobs/")
        && method == http::Method::POST
    {
        if let Some(id) = rest.strip_suffix("/retry") {
            let now = state.engine.clock.now_ms();
            return match state.engine.system_db.retry_dead_job(id, now) {
                Ok(retried) => json_resp(
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "retried": retried }),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e }),
                ),
            };
        }
        if let Some(id) = rest.strip_suffix("/cancel") {
            let now = state.engine.clock.now_ms();
            return match state.engine.system_db.cancel_job(id, now) {
                Ok(cancelled) => json_resp(
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "cancelled": cancelled }),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e }),
                ),
            };
        }
    }

    if path == "/_bebox/crons" && method == http::Method::GET {
        let compiled = state.engine.compiled();
        let states = state.engine.system_db.list_cron_states();
        let crons: Vec<serde_json::Value> = compiled
            .crons
            .iter()
            .map(|c| {
                let st = states.iter().find(|s| s.name == c.name);
                serde_json::json!({
                    "name": c.name,
                    "schedule": c.schedule,
                    "enabled": c.enabled,
                    "misfire": c.misfire,
                    "handler": c.handler,
                    "job": c.job,
                    "workflow": c.workflow,
                    "state": st,
                })
            })
            .collect();
        return json_resp(StatusCode::OK, serde_json::json!({ "crons": crons }));
    }

    if path == "/_bebox/workflows" && method == http::Method::GET {
        let workflows: Vec<serde_json::Value> = state
            .engine
            .system_db
            .list_workflows(None, None)
            .into_iter()
            .map(|w| w.to_json())
            .collect();
        return json_resp(
            StatusCode::OK,
            serde_json::json!({ "workflows": workflows }),
        );
    }

    if let Some(rest) = path.strip_prefix("/_bebox/workflows/")
        && method == http::Method::POST
    {
        if let Some(id) = rest.strip_suffix("/signal") {
            let v: serde_json::Value = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let Some(event) = v.get("event").and_then(|x| x.as_str()) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "missing `event`" }),
                );
            };
            let payload = v.get("payload").cloned().unwrap_or(serde_json::Value::Null);
            return match state.engine.signal_workflow(id, event, &payload) {
                Ok(res) => json_resp(StatusCode::OK, res),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e }),
                ),
            };
        }
        if let Some(id) = rest.strip_suffix("/cancel") {
            let now = state.engine.clock.now_ms();
            return match state.engine.system_db.cancel_workflow(id, now) {
                Ok(cancelled) => json_resp(
                    StatusCode::OK,
                    serde_json::json!({ "id": id, "cancelled": cancelled }),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e }),
                ),
            };
        }
    }

    if path == "/_bebox/backup/status" && method == http::Method::GET {
        return match &state.backup {
            Some(mgr) => json_resp(StatusCode::OK, serde_json::json!(mgr.status())),
            None => json_resp(StatusCode::OK, serde_json::json!({ "enabled": false })),
        };
    }

    if path == "/_bebox/backup/now" && method == http::Method::POST {
        let Some(ref mgr) = state.backup else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "`[backup]` is not configured or enabled in bebox.toml" }),
            );
        };
        let mgr_clone = Arc::clone(mgr);
        let res = tokio::task::spawn_blocking(move || mgr_clone.take_snapshot_now()).await;
        return match res {
            Ok(Ok((meta, pruned))) => json_resp(
                StatusCode::OK,
                serde_json::json!({ "snapshot": meta, "pruned_snapshots": pruned }),
            ),
            Ok(Err(e)) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": e }),
            ),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": e.to_string() }),
            ),
        };
    }

    if path == "/_bebox/tls/status" && method == http::Method::GET {
        #[cfg(feature = "tls")]
        {
            return match &state.acme_manager {
                Some(mgr) => json_resp(StatusCode::OK, serde_json::json!(mgr.status())),
                None => json_resp(
                    StatusCode::OK,
                    serde_json::json!({ "tls_enabled": false, "acme_enabled": false }),
                ),
            };
        }
        #[cfg(not(feature = "tls"))]
        {
            return json_resp(
                StatusCode::OK,
                serde_json::json!({ "tls_enabled": false, "acme_enabled": false }),
            );
        }
    }

    if path == "/_bebox/tls/renew" && method == http::Method::POST {
        #[cfg(feature = "tls")]
        {
            let Some(ref mgr) = state.acme_manager else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "`[tls]` is not configured or enabled in bebox.toml" }),
                );
            };
            return match mgr.check_and_renew(true).await {
                Ok(AcmeRenewalOutcome::Issued { not_after_unix }) => json_resp(
                    StatusCode::OK,
                    serde_json::json!({
                        "outcome": "issued",
                        "not_after_unix": not_after_unix,
                        "status": mgr.status(),
                    }),
                ),
                Ok(AcmeRenewalOutcome::StillValid { not_after_unix }) => json_resp(
                    StatusCode::OK,
                    serde_json::json!({
                        "outcome": "still_valid",
                        "not_after_unix": not_after_unix,
                        "status": mgr.status(),
                    }),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e, "status": mgr.status() }),
                ),
            };
        }
        #[cfg(not(feature = "tls"))]
        {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "TLS feature is disabled in this binary" }),
            );
        }
    }

    json_resp(
        StatusCode::NOT_FOUND,
        serde_json::json!({ "error": format!("unknown admin endpoint `{path}`") }),
    )
}

#[allow(clippy::too_many_arguments)]
async fn serve_branch_admin(
    state: &ServerState,
    path: &str,
    query: &str,
    method: &http::Method,
    headers: &http::HeaderMap,
    check_ip: IpAddr,
    #[cfg(feature = "cluster")] already_forwarded: bool,
    #[cfg(feature = "cluster")] now_secs: u64,
    body_bytes: Bytes,
) -> http::Response<BoxBody> {
    #[cfg(not(feature = "cluster"))]
    let _ = (query, check_ip);

    // `POST /_bebox/branches`: create 1 or N ephemeral branches on this node.
    if path == "/_bebox/branches" && *method == http::Method::POST {
        let req: CreateBranchRequest = if body_bytes.is_empty() {
            CreateBranchRequest {
                count: 1,
                ..Default::default()
            }
        } else {
            match serde_json::from_slice(&body_bytes) {
                Ok(r) => r,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            }
        };

        // If `from_branch` belongs to another cluster peer, forward creation to that peer.
        #[cfg(feature = "cluster")]
        if !already_forwarded
            && let Some(ref pid) = req.from_branch
            && let Some(cluster) = &state.cluster
            && let Some(owner_id) = BranchManager::parse_owner_node_id(pid)
            && let Some(peer_url) = cluster.peer_url(owner_id)
        {
            let sig = cluster.sign_admin_forward(
                "admin",
                method.as_str(),
                path,
                query,
                check_ip,
                &body_bytes,
                now_secs,
            );
            return forward_http_to_leader(
                &state.client,
                &peer_url,
                path,
                query,
                method,
                headers,
                check_ip,
                sig.as_ref()
                    .map(|(ts, nonce, s)| (ts.as_str(), Some(nonce.as_str()), s.as_str())),
                body_bytes,
            )
            .await;
        }

        let eng = Arc::clone(&state.engine);
        let res = tokio::task::spawn_blocking(move || eng.create_branches(req)).await;
        return match res {
            Ok(Ok(branches)) => {
                if branches.len() == 1 {
                    json_resp(
                        StatusCode::CREATED,
                        serde_json::json!({
                            "branch": branches[0],
                            "branches": branches,
                        }),
                    )
                } else {
                    json_resp(
                        StatusCode::CREATED,
                        serde_json::json!({
                            "count": branches.len(),
                            "branches": branches,
                        }),
                    )
                }
            }
            Ok(Err(e)) => json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
            Err(e) => json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": e.to_string() }),
            ),
        };
    }

    // `GET /_bebox/branches`: list active branches hosted on this node.
    if path == "/_bebox/branches" && *method == http::Method::GET {
        let now_ms = state.engine.clock.now_ms();
        let branches = state.engine.branches.list(now_ms);
        let total_overlay_bytes = state.engine.branches.total_overlay_bytes();
        return json_resp(
            StatusCode::OK,
            serde_json::json!({
                "active": branches.len(),
                "total_overlay_bytes": total_overlay_bytes,
                "branches": branches,
            }),
        );
    }

    // Per-branch endpoints: `/_bebox/branches/{id}[/diff|/cartridge|/advance-clock]`
    let Some(rest) = path.strip_prefix("/_bebox/branches/") else {
        return json_resp(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": format!("unknown branch endpoint `{path}`") }),
        );
    };
    let (branch_id, sub) = match rest.split_once('/') {
        Some((id, s)) => (id, Some(s)),
        None => (rest, None),
    };
    if branch_id.is_empty() {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "missing branch id" }),
        );
    }

    // Transparent peer forwarding if this branch lives on another cluster node.
    #[cfg(feature = "cluster")]
    if !already_forwarded
        && let Some(cluster) = &state.cluster
        && let Some(owner_id) = BranchManager::parse_owner_node_id(branch_id)
        && let Some(peer_url) = cluster.peer_url(owner_id)
    {
        let sig = cluster.sign_admin_forward(
            "admin",
            method.as_str(),
            path,
            query,
            check_ip,
            &body_bytes,
            now_secs,
        );
        return forward_http_to_leader(
            &state.client,
            &peer_url,
            path,
            query,
            method,
            headers,
            check_ip,
            sig.as_ref()
                .map(|(ts, nonce, s)| (ts.as_str(), Some(nonce.as_str()), s.as_str())),
            body_bytes,
        )
        .await;
    }

    let now_ms = state.engine.clock.now_ms();
    match (sub, method) {
        (None, &http::Method::GET) => match state.engine.branches.get(branch_id, now_ms) {
            Some(br) => json_resp(StatusCode::OK, serde_json::json!(br.summary(false))),
            None => json_resp(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": format!("branch `{branch_id}` not found or expired") }),
            ),
        },
        (None, &http::Method::DELETE) => match state.engine.branches.remove(branch_id) {
            Some(_) => json_resp(StatusCode::OK, serde_json::json!({ "deleted": branch_id })),
            None => json_resp(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": format!("branch `{branch_id}` not found or expired") }),
            ),
        },
        (Some("diff"), &http::Method::GET) => match state.engine.branches.get(branch_id, now_ms) {
            Some(br) => match br.diff_json() {
                Ok(diff) => json_resp(StatusCode::OK, diff),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e }),
                ),
            },
            None => json_resp(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": format!("branch `{branch_id}` not found or expired") }),
            ),
        },
        (Some("advance-clock"), &http::Method::POST) => {
            let Some(br) = state.engine.branches.get(branch_id, now_ms) else {
                return json_resp(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({ "error": format!("branch `{branch_id}` not found or expired") }),
                );
            };
            let v: serde_json::Value = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let Some(delta_ms) = v.get("delta_ms").and_then(|x| x.as_i64()) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "missing integer `delta_ms`" }),
                );
            };
            let offset = br.advance_clock(delta_ms);
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "id": branch_id,
                    "clock_offset_ms": offset,
                    "now_ms": br.now_ms(state.engine.clock.as_ref()),
                }),
            )
        }
        (Some("cartridge"), &http::Method::POST) => {
            let is_json = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|ct| ct.to_ascii_lowercase().contains("json"))
                .unwrap_or_else(|| body_bytes.first() == Some(&b'{'));
            let (raw_cart, files, allow_breaking) = if is_json {
                #[derive(serde::Deserialize, Default)]
                struct UpdateCartReq {
                    #[serde(default)]
                    cartridge_base64: Option<String>,
                    #[serde(default)]
                    files: std::collections::BTreeMap<String, String>,
                    #[serde(default)]
                    allow_breaking_ddl: bool,
                }
                let parsed: UpdateCartReq = match serde_json::from_slice(&body_bytes) {
                    Ok(p) => p,
                    Err(e) => {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                        );
                    }
                };
                let cart_bytes = match parsed.cartridge_base64 {
                    Some(b64) => match decode_base64(&b64) {
                        Ok(b) => Some(b),
                        Err(e) => {
                            return json_resp(
                                StatusCode::BAD_REQUEST,
                                serde_json::json!({ "error": e }),
                            );
                        }
                    },
                    None => None,
                };
                (cart_bytes, parsed.files, parsed.allow_breaking_ddl)
            } else {
                (
                    Some(body_bytes.to_vec()),
                    std::collections::BTreeMap::new(),
                    false,
                )
            };

            let eng = Arc::clone(&state.engine);
            let bid = branch_id.to_string();
            let res = tokio::task::spawn_blocking(move || {
                eng.update_branch_cartridge(&bid, raw_cart.as_deref(), &files, allow_breaking)
            })
            .await;
            match res {
                Ok(Ok(summary)) => json_resp(StatusCode::OK, serde_json::json!(summary)),
                Ok(Err(e)) => {
                    let status = if e.contains("not found or expired") {
                        StatusCode::NOT_FOUND
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    json_resp(status, serde_json::json!({ "error": e }))
                }
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": e.to_string() }),
                ),
            }
        }
        (Some("promote"), &http::Method::POST) => {
            let Some(br) = state.engine.branches.get(branch_id, now_ms) else {
                return json_resp(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({ "error": format!("branch `{branch_id}` not found or expired") }),
                );
            };
            #[derive(serde::Deserialize, Default)]
            struct PromoteReq {
                #[serde(default)]
                target: Option<String>,
                #[serde(default)]
                allow_looser: bool,
                #[serde(default)]
                delete_branch: bool,
            }
            let parsed: PromoteReq = if body_bytes.is_empty() {
                PromoteReq::default()
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(p) => p,
                    Err(e) => {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                        );
                    }
                }
            };
            let target = parsed
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("live");
            if target != "live" && target != "shadow" {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid promote target `{target}` (expected `live` or `shadow`)") }),
                );
            }
            let allow_looser = parsed.allow_looser
                || query.contains("allow_looser=true")
                || headers
                    .get("x-bebox-allow-looser")
                    .and_then(|v| v.to_str().ok())
                    == Some("true");

            let Some(mut candidate) = br.candidate_cartridge() else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({
                        "error": format!(
                            "branch `{branch_id}` does not have a candidate Cartridge to promote (attach one via `cartridge_base64`/`files` on branch create or `POST /_bebox/branches/{branch_id}/cartridge`)"
                        )
                    }),
                );
            };

            let version = state.engine.next_cartridge_version();
            candidate.manifest.version = version;
            candidate.manifest.created_at_ms = now_ms;

            let primary_op = if target == "shadow" {
                CartridgeOp::Stage(candidate)
            } else {
                CartridgeOp::Deploy(candidate)
            };

            // Verify policy & SQL schema safety before committing or forwarding.
            if let Err(e) = state.engine.check_op_safety(&primary_op, allow_looser) {
                return json_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    serde_json::json!({ "error": e }),
                );
            }

            // If this branch lives on a cluster follower, forward the packed CartridgeOp
            // to the System/Cartridge Raft leader's `/_bebox/deploy` (and `/_bebox/shadow/{v}`).
            #[cfg(feature = "cluster")]
            if let Some(cluster) = &state.cluster
                && cluster.forward_to_leader()
                && let Some(leader_url) = cluster.leader_url()
            {
                let op_bytes = match primary_op.to_bytes() {
                    Ok(b) => Bytes::from(b),
                    Err(e) => {
                        return json_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            serde_json::json!({ "error": e }),
                        );
                    }
                };
                let deploy_q = if allow_looser {
                    "allow_looser=true"
                } else {
                    ""
                };
                let sig = cluster.sign_admin_forward(
                    "admin",
                    "POST",
                    "/_bebox/deploy",
                    deploy_q,
                    check_ip,
                    &op_bytes,
                    now_secs,
                );
                let resp = forward_http_to_leader(
                    &state.client,
                    &leader_url,
                    "/_bebox/deploy",
                    deploy_q,
                    &http::Method::POST,
                    headers,
                    check_ip,
                    sig.as_ref()
                        .map(|(ts, nonce, s)| (ts.as_str(), Some(nonce.as_str()), s.as_str())),
                    op_bytes,
                )
                .await;
                if !resp.status().is_success() {
                    return resp;
                }
                if target == "shadow" {
                    let shadow_path = format!("/_bebox/shadow/{version}");
                    let ssig = cluster.sign_admin_forward(
                        "admin",
                        "POST",
                        &shadow_path,
                        "",
                        check_ip,
                        &[],
                        now_secs,
                    );
                    let sresp = forward_http_to_leader(
                        &state.client,
                        &leader_url,
                        &shadow_path,
                        "",
                        &http::Method::POST,
                        headers,
                        check_ip,
                        ssig.as_ref()
                            .map(|(ts, nonce, s)| (ts.as_str(), Some(nonce.as_str()), s.as_str())),
                        Bytes::new(),
                    )
                    .await;
                    if !sresp.status().is_success() {
                        return sresp;
                    }
                }
                if parsed.delete_branch {
                    let _ = state.engine.branches.remove(branch_id);
                }
                return json_resp(
                    StatusCode::OK,
                    serde_json::json!({
                        "promoted": true,
                        "replicated": true,
                        "branch_id": branch_id,
                        "target": target,
                        "version": version,
                        "deleted_branch": parsed.delete_branch,
                        "active_version": state.engine.active_version(),
                        "shadow_version": state.engine.shadow_version(),
                        "loaded_versions": state.engine.loaded_versions(),
                    }),
                );
            }

            let primary_receipt = match run_cartridge_op(state, primary_op, allow_looser) {
                Ok(v) => v,
                Err((status, err)) => {
                    return json_resp(status, serde_json::json!({ "error": err }));
                }
            };
            let final_receipt = if target == "shadow" {
                match run_cartridge_op(
                    state,
                    CartridgeOp::SetShadow {
                        version: Some(version),
                    },
                    true,
                ) {
                    Ok(v) => v,
                    Err((status, err)) => {
                        return json_resp(status, serde_json::json!({ "error": err }));
                    }
                }
            } else {
                primary_receipt
            };
            if parsed.delete_branch {
                let _ = state.engine.branches.remove(branch_id);
            }
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "promoted": true,
                    "branch_id": branch_id,
                    "target": target,
                    "version": version,
                    "deleted_branch": parsed.delete_branch,
                    "active_version": state.engine.active_version(),
                    "shadow_version": state.engine.shadow_version(),
                    "loaded_versions": state.engine.loaded_versions(),
                    "receipt": final_receipt,
                }),
            )
        }
        _ => json_resp(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": format!("unknown branch endpoint `{method} {path}`") }),
        ),
    }
}

fn run_cartridge_op(
    state: &ServerState,
    op: CartridgeOp,
    allow_looser: bool,
) -> Result<serde_json::Value, (StatusCode, String)> {
    if let Err(e) = state.engine.check_op_safety(&op, allow_looser) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, e));
    }

    #[cfg(feature = "cluster")]
    if let Some(cluster) = &state.cluster {
        return match cluster.propose_cartridge_op(&op) {
            Ok(raft_index) => Ok(serde_json::json!({
                "replicated": true,
                "raft_index": raft_index,
                "active_version": state.engine.active_version(),
                "shadow_version": state.engine.shadow_version(),
                "loaded_versions": state.engine.loaded_versions(),
            })),
            Err(e) => Err((StatusCode::SERVICE_UNAVAILABLE, e.to_string())),
        };
    }

    match state.engine.apply_cartridge_op_checked(0, op, allow_looser) {
        Ok(receipt) => Ok(serde_json::to_value(receipt).unwrap()),
        Err(e) => Err((StatusCode::BAD_REQUEST, e)),
    }
}

fn execute_cartridge_op(
    state: &ServerState,
    op: CartridgeOp,
    allow_looser: bool,
) -> http::Response<BoxBody> {
    match run_cartridge_op(state, op, allow_looser) {
        Ok(v) => json_resp(StatusCode::OK, v),
        Err((status, err)) => json_resp(status, serde_json::json!({ "error": err })),
    }
}

#[cfg(feature = "cluster")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_http_to_leader(
    client: &HttpsClient,
    leader_url: &str,
    path: &str,
    query: &str,
    method: &http::Method,
    headers: &http::HeaderMap,
    client_ip: IpAddr,
    forward_sig: Option<(&str, Option<&str>, &str)>,
    body: Bytes,
) -> http::Response<BoxBody> {
    let q = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    let uri = format!("{}{path}{q}", leader_url.trim_end_matches('/'));
    let mut b = http::Request::builder().method(method.clone()).uri(&uri);
    if let Some((ts, nonce, sig)) = forward_sig {
        b = b
            .header("x-bebox-forwarded", "1")
            .header("x-bebox-client-ip", client_ip.to_string())
            .header("x-bebox-forwarded-ts", ts)
            .header("x-bebox-forwarded-sig", sig);
        if let Some(n) = nonce {
            b = b.header("x-bebox-forwarded-nonce", n);
        }
    }
    for (k, v) in headers {
        let name = k.as_str();
        if matches!(
            name,
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "x-bebox-forwarded"
                | "x-bebox-forwarded-sig"
                | "x-bebox-forwarded-ts"
                | "x-bebox-forwarded-nonce"
                | "x-bebox-client-ip"
        ) {
            continue;
        }
        b = b.header(k, v);
    }
    let Ok(req) = b.body(Full::new(body)) else {
        tracing::warn!(leader_url = %leader_url, path = %path, "invalid cluster leader forward URL");
        return json_resp(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": "invalid cluster leader target" }),
        );
    };
    match tokio::time::timeout(Duration::from_secs(30), client.request(req)).await {
        Ok(Ok(resp)) => {
            let (parts, incoming) = resp.into_parts();
            let bytes = match tokio::time::timeout(
                Duration::from_secs(60),
                Limited::new(incoming, 64 * 1024 * 1024).collect(),
            )
            .await
            {
                Ok(Ok(c)) => c.to_bytes(),
                Ok(Err(_)) => {
                    return json_resp(
                        StatusCode::BAD_GATEWAY,
                        serde_json::json!({ "error": "leader response exceeded 64 MiB limit" }),
                    );
                }
                Err(_) => {
                    return json_resp(
                        StatusCode::GATEWAY_TIMEOUT,
                        serde_json::json!({ "error": "timed out reading cluster leader response" }),
                    );
                }
            };
            let mut out = http::Response::builder().status(parts.status);
            for (k, v) in &parts.headers {
                let name = k.as_str();
                if matches!(name, "connection" | "transfer-encoding" | "content-length") {
                    continue;
                }
                out = out.header(k, v);
            }
            out.body(full_body(bytes)).unwrap()
        }
        Ok(Err(e)) => {
            tracing::warn!(leader_url = %leader_url, error = %e, "failed forwarding request to cluster leader");
            json_resp(
                StatusCode::BAD_GATEWAY,
                serde_json::json!({ "error": "failed forwarding request to cluster leader" }),
            )
        }
        Err(_) => {
            tracing::warn!(leader_url = %leader_url, path = %path, "timed out forwarding request to cluster leader");
            json_resp(
                StatusCode::GATEWAY_TIMEOUT,
                serde_json::json!({ "error": "timed out forwarding request to cluster leader" }),
            )
        }
    }
}
