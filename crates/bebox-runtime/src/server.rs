//! Unified production HTTP/1.1, HTTP/2, TLS 1.3 (ACME), HTTP/3 (QUIC), reactive
//! `[[stream]]` SSE, `/_bebox/*` admin control plane, and Raft cluster server loop.
//!
//! Shared identically by both `bebox serve` / `bebox dev` AND standalone binaries
//! synthesized by `boxc` (`bebox build --target native`), while staying feature-gated
//! on `cluster` and `tls` so slim binaries only link what the project uses.

use std::convert::Infallible;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::CompiledBebox;
use bebox_core::config::ProjectSource;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[cfg(feature = "cluster")]
use crate::cluster::BeboxClusterNode;
use crate::dev::DevReloader;
use crate::engine::{BeboxEngine, SystemClock, SystemRng};
use crate::outbound::{HttpsClient, HyperOutbound};
#[cfg(feature = "tls")]
use crate::tls::{AcmeChallengeStore, TlsRuntime};

/// Type-erased HTTP response body supporting both buffered responses and live SSE streams.
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn full_body(b: Bytes) -> BoxBody {
    Full::new(b).boxed()
}

/// Optional cluster handle passed into [`serve_engine`] (zero-sized when feature `cluster` is off).
#[cfg(feature = "cluster")]
pub type OptionalCluster = Option<Arc<BeboxClusterNode>>;
#[cfg(not(feature = "cluster"))]
pub type OptionalCluster = Option<()>;

struct ServerState {
    engine: Arc<BeboxEngine>,
    #[cfg(feature = "cluster")]
    cluster: Option<Arc<BeboxClusterNode>>,
    #[allow(dead_code)]
    client: HttpsClient,
    admin_on_main_port: bool,
    #[cfg(feature = "tls")]
    acme: AcmeChallengeStore,
    h3_alt_svc: Option<String>,
}

/// Resolves the TCP/UDP bind address for `bebox serve` and `boxc` standalone binaries:
/// 1. Explicit CLI `--listen <addr>` override
/// 2. `BEBOX_LISTEN` environment variable
/// 3. Cloud PaaS `PORT` environment variable (Railway, Render, Cloud Run, Fly.io) when
///    `[server].listen` was omitted, already binds `0.0.0.0:*`, or `BEBOX_CONTAINER=1`
/// 4. Inside containers (`BEBOX_CONTAINER=1`), rewrites loopback `127.0.0.1:<p>` / `localhost:<p>`
///    to `0.0.0.0:<p>` so external container traffic reaches the listener
/// 5. `[server].listen` from `bebox.toml`
pub fn resolve_listen_addr(
    listen_override: Option<&str>,
    compiled: &CompiledBebox,
) -> Result<SocketAddr, String> {
    if let Some(ov) = listen_override.filter(|s| !s.trim().is_empty()) {
        return ov
            .parse()
            .map_err(|e| format!("invalid `--listen` address `{ov}`: {e}"));
    }

    if let Ok(env_listen) = std::env::var("BEBOX_LISTEN")
        && !env_listen.trim().is_empty()
    {
        return env_listen
            .parse()
            .map_err(|e| format!("invalid `BEBOX_LISTEN` address `{env_listen}`: {e}"));
    }

    let in_container = std::env::var("BEBOX_CONTAINER").as_deref() == Ok("1");
    let cfg_listen = &compiled.unsworn_project.server.listen;
    let listen_set = compiled.unsworn_project.server.listen_set;

    if let Ok(port_str) = std::env::var("PORT")
        && let Ok(port) = port_str.trim().parse::<u16>()
        && (!listen_set || cfg_listen.starts_with("0.0.0.0:") || in_container)
    {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }

    if in_container {
        if let Some(port_str) = cfg_listen
            .strip_prefix("127.0.0.1:")
            .or_else(|| cfg_listen.strip_prefix("localhost:"))
            && let Ok(port) = port_str.parse::<u16>()
        {
            return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
        }
    }

    cfg_listen
        .parse()
        .map_err(|e| format!("invalid listen address `{cfg_listen}`: {e}"))
}

/// Opens a [`BeboxEngine`] (single-node or Raft-clustered) from `source` and runs the
/// full production HTTP/HTTPS/HTTP3 + SSE + Admin server loop.
pub async fn open_and_serve(
    source: &dyn ProjectSource,
    config_file: &str,
    listen_override: Option<String>,
    dev_watch: Option<(&Path, u64)>,
) -> Result<(), String> {
    let outbound = Arc::new(HyperOutbound::new(tokio::runtime::Handle::current()));
    let client = outbound.client().clone();
    let clock = Arc::new(SystemClock::new());
    let rng = Arc::new(SystemRng::new());
    let initial_compiled = bebox_core::compile_project(source, config_file)?;
    let is_dev = dev_watch.is_some();

    #[cfg(feature = "cluster")]
    let (engine, cluster) = match &initial_compiled.cluster {
        Some(cluster_cfg) => {
            let base = initial_compiled
                .db_config
                .as_ref()
                .map(|c| c.dir.as_str())
                .or_else(|| initial_compiled.store_config.as_ref().map(|c| c.dir.as_str()))
                .unwrap_or("data");
            let raft_base = Path::new(base).join("__bebox_cluster");
            let (eng, node) = BeboxClusterNode::start_node(
                source,
                config_file,
                &raft_base,
                cluster_cfg,
                clock,
                rng,
                outbound,
                is_dev,
            )?;
            tracing::info!(
                node_id = cluster_cfg.node_id,
                sys_raft_listen = %cluster_cfg.listen,
                db_raft_listen = %cluster_cfg.effective_db_listen(),
                peers = cluster_cfg.peers.len(),
                "started live multi-host TCP Raft cluster (SystemDb + App [db] + Cartridges)"
            );
            (eng, Some(node))
        }
        None => {
            let eng =
                BeboxEngine::open_from_source(source, config_file, clock, rng, outbound, is_dev)?;
            (eng, None)
        }
    };

    #[cfg(not(feature = "cluster"))]
    let (engine, cluster) = {
        if initial_compiled.cluster.is_some() {
            return Err("`[cluster]` is configured in bebox.toml, but this binary was built without the `cluster` feature".into());
        }
        let eng = BeboxEngine::open_from_source(source, config_file, clock, rng, outbound, is_dev)?;
        (eng, None)
    };

    let _dev_stop = dev_watch.map(|(dir, interval_ms)| {
        tracing::info!(
            dir = %dir.display(),
            interval_ms,
            "bebox dev live reload enabled (Cartridge hot-swap on save)"
        );
        DevReloader::new(dir, config_file, Arc::clone(&engine))
            .spawn(Duration::from_millis(interval_ms.max(50)))
    });

    serve_engine(engine, client, cluster, listen_override).await
}

/// Runs the full production HTTP/HTTPS/HTTP3 + SSE + Admin + Raft forwarding server loop
/// on an already-initialized [`BeboxEngine`].
pub async fn serve_engine(
    engine: Arc<BeboxEngine>,
    client: HttpsClient,
    cluster: OptionalCluster,
    listen_override: Option<String>,
) -> Result<(), String> {
    let compiled = engine.compiled();
    let addr = resolve_listen_addr(listen_override.as_deref(), &compiled)?;

    #[cfg(feature = "tls")]
    let tls_runtime = match &compiled.tls {
        Some(tcfg)
            if tcfg.enabled
                || tcfg.self_signed
                || tcfg.cert.is_some()
                || !tcfg.domains.is_empty() =>
        {
            Some((TlsRuntime::from_config(tcfg)?, tcfg.http3))
        }
        _ => None,
    };

    #[cfg(not(feature = "tls"))]
    if let Some(ref tcfg) = compiled.tls
        && (tcfg.enabled || tcfg.self_signed || tcfg.cert.is_some() || !tcfg.domains.is_empty())
    {
        return Err("`[tls]` is enabled in bebox.toml, but this binary was built without the `tls` feature".into());
    }

    #[cfg(feature = "tls")]
    let acme = tls_runtime
        .as_ref()
        .map(|(t, _)| t.acme_challenges.clone())
        .unwrap_or_else(AcmeChallengeStore::new);

    #[cfg(feature = "tls")]
    let _h3_endpoint = match &tls_runtime {
        Some((t, true)) => {
            let ep = t.start_http3(addr, Arc::clone(&engine))?;
            tracing::info!(listen = %addr, "HTTP/3 (QUIC) UDP listener started");
            Some(ep)
        }
        _ => None,
    };
    #[cfg(feature = "tls")]
    let h3_alt_svc = _h3_endpoint
        .as_ref()
        .map(|_| format!("h3=\":{}\"; ma=86400", addr.port()));
    #[cfg(not(feature = "tls"))]
    let h3_alt_svc: Option<String> = None;

    let dedicated_admin_listen = compiled.admin.listen.clone();
    let state = Arc::new(ServerState {
        engine: Arc::clone(&engine),
        #[cfg(feature = "cluster")]
        cluster,
        client,
        admin_on_main_port: dedicated_admin_listen.is_none(),
        #[cfg(feature = "tls")]
        acme,
        h3_alt_svc,
    });
    #[cfg(not(feature = "cluster"))]
    let _ = cluster;

    // Optional dedicated admin control-plane listener (`[admin].listen`).
    if let Some(admin_addr_str) = dedicated_admin_listen {
        let admin_addr: SocketAddr = admin_addr_str
            .parse()
            .map_err(|e| format!("invalid [admin].listen `{admin_addr_str}`: {e}"))?;
        let admin_listener = TcpListener::bind(admin_addr)
            .await
            .map_err(|e| format!("failed to bind admin socket `{admin_addr}`: {e}"))?;
        let admin_state = Arc::clone(&state);
        tracing::info!(listen = %admin_addr, "bebox dedicated admin listener started");
        tokio::spawn(async move {
            while let Ok((stream, peer)) = admin_listener.accept().await {
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let st = Arc::clone(&admin_state);
                let peer_ip = peer.ip();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let st = Arc::clone(&st);
                        async move { Ok::<_, Infallible>(serve_admin(st, req, peer_ip).await) }
                    });
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
    }

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind `{addr}`: {e}"))?;

    #[cfg(feature = "tls")]
    let tls_acceptor = tls_runtime.as_ref().map(|(t, _)| t.acceptor.clone());
    #[cfg(feature = "tls")]
    let tls_enabled = tls_acceptor.is_some();
    #[cfg(not(feature = "tls"))]
    let tls_enabled = false;
    #[cfg(feature = "tls")]
    let h3_enabled = _h3_endpoint.is_some();
    #[cfg(not(feature = "tls"))]
    let h3_enabled = false;

    tracing::info!(
        app = %compiled.app.name,
        listen = %addr,
        tls = tls_enabled,
        http3 = h3_enabled,
        routes = compiled.unsworn_project.routes.len(),
        streams = compiled.streams.len(),
        pku_hw = engine.pku.status().hardware_enabled,
        "bebox listening"
    );

    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("accept failed: {e}"))?;
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        let peer_ip = peer.ip();

        #[cfg(feature = "tls")]
        {
            let acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                if let Some(acc) = acceptor {
                    if let Ok(tls_stream) = acc.accept(stream).await {
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                            let st = Arc::clone(&st);
                            async move {
                                Ok::<_, Infallible>(serve_one(st, req, peer_ip, true).await)
                            }
                        });
                        let _ = ConnBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    }
                } else {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let st = Arc::clone(&st);
                        async move { Ok::<_, Infallible>(serve_one(st, req, peer_ip, false).await) }
                    });
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }

        #[cfg(not(feature = "tls"))]
        {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let st = Arc::clone(&st);
                    async move { Ok::<_, Infallible>(serve_one(st, req, peer_ip, false).await) }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    }
}

async fn serve_one(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    is_tls: bool,
) -> http::Response<BoxBody> {
    let path = req.uri().path().to_string();

    // 1. ACME HTTP-01 challenge endpoint (`/.well-known/acme-challenge/{token}`).
    #[cfg(feature = "tls")]
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/")
        && req.method() == http::Method::GET
        && let Some(key_auth) = state.acme.get(token)
    {
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain")
            .body(full_body(Bytes::from(key_auth)))
            .unwrap();
    }

    // 2. Cloud load-balancer & container healthcheck (`GET /_bebox/health` — unauthenticated).
    if path == "/_bebox/health" && (req.method() == http::Method::GET || req.method() == http::Method::HEAD) {
        return json_resp(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "status": "ok",
                "app": state.engine.compiled().app.name,
                "active_version": state.engine.active_version(),
            }),
        );
    }

    // 3. Authenticated `/_bebox/*` admin control plane.
    if path.starts_with("/_bebox/") {
        if state.admin_on_main_port {
            let resolved_ip = state.engine.active_slot().client_ip.resolve(peer_ip, req.headers());
            return serve_admin(state, req, resolved_ip).await;
        }
        return json_resp(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "admin API is served on dedicated [admin].listen port" }),
        );
    }

    // 4. Reactive `[[stream]]` SSE endpoints fed directly by `dimedb`'s change feed.
    if req.method() == http::Method::GET
        && let Some(stream_cfg) = state
            .engine
            .compiled()
            .streams
            .iter()
            .find(|s| s.path == path)
            .cloned()
    {
        let query = req.uri().query().unwrap_or("").to_string();
        return serve_sse(Arc::clone(&state.engine), stream_cfg, &query);
    }

    use hyper::body::Body as _;
    let (parts, incoming) = req.into_parts();
    let collected = if incoming.is_end_stream() {
        Bytes::new()
    } else {
        match incoming.collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(full_body(Bytes::from_static(b"failed to read request body")))
                    .unwrap();
            }
        }
    };

    // 5. Transparent follower -> leader HTTP/HTTPS forwarding when clustered.
    #[cfg(feature = "cluster")]
    {
        let is_mutating = matches!(
            parts.method.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        );
        let already_forwarded = parts.headers.contains_key("x-bebox-forwarded");
        if is_mutating
            && !already_forwarded
            && let Some(cluster) = &state.cluster
            && cluster.forward_to_leader()
        {
            let target_leader = if cluster.db_role().is_some() {
                cluster.db_leader_url()
            } else {
                cluster.leader_url()
            };
            if let Some(leader_url) = target_leader {
                let query = parts.uri.query().unwrap_or("");
                return forward_http_to_leader(
                    &state.client,
                    &leader_url,
                    &path,
                    query,
                    &parts.method,
                    &parts.headers,
                    collected,
                )
                .await;
            }
        }
    }

    let req_bytes = http::Request::from_parts(parts, collected);
    let handled = state
        .engine
        .handle_request_with_tls(req_bytes, peer_ip, is_tls)
        .await;

    let mut builder = http::Response::builder().status(handled.status);
    for (k, v) in &handled.headers {
        builder = builder.header(k, v);
    }
    if let Some(ref alt) = state.h3_alt_svc {
        builder = builder.header("alt-svc", alt);
    }
    builder.body(full_body(handled.body)).unwrap()
}

async fn serve_admin(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    client_ip: IpAddr,
) -> http::Response<BoxBody> {
    let path = req.uri().path().to_string();
    if path == "/_bebox/health" && (req.method() == http::Method::GET || req.method() == http::Method::HEAD) {
        return json_resp(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "status": "ok",
                "app": state.engine.compiled().app.name,
                "active_version": state.engine.active_version(),
            }),
        );
    }

    if let Err((status, msg)) = state.engine.verify_admin_request(req.headers(), client_ip) {
        return json_resp(status, serde_json::json!({ "error": msg }));
    }

    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().clone();
    let headers_clone = req.headers().clone();
    let allow_looser = query.contains("allow_looser=true")
        || headers_clone
            .get("x-bebox-allow-looser")
            .and_then(|v| v.to_str().ok())
            == Some("true");

    if path == "/_bebox/status" && method == http::Method::GET {
        #[cfg(feature = "cluster")]
        let cluster_info = state.cluster.as_ref().map(|c| {
            serde_json::json!({
                "node_id": c.node_id(),
                "role": format!("{:?}", c.role()),
                "leader_id": c.leader_id(),
                "db_role": c.db_role().map(|r| format!("{r:?}")),
                "db_leader_id": c.db_leader_id(),
                "store_role": c.store_role().map(|r| format!("{r:?}")),
                "store_leader_id": c.store_leader_id(),
            })
        });
        #[cfg(not(feature = "cluster"))]
        let cluster_info = serde_json::Value::Null;

        return json_resp(
            StatusCode::OK,
            serde_json::json!({
                "app": state.engine.compiled().app.name,
                "active_version": state.engine.active_version(),
                "shadow_version": state.engine.shadow_version(),
                "loaded_versions": state.engine.loaded_versions(),
                "pku_hw": state.engine.pku.status().hardware_enabled,
                "cluster": cluster_info,
            }),
        );
    }

    let body_bytes = match req.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "failed to read admin request body" }),
            );
        }
    };

    // If clustered and this node is a follower, transparently forward mutating admin calls to leader.
    #[cfg(feature = "cluster")]
    if let Some(cluster) = &state.cluster
        && cluster.forward_to_leader()
        && !headers_clone.contains_key("x-bebox-forwarded")
        && let Some(leader_url) = cluster.leader_url()
    {
        return forward_http_to_leader(
            &state.client,
            &leader_url,
            &path,
            &query,
            &method,
            &headers_clone,
            body_bytes,
        )
        .await;
    }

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

    json_resp(
        StatusCode::NOT_FOUND,
        serde_json::json!({ "error": format!("unknown admin endpoint `{path}`") }),
    )
}

fn execute_cartridge_op(
    state: &ServerState,
    op: CartridgeOp,
    allow_looser: bool,
) -> http::Response<BoxBody> {
    if let Err(e) = state.engine.check_op_safety(&op, allow_looser) {
        return json_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            serde_json::json!({ "error": e }),
        );
    }

    #[cfg(feature = "cluster")]
    if let Some(cluster) = &state.cluster {
        return match cluster.propose_cartridge_op(&op) {
            Ok(raft_index) => json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "replicated": true,
                    "raft_index": raft_index,
                    "active_version": state.engine.active_version(),
                    "shadow_version": state.engine.shadow_version(),
                    "loaded_versions": state.engine.loaded_versions(),
                }),
            ),
            Err(e) => json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": e.to_string() }),
            ),
        };
    }

    match state.engine.apply_cartridge_op_checked(0, op, allow_looser) {
        Ok(receipt) => json_resp(StatusCode::OK, serde_json::to_value(receipt).unwrap()),
        Err(e) => json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    }
}

#[cfg(feature = "cluster")]
async fn forward_http_to_leader(
    client: &HttpsClient,
    leader_url: &str,
    path: &str,
    query: &str,
    method: &http::Method,
    headers: &http::HeaderMap,
    body: Bytes,
) -> http::Response<BoxBody> {
    let q = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    let uri = format!("{}{path}{q}", leader_url.trim_end_matches('/'));
    let mut b = http::Request::builder()
        .method(method.clone())
        .uri(&uri)
        .header("x-bebox-forwarded", "1");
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
        ) {
            continue;
        }
        b = b.header(k, v);
    }
    let Ok(req) = b.body(Full::new(body)) else {
        return json_resp(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": format!("invalid leader URL `{uri}`") }),
        );
    };
    match client.request(req).await {
        Ok(resp) => {
            let (parts, incoming) = resp.into_parts();
            let bytes = incoming
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            let mut out = http::Response::builder().status(parts.status);
            for (k, v) in &parts.headers {
                let name = k.as_str();
                if matches!(name, "connection" | "transfer-encoding" | "content-length") {
                    continue;
                }
                out = out.header(k, v);
            }
            out.header("x-bebox-forwarded-to-leader", leader_url)
                .body(full_body(bytes))
                .unwrap()
        }
        Err(e) => json_resp(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({ "error": format!("failed forwarding request to leader `{leader_url}`: {e}") }),
        ),
    }
}

fn json_resp(status: StatusCode, val: serde_json::Value) -> http::Response<BoxBody> {
    let bytes = serde_json::to_vec(&val).unwrap_or_default();
    http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(full_body(Bytes::from(bytes)))
        .unwrap()
}

fn serve_sse(
    engine: Arc<BeboxEngine>,
    stream_cfg: bebox_core::StreamRoute,
    query: &str,
) -> http::Response<BoxBody> {
    let filter_key = stream_cfg.key_query.as_deref().and_then(|param| {
        query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == param).then(|| v.to_string())
        })
    });

    let (tx, rx_frames) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(64);

    if let Some(store_table) = stream_cfg.store_table.clone() {
        let mut rx = engine.subscribe_store_changes();
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(
                    b": bebox-store-stream connected\n\n",
                ))))
                .await;
            while let Ok(ev) = rx.recv().await {
                if store_table != "*" && ev.table != store_table {
                    continue;
                }
                if let Some(ref fk) = filter_key {
                    let key_ok = match &ev.key {
                        Some(k) => k.as_str() == Some(fk.as_str()) || k.to_string() == *fk,
                        None => false,
                    };
                    if !key_ok {
                        continue;
                    }
                }
                let payload = serde_json::json!({
                    "seq": ev.seq,
                    "table": ev.table,
                    "kind": ev.kind,
                    "key": ev.key,
                    "row": ev.row,
                });
                let line = format!("event: change\ndata: {payload}\n\n");
                if tx.send(Ok(Frame::data(Bytes::from(line)))).await.is_err() {
                    break;
                }
            }
        });
    } else {
        let mut rx = engine.subscribe_changes();
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(
                    b": bebox-stream connected\n\n",
                ))))
                .await;
            while let Ok(ev) = rx.recv().await {
                let matching: Vec<_> = ev
                    .changes
                    .iter()
                    .filter(|c| {
                        let table_ok = stream_cfg.table == "*" || c.table == stream_cfg.table;
                        let key_ok = match &filter_key {
                            None => true,
                            Some(fk) => {
                                c.key.as_str() == Some(fk.as_str())
                                    || c.key.to_string() == *fk
                            }
                        };
                        table_ok && key_ok
                    })
                    .collect();
                if matching.is_empty() {
                    continue;
                }
                let payload = serde_json::json!({
                    "seq": ev.seq,
                    "now_ms": ev.now_ms,
                    "changes": matching,
                });
                let line = format!("event: change\ndata: {payload}\n\n");
                if tx.send(Ok(Frame::data(Bytes::from(line)))).await.is_err() {
                    break;
                }
            }
        });
    }

    let stream = ReceiverStream(rx_frames);
    http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(StreamBody::new(stream).boxed())
        .unwrap()
}

struct ReceiverStream(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>);

impl futures_core::Stream for ReceiverStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}
