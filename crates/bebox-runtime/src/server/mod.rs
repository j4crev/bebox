//! Unified production HTTP/1.1, HTTP/2, TLS 1.3 (ACME), HTTP/3 (QUIC), reactive
//! `[[stream]]` SSE, `/_bebox/*` admin control plane, and Raft cluster server loop.
//!
//! Shared identically by both `bebox serve` / `bebox dev` AND standalone binaries
//! synthesized by `boxc` (`bebox build --target native`), while staying feature-gated
//! on `cluster` and `tls` so slim binaries only link what the project uses.

mod admin;
mod companion;
mod streams;
mod ws;

use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bebox_core::CompiledBebox;
use bebox_core::config::ProjectSource;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited, StreamBody};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[cfg(feature = "tls")]
use crate::acme::{AcmeManager, spawn_background_acme};
#[cfg(feature = "cluster")]
use crate::branch::BranchManager;
#[cfg(feature = "cluster")]
use crate::cluster::BeboxClusterNode;
use crate::dev::DevReloader;
use crate::engine::{BeboxEngine, LiveHandledResponse, SystemClock, SystemRng};
use crate::outbound::{HttpsClient, HyperOutbound};
#[cfg(feature = "tls")]
use crate::tls::{AcmeChallengeStore, TlsRuntime};

#[cfg(feature = "cluster")]
use admin::forward_http_to_leader;
pub(crate) use admin::{admin_health_payload, public_health_payload};
use admin::{serve_admin, serve_admin_incoming};
pub use companion::{HttpCompanionHandle, HttpRedirectConfig};
#[cfg(feature = "tls")]
pub use companion::{
    resolve_http_listen_addr, serve_http_companion_parts, spawn_http_companion_listener,
};
pub(crate) use streams::spawn_disk_file_stream;
use streams::{ChannelStream, build_sse_response_builder, spawn_sse_channel};
use ws::handle_ws_upgrade;

pub(crate) enum UnifiedBody {
    Full(Bytes),
    Stream(tokio::sync::mpsc::Receiver<Bytes>),
    Sse {
        rx: tokio::sync::mpsc::Receiver<Bytes>,
        #[allow(dead_code)]
        permit: crate::engine::StreamPermit,
    },
    Boxed(BoxBody),
}

pub(crate) struct UnifiedResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: http::HeaderMap,
    pub(crate) body: UnifiedBody,
}

impl UnifiedResponse {
    fn from_boxed(resp: http::Response<BoxBody>) -> Self {
        let (parts, body) = resp.into_parts();
        Self {
            status: parts.status,
            headers: parts.headers,
            body: UnifiedBody::Boxed(body),
        }
    }

    fn json(status: StatusCode, val: serde_json::Value) -> Self {
        let bytes = serde_json::to_vec(&val).unwrap_or_default();
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        Self {
            status,
            headers,
            body: UnifiedBody::Full(Bytes::from(bytes)),
        }
    }

    fn into_http(self) -> http::Response<BoxBody> {
        let mut builder = http::Response::builder().status(self.status);
        for (k, v) in &self.headers {
            builder = builder.header(k, v);
        }
        match self.body {
            UnifiedBody::Full(b) => builder.body(full_body(b)).unwrap(),
            UnifiedBody::Stream(rx) => builder
                .body(StreamBody::new(ChannelStream(rx)).boxed())
                .unwrap(),
            UnifiedBody::Sse { rx, permit } => builder
                .body(StreamBody::new(streams::ReceiverStream(rx, permit)).boxed())
                .unwrap(),
            UnifiedBody::Boxed(body) => builder.body(body).unwrap(),
        }
    }
}

/// Builds a minimal [`ServerState`] for standalone `TlsRuntime::start_http3` callers.
#[cfg(feature = "tls")]
pub(crate) fn new_minimal_server_state(
    engine: Arc<BeboxEngine>,
    hsts_enabled: bool,
) -> Arc<ServerState> {
    let (_tx, rx) = watch::channel(false);
    Arc::new(ServerState {
        engine,
        #[cfg(feature = "cluster")]
        cluster: None,
        backup: None,
        client: crate::outbound::build_https_client(&[], false)
            .expect("failed building minimal HTTP client"),
        admin_on_main_port: false,
        acme: AcmeChallengeStore::new(),
        acme_manager: None,
        hsts_enabled,
        h3_alt_svc: None,
        shutdown_rx: rx,
    })
}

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

pub(crate) struct ServerState {
    pub(crate) engine: Arc<BeboxEngine>,
    #[cfg(feature = "cluster")]
    cluster: Option<Arc<BeboxClusterNode>>,
    backup: Option<Arc<crate::backup::BackupManager>>,
    #[allow(dead_code)]
    client: HttpsClient,
    admin_on_main_port: bool,
    #[cfg(feature = "tls")]
    acme: AcmeChallengeStore,
    #[cfg(feature = "tls")]
    acme_manager: Option<Arc<AcmeManager>>,
    hsts_enabled: bool,
    h3_alt_svc: Option<String>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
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

    if in_container
        && let Some(port_str) = cfg_listen
            .strip_prefix("127.0.0.1:")
            .or_else(|| cfg_listen.strip_prefix("localhost:"))
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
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
    dev_watch: Option<(&Path, u64, bebox_core::EnvFile)>,
) -> Result<(), String> {
    let outbound = Arc::new(HyperOutbound::new(tokio::runtime::Handle::current()));
    let client = outbound.client().clone();
    let clock = Arc::new(SystemClock::new());
    let rng = Arc::new(SystemRng::new());
    let initial_compiled = bebox_core::compile_project(source, config_file)?;
    let is_dev = dev_watch.is_some();

    // Optional cold-boot auto-restore when `[backup].auto_restore_if_empty = true` and local data dirs are empty.
    if initial_compiled.cluster.is_none() {
        let _ = crate::backup::maybe_auto_restore_on_boot(&initial_compiled, source)?;
    }

    #[cfg(feature = "cluster")]
    let (engine, cluster) = match &initial_compiled.cluster {
        Some(cluster_cfg) => {
            let base = initial_compiled
                .state_config
                .as_ref()
                .map(|c| c.dir.as_str())
                .or_else(|| initial_compiled.sql_config.as_ref().map(|c| c.dir.as_str()))
                .unwrap_or("data");
            let raft_base = bebox_core::resolve_project_path(source, base).join("__bebox_cluster");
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
                state_raft_listen = %cluster_cfg.effective_state_listen(),
                peers = cluster_cfg.peers.len(),
                "started live multi-host TCP Raft cluster (SystemDb + App [state]/[sql] + Cartridges)"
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

    let _dev_stop = dev_watch.map(|(dir, interval_ms, env_file)| {
        tracing::info!(
            dir = %dir.display(),
            interval_ms,
            "bebox dev live reload enabled (Cartridge hot-swap on save)"
        );
        DevReloader::with_env_file(dir, config_file, env_file, Arc::clone(&engine))
            .spawn(Duration::from_millis(interval_ms.max(50)))
    });

    serve_engine(engine, client, cluster, listen_override).await
}

/// Default OS shutdown signal awaiting either `SIGINT` (Ctrl-C) or Unix `SIGTERM`.
async fn default_os_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        tracing::info!("received SIGINT");
                    }
                    _ = sigterm.recv() => {
                        tracing::info!("received SIGTERM");
                    }
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Runs the full production HTTP/HTTPS/HTTP3 + SSE + Admin + Raft forwarding server loop
/// on an already-initialized [`BeboxEngine`], draining cleanly on `SIGTERM`/`SIGINT`.
pub async fn serve_engine(
    engine: Arc<BeboxEngine>,
    client: HttpsClient,
    cluster: OptionalCluster,
    listen_override: Option<String>,
) -> Result<(), String> {
    serve_engine_with_shutdown(
        engine,
        client,
        cluster,
        listen_override,
        default_os_shutdown_signal(),
    )
    .await
}

/// Runs the full production server loop until `shutdown_signal` completes, then drains
/// in-flight HTTP requests, background scheduler tasks, buffered backup WALs, and Raft nodes.
pub async fn serve_engine_with_shutdown<F>(
    engine: Arc<BeboxEngine>,
    client: HttpsClient,
    cluster: OptionalCluster,
    listen_override: Option<String>,
    shutdown_signal: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let compiled = engine.compiled();
    let shutdown_timeout = Duration::from_secs(compiled.shutdown_timeout_secs.max(1));
    let addr = resolve_listen_addr(listen_override.as_deref(), &compiled)?;

    #[cfg(feature = "tls")]
    let tls_setup = match &compiled.tls {
        Some(tcfg) if tcfg.is_active() => {
            let mut resolved_tcfg = tcfg.clone();
            if let Some(root) = engine.project_root() {
                let resolve_path = |raw: &str| {
                    let p = Path::new(raw);
                    if p.is_absolute() {
                        raw.to_string()
                    } else {
                        root.join(p).to_string_lossy().into_owned()
                    }
                };
                resolved_tcfg.cert = tcfg.cert.as_deref().map(resolve_path);
                resolved_tcfg.key = tcfg.key.as_deref().map(resolve_path);
                resolved_tcfg.cache_dir = Some(resolve_path(tcfg.effective_cache_dir()));
            }
            let rt = Arc::new(TlsRuntime::from_config(&resolved_tcfg)?);
            let http_addr = resolve_http_listen_addr(&resolved_tcfg, addr)?;
            Some((rt, resolved_tcfg, http_addr))
        }
        _ => None,
    };

    #[cfg(not(feature = "tls"))]
    if let Some(ref tcfg) = compiled.tls
        && tcfg.is_active()
    {
        return Err(
            "`[tls]` is enabled in bebox.toml, but this binary was built without the `tls` feature"
                .into(),
        );
    }

    #[cfg(feature = "tls")]
    let acme = tls_setup
        .as_ref()
        .map(|(t, _, _)| t.acme_challenges.clone())
        .unwrap_or_else(AcmeChallengeStore::new);

    #[cfg(feature = "tls")]
    let hsts_enabled = tls_setup.as_ref().is_some_and(|(t, _, _)| t.hsts);
    #[cfg(not(feature = "tls"))]
    let hsts_enabled = false;

    #[cfg(feature = "tls")]
    let acme_manager = tls_setup.as_ref().map(|(rt, tcfg, http_addr)| {
        Arc::new(AcmeManager::new(
            tcfg.clone(),
            Arc::clone(rt),
            client.clone(),
            http_addr.map(|a| a.to_string()),
        ))
    });

    // Bind the companion plaintext HTTP listener (ACME HTTP-01 + HTTP → HTTPS redirect)
    // BEFORE launching background ACME provisioning so HTTP-01 challenges are immediately reachable.
    #[cfg(feature = "tls")]
    let (_http_companion_handle, http_companion_addr) = match &tls_setup {
        Some((rt, tcfg, Some(http_addr))) => {
            let http_listener = TcpListener::bind(*http_addr)
                .await
                .map_err(|e| format!("failed to bind `[tls].http_listen` `{http_addr}`: {e}"))?;
            let redirect_cfg = HttpRedirectConfig {
                redirect_enabled: tcfg.http_redirect,
                target_https_port: tcfg.https_port.unwrap_or(addr.port()),
                allowed_domains: tcfg.domains.clone(),
            };
            tracing::info!(
                http_listen = %http_addr,
                redirect = tcfg.http_redirect,
                https_port = redirect_cfg.target_https_port,
                "bebox HTTP companion listener started (ACME HTTP-01 + HTTPS redirect)"
            );
            (
                Some(spawn_http_companion_listener(
                    http_listener,
                    rt.acme_challenges.clone(),
                    redirect_cfg,
                )),
                Some(*http_addr),
            )
        }
        _ => (None, None),
    };

    #[cfg(feature = "tls")]
    let h3_alt_svc = tls_setup.as_ref().and_then(|(_, tcfg, _)| {
        tcfg.http3
            .then(|| format!("h3=\":{}\"; ma=86400", addr.port()))
    });
    #[cfg(not(feature = "tls"))]
    let h3_alt_svc: Option<String> = None;

    let dedicated_admin_listen = compiled.admin.listen.clone();
    let backup = crate::backup::BackupManager::from_engine(Arc::clone(&engine))?;
    let backup_for_shutdown = backup.clone();
    #[cfg(feature = "cluster")]
    let cluster_for_shutdown = cluster.clone();
    let graceful = GracefulShutdown::new();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let state = Arc::new(ServerState {
        engine: Arc::clone(&engine),
        #[cfg(feature = "cluster")]
        cluster,
        backup: backup.clone(),
        client,
        admin_on_main_port: dedicated_admin_listen.is_none(),
        #[cfg(feature = "tls")]
        acme,
        #[cfg(feature = "tls")]
        acme_manager: acme_manager.clone(),
        hsts_enabled,
        h3_alt_svc,
        shutdown_rx: shutdown_rx.clone(),
    });
    #[cfg(not(feature = "cluster"))]
    let _ = cluster;

    #[cfg(feature = "tls")]
    let _h3_endpoint = match &tls_setup {
        Some((t, tcfg, _)) if tcfg.http3 => {
            let ep = t.start_http3_with_state(addr, Arc::clone(&state))?;
            tracing::info!(listen = %addr, "HTTP/3 (QUIC) UDP listener started");
            Some(ep)
        }
        _ => None,
    };

    // Optional dedicated admin control-plane listener (`[admin].listen`).
    let admin_accept_handle = if let Some(admin_addr_str) = dedicated_admin_listen {
        let admin_addr: SocketAddr = admin_addr_str
            .parse()
            .map_err(|e| format!("invalid [admin].listen `{admin_addr_str}`: {e}"))?;
        let admin_listener = TcpListener::bind(admin_addr)
            .await
            .map_err(|e| format!("failed to bind admin socket `{admin_addr}`: {e}"))?;
        let admin_state = Arc::clone(&state);
        let mut admin_shutdown = shutdown_rx.clone();
        let admin_drain_timeout = shutdown_timeout;
        tracing::info!(listen = %admin_addr, "bebox dedicated admin listener started");
        Some(tokio::spawn(async move {
            const MAX_ADMIN_CONNS: usize = 256;
            let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_ADMIN_CONNS));
            let admin_graceful = GracefulShutdown::new();
            loop {
                tokio::select! {
                    res = admin_listener.accept() => {
                        let Ok((stream, peer)) = res else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let io = TokioIo::new(stream);
                        let st = Arc::clone(&admin_state);
                        let peer_ip = peer.ip();
                        let conn_watcher = admin_graceful.watcher();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                async move { Ok::<_, Infallible>(serve_admin_incoming(st, req, peer_ip, true).await) }
                            });
                            let builder = ConnBuilder::new(TokioExecutor::new());
                            let conn = builder.serve_connection(io, svc);
                            let _ = conn_watcher.watch(conn).await;
                        });
                    }
                    _ = admin_shutdown.changed() => {
                        if *admin_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
            let _ = tokio::time::timeout(admin_drain_timeout, admin_graceful.shutdown()).await;
        }))
    } else {
        None
    };

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind `{addr}`: {e}"))?;

    // Start native ACME v2 HTTP-01 automatic issuance & renewal loop if configured.
    #[cfg(feature = "tls")]
    let acme_handle = match (&acme_manager, &tls_setup) {
        (Some(mgr), Some((_, tcfg, _))) if mgr.acme_enabled() => {
            if http_companion_addr.is_none() {
                tracing::warn!(
                    domains = ?tcfg.domains,
                    "ACME auto-issuance is enabled without a local port-80 `[tls].http_listen` listener; ensure an upstream proxy forwards `/.well-known/acme-challenge/*` or set `[tls].http_listen = \"0.0.0.0:80\"`"
                );
            }
            tracing::info!(
                domains = ?tcfg.domains,
                directory = tcfg.effective_acme_directory(),
                cache_dir = tcfg.effective_cache_dir(),
                "native ACME auto-issuance & renewal enabled"
            );
            Some(spawn_background_acme(
                Arc::clone(mgr),
                Duration::from_secs(6 * 3600),
            ))
        }
        _ => None,
    };

    // Start the leader-guarded concurrent background scheduler for `[[job]]`, `[[cron]]`, and `[[workflow]]`.
    let scheduler_handle = crate::scheduler::spawn_background_scheduler_with_shutdown(
        Arc::clone(&engine),
        Duration::from_millis(50),
        shutdown_rx.clone(),
    );

    // Start the leader-guarded continuous S3/R2 WAL & snapshot backup streamer when `[backup]` is enabled.
    let backup_handle = backup.map(|mgr| {
        tracing::info!(prefix = %mgr.prefix(), "continuous backup streaming enabled");
        crate::backup::spawn_background_backup(mgr, Duration::from_secs(1))
    });

    // Spawn shutdown trigger task forwarding `shutdown_signal` into the broadcast channel.
    let shutdown_tx_task = shutdown_tx.clone();
    let shutdown_listener = tokio::spawn(async move {
        shutdown_signal.await;
        let _ = shutdown_tx_task.send(true);
    });

    #[cfg(feature = "tls")]
    let tls_acceptor = tls_setup.as_ref().map(|(t, _, _)| t.acceptor.clone());
    #[cfg(feature = "tls")]
    let tls_enabled = tls_acceptor.is_some();
    #[cfg(not(feature = "tls"))]
    let tls_enabled = false;
    #[cfg(feature = "tls")]
    let h3_enabled = _h3_endpoint.is_some();
    #[cfg(not(feature = "tls"))]
    let h3_enabled = false;
    #[cfg(feature = "tls")]
    let acme_enabled = acme_manager.as_ref().is_some_and(|m| m.acme_enabled());
    #[cfg(not(feature = "tls"))]
    let acme_enabled = false;

    tracing::info!(
        app = %compiled.app.name,
        listen = %addr,
        tls = tls_enabled,
        acme = acme_enabled,
        http3 = h3_enabled,
        routes = compiled.unsworn_project.routes.len(),
        streams = compiled.streams.len(),
        pku_hw = engine.pku.status().hardware_enabled,
        "bebox listening"
    );

    const MAX_CONCURRENT_CONNS: usize = 8_192;
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNS));

    loop {
        let (stream, peer) = tokio::select! {
            res = listener.accept() => {
                res.map_err(|e| format!("accept failed: {e}"))?
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };
        let Ok(conn_permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        let peer_ip = peer.ip();
        let watcher = graceful.watcher();

        #[cfg(feature = "tls")]
        {
            let acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                let _conn_permit = conn_permit;
                if let Some(acc) = acceptor {
                    if let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(Duration::from_secs(10), acc.accept(stream)).await
                    {
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                            let st = Arc::clone(&st);
                            async move { Ok::<_, Infallible>(serve_one(st, req, peer_ip, true).await) }
                        });
                        let builder = ConnBuilder::new(TokioExecutor::new());
                        let conn = builder.serve_connection_with_upgrades(io, svc);
                        let _ = watcher.watch(conn).await;
                    }
                } else {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let st = Arc::clone(&st);
                        async move { Ok::<_, Infallible>(serve_one(st, req, peer_ip, false).await) }
                    });
                    let builder = ConnBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection_with_upgrades(io, svc);
                    let _ = watcher.watch(conn).await;
                }
            });
        }

        #[cfg(not(feature = "tls"))]
        {
            tokio::spawn(async move {
                let _conn_permit = conn_permit;
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let st = Arc::clone(&st);
                    async move { Ok::<_, Infallible>(serve_one(st, req, peer_ip, false).await) }
                });
                let builder = ConnBuilder::new(TokioExecutor::new());
                let conn = builder.serve_connection_with_upgrades(io, svc);
                let _ = watcher.watch(conn).await;
            });
        }
    }

    // Graceful shutdown phase: stop listeners, drain active connections & scheduler,
    // flush pending PITR WALs, and cleanly close Raft nodes.
    tracing::info!(
        timeout_secs = shutdown_timeout.as_secs(),
        "graceful shutdown initiated; draining in-flight requests and background work"
    );
    let _ = shutdown_tx.send(true);
    shutdown_listener.abort();
    drop(listener);
    if let Some(h) = admin_accept_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    #[cfg(feature = "tls")]
    {
        if let Some(h) = _http_companion_handle {
            drop(h);
        }
        if let Some(h) = acme_handle {
            drop(h);
        }
        if let Some(ep) = _h3_endpoint {
            ep.close(0u32.into(), b"shutdown");
        }
    }
    if let Some(h) = backup_handle {
        h.abort();
    }

    if tokio::time::timeout(shutdown_timeout, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_secs = shutdown_timeout.as_secs(),
            "graceful HTTP drain timed out; closing remaining connections"
        );
    }

    if tokio::time::timeout(shutdown_timeout, scheduler_handle)
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_secs = shutdown_timeout.as_secs(),
            "background scheduler drain timed out"
        );
    }

    if let Some(ref mgr) = backup_for_shutdown {
        let mgr_flush = Arc::clone(mgr);
        match tokio::task::spawn_blocking(move || mgr_flush.flush_wal_now()).await {
            Ok(Ok(n)) if n > 0 => {
                tracing::info!(
                    wal_segments = n,
                    "flushed pending backup WAL segments on shutdown"
                );
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to flush pending backup WAL on shutdown");
            }
            _ => {}
        }
    }

    drop(state);
    #[cfg(feature = "cluster")]
    if let Some(c) = cluster_for_shutdown {
        c.stop_alignment();
        if let Ok(inner) = Arc::try_unwrap(c) {
            let _ = tokio::task::spawn_blocking(move || inner.close()).await;
        }
    }

    tracing::info!("bebox graceful shutdown complete");
    Ok(())
}

struct InFlightGuard {
    engine: Arc<BeboxEngine>,
}

impl InFlightGuard {
    fn new(engine: Arc<BeboxEngine>) -> Self {
        engine.metrics.inc_in_flight();
        Self { engine }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.engine.metrics.dec_in_flight();
    }
}

/// Shared request pipeline invoked identically by TCP (HTTP/1.1, HTTP/2) and HTTP/3 (QUIC).
pub(crate) async fn serve_buffered_unified(
    state: Arc<ServerState>,
    req: http::Request<Bytes>,
    peer_ip: IpAddr,
    is_tls: bool,
    is_h3: bool,
) -> UnifiedResponse {
    let req_start = Instant::now();
    let _in_flight = InFlightGuard::new(Arc::clone(&state.engine));
    let method_str = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let traceparent = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut resp = serve_unified_inner(Arc::clone(&state), req, peer_ip, is_tls, is_h3).await;
    if is_h3 && !resp.headers.contains_key("x-bebox-protocol") {
        resp.headers.insert(
            http::header::HeaderName::from_static("x-bebox-protocol"),
            http::HeaderValue::from_static("h3"),
        );
    }
    if is_tls {
        if state.hsts_enabled
            && !resp
                .headers
                .contains_key(http::header::STRICT_TRANSPORT_SECURITY)
        {
            resp.headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                http::HeaderValue::from_static("max-age=31536000"),
            );
        }
        if let Some(ref alt) = state.h3_alt_svc
            && !resp.headers.contains_key("alt-svc")
            && let Ok(val) = http::HeaderValue::from_str(alt)
        {
            resp.headers.insert("alt-svc", val);
        }
    }
    let status = resp.status.as_u16();
    let latency_us = req_start.elapsed().as_micros() as u64;
    state.engine.metrics.record_http_request(status, latency_us);
    tracing::info!(
        target: "bebox::access",
        method = %method_str,
        path = %path,
        status,
        protocol = if is_h3 { "h3" } else { "http" },
        latency_ms = (latency_us as f64) / 1000.0,
        peer_ip = %peer_ip,
        cartridge_version = state.engine.active_version(),
        traceparent = traceparent.as_deref().unwrap_or(""),
        "http request"
    );
    resp
}

async fn serve_one(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    is_tls: bool,
) -> http::Response<BoxBody> {
    let path = req.uri().path().to_string();

    // Native `[[ws]]` WebSocket upgrade runs strictly over TCP (HTTP/1.1 RFC 6455).
    if req.method() == http::Method::GET
        && let Some((ws_cfg, ws_params)) = state
            .engine
            .compiled()
            .ws_routes
            .iter()
            .find_map(|w| w.match_path(&path).map(|params| (w.clone(), params)))
    {
        let req_start = Instant::now();
        let _in_flight = InFlightGuard::new(Arc::clone(&state.engine));
        let traceparent = req
            .headers()
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut resp = if req.headers().contains_key("x-bebox-branch") {
            json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "X-Bebox-Branch is not supported on [[ws]] WebSocket endpoints" }),
            )
        } else {
            handle_ws_upgrade(Arc::clone(&state), ws_cfg, ws_params, req, peer_ip, is_tls).await
        };
        if is_tls {
            let headers = resp.headers_mut();
            if state.hsts_enabled && !headers.contains_key(http::header::STRICT_TRANSPORT_SECURITY)
            {
                headers.insert(
                    http::header::STRICT_TRANSPORT_SECURITY,
                    http::HeaderValue::from_static("max-age=31536000"),
                );
            }
            if let Some(ref alt) = state.h3_alt_svc
                && !headers.contains_key("alt-svc")
                && let Ok(val) = http::HeaderValue::from_str(alt)
            {
                headers.insert("alt-svc", val);
            }
        }
        let status = resp.status().as_u16();
        let latency_us = req_start.elapsed().as_micros() as u64;
        state.engine.metrics.record_http_request(status, latency_us);
        tracing::info!(
            target: "bebox::access",
            method = "GET",
            path = %path,
            status,
            protocol = "ws",
            latency_ms = (latency_us as f64) / 1000.0,
            peer_ip = %peer_ip,
            cartridge_version = state.engine.active_version(),
            traceparent = traceparent.as_deref().unwrap_or(""),
            "http request"
        );
        return resp;
    }

    use hyper::body::Body as _;
    let is_admin_path = path.starts_with("/_bebox/") && path != "/_bebox/health";
    let body_limit = if is_admin_path {
        64 * 1024 * 1024
    } else {
        state.engine.max_request_body_bytes()
    };
    let (parts, incoming) = req.into_parts();
    let collected = if incoming.is_end_stream() {
        Bytes::new()
    } else {
        match Limited::new(incoming, body_limit).collect().await {
            Ok(c) => c.to_bytes(),
            Err(err) => {
                let mut resp = if err.downcast_ref::<LengthLimitError>().is_some() {
                    json_resp(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        serde_json::json!({ "error": "payload too large" }),
                    )
                } else {
                    http::Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(full_body(Bytes::from_static(
                            b"failed to read request body",
                        )))
                        .unwrap()
                };
                if is_tls && state.hsts_enabled {
                    resp.headers_mut().insert(
                        http::header::STRICT_TRANSPORT_SECURITY,
                        http::HeaderValue::from_static("max-age=31536000"),
                    );
                }
                return resp;
            }
        }
    };
    serve_buffered_unified(
        state,
        http::Request::from_parts(parts, collected),
        peer_ip,
        is_tls,
        false,
    )
    .await
    .into_http()
}

async fn serve_unified_inner(
    state: Arc<ServerState>,
    req: http::Request<Bytes>,
    peer_ip: IpAddr,
    is_tls: bool,
    is_h3: bool,
) -> UnifiedResponse {
    let path = req.uri().path().to_string();

    // 1. ACME HTTP-01 challenge endpoint (`/.well-known/acme-challenge/{token}`).
    #[cfg(feature = "tls")]
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if req.method() != http::Method::GET && req.method() != http::Method::HEAD {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::ALLOW,
                http::HeaderValue::from_static("GET, HEAD"),
            );
            return UnifiedResponse {
                status: StatusCode::METHOD_NOT_ALLOWED,
                headers,
                body: UnifiedBody::Full(Bytes::new()),
            };
        }
        if let Some(key_auth) = state.acme.get(token) {
            let len = key_auth.len().to_string();
            let body = if req.method() == http::Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from(key_auth)
            };
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain"),
            );
            headers.insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            if let Ok(lv) = http::HeaderValue::from_str(&len) {
                headers.insert(http::header::CONTENT_LENGTH, lv);
            }
            return UnifiedResponse {
                status: StatusCode::OK,
                headers,
                body: UnifiedBody::Full(body),
            };
        }
    }

    // 2. Cloud load-balancer & container healthcheck (`GET /_bebox/health`).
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
        let is_admin = state.admin_on_main_port
            && state
                .engine
                .verify_admin_request_on_port(req.headers(), peer_ip, false)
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
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            return UnifiedResponse {
                status,
                headers,
                body: UnifiedBody::Full(Bytes::new()),
            };
        }
        return UnifiedResponse::json(status, payload);
    }

    // 3. Authenticated `/_bebox/*` admin control plane.
    if path.starts_with("/_bebox/") {
        if state.admin_on_main_port {
            return UnifiedResponse::from_boxed(serve_admin(state, req, peer_ip, false).await);
        }
        return UnifiedResponse::json(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "not found" }),
        );
    }

    // 4. Reactive `[[stream]]` SSE endpoints fed directly by `dimedb` / `rodedb` change feeds,
    //    authorized through the full `unsworn` auth/IP/CORS/rate-limit pipeline (`BBX-01`).
    if req.method() == http::Method::GET
        && let Some(stream_cfg) = state
            .engine
            .compiled()
            .streams
            .iter()
            .find(|s| s.path == path)
            .cloned()
    {
        if req.headers().contains_key("x-bebox-branch") {
            return UnifiedResponse::json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "X-Bebox-Branch is not supported on [[stream]] SSE endpoints" }),
            );
        }
        if !req.body().is_empty() {
            return UnifiedResponse::json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "GET SSE stream request must not include a body" }),
            );
        }
        let (parts, _) = req.into_parts();
        let preflight_req = http::Request::from_parts(parts, Bytes::new());
        return match state
            .engine
            .authorize_stream_request(&stream_cfg, preflight_req, peer_ip, is_tls)
            .await
        {
            Ok((filter_key, preflight_headers, permit)) => {
                let rx = spawn_sse_channel(Arc::clone(&state.engine), stream_cfg, filter_key);
                let builder = build_sse_response_builder(&preflight_headers);
                let headers = builder.headers_ref().cloned().unwrap_or_default();
                UnifiedResponse {
                    status: StatusCode::OK,
                    headers,
                    body: UnifiedBody::Sse { rx, permit },
                }
            }
            Err(handled) => UnifiedResponse {
                status: handled.status,
                headers: handled.headers,
                body: UnifiedBody::Full(handled.body),
            },
        };
    }

    // 4b. Reject `[[ws]]` over HTTP/3 cleanly (TCP upgrade is handled in `serve_one`).
    if is_h3
        && req.method() == http::Method::GET
        && state
            .engine
            .compiled()
            .ws_routes
            .iter()
            .any(|w| w.match_path(&path).is_some())
    {
        if req.headers().contains_key("x-bebox-branch") {
            return UnifiedResponse::json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "X-Bebox-Branch is not supported on [[ws]] WebSocket endpoints" }),
            );
        }
        return UnifiedResponse::json(
            StatusCode::UPGRADE_REQUIRED,
            serde_json::json!({ "error": "WebSocket upgrade requires HTTP/1.1 over TCP" }),
        );
    }

    let req_method = req.method().clone();
    let accept_encoding = req
        .headers()
        .get(http::header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let (mut parts, collected) = req.into_parts();

    // 5. Transparent follower -> leader / peer HTTP/HTTPS forwarding when clustered,
    //    plus Ephemeral CoW Branch routing (`X-Bebox-Branch`).
    #[cfg(feature = "cluster")]
    let mut effective_peer_ip = peer_ip;
    #[cfg(not(feature = "cluster"))]
    let effective_peer_ip = peer_ip;

    let branch_hdr = parts
        .headers
        .get("x-bebox-branch")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    #[cfg(feature = "cluster")]
    {
        let query_str = parts.uri.query().unwrap_or("");
        let now_secs = state.engine.clock.now_ms() / 1000;
        let verified_forward_ip = state.cluster.as_ref().and_then(|c| {
            c.verify_forward_header(
                "app",
                parts.method.as_str(),
                &path,
                query_str,
                &parts.headers,
                Some(&collected),
                now_secs,
            )
        });
        parts.headers.remove("x-bebox-forwarded");
        parts.headers.remove("x-bebox-forwarded-sig");
        parts.headers.remove("x-bebox-forwarded-ts");
        parts.headers.remove("x-bebox-forwarded-nonce");
        parts.headers.remove("x-bebox-client-ip");
        if let Some(orig_ip) = verified_forward_ip {
            effective_peer_ip = orig_ip;
        }

        if let Some(ref bid) = branch_hdr {
            if verified_forward_ip.is_none()
                && let Some(cluster) = &state.cluster
                && let Some(owner_id) = BranchManager::parse_owner_node_id(bid)
                && let Some(peer_url) = cluster.peer_url(owner_id)
            {
                let sig = cluster.sign_forward_header(
                    "app",
                    parts.method.as_str(),
                    &path,
                    query_str,
                    peer_ip,
                    Some(&collected),
                    now_secs,
                );
                return UnifiedResponse::from_boxed(
                    forward_http_to_leader(
                        &state.client,
                        &peer_url,
                        &path,
                        query_str,
                        &parts.method,
                        &parts.headers,
                        peer_ip,
                        sig.as_ref().map(|(ts, s)| (ts.as_str(), None, s.as_str())),
                        collected,
                    )
                    .await,
                );
            }
        } else {
            let is_mutating = matches!(parts.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            if is_mutating
                && verified_forward_ip.is_none()
                && let Some(cluster) = &state.cluster
                && cluster.forward_to_leader()
            {
                if cluster.is_split_leader() {
                    cluster.align_leadership_once();
                    for _ in 0..20 {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        if !cluster.is_split_leader() {
                            break;
                        }
                        cluster.align_leadership_once();
                    }
                }
                let target_leader = if cluster.state_role().is_some() {
                    if !cluster.is_split_leader() {
                        cluster.leader_url()
                    } else {
                        cluster.state_leader_url().or_else(|| cluster.leader_url())
                    }
                } else {
                    cluster.leader_url()
                };
                if let Some(leader_url) = target_leader {
                    let sig = cluster.sign_forward_header(
                        "app",
                        parts.method.as_str(),
                        &path,
                        query_str,
                        peer_ip,
                        Some(&collected),
                        now_secs,
                    );
                    return UnifiedResponse::from_boxed(
                        forward_http_to_leader(
                            &state.client,
                            &leader_url,
                            &path,
                            query_str,
                            &parts.method,
                            &parts.headers,
                            peer_ip,
                            sig.as_ref().map(|(ts, s)| (ts.as_str(), None, s.as_str())),
                            collected,
                        )
                        .await,
                    );
                }
            }
        }
    }
    #[cfg(not(feature = "cluster"))]
    {
        parts.headers.remove("x-bebox-forwarded");
        parts.headers.remove("x-bebox-forwarded-sig");
        parts.headers.remove("x-bebox-forwarded-ts");
        parts.headers.remove("x-bebox-forwarded-nonce");
        parts.headers.remove("x-bebox-client-ip");
    }

    let handled = if let Some(bid) = branch_hdr {
        let now_ms = state.engine.clock.now_ms();
        let Some(branch) = state.engine.branches.get(&bid, now_ms) else {
            return UnifiedResponse::json(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": format!("branch `{bid}` not found or expired") }),
            );
        };
        let branch_token_ok = parts
            .headers
            .get("x-bebox-branch-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|tok| branch.verify_token(tok.trim()));
        let admin_ok = state
            .engine
            .verify_admin_request_on_port(&parts.headers, effective_peer_ip, false)
            .is_ok();
        if !branch_token_ok && !admin_ok {
            return UnifiedResponse::json(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({
                    "error": "branch request requires a valid `X-Bebox-Branch-Token` header or admin credentials"
                }),
            );
        }
        let req_bytes = http::Request::from_parts(parts, collected);
        LiveHandledResponse::Buffered(
            state
                .engine
                .handle_request_on_branch(branch, req_bytes, effective_peer_ip, is_tls)
                .await,
        )
    } else {
        let req_bytes = http::Request::from_parts(parts, collected);
        state
            .engine
            .handle_request_live(req_bytes, effective_peer_ip, is_tls)
            .await
    };

    match handled {
        LiveHandledResponse::Stream(live) => UnifiedResponse {
            status: live.status,
            headers: live.headers,
            body: UnifiedBody::Stream(live.rx),
        },
        LiveHandledResponse::Buffered(mut handled) => {
            if handled.disk_stream.is_none()
                && handled.body.len() >= crate::compression::MIN_COMPRESS_BYTES
                && handled.body.len() <= crate::compression::MAX_COMPRESS_BYTES
            {
                let mut hdrs = std::mem::take(&mut handled.headers);
                let body = std::mem::take(&mut handled.body);
                let status = handled.status;
                let method = req_method.clone();
                let ae = accept_encoding;
                if let Ok((new_hdrs, new_body)) = tokio::task::spawn_blocking(move || {
                    let out = crate::compression::maybe_compress_response(
                        &method,
                        ae.as_deref(),
                        status,
                        &mut hdrs,
                        body,
                    );
                    (hdrs, out)
                })
                .await
                {
                    handled.headers = new_hdrs;
                    handled.body = new_body;
                }
            }
            if let Some((path, start, len)) = handled.disk_stream {
                let rx = spawn_disk_file_stream(path, start, len);
                UnifiedResponse {
                    status: handled.status,
                    headers: handled.headers,
                    body: UnifiedBody::Stream(rx),
                }
            } else {
                UnifiedResponse {
                    status: handled.status,
                    headers: handled.headers,
                    body: UnifiedBody::Full(handled.body),
                }
            }
        }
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
