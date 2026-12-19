//! Unified production HTTP/1.1, HTTP/2, TLS 1.3 (ACME), HTTP/3 (QUIC), reactive
//! `[[stream]]` SSE, `/_bebox/*` admin control plane, and Raft cluster server loop.
//!
//! Shared identically by both `bebox serve` / `bebox dev` AND standalone binaries
//! synthesized by `boxc` (`bebox build --target native`), while staying feature-gated
//! on `cluster` and `tls` so slim binaries only link what the project uses.

use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::CompiledBebox;
use bebox_core::config::ProjectSource;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

#[cfg(feature = "tls")]
use crate::acme::{AcmeManager, AcmeRenewalOutcome, spawn_background_acme};
#[cfg(feature = "cluster")]
use crate::branch::BranchManager;
use crate::branch::{CreateBranchRequest, decode_base64};
#[cfg(feature = "cluster")]
use crate::cluster::BeboxClusterNode;
use crate::dev::DevReloader;
use crate::engine::{BeboxEngine, LiveHandledResponse, SystemClock, SystemRng};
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
    shutdown_rx: watch::Receiver<bool>,
}

/// Configuration for the companion plaintext HTTP listener (ACME HTTP-01 + HTTP → HTTPS redirect).
#[derive(Debug, Clone)]
pub struct HttpRedirectConfig {
    /// Redirect non-challenge plaintext HTTP requests to `https://` (`308 Permanent Redirect`).
    pub redirect_enabled: bool,
    /// Target HTTPS port (omitted from `Location` header when `443`).
    pub target_https_port: u16,
    /// Optional domain allowlist (e.g. `[tls].domains`). When non-empty, requests whose `Host`
    /// header does not match an allowed domain are rejected with `421 Misdirected Request`
    /// to prevent Host-header open redirects.
    pub allowed_domains: Vec<String>,
}

/// Drop guard stopping the companion HTTP listener task.
pub struct HttpCompanionHandle {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for HttpCompanionHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Resolves the companion plaintext HTTP bind address for ACME HTTP-01 challenges
/// and HTTP → HTTPS redirects when `[tls]` is active.
///
/// Precedence:
/// 1. `BEBOX_HTTP_LISTEN` environment variable (`"off"` or `"none"` disables it)
/// 2. Explicit `[tls].http_listen` in `bebox.toml`
/// 3. Automatic `<https-ip>:80` when HTTPS binds port `443` and (`http_redirect` or ACME is enabled)
#[cfg(feature = "tls")]
pub fn resolve_http_listen_addr(
    tls: &bebox_core::config::TlsConfig,
    https_addr: SocketAddr,
) -> Result<Option<SocketAddr>, String> {
    if let Ok(env_val) = std::env::var("BEBOX_HTTP_LISTEN") {
        let trimmed = env_val.trim();
        if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
            return Ok(None);
        }
        if !trimmed.is_empty() {
            let parsed: SocketAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid `BEBOX_HTTP_LISTEN` address `{trimmed}`: {e}"))?;
            if parsed == https_addr {
                return Err(format!(
                    "`BEBOX_HTTP_LISTEN` (`{parsed}`) cannot be identical to HTTPS listener (`{https_addr}`)"
                ));
            }
            return Ok(Some(parsed));
        }
    }

    if let Some(raw) = tls
        .http_listen
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed: SocketAddr = raw
            .parse()
            .map_err(|e| format!("invalid `[tls].http_listen` address `{raw}`: {e}"))?;
        if parsed == https_addr {
            return Err(format!(
                "`[tls].http_listen` (`{parsed}`) cannot be identical to HTTPS listener (`{https_addr}`)"
            ));
        }
        return Ok(Some(parsed));
    }

    if https_addr.port() == 443 && (tls.http_redirect || tls.acme_enabled()) {
        return Ok(Some(SocketAddr::new(https_addr.ip(), 80)));
    }

    Ok(None)
}

/// Spawns the companion plaintext HTTP listener handling `/.well-known/acme-challenge/{token}`
/// and optional `308 Permanent Redirect` upgrades to `https://`.
#[cfg(feature = "tls")]
pub fn spawn_http_companion_listener(
    listener: TcpListener,
    acme: AcmeChallengeStore,
    redirect_cfg: HttpRedirectConfig,
) -> HttpCompanionHandle {
    let redirect_cfg = Arc::new(redirect_cfg);
    let handle = tokio::spawn(async move {
        const MAX_COMPANION_CONNS: usize = 1_024;
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_COMPANION_CONNS));
        while let Ok((stream, _peer)) = listener.accept().await {
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let io = TokioIo::new(stream);
            let acme = acme.clone();
            let redirect_cfg = Arc::clone(&redirect_cfg);
            tokio::spawn(async move {
                let _permit = permit;
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let acme = acme.clone();
                    let redirect_cfg = Arc::clone(&redirect_cfg);
                    async move {
                        let (parts, _body) = req.into_parts();
                        Ok::<_, Infallible>(serve_http_companion_parts(
                            &parts,
                            &acme,
                            &redirect_cfg,
                        ))
                    }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    HttpCompanionHandle { handle }
}

/// Pure request handler for the companion plaintext HTTP listener (ACME HTTP-01 + 308 HTTPS redirect).
#[cfg(feature = "tls")]
pub fn serve_http_companion_parts(
    parts: &http::request::Parts,
    acme: &AcmeChallengeStore,
    redirect_cfg: &HttpRedirectConfig,
) -> http::Response<BoxBody> {
    let path = parts.uri.path();

    // 1. Always serve ACME HTTP-01 challenges directly without redirecting.
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if parts.method != http::Method::GET && parts.method != http::Method::HEAD {
            return http::Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(http::header::ALLOW, "GET, HEAD")
                .body(full_body(Bytes::new()))
                .unwrap();
        }
        if let Some(key_auth) = acme.get(token) {
            let len = key_auth.len().to_string();
            let body = if parts.method == http::Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from(key_auth)
            };
            return http::Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .header(http::header::CACHE_CONTROL, "no-store")
                .header(http::header::CONTENT_LENGTH, len)
                .body(full_body(body))
                .unwrap();
        }
        return http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(full_body(Bytes::from_static(
                b"ACME challenge token not found",
            )))
            .unwrap();
    }

    // 2. If redirect is disabled, reject plaintext HTTP cleanly.
    if !redirect_cfg.redirect_enabled {
        return json_resp(
            StatusCode::UPGRADE_REQUIRED,
            serde_json::json!({ "error": "HTTPS is required for this server" }),
        );
    }

    // 3. Extract and validate host from `Host` header (or URI authority) to prevent open redirects.
    let raw_host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| parts.uri.authority().map(|a| a.as_str()));

    let Some(host) = raw_host.and_then(extract_safe_redirect_host) else {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "missing or invalid Host header" }),
        );
    };

    if !redirect_cfg.allowed_domains.is_empty() {
        if !redirect_cfg
            .allowed_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&host))
        {
            return json_resp(
                StatusCode::MISDIRECTED_REQUEST,
                serde_json::json!({ "error": "unrecognized Host for HTTPS redirect" }),
            );
        }
    } else if !matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]"
    ) {
        return json_resp(
            StatusCode::MISDIRECTED_REQUEST,
            serde_json::json!({ "error": "unrecognized Host for HTTPS redirect without configured [tls].domains" }),
        );
    }

    // 4. Construct safe `https://` redirect Location preserving path and query.
    let pq = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if !pq.starts_with('/') || pq.chars().any(|c| c.is_control()) {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "invalid request target" }),
        );
    }

    let location = if redirect_cfg.target_https_port == 443 {
        format!("https://{host}{pq}")
    } else {
        format!("https://{host}:{}{pq}", redirect_cfg.target_https_port)
    };

    let Ok(loc_val) = http::HeaderValue::from_str(&location) else {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "invalid redirect target" }),
        );
    };

    http::Response::builder()
        .status(StatusCode::PERMANENT_REDIRECT)
        .header(http::header::LOCATION, loc_val)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(full_body(Bytes::new()))
        .unwrap()
}

/// Extracts a safe host (without port) from an HTTP `Host` header value, rejecting
/// userinfo (`@`), paths (`/`), backslashes, whitespace, and control characters.
#[cfg(feature = "tls")]
fn extract_safe_redirect_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    // Bracketed IPv6 literal: `[::1]` or `[::1]:80`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?;
        }
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(format!("[{inner}]"));
    }

    // Hostname or IPv4 with optional `:port`
    let host_part = match trimmed.rsplit_once(':') {
        Some((h, port_str)) if !h.contains(':') => {
            port_str.parse::<u16>().ok()?;
            h
        }
        Some(_) => return None, // unbracketed multi-colon IPv6 is invalid in Host
        None => trimmed,
    };

    if host_part.is_empty() {
        return None;
    }
    if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(host_part.to_string());
    }
    if host_part.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return Some(host_part.to_ascii_lowercase());
    }
    None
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
    let _h3_endpoint = match &tls_setup {
        Some((t, tcfg, _)) if tcfg.http3 => {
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
                                async move { Ok::<_, Infallible>(serve_admin(st, req, peer_ip, true).await) }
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

async fn serve_one(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    is_tls: bool,
) -> http::Response<BoxBody> {
    let req_start = Instant::now();
    let _in_flight = InFlightGuard::new(Arc::clone(&state.engine));
    let method_str = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let traceparent = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut resp = serve_one_inner(Arc::clone(&state), req, peer_ip, is_tls).await;
    if is_tls {
        let headers = resp.headers_mut();
        if state.hsts_enabled && !headers.contains_key(http::header::STRICT_TRANSPORT_SECURITY) {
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
        method = %method_str,
        path = %path,
        status,
        latency_ms = (latency_us as f64) / 1000.0,
        peer_ip = %peer_ip,
        cartridge_version = state.engine.active_version(),
        traceparent = traceparent.as_deref().unwrap_or(""),
        "http request"
    );
    resp
}

async fn serve_one_inner(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    is_tls: bool,
) -> http::Response<BoxBody> {
    let path = req.uri().path().to_string();

    // 1. ACME HTTP-01 challenge endpoint (`/.well-known/acme-challenge/{token}`).
    #[cfg(feature = "tls")]
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if req.method() != http::Method::GET && req.method() != http::Method::HEAD {
            return http::Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(http::header::ALLOW, "GET, HEAD")
                .body(full_body(Bytes::new()))
                .unwrap();
        }
        if let Some(key_auth) = state.acme.get(token) {
            let len = key_auth.len().to_string();
            let body = if req.method() == http::Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from(key_auth)
            };
            return http::Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .header(http::header::CACHE_CONTROL, "no-store")
                .header(http::header::CONTENT_LENGTH, len)
                .body(full_body(body))
                .unwrap();
        }
    }

    // 2. Cloud load-balancer & container healthcheck (`GET /_bebox/health`).
    //    Public callers receive a minimal liveness payload (`ok`, `status`);
    //    verified admins receive runtime metadata (`app`, `active_version`, `bebox_version`).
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
            return http::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(full_body(Bytes::new()))
                .unwrap();
        }
        return json_resp(status, payload);
    }

    // 3. Authenticated `/_bebox/*` admin control plane.
    if path.starts_with("/_bebox/") {
        if state.admin_on_main_port {
            return serve_admin(state, req, peer_ip, false).await;
        }
        return json_resp(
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
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "X-Bebox-Branch is not supported on [[stream]] SSE endpoints" }),
            );
        }
        use hyper::body::Body as _;
        let (parts, incoming) = req.into_parts();
        if !incoming.is_end_stream() {
            match Limited::new(incoming, 1024).collect().await {
                Ok(c) => {
                    if !c.to_bytes().is_empty() {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "error": "GET SSE stream request must not include a body" }),
                        );
                    }
                }
                Err(_) => {
                    return json_resp(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        serde_json::json!({ "error": "GET SSE stream request must not include a body" }),
                    );
                }
            }
        }
        let preflight_req = http::Request::from_parts(parts, Bytes::new());
        return match state
            .engine
            .authorize_stream_request(&stream_cfg, preflight_req, peer_ip, is_tls)
            .await
        {
            Ok((filter_key, preflight_headers, permit)) => serve_sse(
                Arc::clone(&state.engine),
                stream_cfg,
                filter_key,
                &preflight_headers,
                permit,
            ),
            Err(handled) => {
                let mut builder = http::Response::builder().status(handled.status);
                for (k, v) in &handled.headers {
                    builder = builder.header(k, v);
                }
                builder.body(full_body(handled.body)).unwrap()
            }
        };
    }

    // 4b. Native `[[ws]]` WebSocket endpoints authorized through the full `unsworn`
    //     preflight pipeline (auth, IP, CORS, rate-limit, revocation) before RFC 6455 upgrade.
    if req.method() == http::Method::GET
        && let Some((ws_cfg, ws_params)) = state
            .engine
            .compiled()
            .ws_routes
            .iter()
            .find_map(|w| w.match_path(&path).map(|params| (w.clone(), params)))
    {
        if req.headers().contains_key("x-bebox-branch") {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "X-Bebox-Branch is not supported on [[ws]] WebSocket endpoints" }),
            );
        }
        return handle_ws_upgrade(state, ws_cfg, ws_params, req, peer_ip, is_tls).await;
    }

    use hyper::body::Body as _;
    let req_method = req.method().clone();
    let accept_encoding = req
        .headers()
        .get(http::header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let max_body = state.engine.max_request_body_bytes();
    let (mut parts, incoming) = req.into_parts();
    let collected = if incoming.is_end_stream() {
        Bytes::new()
    } else {
        match Limited::new(incoming, max_body).collect().await {
            Ok(c) => c.to_bytes(),
            Err(err) => {
                if err.downcast_ref::<LengthLimitError>().is_some() {
                    return json_resp(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        serde_json::json!({ "error": "payload too large" }),
                    );
                }
                return http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(full_body(Bytes::from_static(
                        b"failed to read request body",
                    )))
                    .unwrap();
            }
        }
    };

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
                return forward_http_to_leader(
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
                .await;
            }
        } else {
            let is_mutating = matches!(parts.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            if is_mutating
                && verified_forward_ip.is_none()
                && let Some(cluster) = &state.cluster
                && cluster.forward_to_leader()
            {
                // If dual-Raft groups are transiently split after failover, nudge leadership
                // co-location and wait briefly for convergence so neither `SystemDb` nor
                // `[state]`/`[sql]` writes fail with `NotLeader`.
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
                    return forward_http_to_leader(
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
                    .await;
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
            return json_resp(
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
            return json_resp(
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
        LiveHandledResponse::Stream(live) => {
            let mut builder = http::Response::builder().status(live.status);
            for (k, v) in &live.headers {
                builder = builder.header(k, v);
            }
            builder
                .body(StreamBody::new(ChannelStream(live.rx)).boxed())
                .unwrap()
        }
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
            let mut builder = http::Response::builder().status(handled.status);
            for (k, v) in &handled.headers {
                builder = builder.header(k, v);
            }
            if let Some((path, start, len)) = handled.disk_stream {
                let rx = spawn_disk_file_stream(path, start, len);
                builder
                    .body(StreamBody::new(ChannelStream(rx)).boxed())
                    .unwrap()
            } else {
                builder.body(full_body(handled.body)).unwrap()
            }
        }
    }
}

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

async fn serve_admin(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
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

    let body_bytes = match Limited::new(req.into_body(), 64 * 1024 * 1024)
        .collect()
        .await
    {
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
async fn forward_http_to_leader(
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

fn json_resp(status: StatusCode, val: serde_json::Value) -> http::Response<BoxBody> {
    let bytes = serde_json::to_vec(&val).unwrap_or_default();
    http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(full_body(Bytes::from(bytes)))
        .unwrap()
}

/// Spawns a live SSE producer channel backed by `dimedb` (`[state]`) or `rodedb` (`[sql]`)
/// change feeds; the caller holds the [`crate::engine::StreamPermit`] until the client disconnects.
pub(crate) fn spawn_sse_channel(
    engine: Arc<BeboxEngine>,
    stream_cfg: bebox_core::StreamRoute,
    filter_key: Option<String>,
) -> mpsc::Receiver<Bytes> {
    let (tx, rx_chunks) = mpsc::channel::<Bytes>(64);

    if let Some(sql_table) = stream_cfg.sql_table.clone() {
        let mut rx = engine.subscribe_sql_changes();
        tokio::spawn(async move {
            if tx
                .send(Bytes::from_static(b": bebox-sql-stream connected\n\n"))
                .await
                .is_err()
            {
                return;
            }
            loop {
                let ev = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(dropped)) => {
                        tracing::warn!(dropped, stream = %stream_cfg.path, "sql SSE subscriber lagged");
                        let msg = format!("event: lagged\ndata: {{\"dropped\":{dropped}}}\n\n");
                        if tx.send(Bytes::from(msg)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                if sql_table != "*" && ev.table != sql_table {
                    continue;
                }
                if let Some(ref fk) = filter_key {
                    let key_ok = match &ev.key {
                        Some(k) => {
                            k.as_str() == Some(fk.as_str()) || k.to_string().as_str() == fk.as_str()
                        }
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
                if tx.send(Bytes::from(line)).await.is_err() {
                    break;
                }
            }
        });
    } else {
        #[cfg(feature = "state")]
        {
            let state_table = stream_cfg.state_table.clone().unwrap_or_default();
            let mut rx = engine.subscribe_changes();
            tokio::spawn(async move {
                if tx
                    .send(Bytes::from_static(b": bebox-stream connected\n\n"))
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    let ev = match rx.recv().await {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(dropped)) => {
                            tracing::warn!(dropped, stream = %stream_cfg.path, "state SSE subscriber lagged");
                            let msg = format!("event: lagged\ndata: {{\"dropped\":{dropped}}}\n\n");
                            if tx.send(Bytes::from(msg)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let matching: Vec<_> = ev
                        .changes
                        .iter()
                        .filter(|c| {
                            let table_ok = state_table == "*" || c.table == state_table;
                            let key_ok = match &filter_key {
                                None => true,
                                Some(fk) => {
                                    c.key.as_str() == Some(fk.as_str())
                                        || c.key.to_string().as_str() == fk.as_str()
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
                    if tx.send(Bytes::from(line)).await.is_err() {
                        break;
                    }
                }
            });
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (tx, filter_key, stream_cfg);
        }
    }

    rx_chunks
}

/// Builds the common SSE `200 OK` HTTP response headers (shared by HTTP/1.1, HTTP/2, and HTTP/3).
pub(crate) fn build_sse_response_builder(
    preflight_headers: &http::HeaderMap,
) -> http::response::Builder {
    let mut rb = http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .header("x-content-type-options", "nosniff");
    for (k, v) in preflight_headers {
        if matches!(
            k.as_str(),
            "content-type"
                | "content-length"
                | "transfer-encoding"
                | "cache-control"
                | "x-content-type-options"
        ) {
            continue;
        }
        rb = rb.header(k, v);
    }
    rb
}

fn serve_sse(
    engine: Arc<BeboxEngine>,
    stream_cfg: bebox_core::StreamRoute,
    filter_key: Option<String>,
    preflight_headers: &http::HeaderMap,
    permit: crate::engine::StreamPermit,
) -> http::Response<BoxBody> {
    let rx_chunks = spawn_sse_channel(engine, stream_cfg, filter_key);
    let stream = ReceiverStream(rx_chunks, permit);
    build_sse_response_builder(preflight_headers)
        .body(StreamBody::new(stream).boxed())
        .unwrap()
}

struct ChannelStream(mpsc::Receiver<Bytes>);

impl futures_core::Stream for ChannelStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0
            .poll_recv(cx)
            .map(|opt| opt.map(|b| Ok(Frame::data(b))))
    }
}

/// Streams a byte range from a disk-backed static file in 64 KiB chunks asynchronously.
pub(crate) fn spawn_disk_file_stream(
    path: std::path::PathBuf,
    start: u64,
    len: u64,
) -> mpsc::Receiver<Bytes> {
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
        let Ok(mut file) = tokio::fs::File::open(&path).await else {
            return;
        };
        if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
            return;
        }
        let mut remaining = len;
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            match file.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    remaining -= n as u64;
                    if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

struct ReceiverStream(
    mpsc::Receiver<Bytes>,
    #[allow(dead_code)] crate::engine::StreamPermit,
);

impl futures_core::Stream for ReceiverStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0
            .poll_recv(cx)
            .map(|opt| opt.map(|b| Ok(Frame::data(b))))
    }
}

async fn handle_ws_upgrade(
    state: Arc<ServerState>,
    ws_cfg: bebox_core::WsRoute,
    ws_params: std::collections::BTreeMap<String, String>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    is_tls: bool,
) -> http::Response<BoxBody> {
    let is_upgrade = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let has_connection_upgrade = req
        .headers()
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
    let valid_ws_version = req
        .headers()
        .get("sec-websocket-version")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| v.trim() == "13");
    let ws_key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| bebox_abi::decode_base64(s).is_ok_and(|bytes| bytes.len() == 16))
        .map(str::to_string);

    if !is_upgrade || !has_connection_upgrade || !valid_ws_version || ws_key.is_none() {
        return http::Response::builder()
            .status(StatusCode::UPGRADE_REQUIRED)
            .header(http::header::UPGRADE, "websocket")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from_static(
                br#"{"error":"WebSocket upgrade required (Upgrade: websocket, Connection: upgrade, Sec-WebSocket-Version: 13, 16-byte Sec-WebSocket-Key)"}"#,
            )))
            .unwrap();
    }
    let ws_key = ws_key.unwrap();

    // Clone request metadata for `unsworn` preflight while keeping `req` intact for `hyper::upgrade::on`.
    let mut preflight_builder = http::Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    if let Some(hdrs) = preflight_builder.headers_mut() {
        *hdrs = req.headers().clone();
    }
    let preflight_req = preflight_builder.body(Bytes::new()).unwrap();

    let mut header_map = std::collections::BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let mut query_map = serde_json::Map::new();
    for (k, v) in crate::engine::dispatch::decode_query_pairs(req.uri().query()) {
        query_map.insert(k, serde_json::Value::String(v));
    }

    let (auth, preflight_headers, permit) = match state
        .engine
        .authorize_ws_request(&ws_cfg, preflight_req, peer_ip, is_tls)
        .await
    {
        Ok(ok) => ok,
        Err(handled) => {
            let mut builder = http::Response::builder().status(handled.status);
            for (k, v) in &handled.headers {
                builder = builder.header(k, v);
            }
            return builder.body(full_body(handled.body)).unwrap();
        }
    };

    let accept_key =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let conn_id = state.engine.ws_hub.next_connection_id();
    let outbound_rx = state.engine.ws_hub.register(&conn_id);
    let on_upgrade = hyper::upgrade::on(req);
    let engine = Arc::clone(&state.engine);
    let shutdown_rx = state.shutdown_rx.clone();

    tokio::spawn(async move {
        run_ws_connection(
            engine,
            ws_cfg,
            conn_id,
            auth,
            ws_params,
            query_map,
            header_map,
            on_upgrade,
            outbound_rx,
            shutdown_rx,
            permit,
        )
        .await;
    });

    let mut resp_builder = http::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key);
    for (k, v) in &preflight_headers {
        let name = k.as_str();
        if name.starts_with("access-control-")
            || name.eq_ignore_ascii_case("vary")
            || name.eq_ignore_ascii_case("x-ratelimit-limit")
            || name.eq_ignore_ascii_case("x-ratelimit-remaining")
        {
            resp_builder = resp_builder.header(k, v);
        }
    }
    resp_builder.body(full_body(Bytes::new())).unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_connection(
    engine: Arc<BeboxEngine>,
    ws_cfg: bebox_core::WsRoute,
    conn_id: String,
    auth: serde_json::Value,
    params: std::collections::BTreeMap<String, String>,
    query: serde_json::Map<String, serde_json::Value>,
    headers: std::collections::BTreeMap<String, String>,
    on_upgrade: hyper::upgrade::OnUpgrade,
    mut outbound_rx: mpsc::Receiver<crate::ws::WsOutboundCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
    _permit: crate::ws::WsPermit,
) {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::protocol::{
        CloseFrame, Message, Role, WebSocketConfig, frame::coding::CloseCode,
    };

    let upgraded = match on_upgrade.await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket HTTP upgrade failed");
            engine.ws_hub.unregister(&conn_id);
            return;
        }
    };

    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(ws_cfg.max_message_bytes);
    config.max_frame_size = Some(ws_cfg.max_message_bytes);

    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        TokioIo::new(upgraded),
        Role::Server,
        Some(config),
    )
    .await;

    // 1. Lifecycle hook: `onConnect`
    let connect_res = {
        let eng = Arc::clone(&engine);
        let cfg = ws_cfg.clone();
        let cid = conn_id.clone();
        let a = auth.clone();
        let p = params.clone();
        let q = query.clone();
        let h = headers.clone();
        tokio::task::spawn_blocking(move || {
            eng.dispatch_ws_event(
                &cfg,
                &cid,
                "onConnect",
                serde_json::Value::Null,
                None,
                a,
                p,
                q,
                h,
            )
        })
        .await
    };
    match connect_res {
        Ok(Ok(Some(resp))) => {
            if resp.status >= 400 {
                let reason = resp
                    .text
                    .or_else(|| resp.json.map(|j| j.to_string()))
                    .unwrap_or_else(|| "rejected".to_string());
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Policy,
                        reason: reason.into(),
                    })))
                    .await;
                engine.ws_hub.unregister(&conn_id);
                return;
            }
            if let Some(msg) = handler_response_to_ws_message(resp) {
                let _ = ws.send(msg).await;
            }
        }
        Ok(Ok(None)) => {}
        Ok(Err(e)) => {
            tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket onConnect handler failed");
            let _ = ws
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Error,
                    reason: "connect handler error".into(),
                })))
                .await;
            engine.ws_hub.unregister(&conn_id);
            return;
        }
        Err(_) => {
            engine.ws_hub.unregister(&conn_id);
            return;
        }
    }

    // 2. Main bidirectional message + hub broadcast + keepalive loop.
    let ping_dur = if ws_cfg.ping_interval_secs > 0 {
        Duration::from_secs(ws_cfg.ping_interval_secs)
    } else {
        Duration::from_secs(3600 * 24)
    };
    let mut ping_interval = tokio::time::interval(ping_dur);
    ping_interval.tick().await; // consume immediate first tick
    let mut awaiting_pong = false;

    loop {
        tokio::select! {
            maybe_cmd = outbound_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    crate::ws::WsOutboundCommand::Text(s) => {
                        if ws.send(Message::Text(s.as_ref().into())).await.is_err() {
                            break;
                        }
                    }
                    crate::ws::WsOutboundCommand::Binary(b) => {
                        if ws.send(Message::Binary(b)).await.is_err() {
                            break;
                        }
                    }
                    crate::ws::WsOutboundCommand::Close { code, reason } => {
                        let _ = ws.send(Message::Close(Some(CloseFrame {
                            code: CloseCode::from(code),
                            reason: reason.as_ref().into(),
                        }))).await;
                        break;
                    }
                }
            }
            maybe_msg = ws.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        let text_str = text.to_string();
                        let body = serde_json::from_str::<serde_json::Value>(&text_str)
                            .unwrap_or(serde_json::Value::String(text_str));
                        let eng = Arc::clone(&engine);
                        let cfg = ws_cfg.clone();
                        let cid = conn_id.clone();
                        let a = auth.clone();
                        let p = params.clone();
                        let q = query.clone();
                        let h = headers.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            eng.dispatch_ws_event(&cfg, &cid, "onMessage", body, None, a, p, q, h)
                        }).await;
                        match res {
                            Ok(Ok(Some(resp))) => {
                                if let Some(reply) = handler_response_to_ws_message(resp)
                                    && ws.send(reply).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket onMessage handler error");
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        let b64 = encode_ws_base64(&bin);
                        let eng = Arc::clone(&engine);
                        let cfg = ws_cfg.clone();
                        let cid = conn_id.clone();
                        let a = auth.clone();
                        let p = params.clone();
                        let q = query.clone();
                        let h = headers.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            eng.dispatch_ws_event(
                                &cfg,
                                &cid,
                                "onMessage",
                                serde_json::Value::Null,
                                Some(b64),
                                a,
                                p,
                                q,
                                h,
                            )
                        }).await;
                        match res {
                            Ok(Ok(Some(resp))) => {
                                if let Some(reply) = handler_response_to_ws_message(resp)
                                    && ws.send(reply).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket binary onMessage handler error");
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        awaiting_pong = false;
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                }
            }
            _ = ping_interval.tick(), if ws_cfg.ping_interval_secs > 0 => {
                if awaiting_pong {
                    tracing::debug!(conn_id = %conn_id, "closing WebSocket after missed pong");
                    break;
                }
                if ws.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
                awaiting_pong = true;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = ws.send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Away,
                        reason: "server shutting down".into(),
                    }))).await;
                    break;
                }
            }
        }
    }

    // 3. Lifecycle hook: `onClose` + hub cleanup.
    let eng = Arc::clone(&engine);
    let cfg = ws_cfg.clone();
    let cid = conn_id.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = eng.dispatch_ws_event(
            &cfg,
            &cid,
            "onClose",
            serde_json::Value::Null,
            None,
            auth,
            params,
            query,
            headers,
        );
    })
    .await;
    engine.ws_hub.unregister(&conn_id);
}

fn handler_response_to_ws_message(
    resp: bebox_abi::HandlerResponse,
) -> Option<tokio_tungstenite::tungstenite::Message> {
    use tokio_tungstenite::tungstenite::Message;
    if resp.status == 204 {
        return None;
    }
    if let Some(b64) = resp.body_base64
        && let Ok(bytes) = decode_base64(&b64)
    {
        return Some(Message::Binary(bytes.into()));
    }
    if let Some(text) = resp.text {
        return Some(Message::Text(text.into()));
    }
    if let Some(json) = resp.json
        && let Ok(s) = serde_json::to_string(&json)
    {
        return Some(Message::Text(s.into()));
    }
    None
}

use bebox_abi::encode_base64 as encode_ws_base64;
