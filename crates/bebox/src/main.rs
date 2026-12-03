//! The `bebox` CLI and single-binary HTTP/SSE/Raft runtime.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::config::{FsSource, compile_project, pack_cartridge};
use bebox_core::{BuildOptimizers, generate_native_crate};
use bebox_runtime::wasm::{WasmHandlerConfig, precompile_wasm};
use bebox_runtime::{
    AcmeChallengeStore, BeboxClusterNode, BeboxEngine, BoxClock, DevReloader, HyperOutbound,
    SystemClock, SystemRng, TlsRuntime,
};
use bebox_sim::SimBox;
use bytes::Bytes;
use clap::{Parser, Subcommand};
use http::StatusCode;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(
    name = "bebox",
    version,
    about = "Backend-in-a-Box: single-binary API router, transactional DB, and in-process polyglot handlers."
)]
struct Cli {
    /// Project directory.
    #[arg(long, short = 'C', global = true, default_value = ".")]
    dir: PathBuf,
    /// Config file relative to project directory.
    #[arg(long, short, global = true, default_value = "bebox.toml")]
    config: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate `bebox.toml` (routes, auth, schemas, admin, cluster, and embedded dimedb schema).
    Check,
    /// Print the unified security & database plan.
    Plan,
    /// Run the single-binary backend server (HTTP/HTTPS/HTTP3 + SSE streams + embedded dimedb + optional TCP Raft cluster).
    Serve {
        /// Override `[server].listen`.
        #[arg(long)]
        listen: Option<String>,
    },
    /// Run in live-reload dev mode: watches `bebox.toml` and handlers, hot-swapping Cartridges
    /// on save without restarting `dimedb` or dropping SSE streams.
    Dev {
        /// Override `[server].listen`.
        #[arg(long)]
        listen: Option<String>,
        /// File watch poll interval in milliseconds.
        #[arg(long, default_value_t = 150)]
        interval_ms: u64,
    },
    /// Compile the entire project (config + precompiled TS/AOT-Wasm cartridge + Tier 2 native Rust handlers)
    /// into one slim standalone executable binary (`boxc`).
    Build {
        /// Build target (currently `"native"`).
        #[arg(long, default_value = "native")]
        target: String,
        /// Output binary path (defaults to `<dir>/dist/<app-name>`).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Build with `--release`.
        #[arg(long)]
        release: bool,
        /// Build with slim stripped `--profile dist` (`lto = "thin"`, `strip = true`, `opt-level = "s"`).
        #[arg(long)]
        dist: bool,
    },
    /// Pack `bebox.toml` and all referenced `.ts`/`.js`/`.wasm` handlers into a portable `.cartridge` bundle.
    Pack {
        /// Cartridge version number.
        #[arg(long, default_value_t = 2)]
        version: u64,
        /// Output cartridge file path.
        #[arg(long, short, default_value = "app.cartridge")]
        out: PathBuf,
    },
    /// Hot-swap a packed `.cartridge` onto a running `bebox serve` node or Raft cluster (zero restart).
    Deploy {
        /// Path to the `.cartridge` file produced by `bebox pack`.
        cartridge: PathBuf,
        /// Target `bebox serve` URL (e.g. `http://127.0.0.1:8080`).
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        /// Admin Bearer token matching `[admin].token` (or `BEBOX_ADMIN_TOKEN` env var).
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        /// Override the `unsworn plan --diff` safety gate when loosening auth/policies.
        #[arg(long)]
        allow_looser: bool,
    },
    /// Boot the entire backend in deterministic in-memory simulation mode (`bebox-sim`).
    Sim {
        /// Deterministic simulation seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Optional HTTP request to execute in format `METHOD /path` (repeatable).
        #[arg(long = "req")]
        requests: Vec<String>,
    },
}

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn full_body(b: Bytes) -> BoxBody {
    Full::new(b).boxed()
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let source = FsSource::new(&cli.dir);

    match cli.command {
        Command::Check => match compile_project(&source, &cli.config) {
            Ok(compiled) => {
                println!(
                    "OK: `{}` v{} — {} routes, {} streams, cluster={}, db={}",
                    compiled.app.name,
                    compiled.app.version,
                    compiled.unsworn_project.routes.len(),
                    compiled.streams.len(),
                    compiled
                        .cluster
                        .as_ref()
                        .map(|c| format!("node {} ({} peers)", c.node_id, c.peers.len()))
                        .unwrap_or_else(|| "single".to_string()),
                    compiled
                        .db_schema
                        .as_ref()
                        .map(|s| format!("{} tables / {} commands", s.tables.len(), s.commands.len()))
                        .unwrap_or_else(|| "none".to_string())
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Plan => match compile_project(&source, &cli.config) {
            Ok(compiled) => {
                let plan = unsworn_core::plan::Plan::of(&compiled.unsworn_project);
                println!(
                    "=== bebox plan: {} v{} ===",
                    compiled.app.name, compiled.app.version
                );
                println!("{}", plan.render());
                if let Some(schema) = &compiled.db_schema {
                    println!("=== dimedb schema ===");
                    for t in &schema.tables {
                        println!("  table {} (tag={})", t.name, t.tag);
                    }
                    for c in &schema.commands {
                        println!("  command {} (tag={})", c.name, c.tag);
                    }
                }
                if !compiled.streams.is_empty() {
                    println!("=== reactive [[stream]] SSE ===");
                    for s in &compiled.streams {
                        println!("  SSE {} -> table `{}`", s.path, s.table);
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Serve { listen } => {
            if let Err(e) = run_server(&source, &cli.config, listen, None).await {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::Dev {
            listen,
            interval_ms,
        } => {
            if let Err(e) =
                run_server(&source, &cli.config, listen, Some((&cli.dir, interval_ms))).await
            {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::Build {
            target,
            out,
            release,
            dist,
        } => {
            if target != "native" {
                eprintln!("error: unsupported target `{target}` (expected `native`)");
                return ExitCode::FAILURE;
            }
            let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
            let build_dir = cli.dir.join(".bebox/native-build");

            let ts_fn = |path: &str, src: &str| bebox_runtime::ts::transpile_ts(path, src);
            let wasm_fn = |bytes: &[u8]| precompile_wasm(bytes, WasmHandlerConfig::default());
            let optimizers = BuildOptimizers {
                transpile_ts: Some(&ts_fn),
                precompile_wasm: Some(&wasm_fn),
            };

            let generated =
                match generate_native_crate(&source, &cli.config, &build_dir, &ws_root, optimizers) {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };

            let shared_target = ws_root.join("target");
            let mut cmd = std::process::Command::new("cargo");
            cmd.arg("build")
                .arg("--manifest-path")
                .arg(generated.crate_dir.join("Cargo.toml"))
                .env("CARGO_TARGET_DIR", &shared_target);
            let profile_dir = if dist {
                cmd.arg("--profile").arg("dist");
                "dist"
            } else if release {
                cmd.arg("--release");
                "release"
            } else {
                "debug"
            };
            let status = match cmd.status() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error invoking cargo build: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if !status.success() {
                return ExitCode::FAILURE;
            }

            let built_bin = shared_target.join(profile_dir).join(&generated.binary_name);
            let final_out = out.unwrap_or_else(|| cli.dir.join("dist").join(&generated.binary_name));
            if let Some(parent) = final_out.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::copy(&built_bin, &final_out) {
                eprintln!(
                    "error copying `{}` -> `{}`: {e}",
                    built_bin.display(),
                    final_out.display()
                );
                return ExitCode::FAILURE;
            }
            println!(
                "Built slim standalone binary `{}` (profile={}, features={:?}, precompiled_ts={}, aot_wasm={}, native_handlers={}, cartridge={} bytes) -> {}",
                generated.app_name,
                profile_dir,
                generated.enabled_features,
                generated.precompiled_ts_count,
                generated.precompiled_wasm_count,
                generated.native_handlers.len(),
                generated.embedded_cartridge_bytes,
                final_out.display()
            );
            ExitCode::SUCCESS
        }
        Command::Pack { version, out } => {
            let now_ms = SystemClock::new().now_ms();
            match pack_cartridge(&source, &cli.config, version, now_ms)
                .and_then(|c| c.to_bytes().map(|b| (c, b)))
            {
                Ok((cartridge, bytes)) => {
                    if let Err(e) = std::fs::write(&out, &bytes) {
                        eprintln!("error writing `{}`: {e}", out.display());
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "Packed `{}` v{} ({} modules, {} bytes) -> {}",
                        cartridge.manifest.name,
                        cartridge.manifest.version,
                        cartridge.modules.len(),
                        bytes.len(),
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Deploy {
            cartridge,
            url,
            token,
            allow_looser,
        } => {
            let raw = match std::fs::read(&cartridge) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error reading `{}`: {e}", cartridge.display());
                    return ExitCode::FAILURE;
                }
            };
            let parsed = match Cartridge::from_bytes(&raw) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let op_bytes = match CartridgeOp::Deploy(parsed).to_bytes() {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let query = if allow_looser {
                "?allow_looser=true"
            } else {
                ""
            };
            let endpoint = format!("{}/_bebox/deploy{query}", url.trim_end_matches('/'));
            let connector = hyper_util::client::legacy::connect::HttpConnector::new();
            let client =
                hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build(connector);
            let mut builder = http::Request::builder()
                .method(http::Method::POST)
                .uri(&endpoint)
                .header("content-type", "application/octet-stream");
            if let Some(tok) = token.as_deref().filter(|s| !s.is_empty()) {
                builder = builder.header("authorization", format!("Bearer {tok}"));
            }
            if allow_looser {
                builder = builder.header("x-bebox-allow-looser", "true");
            }
            let req = builder.body(Full::new(Bytes::from(op_bytes))).unwrap();
            match client.request(req).await {
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    println!("{} {}", status.as_u16(), String::from_utf8_lossy(&body));
                    if status.is_success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("deploy request failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Sim { seed, requests } => {
            let sim = match SimBox::start(&source, &cli.config, seed) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!(
                "bebox sim booted `{}` (seed={seed}, start_ms={})",
                sim.engine.compiled().app.name,
                sim.clock.now_ms()
            );
            for raw in requests {
                let mut parts = raw.splitn(2, ' ');
                let method = parts.next().unwrap_or("GET");
                let uri = parts.next().unwrap_or("/");
                let resp = sim.send(method, uri, &[], None).await;
                println!(
                    "  {method} {uri} -> {} {}",
                    resp.status.as_u16(),
                    String::from_utf8_lossy(&resp.body)
                );
            }
            let transcript_json = serde_json::to_string_pretty(&sim.transcript()).unwrap();
            println!("{transcript_json}");
            ExitCode::SUCCESS
        }
    }
}

struct ServerState {
    engine: Arc<BeboxEngine>,
    cluster: Option<Arc<BeboxClusterNode>>,
    admin_on_main_port: bool,
    acme: AcmeChallengeStore,
    h3_alt_svc: Option<String>,
}

async fn run_server(
    source: &FsSource,
    config_file: &str,
    listen_override: Option<String>,
    dev_watch: Option<(&PathBuf, u64)>,
) -> Result<(), String> {
    let outbound = Arc::new(HyperOutbound::new(tokio::runtime::Handle::current()));
    let clock = Arc::new(SystemClock::new());
    let rng = Arc::new(SystemRng::new());
    let initial_compiled = bebox_core::compile_project(source, config_file)?;

    let is_dev = dev_watch.is_some();

    // Start real multi-host TCP Raft cluster (both SystemDb/Cartridge Raft AND
    // App `[db]` DynamicClusterNode) when `[cluster]` is declared; otherwise single-node.
    let (engine, cluster) = match &initial_compiled.cluster {
        Some(cluster_cfg) => {
            let base = initial_compiled
                .db_config
                .as_ref()
                .map(|c| c.dir.as_str())
                .unwrap_or("data");
            let raft_base = std::path::Path::new(base).join("__bebox_cluster");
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
            let eng = BeboxEngine::open_from_source(
                source,
                config_file,
                clock,
                rng,
                outbound,
                is_dev,
            )?;
            (eng, None)
        }
    };

    let _dev_stop = dev_watch.map(|(dir, interval_ms)| {
        tracing::info!(
            dir = %dir.display(),
            interval_ms,
            "bebox dev live reload enabled (Cartridge hot-swap on save)"
        );
        DevReloader::new(dir, config_file, Arc::clone(&engine))
            .spawn(std::time::Duration::from_millis(interval_ms.max(50)))
    });

    let compiled = engine.compiled();
    let listen_addr = listen_override
        .unwrap_or_else(|| compiled.unsworn_project.server.listen.clone());
    let addr: SocketAddr = listen_addr
        .parse()
        .map_err(|e| format!("invalid listen address `{listen_addr}`: {e}"))?;

    // Optional native TLS 1.3 (ALPN h2/http1.1) + ACME HTTP-01 + HTTP/3 (QUIC UDP).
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

    let acme = tls_runtime
        .as_ref()
        .map(|(t, _)| t.acme_challenges.clone())
        .unwrap_or_else(AcmeChallengeStore::new);
    let _h3_endpoint = match &tls_runtime {
        Some((t, true)) => {
            let ep = t.start_http3(addr, Arc::clone(&engine))?;
            tracing::info!(listen = %addr, "HTTP/3 (QUIC) UDP listener started");
            Some(ep)
        }
        _ => None,
    };
    let h3_alt_svc = _h3_endpoint
        .as_ref()
        .map(|_| format!("h3=\":{}\"; ma=86400", addr.port()));

    let dedicated_admin_listen = compiled.admin.listen.clone();
    let state = Arc::new(ServerState {
        engine: Arc::clone(&engine),
        cluster,
        admin_on_main_port: dedicated_admin_listen.is_none(),
        acme,
        h3_alt_svc,
    });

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
    let tls_acceptor = tls_runtime.as_ref().map(|(t, _)| t.acceptor.clone());
    tracing::info!(
        app = %compiled.app.name,
        listen = %addr,
        tls = tls_acceptor.is_some(),
        http3 = _h3_endpoint.is_some(),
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
        let acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                let st = Arc::clone(&st);
                async move { Ok::<_, Infallible>(serve_one(st, req, peer_ip).await) }
            });
            if let Some(acc) = acceptor {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let io = TokioIo::new(tls_stream);
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            } else {
                let io = TokioIo::new(stream);
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            }
        });
    }
}

async fn serve_one(
    state: Arc<ServerState>,
    req: http::Request<hyper::body::Incoming>,
    client_ip: IpAddr,
) -> http::Response<BoxBody> {
    let path = req.uri().path().to_string();

    // ACME HTTP-01 challenge endpoint (`/.well-known/acme-challenge/{token}`).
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

    if path.starts_with("/_bebox/") {
        if state.admin_on_main_port {
            return serve_admin(state, req, client_ip).await;
        }
        return json_resp(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "admin API is served on dedicated [admin].listen port" }),
        );
    }

    // Reactive `[[stream]]` SSE endpoints directly fed by `dimedb`'s change feed.
    if req.method() == http::Method::GET
        && let Some(stream_cfg) = state
            .engine
            .compiled()
            .streams
            .iter()
            .find(|s| s.path == path)
            .cloned()
    {
        return serve_sse(Arc::clone(&state.engine), stream_cfg);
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

    // If clustered and this node is a follower of the App `[db]` Raft group (or SystemDb
    // Raft group when `[db]` is unused), transparently forward mutating app requests to
    // the current leader so clients can hit any node in the cluster.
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

    let req_bytes = http::Request::from_parts(parts, collected);
    let handled = state.engine.handle_request(req_bytes, client_ip).await;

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
    if let Err((status, msg)) = state.engine.verify_admin_request(req.headers(), client_ip) {
        return json_resp(status, serde_json::json!({ "error": msg }));
    }

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().clone();
    let headers_clone = req.headers().clone();
    let allow_looser = query.contains("allow_looser=true")
        || headers_clone
            .get("x-bebox-allow-looser")
            .and_then(|v| v.to_str().ok())
            == Some("true");

    if path == "/_bebox/status" && method == http::Method::GET {
        let cluster_info = state.cluster.as_ref().map(|c| {
            serde_json::json!({
                "node_id": c.node_id(),
                "role": format!("{:?}", c.role()),
                "leader_id": c.leader_id(),
                "db_role": c.db_role().map(|r| format!("{r:?}")),
                "db_leader_id": c.db_leader_id(),
            })
        });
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
    if let Some(cluster) = &state.cluster
        && cluster.forward_to_leader()
        && !headers_clone.contains_key("x-bebox-forwarded")
        && let Some(leader_url) = cluster.leader_url()
    {
        return forward_http_to_leader(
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
            Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({ "error": e })),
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
            Err(e) => json_resp(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({ "error": e })),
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
        return json_resp(StatusCode::UNPROCESSABLE_ENTITY, serde_json::json!({ "error": e }));
    }

    if let Some(cluster) = &state.cluster {
        match cluster.propose_cartridge_op(&op) {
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
        }
    } else {
        match state.engine.apply_cartridge_op_checked(0, op, allow_looser) {
            Ok(receipt) => json_resp(StatusCode::OK, serde_json::to_value(receipt).unwrap()),
            Err(e) => json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
        }
    }
}

async fn forward_http_to_leader(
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
    let connector = hyper_util::client::legacy::connect::HttpConnector::new();
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build(connector);
    let mut b = http::Request::builder()
        .method(method.clone())
        .uri(&uri)
        .header("x-bebox-forwarded", "1");
    for (k, v) in headers {
        let name = k.as_str();
        if matches!(
            name,
            "host" | "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "content-length"
        ) {
            continue;
        }
        b = b.header(k, v);
    }
    let req = b.body(Full::new(body)).unwrap();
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
) -> http::Response<BoxBody> {
    let mut rx = engine.subscribe_changes();
    let (tx, rx_frames) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(64);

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
                .filter(|c| stream_cfg.table == "*" || c.table == stream_cfg.table)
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

#[allow(dead_code)]
fn _default_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}
