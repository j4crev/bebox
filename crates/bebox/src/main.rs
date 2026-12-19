//! The `bebox` CLI and single-binary HTTP/HTTPS/HTTP3/SSE/Raft runtime.

mod scaffold;

use std::path::PathBuf;
use std::process::{ExitCode, Stdio};

use bebox_abi::{Cartridge, CartridgeOp};
use bebox_core::config::{
    EnvFile, FsSource, ProjectSource, compile_project, compile_project_symbolic,
    format_plan_warning, load_dev_env, pack_cartridge, render_sql_plan,
};
use bebox_core::{
    BeboxDepSource, BuildOptimizers, generate_container_image, generate_native_crate_with_source,
    is_valid_bebox_workspace,
};
use bebox_runtime::wasm::{WasmHandlerConfig, precompile_wasm};
use bebox_runtime::{
    BoxClock, HttpsClient, SystemClock, build_https_client, build_object_store,
    derive_encryption_key, load_backup_manifest, open_and_serve, parse_pitr_timestamp_ms,
    restore_to_fs,
};
use bebox_sim::{SimBox, TestRunOptions, run_project_tests};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use http_body_util::{BodyExt, Full};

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
    /// Scaffold a new `bebox` project with TypeScript SDK types and runnable simulation tests.
    Init {
        /// Target directory (defaults to `-C` / current directory).
        path: Option<PathBuf>,
        /// Application name (defaults to target directory name).
        #[arg(long)]
        name: Option<String>,
        /// Starter template: `fullstack` (SQL + cache + jobs + tests) or `minimal`.
        #[arg(long, default_value = "fullstack")]
        template: String,
        /// Overwrite an existing `bebox.toml` in the target directory.
        #[arg(long)]
        force: bool,
    },
    /// Run deterministic TypeScript/JS tests (`*.test.ts`) against in-process `bebox-sim`.
    Test {
        /// Optional test files or directories (defaults to `tests/*.test.ts` and `*.test.ts`).
        paths: Vec<PathBuf>,
        /// Deterministic simulation seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Only run tests whose name contains this substring.
        #[arg(long, short = 'k')]
        filter: Option<String>,
    },
    /// Validate `bebox.toml` (routes, auth, schemas, admin, cluster, and embedded dimedb schema).
    Check {
        /// Validate symbolically without requiring runtime `{env.VAR}` secrets to be set (for CI).
        #[arg(long)]
        symbolic: bool,
    },
    /// Print the unified security & database plan (compiles symbolically without requiring runtime secrets).
    Plan,
    /// Run the single-binary backend server (HTTP/HTTPS/HTTP3 + SSE streams + embedded dimedb + optional TCP Raft cluster).
    Serve {
        /// Override `[server].listen` (also supports `BEBOX_LISTEN` and cloud `PORT` env vars).
        #[arg(long)]
        listen: Option<String>,
    },
    /// Run in live-reload dev mode: watches `bebox.toml` and handlers, hot-swapping Cartridges
    /// on save without restarting `dimedb` or dropping SSE streams. Automatically loads `.env`
    /// from the project directory if present (unless `--no-env-file` is passed).
    Dev {
        /// Override `[server].listen`.
        #[arg(long)]
        listen: Option<String>,
        /// File watch poll interval in milliseconds.
        #[arg(long, default_value_t = 150)]
        interval_ms: u64,
        /// Load environment variables from this `.env` file (default: `.env` in the project
        /// directory if present). Real process environment variables always take precedence.
        #[arg(long, conflicts_with = "no_env_file")]
        env_file: Option<PathBuf>,
        /// Do not auto-load `.env` from the project directory.
        #[arg(long)]
        no_env_file: bool,
    },
    /// Build a slim standalone native binary (`--target native`) or a cloud-ready container
    /// `Dockerfile` (`--target image` for Railway, Fly.io, Render, Cloudflare Containers, Docker).
    Build {
        /// Build target: `"native"` (`boxc` standalone binary) or `"image"` (`Dockerfile`).
        #[arg(long, default_value = "native")]
        target: String,
        /// Output path (`<dir>/dist/<app-name>` for `native`; `<dir>/dist/image` for `image`).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Build `native` target with `--release`.
        #[arg(long)]
        release: bool,
        /// Build `native` target with slim stripped `--profile dist` (`lto = "thin"`, `strip = true`, `opt-level = "s"`).
        #[arg(long)]
        dist: bool,
        /// For `--target image`: override the container image supplying the `bebox` binary.
        #[arg(long)]
        from: Option<String>,
        /// For `--target native`: path to a local `bebox` source workspace checkout
        /// (also reads `BEBOX_WORKSPACE_ROOT`). When omitted outside a source checkout,
        /// `boxc` emits version-pinned remote dependencies automatically.
        #[arg(long, env = "BEBOX_WORKSPACE_ROOT")]
        bebox_path: Option<PathBuf>,
    },
    /// Pack `bebox.toml`, handlers, and static assets into a portable `.cartridge` bundle.
    Pack {
        /// Cartridge version number.
        #[arg(long, default_value_t = 2)]
        version: u64,
        /// Output cartridge file path.
        #[arg(long, short, default_value = "app.cartridge")]
        out: PathBuf,
    },
    /// Hot-swap a packed `.cartridge` onto a running `bebox serve` or `boxc` node/cluster over HTTP or HTTPS.
    Deploy {
        /// Path to the `.cartridge` file produced by `bebox pack`.
        cartridge: PathBuf,
        /// Target `bebox` HTTP or HTTPS URL (e.g. `https://my-app.up.railway.app`).
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        /// Admin Bearer token matching `[admin].token` (or `BEBOX_ADMIN_TOKEN` env var).
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        /// Override the `unsworn plan --diff` safety gate when loosening auth/policies.
        #[arg(long)]
        allow_looser: bool,
        /// Optional path to a custom PEM CA certificate for HTTPS verification (also reads `BEBOX_CA_CERT`).
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Skip TLS certificate verification (for local `[tls] self_signed = true` dev servers only).
        #[arg(long)]
        insecure: bool,
    },
    /// Instantly roll back (or activate) a loaded Cartridge version on a running `bebox` node/cluster.
    Rollback {
        /// Target cartridge version to activate (omit with `--list` to inspect loaded versions).
        version: Option<u64>,
        /// List active, shadow, and loaded cartridge versions from `/_bebox/status` without rolling back.
        #[arg(long)]
        list: bool,
        /// Target `bebox` HTTP or HTTPS URL (e.g. `https://my-app.up.railway.app`).
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        /// Admin Bearer token matching `[admin].token` (or `BEBOX_ADMIN_TOKEN` env var).
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        /// Override the `unsworn plan --diff` safety gate when rolling back loosens auth/policies.
        #[arg(long)]
        allow_looser: bool,
        /// Optional path to a custom PEM CA certificate for HTTPS verification (also reads `BEBOX_CA_CERT`).
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Skip TLS certificate verification (for local `[tls] self_signed = true` dev servers only).
        #[arg(long)]
        insecure: bool,
    },
    /// Upgrade the `bebox` CLI binary from GitHub (`j4crev/bebox`).
    Upgrade {
        /// Specific release tag to install (e.g. `v0.5.0`; defaults to `latest`).
        #[arg(long)]
        version: Option<String>,
        /// Directory where the upgraded `bebox` binary will be installed
        /// (defaults to the current `bebox` binary's directory, or `~/.local/bin`).
        #[arg(long)]
        install_dir: Option<PathBuf>,
        /// Check whether a newer GitHub release is available without installing.
        #[arg(long)]
        check: bool,
        /// Build and install directly from the Git repository (`cargo install --git https://github.com/j4crev/bebox bebox --force`).
        #[arg(long)]
        from_source: bool,
        /// Build attestation verification mode passed to `install.sh` (`auto`, `1`, or `0`).
        #[arg(long)]
        verify: Option<String>,
        /// Reinstall even if the target version matches the currently installed `bebox` version.
        #[arg(long)]
        force: bool,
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
    /// Inspect or trigger S3/R2 continuous backups configured in `[backup]`.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Restore `[state]`, `[sql]`, and `SystemDb` from S3/R2 backups (with optional Point-in-Time Recovery).
    Restore {
        /// Target PITR timestamp (`RFC3339` UTC e.g. `2026-12-04T23:55:00Z`, or epoch milliseconds).
        /// Omit to restore the latest available point in time.
        #[arg(long)]
        to: Option<String>,
        /// Optional output root directory (defaults to the paths configured in `bebox.toml`).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Overwrite existing non-empty local data directories.
        #[arg(long)]
        force: bool,
    },
    /// Probe the local server's health endpoint (used by container `HEALTHCHECK`).
    Healthcheck {
        /// Host to connect to (defaults to `127.0.0.1`).
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port to connect to (defaults to `PORT` env var, or `8080`).
        #[arg(long, env = "PORT")]
        port: Option<u16>,
        /// HTTP health endpoint path.
        #[arg(long, default_value = "/_bebox/health")]
        path: String,
        /// Connect/read/write timeout in milliseconds.
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
    /// Manage live Ephemeral CoW Branches (`create`, `ls`, `inspect`, `diff`, `cartridge`, `advance-clock`, `promote`, `rm`),
    /// or materialize an isolated local branch copy from S3/R2 PITR backups (`bebox branch <name>`).
    #[command(args_conflicts_with_subcommands = true)]
    Branch {
        #[command(subcommand)]
        action: Option<Box<BranchAction>>,
        /// Offline PITR backup branch name (created under `.bebox/branches/<name>`).
        name: Option<String>,
        /// Optional target PITR timestamp (`RFC3339` UTC or epoch ms) for offline backup branches.
        #[arg(long)]
        to: Option<String>,
        /// Overwrite an existing local offline backup branch directory of the same name.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum BranchAction {
    /// Fork one or more live Ephemeral CoW Branches on a running `bebox` server (`POST /_bebox/branches`).
    Create {
        /// Target `bebox` HTTP or HTTPS URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        /// Admin Bearer token matching `[admin].token` (or `BEBOX_ADMIN_TOKEN`).
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        /// Optional path to a custom CA certificate PEM to trust.
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Skip TLS certificate verification (for self-signed dev servers only).
        #[arg(long)]
        insecure: bool,
        /// Number of sibling branches to bulk-fork against one shared snapshot.
        #[arg(long, default_value_t = 1)]
        count: usize,
        /// Optional parent branch ID to fork from (branch-of-a-branch).
        #[arg(long)]
        from_branch: Option<String>,
        /// Bearer `branch_token` authorizing `from_branch`.
        #[arg(long)]
        from_branch_token: Option<String>,
        /// Optional TTL in seconds (clamped to `[branches].max_ttl_secs`).
        #[arg(long)]
        ttl: Option<u64>,
        /// Optional per-branch overlay memory cap in MiB.
        #[arg(long)]
        max_overlay_mb: Option<usize>,
        /// Outbound HTTP policy (`block`, `mock`, `readonly`, `live`).
        #[arg(long)]
        outbound: Option<String>,
        /// Allow Tier 3 subprocess workers inside this branch.
        #[arg(long)]
        allow_workers: bool,
        /// Pin an existing loaded Cartridge version on the server.
        #[arg(long)]
        cartridge_version: Option<u64>,
        /// Path to a packed `.cartridge` file to run exclusively inside the new branch(es).
        #[arg(long)]
        cartridge: Option<PathBuf>,
        /// Inline project file override (`relative/path=local_file_path`) layered over the active project (repeatable).
        #[arg(long = "file")]
        files: Vec<String>,
        /// Allow breaking SQL DDL in a candidate Cartridge on this branch.
        #[arg(long)]
        allow_breaking_ddl: bool,
    },
    /// List active Ephemeral CoW Branches on a running `bebox` server (`GET /_bebox/branches`).
    Ls {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Inspect metadata and overlay stats for one branch (`GET /_bebox/branches/{id}`).
    Inspect {
        /// Branch ID.
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Show the structured `[state]`, `[sql]`, and outbox diff for one branch (`GET /_bebox/branches/{id}/diff`).
    Diff {
        /// Branch ID.
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Hot-swap a candidate `.cartridge` or file override onto one existing branch (`POST /_bebox/branches/{id}/cartridge`).
    Cartridge {
        /// Branch ID.
        id: String,
        /// Optional path to a packed `.cartridge` file.
        #[arg(long)]
        cartridge: Option<PathBuf>,
        /// Inline project file override (`relative/path=local_file_path`, repeatable).
        #[arg(long = "file")]
        files: Vec<String>,
        /// Allow breaking SQL DDL on this branch.
        #[arg(long)]
        allow_breaking_ddl: bool,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Advance a branch's virtual clock by `delta_ms` milliseconds (`POST /_bebox/branches/{id}/advance-clock`).
    AdvanceClock {
        /// Branch ID.
        id: String,
        /// Offset delta in milliseconds (e.g. `60000` for +1 minute).
        delta_ms: i64,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Promote a branch's verified candidate Cartridge to live production or live shadow (`POST /_bebox/branches/{id}/promote`).
    Promote {
        /// Branch ID whose candidate Cartridge should be promoted.
        id: String,
        /// Stage and enable the candidate as live shadow instead of activating immediately.
        #[arg(long)]
        shadow: bool,
        /// Acknowledge policy relaxations (`unsworn` diff safety check) during promotion.
        #[arg(long)]
        allow_looser: bool,
        /// Destroy the ephemeral branch automatically after promotion succeeds.
        #[arg(long)]
        delete_branch: bool,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
    /// Destroy an ephemeral branch and release its snapshot pins immediately (`DELETE /_bebox/branches/{id}`).
    Rm {
        /// Branch ID.
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure: bool,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    /// Print backup status and recoverable PITR window from the configured `[backup]` store.
    Status,
    /// List all base snapshots and attached incremental WAL segments in the configured `[backup]` store.
    List,
    /// Trigger an immediate base snapshot on a running `bebox` server (`POST /_bebox/backup/now`).
    Now {
        /// Target `bebox` HTTP or HTTPS URL.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        /// Admin Bearer token matching `[admin].token` (or `BEBOX_ADMIN_TOKEN`).
        #[arg(long, env = "BEBOX_ADMIN_TOKEN")]
        token: Option<String>,
        /// Optional path to a custom CA certificate PEM to trust.
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Skip TLS certificate verification (for self-signed dev servers only).
        #[arg(long)]
        insecure: bool,
    },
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
        Command::Init {
            path,
            name,
            template,
            force,
        } => {
            let tmpl = match scaffold::InitTemplate::parse(&template) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let target_dir = match path {
                Some(p) if p.is_absolute() => p,
                Some(p) => cli.dir.join(p),
                None => cli.dir.clone(),
            };
            match scaffold::init_project(&target_dir, name.as_deref(), tmpl, force) {
                Ok(rep) => {
                    println!(
                        "Initialized bebox project `{}` ({:?}) in `{}`:",
                        rep.app_name,
                        rep.template,
                        rep.target_dir.display()
                    );
                    for f in &rep.files_written {
                        println!("  + {f}");
                    }
                    println!("\nNext steps:\n  bebox test\n  bebox dev");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Test {
            paths,
            seed,
            filter,
        } => {
            let filter_hint = filter.clone();
            let opts = TestRunOptions {
                seed,
                filter,
                config_file: cli.config.clone(),
            };
            let dir = cli.dir.clone();
            let res = tokio::task::spawn_blocking(move || run_project_tests(&dir, &paths, &opts))
                .await
                .unwrap_or_else(|e| Err(format!("test runner panicked: {e}")));
            match res {
                Ok(report) => {
                    for tc in &report.results {
                        if tc.passed {
                            println!("  PASS  {} :: {} ({}ms)", tc.file, tc.name, tc.duration_ms);
                        } else {
                            eprintln!("  FAIL  {} :: {} ({}ms)", tc.file, tc.name, tc.duration_ms);
                            if let Some(ref err) = tc.error {
                                for line in err.lines() {
                                    eprintln!("        {line}");
                                }
                            }
                        }
                    }
                    println!(
                        "\n{} passed, {} failed ({} files, seed={}, {}ms)",
                        report.passed_count(),
                        report.failed_count(),
                        report.files_run,
                        seed,
                        report.total_duration_ms
                    );
                    if report.results.is_empty() {
                        if let Some(ref f) = filter_hint {
                            eprintln!("no tests matched --filter `{f}`");
                        } else {
                            eprintln!("no tests found");
                        }
                    }
                    if report.failed_count() == 0 && !report.results.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Check { symbolic } => match if symbolic {
            compile_project_symbolic(&source, &cli.config)
        } else {
            compile_project(&source, &cli.config)
        } {
            Ok(compiled) => {
                let sql_summary = match (&compiled.sql_config, &compiled.sql_catalog) {
                    (Some(scfg), Some(cat)) => {
                        let idx_count: usize = cat.tables.values().map(|t| t.indexes.len()).sum();
                        format!(
                            "{} tables / {} indexes / {} mirrors / {} queries",
                            cat.tables.len(),
                            idx_count,
                            scfg.mirrors.len(),
                            compiled.sql_queries.len(),
                        )
                    }
                    _ => "none".to_string(),
                };
                println!(
                    "OK: `{}` v{} — {} routes, {} streams, {} ws, {} jobs, {} crons, {} workflows, cluster={}, state={}, sql={}",
                    compiled.app.name,
                    compiled.app.version,
                    compiled.unsworn_project.routes.len(),
                    compiled.streams.len(),
                    compiled.ws_routes.len(),
                    compiled.jobs.len(),
                    compiled.crons.len(),
                    compiled.workflows.len(),
                    compiled
                        .cluster
                        .as_ref()
                        .map(|c| format!("node {} ({} peers)", c.node_id, c.peers.len()))
                        .unwrap_or_else(|| "single".to_string()),
                    compiled
                        .state_schema
                        .as_ref()
                        .map(|s| format!(
                            "{} tables / {} commands",
                            s.tables.len(),
                            s.commands.len()
                        ))
                        .unwrap_or_else(|| "none".to_string()),
                    sql_summary,
                );
                for q in &compiled.sql_queries {
                    for w in &q.warnings {
                        eprintln!(
                            "warning: [sql.queries.{}]: {}",
                            q.name,
                            format_plan_warning(w)
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Plan => match compile_project_symbolic(&source, &cli.config) {
            Ok(compiled) => {
                let plan = unsworn_core::plan::Plan::of(&compiled.unsworn_project);
                println!(
                    "=== bebox plan: {} v{} ===",
                    compiled.app.name, compiled.app.version
                );
                println!("{}", plan.render());
                if let Some(schema) = &compiled.state_schema {
                    println!("=== dimedb [state] schema ===");
                    for t in &schema.tables {
                        println!("  table {} (tag={})", t.name, t.tag);
                    }
                    for c in &schema.commands {
                        println!("  command {} (tag={})", c.name, c.tag);
                    }
                }
                if let Some(sql_plan) = render_sql_plan(&compiled) {
                    print!("{sql_plan}");
                }
                if !compiled.streams.is_empty() {
                    println!("=== reactive [[stream]] SSE ===");
                    for s in &compiled.streams {
                        if let Some(ref stbl) = s.sql_table {
                            println!("  SSE {} -> sql_table `{stbl}` (rodedb)", s.path);
                        } else if let Some(ref tbl) = s.state_table {
                            println!("  SSE {} -> state_table `{tbl}` (dimedb)", s.path);
                        }
                    }
                }
                if !compiled.ws_routes.is_empty() {
                    println!("=== [[ws]] WebSocket routes ===");
                    for ws in &compiled.ws_routes {
                        println!(
                            "  WS {} -> {} (auth={})",
                            ws.path,
                            ws.handler,
                            ws.auth.as_deref().unwrap_or("inherit"),
                        );
                    }
                }
                if !compiled.jobs.is_empty() {
                    println!("=== durable [[job]] queues ===");
                    for j in &compiled.jobs {
                        println!(
                            "  job `{}` -> {} (concurrency={}, max_retries={}, backoff={}..={}ms)",
                            j.name,
                            j.handler,
                            j.concurrency,
                            j.max_retries,
                            j.backoff_ms,
                            j.max_backoff_ms
                        );
                    }
                }
                if !compiled.crons.is_empty() {
                    println!("=== durable [[cron]] schedules ===");
                    for c in &compiled.crons {
                        let target = c
                            .handler
                            .as_deref()
                            .map(|h| format!("handler `{h}`"))
                            .or_else(|| c.job.as_deref().map(|j| format!("job `{j}`")))
                            .or_else(|| c.workflow.as_deref().map(|w| format!("workflow `{w}`")))
                            .unwrap_or_default();
                        println!(
                            "  cron `{}` [{}] -> {} (misfire={:?}, enabled={})",
                            c.name, c.schedule, target, c.misfire, c.enabled
                        );
                    }
                }
                if !compiled.workflows.is_empty() {
                    println!("=== durable [[workflow]] definitions ===");
                    for w in &compiled.workflows {
                        println!(
                            "  workflow `{}` -> {} (max_retries={}, backoff={}..={}ms)",
                            w.name, w.handler, w.max_retries, w.backoff_ms, w.max_backoff_ms
                        );
                    }
                }
                if let Some(ref t) = compiled.tls
                    && t.is_active()
                {
                    println!("=== native [tls] HTTPS / ACME ===");
                    let mode = if t.cert.is_some() && t.key.is_some() {
                        "static-pem"
                    } else if t.self_signed {
                        "self-signed"
                    } else if t.acme_enabled() {
                        "acme-http01"
                    } else {
                        "tls"
                    };
                    println!(
                        "  mode={mode} domains={:?} http3={} hsts={} http_redirect={} http_listen={} cache_dir=`{}` renew_before={}d",
                        t.domains,
                        t.http3,
                        t.effective_hsts(),
                        t.http_redirect,
                        t.http_listen.as_deref().unwrap_or("auto(:80 when :443)"),
                        t.effective_cache_dir(),
                        t.renew_before_days,
                    );
                    if t.acme_enabled() {
                        println!("  acme_directory={}", t.effective_acme_directory());
                    }
                }
                if let Some(ref b) = compiled.backup {
                    println!("=== continuous [backup] PITR ===");
                    println!(
                        "  enabled={} target={}/{} prefix=`{}` wal={} snapshot={} retention={}d encrypted={} auto_restore={}",
                        b.enabled,
                        b.effective_endpoint(),
                        b.bucket,
                        b.effective_prefix(&compiled.app.name),
                        b.wal_interval,
                        b.snapshot_interval,
                        b.retention_days,
                        b.encryption_key.as_deref().is_some_and(|k| !k.is_empty()),
                        b.auto_restore_if_empty,
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Serve { listen } => {
            if let Err(e) = open_and_serve(&source, &cli.config, listen, None).await {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::Dev {
            listen,
            interval_ms,
            env_file,
            no_env_file,
        } => {
            let env_spec = if no_env_file {
                EnvFile::None
            } else if let Some(path) = env_file {
                EnvFile::Path(path)
            } else {
                EnvFile::Default
            };
            let dev_env = match load_dev_env(&cli.dir, &env_spec) {
                Ok((loaded_path, vars)) => {
                    if let Some(p) = loaded_path {
                        eprintln!("loaded {} dev env var(s) from {}", vars.len(), p.display());
                    }
                    vars
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let dev_source = FsSource::new(&cli.dir).with_env_fallback(dev_env);
            if let Err(e) = open_and_serve(
                &dev_source,
                &cli.config,
                listen,
                Some((cli.dir.as_path(), interval_ms, env_spec)),
            )
            .await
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
            from,
            bebox_path,
        } => match target.as_str() {
            "native" => {
                let (dep_source, target_dir) = if let Some(explicit) = bebox_path {
                    if !is_valid_bebox_workspace(&explicit) {
                        eprintln!(
                            "error: `--bebox-path` `{}` is not a valid bebox workspace (missing `crates/bebox-runtime/Cargo.toml`)",
                            explicit.display()
                        );
                        return ExitCode::FAILURE;
                    }
                    let canon = explicit.canonicalize().unwrap_or(explicit);
                    let tdir = canon.join("target");
                    (BeboxDepSource::Workspace(canon), tdir)
                } else {
                    let compile_ws = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
                    if is_valid_bebox_workspace(&compile_ws) {
                        let canon = compile_ws.canonicalize().unwrap_or(compile_ws);
                        let tdir = canon.join("target");
                        (BeboxDepSource::Workspace(canon), tdir)
                    } else {
                        (
                            BeboxDepSource::default_remote(),
                            cli.dir.join(".bebox/target"),
                        )
                    }
                };
                let build_dir = cli.dir.join(".bebox/native-build");

                let ts_fn = |path: &str, src: &str| bebox_runtime::ts::transpile_ts(path, src);
                let wasm_fn = |bytes: &[u8]| precompile_wasm(bytes, WasmHandlerConfig::default());
                let optimizers = BuildOptimizers {
                    transpile_ts: Some(&ts_fn),
                    precompile_wasm: Some(&wasm_fn),
                };

                let generated = match generate_native_crate_with_source(
                    &source,
                    &cli.config,
                    &build_dir,
                    &dep_source,
                    optimizers,
                ) {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };

                let mut cmd = std::process::Command::new("cargo");
                cmd.arg("build")
                    .arg("--manifest-path")
                    .arg(generated.crate_dir.join("Cargo.toml"))
                    .env("CARGO_TARGET_DIR", &target_dir);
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

                let built_bin = target_dir.join(profile_dir).join(&generated.binary_name);
                let final_out =
                    out.unwrap_or_else(|| cli.dir.join("dist").join(&generated.binary_name));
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
                    "Built slim standalone binary `{}` (profile={}, features={:?}, precompiled_ts={}, aot_wasm={}, native_handlers={}, tier0_state={}, tier0_sql_queries={}, cartridge={} bytes) -> {}",
                    generated.app_name,
                    profile_dir,
                    generated.enabled_features,
                    generated.precompiled_ts_count,
                    generated.precompiled_wasm_count,
                    generated.native_handlers.len(),
                    generated.tier0_fused,
                    generated.tier0_sql_queries,
                    generated.embedded_cartridge_bytes,
                    final_out.display()
                );
                ExitCode::SUCCESS
            }
            "image" => {
                let rel_out = out.unwrap_or_else(|| PathBuf::from("dist/image"));
                let out_dir = if rel_out.is_absolute() {
                    rel_out.clone()
                } else {
                    cli.dir.join(&rel_out)
                };
                let generated =
                    match generate_container_image(&source, &cli.config, &out_dir, from.as_deref())
                    {
                        Ok(g) => g,
                        Err(e) => {
                            eprintln!("error: {e}");
                            return ExitCode::FAILURE;
                        }
                    };

                let mut summary_parts = Vec::new();
                if generated.tier2_native_build {
                    summary_parts.push("boxc native fusion".to_string());
                }
                for (tool, ver) in &generated.worker_tools {
                    summary_parts.push(format!("{} {ver}", tool.name()));
                }
                let suffix = if summary_parts.is_empty() {
                    "in-process single binary".to_string()
                } else {
                    summary_parts.join(", ")
                };

                let df_display = generated.dockerfile_path.display();
                let tag: String = generated
                    .app_name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>()
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                    .to_string();
                let tag = if tag.is_empty() { "bebox-app" } else { &tag };
                let env_flags = if generated.required_env_vars.is_empty() {
                    String::new()
                } else {
                    format!(
                        " {}",
                        generated
                            .required_env_vars
                            .iter()
                            .map(|v| format!("-e {v}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                };
                println!("✓ wrote {df_display} ({suffix})");
                println!(
                    "  build    docker build -f {df_display} -t {tag} {}",
                    cli.dir.display()
                );
                println!("  run      docker run -p 8080:8080 -v {tag}-data:/data{env_flags} {tag}");
                ExitCode::SUCCESS
            }
            other => {
                eprintln!("error: unsupported target `{other}` (expected `native` or `image`)");
                ExitCode::FAILURE
            }
        },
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
            ca_cert,
            insecure,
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
            let client = match build_admin_https_client(ca_cert.as_deref(), insecure) {
                Ok(c) => c,
                Err(code) => return code,
            };

            let query = if allow_looser {
                "?allow_looser=true"
            } else {
                ""
            };
            let endpoint = format!("{}/_bebox/deploy{query}", url.trim_end_matches('/'));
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
            let req = match builder.body(Full::new(Bytes::from(op_bytes))) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("invalid deploy URL `{endpoint}`: {e}");
                    return ExitCode::FAILURE;
                }
            };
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
        Command::Rollback {
            version,
            list,
            url,
            token,
            allow_looser,
            ca_cert,
            insecure,
        } => {
            if !list && version.is_none() {
                eprintln!(
                    "error: specify a cartridge <VERSION> to roll back to, or pass `--list` to inspect loaded versions"
                );
                return ExitCode::FAILURE;
            }
            let client = match build_admin_https_client(ca_cert.as_deref(), insecure) {
                Ok(c) => c,
                Err(code) => return code,
            };

            let base = url.trim_end_matches('/');
            let (method, endpoint) = if list {
                (http::Method::GET, format!("{base}/_bebox/status"))
            } else {
                let ver = version.unwrap();
                let query = if allow_looser {
                    "?allow_looser=true"
                } else {
                    ""
                };
                (
                    http::Method::POST,
                    format!("{base}/_bebox/rollback/{ver}{query}"),
                )
            };

            let mut builder = http::Request::builder().method(method).uri(&endpoint);
            if let Some(tok) = token.as_deref().filter(|s| !s.is_empty()) {
                builder = builder.header("authorization", format!("Bearer {tok}"));
            }
            if !list && allow_looser {
                builder = builder.header("x-bebox-allow-looser", "true");
            }
            let req = match builder.body(Full::new(Bytes::new())) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("invalid rollback URL `{endpoint}`: {e}");
                    return ExitCode::FAILURE;
                }
            };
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
                    eprintln!("rollback request failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Upgrade {
            version,
            install_dir,
            check,
            from_source,
            verify,
            force,
        } => run_upgrade(version, install_dir, check, from_source, verify, force).await,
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
        Command::Backup { action } => match action {
            BackupAction::Status | BackupAction::List => {
                let compiled = match compile_project(&source, &cli.config) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let Some(ref bcfg) = compiled.backup else {
                    eprintln!(
                        "error: no `[backup]` section configured in `{}`",
                        cli.config
                    );
                    return ExitCode::FAILURE;
                };
                let store = match build_object_store(bcfg, source.fs_root()) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let prefix = bcfg.effective_prefix(&compiled.app.name);
                match load_backup_manifest(store.as_ref(), &prefix) {
                    Ok(None) => {
                        println!("No backups found yet under `{prefix}`.");
                        ExitCode::SUCCESS
                    }
                    Ok(Some(manifest)) => {
                        if matches!(action, BackupAction::Status) {
                            let earliest = manifest.snapshots.first().map(|s| s.created_at_ms);
                            let latest = manifest.snapshots.last().map(|s| {
                                s.wal_segments
                                    .iter()
                                    .map(|w| w.max_time_ms)
                                    .max()
                                    .unwrap_or(s.created_at_ms)
                                    .max(s.created_at_ms)
                            });
                            let wal_count: usize = manifest
                                .snapshots
                                .iter()
                                .map(|s| s.wal_segments.len())
                                .sum();
                            println!(
                                "backup `{}` (prefix=`{prefix}`): {} snapshot(s), {} WAL segment(s), pitr_window={:?}..={:?}ms",
                                manifest.app_name,
                                manifest.snapshots.len(),
                                wal_count,
                                earliest,
                                latest
                            );
                        } else {
                            println!(
                                "=== backups for `{}` (prefix=`{prefix}`) ===",
                                manifest.app_name
                            );
                            for s in &manifest.snapshots {
                                println!(
                                    "  {} created_at={}ms v{} encrypted={} sys_seq={} state_seq={:?} sql_seq={:?} wal_segments={}",
                                    s.snap_id,
                                    s.created_at_ms,
                                    s.cartridge_version,
                                    s.encrypted,
                                    s.system_seq,
                                    s.state_seq,
                                    s.sql_seq,
                                    s.wal_segments.len(),
                                );
                            }
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            BackupAction::Now {
                url,
                token,
                ca_cert,
                insecure,
            } => {
                let endpoint = format!("{}/_bebox/backup/now", url.trim_end_matches('/'));
                return send_admin_branch_req(
                    http::Method::POST,
                    &endpoint,
                    token.as_deref(),
                    ca_cert.as_deref(),
                    insecure,
                    None,
                    Bytes::new(),
                )
                .await;
            }
        },
        Command::Restore { to, out, force } => {
            let compiled = match compile_project(&source, &cli.config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(ref bcfg) = compiled.backup else {
                eprintln!(
                    "error: no `[backup]` section configured in `{}`",
                    cli.config
                );
                return ExitCode::FAILURE;
            };
            let target_ms = match to {
                Some(ref raw) => match parse_pitr_timestamp_ms(raw) {
                    Ok(ms) => Some(ms),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let store = match build_object_store(bcfg, source.fs_root()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let prefix = bcfg.effective_prefix(&compiled.app.name);
            let enc_key = bcfg
                .encryption_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(derive_encryption_key);
            match restore_to_fs(
                &compiled,
                &source,
                store.as_ref(),
                &prefix,
                enc_key.as_ref(),
                target_ms,
                out.as_deref(),
                force,
            ) {
                Ok(rep) => {
                    println!(
                        "Restored `{}` from {} (created_at={}ms, target={:?}ms; replayed WAL: system={}, state={}, sql={})",
                        compiled.app.name,
                        rep.snap_id,
                        rep.snapshot_created_at_ms,
                        rep.target_time_ms,
                        rep.system_wal_replayed,
                        rep.state_wal_replayed,
                        rep.sql_wal_replayed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Healthcheck {
            host,
            port,
            path,
            timeout_ms,
        } => {
            let port = port.unwrap_or(8080);
            match run_healthcheck(&host, port, &path, timeout_ms) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("healthcheck failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Branch {
            action: Some(action),
            ..
        } => {
            return run_branch_action(*action).await;
        }
        Command::Branch {
            action: None,
            name,
            to,
            force,
        } => {
            let Some(name) = name else {
                eprintln!(
                    "error: specify a branch subcommand (`create`, `ls`, `inspect`, `diff`, `cartridge`, `advance-clock`, `promote`, `rm`) or an offline PITR backup branch name"
                );
                return ExitCode::FAILURE;
            };
            if name.trim().is_empty()
                || name.contains('/')
                || name.contains('\\')
                || name.contains("..")
            {
                eprintln!("error: invalid branch name `{name}`");
                return ExitCode::FAILURE;
            }
            let compiled = match compile_project(&source, &cli.config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(ref bcfg) = compiled.backup else {
                eprintln!(
                    "error: no `[backup]` section configured in `{}`",
                    cli.config
                );
                return ExitCode::FAILURE;
            };
            let target_ms = match to {
                Some(ref raw) => match parse_pitr_timestamp_ms(raw) {
                    Ok(ms) => Some(ms),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let store = match build_object_store(bcfg, source.fs_root()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let prefix = bcfg.effective_prefix(&compiled.app.name);
            let enc_key = bcfg
                .encryption_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(derive_encryption_key);
            let branch_dir = cli.dir.join(".bebox").join("branches").join(&name);
            match restore_to_fs(
                &compiled,
                &source,
                store.as_ref(),
                &prefix,
                enc_key.as_ref(),
                target_ms,
                Some(&branch_dir),
                force,
            ) {
                Ok(rep) => {
                    println!(
                        "Created local snapshot branch `{name}` at `{}` (from {}, replayed WAL: system={}, state={}, sql={})",
                        branch_dir.display(),
                        rep.snap_id,
                        rep.system_wal_replayed,
                        rep.state_wal_replayed,
                        rep.sql_wal_replayed
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

const GITHUB_GIT_URL: &str = "https://github.com/j4crev/bebox";
const GITHUB_REPO_SLUG: &str = "j4crev/bebox";
#[cfg(test)]
fn github_install_script_url(tag: &str) -> String {
    format!("https://raw.githubusercontent.com/j4crev/bebox/{tag}/install.sh")
}
fn github_release_asset_url(tag: &str, filename: &str) -> String {
    format!("https://github.com/{GITHUB_REPO_SLUG}/releases/download/{tag}/{filename}")
}
const GITHUB_LATEST_RELEASE_URL: &str = "https://github.com/j4crev/bebox/releases/latest";

fn release_target_triple() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        (os, arch) => Err(format!(
            "no prebuilt release binary for `{os}/{arch}`; use `bebox upgrade --from-source`"
        )),
    }
}

fn parse_sha256_sum(content: &str) -> Result<String, String> {
    let token = content
        .split_whitespace()
        .next()
        .ok_or_else(|| "empty `.sha256` checksum file".to_string())?;
    let lower = token.to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 digest `{token}` in `.sha256` file"
        ));
    }
    Ok(lower)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn verify_sha256_hex(bytes: &[u8], expected_hex: &str) -> Result<(), String> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for downloaded release archive (expected {expected}, got {actual})"
        ));
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .skip_while(|&b| b == b' ')
        .collect::<Vec<_>>();
    let end = trimmed
        .iter()
        .position(|&b| b == b' ')
        .unwrap_or(trimmed.len());
    if end == 0 {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed[..end])
        .map_err(|_| "invalid non-UTF-8 octal field in release tar archive".to_string())?;
    u64::from_str_radix(s, 8).map_err(|e| format!("invalid octal field `{s}` in tar archive: {e}"))
}

fn extract_tar_str(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn extract_bebox_from_tar_gz(archive_bytes: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::read::GzDecoder;
    use std::io::Read as _;

    const MAX_TAR_BYTES: usize = 256 * 1024 * 1024;
    let decoder = GzDecoder::new(archive_bytes);
    let mut tar_bytes = Vec::new();
    decoder
        .take((MAX_TAR_BYTES + 1) as u64)
        .read_to_end(&mut tar_bytes)
        .map_err(|e| format!("failed decompressing release archive: {e}"))?;
    if tar_bytes.len() > MAX_TAR_BYTES {
        return Err("decompressed release archive exceeds 256 MiB safety limit".to_string());
    }

    let mut offset = 0usize;
    while offset + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[offset..offset + 512];
        offset += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = extract_tar_str(&hdr[0..100]);
        let prefix = if &hdr[257..262] == b"ustar" {
            extract_tar_str(&hdr[345..500])
        } else {
            String::new()
        };
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let clean = full_name.strip_prefix("./").unwrap_or(&full_name);
        if clean.starts_with('/') || clean.split('/').any(|s| s == "..") {
            return Err(format!(
                "refusing unsafe entry path `{full_name}` in release archive"
            ));
        }
        let size = usize::try_from(parse_tar_octal(&hdr[124..136])?)
            .map_err(|_| "tar entry size overflows platform usize".to_string())?;
        let typeflag = hdr[156];
        let end = offset
            .checked_add(size)
            .filter(|&e| e <= tar_bytes.len())
            .ok_or_else(|| "truncated release tar archive".to_string())?;
        let is_regular = typeflag == 0 || typeflag == b'0';
        if is_regular && clean == "bebox" {
            return Ok(tar_bytes[offset..end].to_vec());
        }
        let padded = size.div_ceil(512).saturating_mul(512);
        offset = offset
            .checked_add(padded)
            .filter(|&e| e <= tar_bytes.len())
            .ok_or_else(|| "truncated release tar archive padding".to_string())?;
    }

    Err("release archive does not contain a `bebox` executable".to_string())
}

async fn https_get_bytes_following_redirects(
    client: &HttpsClient,
    start_url: &str,
    user_agent: &str,
    max_bytes: usize,
) -> Result<Bytes, String> {
    let mut url = start_url.to_string();
    for _ in 0..6 {
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(&url)
            .header("user-agent", user_agent)
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid URL `{url}`: {e}"))?;
        let resp = client
            .request(req)
            .await
            .map_err(|e| format!("GET `{url}` failed: {e}"))?;
        let status = resp.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("HTTP {} redirect from `{url}` missing Location", status))?;
            if loc.starts_with("https://") {
                url = loc.to_string();
                continue;
            }
            return Err(format!(
                "refusing non-HTTPS redirect `{loc}` while downloading release asset"
            ));
        }
        if !status.is_success() {
            return Err(format!("GET `{url}` returned HTTP {}", status.as_u16()));
        }
        let collected = http_body_util::Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| format!("failed reading response body from `{url}`: {e}"))?;
        return Ok(collected.to_bytes());
    }
    Err(format!("too many redirects downloading `{start_url}`"))
}

fn verify_gh_attestation(archive_bytes: &[u8], verify_mode: &str) -> Result<(), String> {
    let mode = verify_mode.trim().to_ascii_lowercase();
    if matches!(mode.as_str(), "0" | "false" | "off" | "skip") {
        return Ok(());
    }
    let required = matches!(mode.as_str(), "1" | "true" | "require" | "on");
    let gh_exists = std::process::Command::new("gh")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !gh_exists {
        if required {
            return Err(
                "`--verify=1` requires the GitHub CLI (`gh`) to be installed and on PATH"
                    .to_string(),
            );
        }
        return Ok(());
    }
    let tmp_dir = std::env::temp_dir();
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = tmp_dir.join(format!("bebox-upgrade-{}-{ns}.tar.gz", std::process::id()));
    std::fs::write(&tmp_path, archive_bytes)
        .map_err(|e| format!("failed staging archive for attestation check: {e}"))?;
    let status = std::process::Command::new("gh")
        .args(["attestation", "verify"])
        .arg(&tmp_path)
        .args(["--repo", GITHUB_REPO_SLUG])
        .status();
    let _ = std::fs::remove_file(&tmp_path);
    match status {
        Ok(st) if st.success() => {
            println!("bebox: GitHub build provenance attestation verified.");
            Ok(())
        }
        Ok(st) => Err(format!("`gh attestation verify` failed with status {st}")),
        Err(e) => Err(format!("failed running `gh attestation verify`: {e}")),
    }
}

fn default_local_bin_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("bin"))
}

fn install_binary_atomic(
    install_dir: &std::path::Path,
    bin_bytes: &[u8],
) -> Result<PathBuf, String> {
    use std::io::Write as _;

    std::fs::create_dir_all(install_dir).map_err(|e| {
        format!(
            "failed creating install directory `{}`: {e}",
            install_dir.display()
        )
    })?;
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = install_dir.join(format!(".bebox.upgrade.{}.{ns}", std::process::id()));
    let dest_path = install_dir.join("bebox");

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("failed creating temp binary `{}`: {e}", tmp_path.display()))?;
    if let Err(e) = file.write_all(bin_bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("failed writing upgraded binary: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("failed marking upgraded binary executable: {e}"));
        }
    }

    if let Err(e) = std::fs::rename(&tmp_path, &dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed installing binary to `{}`: {e}",
            dest_path.display()
        ));
    }
    Ok(dest_path)
}

fn extract_release_tag_from_location(location: &str) -> Option<String> {
    let trimmed = location.trim().trim_end_matches('/');
    let (_, tag) = trimmed.rsplit_once("/tag/")?;
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_string())
    }
}

fn is_cargo_target_dir(dir: &std::path::Path) -> bool {
    let comps: Vec<&str> = dir
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    comps
        .windows(2)
        .any(|w| w[0] == "target" && matches!(w[1], "debug" | "release" | "dist"))
        || comps
            .windows(3)
            .any(|w| w[0] == "target" && matches!(w[2], "debug" | "release" | "dist"))
}

fn resolve_upgrade_install_dir(
    explicit: Option<PathBuf>,
    env_dir: Option<String>,
    current_exe: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir);
    }
    if let Some(dir) = env_dir.filter(|s| !s.trim().is_empty()) {
        return Some(PathBuf::from(dir));
    }
    current_exe
        .and_then(|p| p.parent().map(PathBuf::from))
        .filter(|dir| !dir.as_os_str().is_empty() && !is_cargo_target_dir(dir))
}

fn normalize_release_tag(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
    {
        format!("v{rest}")
    } else {
        format!("v{trimmed}")
    }
}

fn parse_semver_tag(tag: &str) -> Option<(u64, u64, u64, Option<&str>)> {
    let stripped = tag
        .trim()
        .strip_prefix('v')
        .or_else(|| tag.trim().strip_prefix('V'))
        .unwrap_or(tag.trim());
    let without_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        _ => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

fn cmp_semver_tags(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let (ma, mia, pa, pre_a) = parse_semver_tag(a)?;
    let (mb, mib, pb, pre_b) = parse_semver_tag(b)?;
    let core_ord = (ma, mia, pa).cmp(&(mb, mib, pb));
    if core_ord != std::cmp::Ordering::Equal {
        return Some(core_ord);
    }
    Some(match (pre_a, pre_b) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(pa), Some(pb)) => pa.cmp(pb),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpgradeDecision {
    AlreadyUpToDate {
        current_tag: String,
        target_tag: String,
    },
    CurrentIsNewer {
        current_tag: String,
        latest_tag: String,
    },
    Proceed {
        current_tag: String,
        target_tag: String,
    },
}

fn decide_upgrade(
    current_ver: &str,
    target_tag: &str,
    explicit_version: bool,
    force: bool,
) -> UpgradeDecision {
    let current_tag = normalize_release_tag(current_ver);
    let target_tag = normalize_release_tag(target_tag);
    if !force {
        if current_tag == target_tag {
            return UpgradeDecision::AlreadyUpToDate {
                current_tag,
                target_tag,
            };
        }
        if !explicit_version
            && cmp_semver_tags(&current_tag, &target_tag) == Some(std::cmp::Ordering::Greater)
        {
            return UpgradeDecision::CurrentIsNewer {
                current_tag,
                latest_tag: target_tag,
            };
        }
    }
    UpgradeDecision::Proceed {
        current_tag,
        target_tag,
    }
}

async fn fetch_latest_release_tag(
    client: &HttpsClient,
    user_agent: &str,
) -> Result<String, String> {
    let req = http::Request::builder()
        .method(http::Method::HEAD)
        .uri(GITHUB_LATEST_RELEASE_URL)
        .header("user-agent", user_agent)
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("error building release check request: {e}"))?;
    let resp = client
        .request(req)
        .await
        .map_err(|e| format!("failed checking latest GitHub release: {e}"))?;
    let loc = resp
        .headers()
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok());
    loc.and_then(extract_release_tag_from_location)
        .ok_or_else(|| {
            format!(
                "could not determine latest release from {GITHUB_LATEST_RELEASE_URL} (HTTP {})",
                resp.status().as_u16()
            )
        })
}

fn run_healthcheck(host: &str, port: u16, path: &str, timeout_ms: u64) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let timeout = Duration::from_millis(timeout_ms.max(1));
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address found for {host}:{port}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = format!("GET {clean_path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut buf = [0u8; 128];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    let line = std::str::from_utf8(&buf[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let code = line.split_whitespace().nth(1);
    if code == Some("200") {
        Ok(())
    } else {
        Err(format!("unexpected response `{line}`"))
    }
}

async fn run_upgrade(
    version: Option<String>,
    install_dir: Option<PathBuf>,
    check: bool,
    from_source: bool,
    verify: Option<String>,
    force: bool,
) -> ExitCode {
    let current_ver = env!("CARGO_PKG_VERSION");
    let user_agent = format!("bebox/{current_ver}");
    // Treat `--version latest` identically to omitting `--version`.
    let version = version.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("latest") {
            None
        } else {
            Some(trimmed.to_string())
        }
    });

    if check {
        let client = match build_https_client(&[], false) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error initializing HTTPS client: {e}");
                return ExitCode::FAILURE;
            }
        };
        let latest_tag = match fetch_latest_release_tag(&client, &user_agent).await {
            Ok(tag) => tag,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        match decide_upgrade(current_ver, &latest_tag, false, false) {
            UpgradeDecision::AlreadyUpToDate { current_tag, .. } => {
                println!("bebox {current_tag} is already up to date ({GITHUB_GIT_URL}).");
            }
            UpgradeDecision::CurrentIsNewer {
                current_tag,
                latest_tag,
            } => {
                println!(
                    "bebox {current_tag} is newer than the latest published release ({latest_tag})."
                );
            }
            UpgradeDecision::Proceed {
                current_tag,
                target_tag,
            } => {
                println!(
                    "bebox update available: {current_tag} -> {target_tag}\nRun `bebox upgrade` to install from GitHub ({GITHUB_GIT_URL})."
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    if from_source {
        if let Some(ref tag) = version
            && let UpgradeDecision::AlreadyUpToDate { current_tag, .. } =
                decide_upgrade(current_ver, tag, true, force)
        {
            println!("bebox {current_tag} is already installed (use --force to reinstall).");
            return ExitCode::SUCCESS;
        }
        let mut cmd = std::process::Command::new("cargo");
        cmd.args(["install", "--git", GITHUB_GIT_URL, "bebox", "--force"]);
        if let Some(ref tag) = version {
            cmd.args(["--tag", tag]);
        }
        println!(
            "bebox: upgrading from source ({GITHUB_GIT_URL}{})",
            version
                .as_deref()
                .map(|t| format!(" @ {t}"))
                .unwrap_or_default()
        );
        return match cmd.status() {
            Ok(st) if st.success() => ExitCode::SUCCESS,
            Ok(st) => {
                eprintln!("cargo install exited with status {st}");
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("failed to run `cargo`: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let client = match build_https_client(&[], false) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error initializing HTTPS client: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (resolved_tag, explicit_version) = match version {
        Some(ver) => (normalize_release_tag(&ver), true),
        None => match fetch_latest_release_tag(&client, &user_agent).await {
            Ok(tag) => (tag, false),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
    };

    match decide_upgrade(current_ver, &resolved_tag, explicit_version, force) {
        UpgradeDecision::AlreadyUpToDate { current_tag, .. } => {
            if explicit_version {
                println!("bebox {current_tag} is already installed (use --force to reinstall).");
            } else {
                println!("bebox {current_tag} is already up to date ({GITHUB_GIT_URL}).");
            }
            return ExitCode::SUCCESS;
        }
        UpgradeDecision::CurrentIsNewer {
            current_tag,
            latest_tag,
        } => {
            println!(
                "bebox {current_tag} is newer than the latest published release ({latest_tag}); skipping upgrade (use --version {latest_tag} or --force to install it)."
            );
            return ExitCode::SUCCESS;
        }
        UpgradeDecision::Proceed {
            current_tag,
            target_tag,
        } => {
            println!("bebox: upgrading {current_tag} -> {target_tag}");
        }
    }

    if !resolved_tag.starts_with('v')
        || !resolved_tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        eprintln!("error: refusing to fetch release assets for invalid tag `{resolved_tag}`");
        return ExitCode::FAILURE;
    }

    let target = match release_target_triple() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let archive_name = format!("bebox-{target}.tar.gz");
    let archive_url = github_release_asset_url(&resolved_tag, &archive_name);
    let sha_url = github_release_asset_url(&resolved_tag, &format!("{archive_name}.sha256"));

    println!("bebox: downloading {archive_name} ({resolved_tag})...");
    let archive_bytes = match https_get_bytes_following_redirects(
        &client,
        &archive_url,
        &user_agent,
        128 * 1024 * 1024,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed downloading `{archive_url}`: {e}");
            return ExitCode::FAILURE;
        }
    };
    let sha_bytes = match https_get_bytes_following_redirects(
        &client,
        &sha_url,
        &user_agent,
        16 * 1024,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed downloading checksum `{sha_url}`: {e}");
            return ExitCode::FAILURE;
        }
    };
    let sha_text = match std::str::from_utf8(&sha_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("checksum file `{sha_url}` is not valid UTF-8: {e}");
            return ExitCode::FAILURE;
        }
    };
    let expected_sha = match parse_sha256_sum(sha_text) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = verify_sha256_hex(&archive_bytes, &expected_sha) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    println!("bebox: SHA-256 verified ({expected_sha}).");

    let verify_mode = verify
        .or_else(|| std::env::var("BEBOX_VERIFY").ok())
        .unwrap_or_else(|| "auto".to_string());
    if let Err(e) = verify_gh_attestation(&archive_bytes, &verify_mode) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }

    let bin_bytes = match extract_bebox_from_tar_gz(&archive_bytes) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error extracting release archive: {e}");
            return ExitCode::FAILURE;
        }
    };

    let target_dir = resolve_upgrade_install_dir(
        install_dir,
        std::env::var("BEBOX_INSTALL_DIR").ok(),
        std::env::current_exe().ok(),
    )
    .or_else(default_local_bin_dir);
    let Some(target_dir) = target_dir else {
        eprintln!("error: could not determine install directory; pass `--install-dir <DIR>`");
        return ExitCode::FAILURE;
    };

    match install_binary_atomic(&target_dir, &bin_bytes) {
        Ok(dest) => {
            println!("bebox: installed {resolved_tag} to {}", dest.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run_branch_action(action: BranchAction) -> ExitCode {
    match action {
        BranchAction::Create {
            url,
            token,
            ca_cert,
            insecure,
            count,
            from_branch,
            from_branch_token,
            ttl,
            max_overlay_mb,
            outbound,
            allow_workers,
            cartridge_version,
            cartridge,
            files,
            allow_breaking_ddl,
        } => {
            let cartridge_base64 = match cartridge {
                Some(path) => match std::fs::read(&path) {
                    Ok(bytes) => Some(encode_base64(&bytes)),
                    Err(e) => {
                        eprintln!("error reading cartridge `{}`: {e}", path.display());
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let file_map = match parse_file_overrides(&files) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let payload = serde_json::json!({
                "count": count.max(1),
                "from_branch": from_branch,
                "from_branch_token": from_branch_token,
                "ttl_secs": ttl,
                "max_overlay_mb": max_overlay_mb,
                "outbound": outbound,
                "allow_workers": allow_workers,
                "cartridge_version": cartridge_version,
                "cartridge_base64": cartridge_base64,
                "files": file_map,
                "allow_breaking_ddl": allow_breaking_ddl,
            });
            let body = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());
            let endpoint = format!("{}/_bebox/branches", url.trim_end_matches('/'));
            send_admin_branch_req(
                http::Method::POST,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                Some("application/json"),
                body,
            )
            .await
        }
        BranchAction::Ls {
            url,
            token,
            ca_cert,
            insecure,
        } => {
            let endpoint = format!("{}/_bebox/branches", url.trim_end_matches('/'));
            send_admin_branch_req(
                http::Method::GET,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                None,
                Bytes::new(),
            )
            .await
        }
        BranchAction::Inspect {
            id,
            url,
            token,
            ca_cert,
            insecure,
        } => {
            let endpoint = format!("{}/_bebox/branches/{id}", url.trim_end_matches('/'));
            send_admin_branch_req(
                http::Method::GET,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                None,
                Bytes::new(),
            )
            .await
        }
        BranchAction::Diff {
            id,
            url,
            token,
            ca_cert,
            insecure,
        } => {
            let endpoint = format!("{}/_bebox/branches/{id}/diff", url.trim_end_matches('/'));
            send_admin_branch_req(
                http::Method::GET,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                None,
                Bytes::new(),
            )
            .await
        }
        BranchAction::Cartridge {
            id,
            cartridge,
            files,
            allow_breaking_ddl,
            url,
            token,
            ca_cert,
            insecure,
        } => {
            if cartridge.is_none() && files.is_empty() {
                eprintln!("error: specify `--cartridge <path>` and/or `--file <rel=local>`");
                return ExitCode::FAILURE;
            }
            let cartridge_base64 = match cartridge {
                Some(path) => match std::fs::read(&path) {
                    Ok(bytes) => Some(encode_base64(&bytes)),
                    Err(e) => {
                        eprintln!("error reading cartridge `{}`: {e}", path.display());
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let file_map = match parse_file_overrides(&files) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let payload = serde_json::json!({
                "cartridge_base64": cartridge_base64,
                "files": file_map,
                "allow_breaking_ddl": allow_breaking_ddl,
            });
            let body = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());
            let endpoint = format!(
                "{}/_bebox/branches/{id}/cartridge",
                url.trim_end_matches('/')
            );
            send_admin_branch_req(
                http::Method::POST,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                Some("application/json"),
                body,
            )
            .await
        }
        BranchAction::AdvanceClock {
            id,
            delta_ms,
            url,
            token,
            ca_cert,
            insecure,
        } => {
            let payload = serde_json::json!({ "delta_ms": delta_ms });
            let body = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());
            let endpoint = format!(
                "{}/_bebox/branches/{id}/advance-clock",
                url.trim_end_matches('/')
            );
            send_admin_branch_req(
                http::Method::POST,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                Some("application/json"),
                body,
            )
            .await
        }
        BranchAction::Promote {
            id,
            shadow,
            allow_looser,
            delete_branch,
            url,
            token,
            ca_cert,
            insecure,
        } => {
            let payload = serde_json::json!({
                "target": if shadow { "shadow" } else { "live" },
                "allow_looser": allow_looser,
                "delete_branch": delete_branch,
            });
            let body = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());
            let endpoint = format!("{}/_bebox/branches/{id}/promote", url.trim_end_matches('/'));
            send_admin_branch_req(
                http::Method::POST,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                Some("application/json"),
                body,
            )
            .await
        }
        BranchAction::Rm {
            id,
            url,
            token,
            ca_cert,
            insecure,
        } => {
            let endpoint = format!("{}/_bebox/branches/{id}", url.trim_end_matches('/'));
            send_admin_branch_req(
                http::Method::DELETE,
                &endpoint,
                token.as_deref(),
                ca_cert.as_deref(),
                insecure,
                None,
                Bytes::new(),
            )
            .await
        }
    }
}

fn parse_file_overrides(
    entries: &[String],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    for entry in entries {
        let Some((rel, local)) = entry.split_once('=') else {
            return Err(format!(
                "invalid `--file` value `{entry}` (expected `relative/path=local_file_path`)"
            ));
        };
        let contents = std::fs::read_to_string(local)
            .map_err(|e| format!("failed reading `--file` override `{local}`: {e}"))?;
        map.insert(rel.trim().to_string(), contents);
    }
    Ok(map)
}

use bebox_abi::encode_base64;

fn build_admin_https_client(
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
) -> Result<HttpsClient, ExitCode> {
    let extra_ca_bytes = match ca_cert {
        Some(p) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("error reading `--ca-cert` `{}`: {e}", p.display());
                return Err(ExitCode::FAILURE);
            }
        },
        None => None,
    };
    let extra_slices: Vec<&[u8]> = extra_ca_bytes
        .as_deref()
        .map(|b| vec![b])
        .unwrap_or_default();
    build_https_client(&extra_slices, insecure).map_err(|e| {
        eprintln!("error initializing HTTPS client: {e}");
        ExitCode::FAILURE
    })
}

async fn send_admin_branch_req(
    method: http::Method,
    endpoint: &str,
    token: Option<&str>,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
    content_type: Option<&str>,
    body: Bytes,
) -> ExitCode {
    let client = match build_admin_https_client(ca_cert, insecure) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let mut builder = http::Request::builder().method(method).uri(endpoint);
    if let Some(tok) = token.filter(|s| !s.is_empty()) {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header("content-type", ct);
    }
    let req = match builder.body(Full::new(body)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid branch endpoint URL `{endpoint}`: {e}");
            return ExitCode::FAILURE;
        }
    };
    match client.request(req).await {
        Ok(resp) => {
            let status = resp.status();
            let resp_body = resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&resp_body) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&parsed)
                        .unwrap_or_else(|_| String::from_utf8_lossy(&resp_body).into_owned())
                );
            } else {
                println!(
                    "{} {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&resp_body)
                );
            }
            if status.is_success() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("branch request failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_cli_supports_live_subcommands_and_offline_pitr() {
        let parsed = Cli::try_parse_from([
            "bebox",
            "branch",
            "create",
            "--count",
            "10",
            "--ttl",
            "60",
            "--outbound",
            "block",
        ])
        .expect("live branch create");
        assert!(matches!(
            parsed.command,
            Command::Branch {
                action: Some(ref act),
                ..
            } if matches!(act.as_ref(), BranchAction::Create { count: 10, .. })
        ));

        let offline = Cli::try_parse_from([
            "bebox",
            "branch",
            "prod-debug",
            "--to",
            "2026-12-04T23:55:00Z",
        ])
        .expect("offline pitr branch");
        assert!(matches!(
            offline.command,
            Command::Branch {
                action: None,
                name: Some(ref n),
                ..
            } if n == "prod-debug"
        ));
    }

    #[test]
    fn upgrade_points_to_github_not_bebox_run() {
        let url = github_install_script_url("v0.9.0");
        assert!(url.starts_with("https://raw.githubusercontent.com/j4crev/bebox/"));
        assert!(!url.contains("bebox.run"));
        assert!(url.ends_with("/v0.9.0/install.sh"));
        assert_eq!(
            extract_release_tag_from_location(
                "https://github.com/j4crev/bebox/releases/tag/v0.5.0"
            ),
            Some("v0.5.0".to_string())
        );
        assert_eq!(
            extract_release_tag_from_location("https://github.com/j4crev/bebox/releases"),
            None
        );
    }

    #[test]
    fn upgrade_resolves_install_dir_sensibly() {
        assert_eq!(
            resolve_upgrade_install_dir(
                Some(PathBuf::from("/custom/bin")),
                Some("/env/bin".into()),
                Some(PathBuf::from("/home/dev/.local/bin/bebox")),
            ),
            Some(PathBuf::from("/custom/bin"))
        );
        assert_eq!(
            resolve_upgrade_install_dir(
                None,
                Some("/env/bin".into()),
                Some(PathBuf::from("/home/dev/.local/bin/bebox")),
            ),
            Some(PathBuf::from("/env/bin"))
        );
        assert_eq!(
            resolve_upgrade_install_dir(
                None,
                None,
                Some(PathBuf::from("/home/dev/.local/bin/bebox")),
            ),
            Some(PathBuf::from("/home/dev/.local/bin"))
        );
        // Never overwrite inside a Cargo build output directory.
        assert_eq!(
            resolve_upgrade_install_dir(
                None,
                None,
                Some(PathBuf::from("/home/dev/code/bebox/target/debug/bebox")),
            ),
            None
        );
    }

    #[test]
    fn upgrade_version_decision_skips_same_or_older_unless_forced_or_explicit() {
        assert_eq!(normalize_release_tag("0.7.0"), "v0.7.0");
        assert_eq!(normalize_release_tag("v0.7.0"), "v0.7.0");
        assert_eq!(normalize_release_tag(" V0.7.0 "), "v0.7.0");

        // Same version -> skip upgrade (both normalized and raw forms).
        assert_eq!(
            decide_upgrade("0.7.0", "v0.7.0", false, false),
            UpgradeDecision::AlreadyUpToDate {
                current_tag: "v0.7.0".into(),
                target_tag: "v0.7.0".into(),
            }
        );
        assert_eq!(
            decide_upgrade("0.7.0", "0.7.0", true, false),
            UpgradeDecision::AlreadyUpToDate {
                current_tag: "v0.7.0".into(),
                target_tag: "v0.7.0".into(),
            }
        );

        // Newer published release -> proceed.
        assert_eq!(
            decide_upgrade("0.7.0", "v0.7.1", false, false),
            UpgradeDecision::Proceed {
                current_tag: "v0.7.0".into(),
                target_tag: "v0.7.1".into(),
            }
        );
        assert_eq!(
            decide_upgrade("0.7.0-rc.1", "v0.7.0", false, false),
            UpgradeDecision::Proceed {
                current_tag: "v0.7.0-rc.1".into(),
                target_tag: "v0.7.0".into(),
            }
        );

        // Current binary newer than latest published -> skip unless explicit or --force.
        assert_eq!(
            decide_upgrade("0.8.0", "v0.7.0", false, false),
            UpgradeDecision::CurrentIsNewer {
                current_tag: "v0.8.0".into(),
                latest_tag: "v0.7.0".into(),
            }
        );
        assert_eq!(
            decide_upgrade("0.8.0", "v0.7.0", true, false),
            UpgradeDecision::Proceed {
                current_tag: "v0.8.0".into(),
                target_tag: "v0.7.0".into(),
            }
        );

        // `--force` always proceeds even on the same version.
        assert_eq!(
            decide_upgrade("0.7.0", "v0.7.0", false, true),
            UpgradeDecision::Proceed {
                current_tag: "v0.7.0".into(),
                target_tag: "v0.7.0".into(),
            }
        );

        // CLI flag parsing for `--force`.
        let parsed = Cli::try_parse_from(["bebox", "upgrade", "--force"]).expect("upgrade --force");
        assert!(matches!(
            parsed.command,
            Command::Upgrade { force: true, .. }
        ));
    }

    #[test]
    fn native_upgrade_verifies_sha256_and_extracts_bebox_binary() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        assert_eq!(
            github_release_asset_url("v0.9.0", "bebox-x86_64-unknown-linux-musl.tar.gz"),
            "https://github.com/j4crev/bebox/releases/download/v0.9.0/bebox-x86_64-unknown-linux-musl.tar.gz"
        );

        let payload = b"#!/bin/sh\necho bebox\n";
        let digest = sha256_hex(payload);
        let parsed_sum = parse_sha256_sum(&format!("{digest}  bebox.tar.gz\n")).unwrap();
        assert_eq!(parsed_sum, digest);
        verify_sha256_hex(payload, &parsed_sum).unwrap();
        assert!(verify_sha256_hex(b"tampered", &parsed_sum).is_err());

        // Build a minimal valid ustar archive containing `LICENSE` and `bebox`.
        let mut tar = Vec::new();
        for (name, data) in [
            ("LICENSE", b"MIT".as_slice()),
            ("bebox", payload.as_slice()),
        ] {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000755\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            hdr[148..156].fill(b' ');
            let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            tar.resize(tar.len() + pad, 0);
        }
        tar.resize(tar.len() + 1024, 0);

        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&tar).unwrap();
        let gz = enc.finish().unwrap();

        let extracted = extract_bebox_from_tar_gz(&gz).expect("extract bebox from tar.gz");
        assert_eq!(extracted, payload);
    }
}
