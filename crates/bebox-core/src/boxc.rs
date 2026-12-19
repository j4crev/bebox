//! `boxc` — Static whole-backend single-binary compiler.
//!
//! Synthesizes a slim, self-contained Rust executable crate from `bebox.toml` + handlers:
//! - Transpiles `.ts`/`.mts` → `.js` at build time (dropping `oxc` from the runtime binary).
//! - AOT-compiles `.wasm` → `.cwasm` at build time (dropping `cranelift` JIT from the runtime binary).
//! - Auto-detects the minimal `bebox-runtime` Cargo features (`js`, `wasm`, `cluster`) and
//!   omits `bebox-sim` completely from production builds.
//! - Statically compiles every `.rs` Tier 2 native handler with `#![forbid(unsafe_code)]`.
//! - Emits `[profile.dist]` (`lto = "thin"`, `strip = true`, `opt-level = "s"`, `codegen-units = 1`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::config::{ProjectSource, compile_project_symbolic, pack_cartridge};
#[cfg(feature = "state")]
use crate::tier0::{can_fuse_tier0, generate_tier0_state_module};
#[cfg(feature = "sql")]
use crate::tier0::{can_fuse_tier0_sql, generate_tier0_sql_module};

pub type TsTranspiler<'a> = &'a dyn Fn(&str, &str) -> Result<String, String>;
pub type WasmPrecompiler<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, String>;

/// Optional build-time asset optimizers supplied by the `bebox` CLI so `boxc`
/// strips TypeScript (`oxc`) and AOT-compiles Wasm (`cranelift`) at build time
/// instead of shipping those compilers inside the production binary.
#[derive(Default)]
pub struct BuildOptimizers<'a> {
    pub transpile_ts: Option<TsTranspiler<'a>>,
    pub precompile_wasm: Option<WasmPrecompiler<'a>>,
}

/// Default upstream Git repository used by `boxc` when building outside a local
/// `bebox` source checkout (e.g. `install.sh`, `cargo install --git`, or Docker).
pub const DEFAULT_BEBOX_GIT_URL: &str = "https://github.com/j4crev/bebox.git";

/// Default pinned Git tag matching the running `bebox` version (`vX.Y.Z`).
pub const DEFAULT_BEBOX_GIT_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Where `boxc`-generated standalone crates resolve `bebox-abi`, `bebox-core`, and `bebox-runtime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeboxDepSource {
    /// Local `bebox` workspace checkout containing `crates/bebox-{abi,core,runtime}`.
    Workspace(PathBuf),
    /// Remote Git repository (pinned by tag, rev, or branch).
    Git {
        url: String,
        tag: Option<String>,
        rev: Option<String>,
        branch: Option<String>,
    },
    /// Published crates.io version.
    CratesIo { version: String },
}

impl BeboxDepSource {
    /// Default remote dependency source for standalone `bebox` installs outside a workspace.
    ///
    /// Respects optional `BEBOX_CRATES_IO=1`, `BEBOX_GIT_URL`, `BEBOX_GIT_REV`, `BEBOX_GIT_TAG`,
    /// and `BEBOX_GIT_BRANCH` environment overrides; defaults to pinned tag `v<CARGO_PKG_VERSION>`
    /// at [`DEFAULT_BEBOX_GIT_URL`].
    pub fn default_remote() -> Self {
        if std::env::var("BEBOX_CRATES_IO")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        {
            return Self::CratesIo {
                version: env!("CARGO_PKG_VERSION").to_string(),
            };
        }
        let url = std::env::var("BEBOX_GIT_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_BEBOX_GIT_URL.to_string());
        if let Ok(rev) = std::env::var("BEBOX_GIT_REV")
            && !rev.trim().is_empty()
        {
            return Self::Git {
                url,
                tag: None,
                rev: Some(rev.trim().to_string()),
                branch: None,
            };
        }
        if let Ok(branch) = std::env::var("BEBOX_GIT_BRANCH")
            && !branch.trim().is_empty()
        {
            return Self::Git {
                url,
                tag: None,
                rev: None,
                branch: Some(branch.trim().to_string()),
            };
        }
        let tag = std::env::var("BEBOX_GIT_TAG")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_BEBOX_GIT_TAG.to_string());
        Self::Git {
            url,
            tag: Some(tag),
            rev: None,
            branch: None,
        }
    }

    /// Formats a Cargo.toml dependency entry for one `bebox-*` crate.
    fn format_dep(&self, crate_name: &str, extra: Option<&str>) -> String {
        let mut fields = Vec::new();
        match self {
            Self::Workspace(root) => {
                let ws = root.canonicalize().unwrap_or_else(|_| root.clone());
                let ws_str = ws.to_string_lossy().replace('\\', "/");
                fields.push(format!("path = \"{ws_str}/crates/{crate_name}\""));
            }
            Self::Git {
                url,
                tag,
                rev,
                branch,
            } => {
                fields.push(format!("git = \"{url}\""));
                if let Some(r) = rev {
                    fields.push(format!("rev = \"{r}\""));
                } else if let Some(b) = branch {
                    fields.push(format!("branch = \"{b}\""));
                } else if let Some(t) = tag {
                    fields.push(format!("tag = \"{t}\""));
                }
            }
            Self::CratesIo { version } => {
                fields.push(format!("version = \"{version}\""));
            }
        }
        if let Some(ex) = extra {
            fields.push(ex.to_string());
        }
        format!("{crate_name} = {{ {} }}", fields.join(", "))
    }
}

/// Returns `true` iff `dir` is a valid local `bebox` source workspace containing
/// `crates/bebox-abi`, `crates/bebox-core`, and `crates/bebox-runtime`.
pub fn is_valid_bebox_workspace(dir: &Path) -> bool {
    dir.join("crates/bebox-abi/Cargo.toml").is_file()
        && dir.join("crates/bebox-core/Cargo.toml").is_file()
        && dir.join("crates/bebox-runtime/Cargo.toml").is_file()
}

/// Metadata about a synthesized standalone native build project.
#[derive(Debug, Clone)]
pub struct GeneratedNativeBuild {
    pub app_name: String,
    pub crate_dir: PathBuf,
    pub binary_name: String,
    pub native_handlers: Vec<(String, String)>,
    pub enabled_features: Vec<String>,
    pub embedded_cartridge_bytes: usize,
    pub precompiled_ts_count: usize,
    pub precompiled_wasm_count: usize,
    pub tier0_fused: bool,
    pub tier0_sql_queries: usize,
}

/// Generates a slim, self-contained Rust crate at `build_dir` for `bebox build --target native`.
///
/// If `bebox_workspace_root` is a valid local `bebox` workspace checkout on disk, uses local
/// `path` dependencies; otherwise automatically falls back to [`BeboxDepSource::default_remote`].
pub fn generate_native_crate(
    source: &dyn ProjectSource,
    config_file: &str,
    build_dir: &Path,
    bebox_workspace_root: &Path,
    optimizers: BuildOptimizers<'_>,
) -> Result<GeneratedNativeBuild, String> {
    let dep_source = if is_valid_bebox_workspace(bebox_workspace_root) {
        BeboxDepSource::Workspace(bebox_workspace_root.to_path_buf())
    } else {
        BeboxDepSource::default_remote()
    };
    generate_native_crate_with_source(source, config_file, build_dir, &dep_source, optimizers)
}

/// Generates a slim, self-contained Rust crate at `build_dir` using an explicit [`BeboxDepSource`].
pub fn generate_native_crate_with_source(
    source: &dyn ProjectSource,
    config_file: &str,
    build_dir: &Path,
    dep_source: &BeboxDepSource,
    optimizers: BuildOptimizers<'_>,
) -> Result<GeneratedNativeBuild, String> {
    let compiled = compile_project_symbolic(source, config_file)?;
    let mut cartridge = pack_cartridge(source, config_file, 1, 0)?;

    // Discover handler types so we link ONLY the runtime features this app actually uses.
    let mut native_refs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut needs_js = false;
    let mut needs_wasm = false;

    let mut inspect_handler = |file: &str, export: Option<&str>| {
        if file.ends_with(".rs") {
            let exp = export.unwrap_or("handler").to_string();
            native_refs.insert((file.to_string(), exp));
        } else if file.ends_with(".wasm") {
            needs_wasm = true;
        } else if file.ends_with(".js")
            || file.ends_with(".mjs")
            || file.ends_with(".ts")
            || file.ends_with(".mts")
        {
            needs_js = true;
        }
    };

    for (file, export) in compiled.all_handler_refs() {
        inspect_handler(&file, export.as_deref());
    }

    // Build-time asset optimization:
    // 1) Strip TypeScript -> precompiled JS (removes `oxc` from runtime binary).
    // 2) AOT-precompile Wasm -> native `.cwasm` (removes `cranelift` JIT from runtime binary).
    let mut precompiled_ts_count = 0usize;
    let mut precompiled_wasm_count = 0usize;
    let mut needs_ts_fallback = false;
    let mut needs_wasm_jit_fallback = false;

    let module_keys: Vec<String> = cartridge.modules.keys().cloned().collect();
    for key in module_keys {
        if key.ends_with(".ts") || key.ends_with(".mts") {
            if let Some(transpile) = optimizers.transpile_ts {
                let raw = cartridge.modules.get(&key).cloned().unwrap_or_default();
                let ts_src =
                    String::from_utf8(raw).map_err(|e| format!("invalid UTF-8 in `{key}`: {e}"))?;
                let js = transpile(&key, &ts_src)?;
                let tagged = format!("// bebox:precompiled-js\n{js}");
                cartridge.modules.insert(key, tagged.into_bytes());
                precompiled_ts_count += 1;
            } else {
                needs_ts_fallback = true;
            }
        } else if key.ends_with(".wasm") {
            if let Some(precompile) = optimizers.precompile_wasm {
                let raw = cartridge.modules.get(&key).cloned().unwrap_or_default();
                let aot = precompile(&raw)?;
                cartridge.modules.insert(key, aot);
                precompiled_wasm_count += 1;
            } else {
                needs_wasm_jit_fallback = true;
            }
        }
    }

    let cartridge_bytes = cartridge.to_bytes()?;

    let mut enabled_features: Vec<String> = Vec::new();
    if needs_js {
        enabled_features.push("js".to_string());
    }
    if needs_ts_fallback {
        enabled_features.push("ts-compiler".to_string());
    }
    if needs_wasm {
        enabled_features.push("wasm".to_string());
    }
    if needs_wasm_jit_fallback {
        enabled_features.push("wasm-jit".to_string());
    }
    if compiled.cluster.is_some() {
        enabled_features.push("cluster".to_string());
    }
    if compiled.tls.is_some() {
        enabled_features.push("tls".to_string());
    }
    if compiled.sql_config.is_some() {
        enabled_features.push("sql".to_string());
    }
    if compiled.state_config.is_some() {
        enabled_features.push("state".to_string());
    }

    // Prepare output directories.
    let src_dir = build_dir.join("src");
    let handlers_dir = src_dir.join("handlers");
    std::fs::create_dir_all(&handlers_dir)
        .map_err(|e| format!("failed to create `{}`: {e}", handlers_dir.display()))?;

    std::fs::write(src_dir.join("embedded.cartridge"), &cartridge_bytes)
        .map_err(|e| format!("failed to write embedded.cartridge: {e}"))?;

    // Copy each unique `.rs` file with `#![forbid(unsafe_code)]`, disambiguating colliding sanitized names.
    let mut file_to_mod: BTreeMap<String, String> = BTreeMap::new();
    let mut used_mod_idents: BTreeSet<String> = BTreeSet::new();
    for (file, _) in &native_refs {
        if file_to_mod.contains_key(file) {
            continue;
        }
        let base_ident = sanitize_mod_ident(file);
        let mut mod_ident = base_ident.clone();
        let mut suffix = 2usize;
        while used_mod_idents.contains(&mod_ident) {
            mod_ident = format!("{base_ident}_{suffix}");
            suffix += 1;
        }
        used_mod_idents.insert(mod_ident.clone());
        let raw_rs = source
            .read_text(file)
            .ok_or_else(|| format!("could not read Tier 2 native handler `{file}`"))?;
        let wrapped =
            format!("#![forbid(unsafe_code)]\n// Generated by `boxc` from `{file}`.\n{raw_rs}\n");
        std::fs::write(handlers_dir.join(format!("{mod_ident}.rs")), wrapped)
            .map_err(|e| format!("failed to write handler module `{mod_ident}.rs`: {e}"))?;
        file_to_mod.insert(file.clone(), mod_ident);
    }

    let mut mod_rs = String::from("// Auto-generated by `boxc`.\n");
    for mod_ident in file_to_mod.values() {
        mod_rs.push_str(&format!("pub mod {mod_ident};\n"));
    }
    std::fs::write(handlers_dir.join("mod.rs"), mod_rs)
        .map_err(|e| format!("failed to write handlers/mod.rs: {e}"))?;

    let mut reg_lines = String::new();
    let mut native_handlers = Vec::new();
    for (file, export) in &native_refs {
        if !is_valid_rust_ident(export) {
            return Err(format!(
                "invalid Rust export identifier `{export}` in Tier 2 handler `{file}#{export}`"
            ));
        }
        let mod_ident = &file_to_mod[file];
        let full_ref = format!("{file}#{export}");
        reg_lines.push_str(&format!(
            "    engine.native.register({full_ref:?}, handlers::{mod_ident}::{export});\n"
        ));
        native_handlers.push((file.clone(), export.clone()));
    }

    let bin_name = sanitize_bin_name(&compiled.app.name);

    let feature_list = enabled_features
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let mut core_features: Vec<&str> = Vec::new();
    if compiled.cluster.is_some() {
        core_features.push("\"cluster\"");
    }
    if compiled.sql_config.is_some() {
        core_features.push("\"sql\"");
    }
    if compiled.state_config.is_some() {
        core_features.push("\"state\"");
    }
    let core_feature_list = core_features.join(", ");

    // Tier 0 fusion: when `[state]` uses declarative rules/presets, compile the schema
    // straight into native Rust `#[derive(Tables)]` + `Program` + `Engine<Tier0Program>`.
    #[cfg(feature = "state")]
    let tier0_fused = if compiled.cluster.is_none()
        && let Some(ref schema) = compiled.state_schema
        && can_fuse_tier0(schema)
    {
        let tier0_src = generate_tier0_state_module(schema)?;
        std::fs::write(src_dir.join("tier0_state.rs"), tier0_src)
            .map_err(|e| format!("failed to write tier0_state.rs: {e}"))?;
        true
    } else {
        false
    };
    #[cfg(not(feature = "state"))]
    let tier0_fused = false;

    // Tier 0 static SQL fusion: when `[sql.queries]` is declared, synthesize strongly typed
    // row structs and parameter-typed query wrappers straight from `rodedb::QueryCodegenSpec`.
    #[cfg(feature = "sql")]
    let tier0_sql_queries = if can_fuse_tier0_sql(&compiled.sql_queries) {
        let tier0_sql_src = generate_tier0_sql_module(&compiled.sql_queries)?;
        std::fs::write(src_dir.join("tier0_sql.rs"), tier0_sql_src)
            .map_err(|e| format!("failed to write tier0_sql.rs: {e}"))?;
        compiled.sql_queries.len()
    } else {
        0usize
    };
    #[cfg(not(feature = "sql"))]
    let tier0_sql_queries = 0usize;

    let mut tier0_mod_decl = String::new();
    if tier0_fused {
        tier0_mod_decl.push_str("pub mod tier0_state;\n");
    }
    if tier0_sql_queries > 0 {
        tier0_mod_decl.push_str("pub mod tier0_sql;\n");
    }
    let open_snippet = if compiled.cluster.is_some() {
        r#"    let compiled_cfg = bebox_core::compile_project(&source, "bebox.toml")?;
    let (engine, cluster) = match &compiled_cfg.cluster {
        Some(cluster_cfg) => {
            let base = compiled_cfg
                .state_config
                .as_ref()
                .map(|c| c.dir.as_str())
                .or_else(|| compiled_cfg.sql_config.as_ref().map(|c| c.dir.as_str()))
                .unwrap_or("data");
            let raft_base = std::path::Path::new(base).join("__bebox_cluster");
            let (eng, node) = bebox_runtime::BeboxClusterNode::start_node(
                &source,
                "bebox.toml",
                &raft_base,
                cluster_cfg,
                Arc::new(SystemClock::new()),
                Arc::new(SystemRng::new()),
                outbound,
                false,
            )?;
            (eng, Some(node))
        }
        None => (
            BeboxEngine::open_from_source(
                &source,
                "bebox.toml",
                Arc::new(SystemClock::new()),
                Arc::new(SystemRng::new()),
                outbound,
                false,
            )?,
            None,
        ),
    };"#
    } else if tier0_fused {
        r#"    let compiled_cfg = bebox_core::compile_project(&source, "bebox.toml")?;
    let engine = match (&compiled_cfg.state_config, &compiled_cfg.state_schema) {
        (Some(state_cfg), Some(schema)) if compiled_cfg.state_rules_wasm.is_none() => {
            let _ = std::fs::create_dir_all(&state_cfg.dir);
            let mut opts = dimedb::Options::default();
            opts.limits.retry_window_ms = state_cfg.retry_window_ms;
            opts.limits.lookup_window_ms = state_cfg.lookup_window_ms;
            opts.abort_on_writer_panic = true;
            match tier0_state::Tier0Engine::open(std::path::Path::new(&state_cfg.dir), opts) {
                Ok(t0) => {
                    let sys_path = std::path::Path::new(&state_cfg.dir).join("__bebox_system");
                    let sys_db = bebox_core::SystemDb::open(&sys_path)?;
                    let fused = Arc::new(tier0_state::Tier0FusedState {
                        tier0: t0,
                        schema: Arc::new(schema.clone()),
                    });
                    BeboxEngine::from_parts(
                        &source,
                        "bebox.toml",
                        Some(bebox_runtime::AppState::Fused(fused)),
                        sys_db,
                        Arc::new(SystemClock::new()),
                        Arc::new(SystemRng::new()),
                        outbound,
                        false,
                    )?
                }
                Err(e) => {{
                    eprintln!("warning: Tier 0 state engine open failed ({e}); falling back to dynamic engine");
                    BeboxEngine::open_from_source(
                        &source,
                        "bebox.toml",
                        Arc::new(SystemClock::new()),
                        Arc::new(SystemRng::new()),
                        outbound,
                        false,
                    )?
                }}
            }
        }
        _ => BeboxEngine::open_from_source(
            &source,
            "bebox.toml",
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            outbound,
            false,
        )?,
    };
    let cluster = None;"#
    } else {
        r#"    let engine = BeboxEngine::open_from_source(
        &source,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        outbound,
        false,
    )?;
    let cluster = None;"#
    };

    let tier0_deps = if tier0_fused {
        "dimedb = \"0.7.0\"\n\
         dimedb-wasm = \"0.7.0\"\n\
         serde = { version = \"1.0.229\", features = [\"derive\"] }\n\
         serde_json = \"1.0.154\"\n"
            .to_string()
    } else if tier0_sql_queries > 0 {
        "serde = { version = \"1.0.229\", features = [\"derive\"] }\n\
         serde_json = \"1.0.154\"\n"
            .to_string()
    } else {
        String::new()
    };

    let dep_abi = dep_source.format_dep("bebox-abi", None);
    let dep_core = dep_source.format_dep(
        "bebox-core",
        Some(&format!(
            "default-features = false, features = [{core_feature_list}]"
        )),
    );
    let dep_runtime = dep_source.format_dep(
        "bebox-runtime",
        Some(&format!(
            "default-features = false, features = [{feature_list}]"
        )),
    );

    let cargo_toml = format!(
        r#"[package]
name = "{bin_name}"
version = "0.1.0"
edition = "2024"

[workspace]

[[bin]]
name = "{bin_name}"
path = "src/main.rs"

[dependencies]
{dep_abi}
{dep_core}
{dep_runtime}
bytes = "1.12.1"
http = "1.5.0"
tokio = {{ version = "1.54.1", features = ["full"] }}
{tier0_deps}
[profile.dev]
debug = 0

[profile.dist]
inherits = "release"
opt-level = "s"
lto = "thin"
codegen-units = 1
strip = true
"#
    );
    std::fs::write(build_dir.join("Cargo.toml"), cargo_toml)
        .map_err(|e| format!("failed to write generated Cargo.toml: {e}"))?;

    let main_rs = format!(
        r#"//! Slim standalone single-binary backend compiled by `boxc` (`bebox build --target native`).
//! Links ONLY the features required by this project (`[{feature_list}]`), with zero
//! `oxc` TypeScript compiler, zero `cranelift` Wasm JIT, and zero `bebox-sim`, while
//! retaining full server parity (`[[stream]]` SSE, `/_bebox/*` admin hot-deploy,
//! `[cluster]` Raft, `[tls]` ACME/HTTP3, `static`, `proxy`, and cloud `PORT` binding).

mod handlers;
{tier0_mod_decl}
use std::sync::Arc;

use bebox_abi::Cartridge;
use bebox_core::CartridgeSource;
use bebox_runtime::{{BeboxEngine, HyperOutbound, SystemClock, SystemRng, serve_engine}};

const EMBEDDED_CARTRIDGE: &[u8] = include_bytes!("embedded.cartridge");

fn register_native(engine: &BeboxEngine) {{
{reg_lines}}}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--healthcheck") {{
        use std::io::{{Read, Write}};
        use std::net::{{SocketAddr, TcpStream}};
        use std::time::Duration;
        let port: u16 = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8080);
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        stream.write_all(b"GET /_bebox/health HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf)?;
        let line = std::str::from_utf8(&buf[..n])
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        if line.split_whitespace().nth(1) == Some("200") {{
            return Ok(());
        }}
        return Err(format!("healthcheck failed: {{line}}").into());
    }}
    let cartridge = Cartridge::from_bytes(EMBEDDED_CARTRIDGE)?;
    let source = CartridgeSource::new_embedded(&cartridge);

    let outbound = Arc::new(HyperOutbound::new(tokio::runtime::Handle::current()));
    let client = outbound.client().clone();
{open_snippet}
    register_native(&engine);

    if args.iter().any(|a| a == "--check") {{
        let pku = engine.pku.status();
        println!(
            "OK: slim standalone `{{}}` v{{}} (routes={{}}, streams={{}}, native_handlers={{}}, pku_hw={{}}, pkey={{:?}})",
            cartridge.manifest.name,
            cartridge.manifest.version,
            engine.compiled().unsworn_project.routes.len(),
            engine.compiled().streams.len(),
            {native_count},
            pku.hardware_enabled,
            pku.pkey,
        );
        return Ok(());
    }}

    if args.iter().any(|a| a == "--self-test") {{
        println!(
            "SELF_TEST ok app={{}} version={{}} routes={{}} native_handlers={{}}",
            cartridge.manifest.name,
            engine.active_version(),
            engine.compiled().unsworn_project.routes.len(),
            {native_count},
        );
        return Ok(());
    }}

    let listen_override = args
        .windows(2)
        .find(|w| w[0] == "--listen")
        .map(|w| w[1].clone());
    serve_engine(engine, client, cluster, listen_override).await?;
    Ok(())
}}
"#,
        native_count = native_handlers.len(),
    );
    std::fs::write(src_dir.join("main.rs"), main_rs)
        .map_err(|e| format!("failed to write generated main.rs: {e}"))?;

    Ok(GeneratedNativeBuild {
        app_name: compiled.app.name,
        crate_dir: build_dir.to_path_buf(),
        binary_name: bin_name,
        native_handlers,
        enabled_features,
        embedded_cartridge_bytes: cartridge_bytes.len(),
        precompiled_ts_count,
        precompiled_wasm_count,
        tier0_fused,
        tier0_sql_queries,
    })
}

fn sanitize_mod_ident(path: &str) -> String {
    let stem = path
        .trim_end_matches(".rs")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    format!("m_{stem}")
}

fn sanitize_bin_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "bebox-app".to_string()
    } else {
        cleaned
    }
}

fn is_valid_rust_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MemorySource;

    #[test]
    fn sql_only_native_build_omits_state_feature() {
        let toml = r#"
[app]
name = "sql-only-app"
version = 1

[sql]
dir = "data/sql"
schema = "schema.sql"

[[route]]
path = "/ping"
method = "GET"
handler = "handlers/ping.js#ping"
"#;
        let src = MemorySource::default()
            .with_text("bebox.toml", toml)
            .with_text("schema.sql", "CREATE TABLE items (id INTEGER PRIMARY KEY);")
            .with_text(
                "handlers/ping.js",
                "export function ping() { return { status: 200, json: { ok: true } }; }",
            );

        let out_dir =
            std::env::temp_dir().join(format!("bebox-boxc-sql-only-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();

        let res = generate_native_crate(
            &src,
            "bebox.toml",
            &out_dir,
            ws_root,
            BuildOptimizers::default(),
        )
        .expect("generate_native_crate");
        assert!(
            !res.enabled_features.iter().any(|f| f == "state"),
            "SQL-only project should not enable `state` feature: {:?}",
            res.enabled_features
        );
        assert!(
            res.enabled_features.iter().any(|f| f == "sql"),
            "SQL-only project should enable `sql` feature: {:?}",
            res.enabled_features
        );
        let cargo_toml = std::fs::read_to_string(res.crate_dir.join("Cargo.toml")).unwrap();
        assert!(!cargo_toml.contains("\"state\""));
        assert!(!cargo_toml.contains("dimedb-wasm"));
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn standalone_native_build_outside_workspace_emits_remote_deps() {
        let toml = r#"
[app]
name = "standalone-demo"
version = 1

[[route]]
path = "/hi"
method = "GET"
handler = "handlers/hi.rs#hi"
"#;
        let src = MemorySource::default()
            .with_text("bebox.toml", toml)
            .with_text(
                "handlers/hi.rs",
                "use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};\n\
                 pub fn hi(_req: &HandlerRequest, _host: &dyn BoxHost) -> Result<HandlerResponse, String> {\n\
                     Ok(HandlerResponse::text(200, \"hi\"))\n\
                 }\n",
            );
        let out_dir =
            std::env::temp_dir().join(format!("bebox-boxc-remote-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);

        // Non-existent workspace path -> falls back to pinned Git tag instead of broken `path = ...`.
        let fake_ws = Path::new("/nonexistent/ci/runner/bebox");
        let res = generate_native_crate(
            &src,
            "bebox.toml",
            &out_dir,
            fake_ws,
            BuildOptimizers::default(),
        )
        .expect("generate_native_crate fallback");
        let cargo_toml = std::fs::read_to_string(res.crate_dir.join("Cargo.toml")).unwrap();
        assert!(!cargo_toml.contains("/nonexistent/ci/runner"));
        assert!(cargo_toml.contains(DEFAULT_BEBOX_GIT_URL));
        assert!(cargo_toml.contains(DEFAULT_BEBOX_GIT_TAG));

        // Explicit CratesIo dep source emits versioned deps.
        let out_dir2 =
            std::env::temp_dir().join(format!("bebox-boxc-cratesio-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir2);
        let res2 = generate_native_crate_with_source(
            &src,
            "bebox.toml",
            &out_dir2,
            &BeboxDepSource::CratesIo {
                version: "0.8.0".into(),
            },
            BuildOptimizers::default(),
        )
        .expect("generate_native_crate_with_source crates.io");
        let cargo_toml2 = std::fs::read_to_string(res2.crate_dir.join("Cargo.toml")).unwrap();
        let deps_sec = cargo_toml2.split("[dependencies]").nth(1).unwrap();
        assert!(deps_sec.contains("bebox-runtime = { version = \"0.8.0\""));
        assert!(!deps_sec.contains("path ="));

        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_dir_all(&out_dir2);
    }
}
