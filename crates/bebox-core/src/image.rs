//! `bebox build --target image` — Cloud-ready multi-stage `Dockerfile` generator.
//!
//! Produces `<out>/Dockerfile` and `<out>/Dockerfile.dockerignore` tailored to a
//! `bebox.toml` project for zero-Redis, single-volume deployment on Railway, Fly.io,
//! Render, Cloudflare Containers, Google Cloud Run, AWS ECS/Fargate, Docker, and Kubernetes:
//! - Symbolic config compilation (succeeds in CI without production `{env.VAR}` secrets).
//! - Zero Node/Bun/Wasm external runtimes for in-process Tier 0, Tier 1A (`.wasm`), and Tier 1B (`.ts`/`.js`).
//! - Automatic `boxc` multi-stage build when Tier 2 native Rust (`.rs`) handlers are present.
//! - Automatic Python / Bun / Node / Go stages only when Tier 3 `[workers.<name>]` need them.
//! - Root-owned `/app` + non-root `bebox` user (`uid 10001`) + writable `[state].dir`, `[sql].dir` & `/data` volume.
//! - `BEBOX_CONTAINER=1` for automatic `0.0.0.0:${PORT:-8080}` binding on Railway/Render/Cloud Run.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::config::{ProjectSource, WorkerConfig, compile_project_symbolic};

/// Default container registry image supplying the prebuilt `bebox` binary.
pub const DEFAULT_BEBOX_IMAGE: &str = concat!("ghcr.io/j4crev/bebox:v", env!("CARGO_PKG_VERSION"));

/// External toolchain detected for a Tier 3 `[workers.<name>]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkerTool {
    Python,
    Bun,
    Node,
    Go,
}

impl WorkerTool {
    pub fn name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Bun => "bun",
            Self::Node => "node",
            Self::Go => "go",
        }
    }
}

/// Summary of files and settings written by [`generate_container_image`].
#[derive(Debug, Clone)]
pub struct GeneratedContainerImage {
    pub app_name: String,
    pub dockerfile_path: PathBuf,
    pub dockerignore_path: PathBuf,
    pub from_image: String,
    pub tier2_native_build: bool,
    pub binary_name: String,
    pub worker_tools: Vec<(WorkerTool, String)>,
    pub unknown_workers: Vec<(String, String)>,
    pub required_env_vars: Vec<String>,
    pub state_dir: String,
    pub sql_dir: Option<String>,
}

/// Generates `<out_dir>/Dockerfile` and `<out_dir>/Dockerfile.dockerignore` for `source`.
pub fn generate_container_image(
    source: &dyn ProjectSource,
    config_file: &str,
    out_dir: &Path,
    from_image: Option<&str>,
) -> Result<GeneratedContainerImage, String> {
    let raw_toml = source
        .read_text(config_file)
        .ok_or_else(|| format!("could not read `{config_file}`"))?;
    let compiled = compile_project_symbolic(source, config_file)?;

    let bebox_image = from_image
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_BEBOX_IMAGE)
        .to_string();
    validate_safe_dockerfile_value("from_image", &bebox_image)?;
    validate_safe_dockerfile_path("config_file", config_file)?;

    // 1. Check whether any route, `before` hook, `[[function]]`, job, cron, workflow, or `[[ws]]`
    //    uses a Tier 2 `.rs` native handler.
    let tier2_native_build = compiled
        .all_handler_refs()
        .iter()
        .any(|(file, _)| file.ends_with(".rs"));

    // 2. Inspect Tier 3 `[workers.<name>]` entries to include only required external toolchains.
    let mut tools_set: BTreeSet<WorkerTool> = BTreeSet::new();
    let mut go_workers: Vec<(String, String)> = Vec::new();
    let mut unknown_workers: Vec<(String, String)> = Vec::new();

    for (wname, wcfg) in &compiled.workers {
        match classify_worker(wcfg) {
            Some(WorkerTool::Go) => {
                tools_set.insert(WorkerTool::Go);
                let cmd_str = wcfg.command.join(" ");
                go_workers.push((wname.clone(), cmd_str));
            }
            Some(t) => {
                tools_set.insert(t);
            }
            None if !wcfg.command.is_empty() => {
                unknown_workers.push((wname.clone(), wcfg.command.join(" ")));
            }
            None => {}
        }
    }

    let mut worker_tools = Vec::new();
    for t in &tools_set {
        worker_tools.push((*t, detect_tool_version(source, *t)));
    }

    // 3. Collect all `{env.NAME}` placeholders referenced in `bebox.toml`.
    let required_env_vars = extract_env_vars(&raw_toml);

    // 4. Determine writable `[state]`/`[sql]` directories inside `/app` + `/data` volume mount.
    let state_dir = compiled
        .state_config
        .as_ref()
        .map(|d| d.dir.clone())
        .unwrap_or_else(|| "data".to_string());
    let sql_dir = compiled.sql_config.as_ref().map(|s| s.dir.clone());
    validate_safe_dockerfile_path("[state].dir", &state_dir)?;
    if let Some(ref sdir) = sql_dir {
        validate_safe_dockerfile_path("[sql].dir", sdir)?;
    }
    let bin_name = sanitize_bin_name(&compiled.app.name);

    let dockerfile = render_dockerfile(
        config_file,
        &compiled.app.name,
        &bin_name,
        &bebox_image,
        tier2_native_build,
        &worker_tools,
        &go_workers,
        &unknown_workers,
        &required_env_vars,
        &state_dir,
        sql_dir.as_deref(),
        source,
    );

    let shown_out = out_dir.to_string_lossy().replace('\\', "/");
    let dockerignore = render_dockerignore(&shown_out, &state_dir, sql_dir.as_deref());

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create `{}`: {e}", out_dir.display()))?;
    let dockerfile_path = out_dir.join("Dockerfile");
    let dockerignore_path = out_dir.join("Dockerfile.dockerignore");

    std::fs::write(&dockerfile_path, dockerfile)
        .map_err(|e| format!("failed to write `{}`: {e}", dockerfile_path.display()))?;
    std::fs::write(&dockerignore_path, dockerignore)
        .map_err(|e| format!("failed to write `{}`: {e}", dockerignore_path.display()))?;

    Ok(GeneratedContainerImage {
        app_name: compiled.app.name,
        dockerfile_path,
        dockerignore_path,
        from_image: bebox_image,
        tier2_native_build,
        binary_name: if tier2_native_build {
            bin_name
        } else {
            "bebox".to_string()
        },
        worker_tools,
        unknown_workers,
        required_env_vars,
        state_dir,
        sql_dir,
    })
}

fn classify_worker(wcfg: &WorkerConfig) -> Option<WorkerTool> {
    let first = wcfg.command.first()?.rsplit('/').next()?;
    if matches!(first, "python" | "python3" | "uv") || wcfg.extensions.iter().any(|e| e == ".py") {
        Some(WorkerTool::Python)
    } else if matches!(first, "bun" | "bunx") {
        Some(WorkerTool::Bun)
    } else if matches!(first, "node" | "npx" | "tsx") {
        Some(WorkerTool::Node)
    } else if first == "go" || wcfg.extensions.iter().any(|e| e == ".go") {
        Some(WorkerTool::Go)
    } else {
        None
    }
}

fn detect_tool_version(source: &dyn ProjectSource, tool: WorkerTool) -> String {
    let from_file = |path: &str| {
        source
            .read_text(path)
            .and_then(|s| first_version_token(s.trim()))
    };
    let from_tool_versions = |names: &[&str]| {
        let txt = source.read_text(".tool-versions")?;
        txt.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let k = parts.next()?;
            names
                .contains(&k)
                .then(|| parts.next().and_then(first_version_token))
                .flatten()
        })
    };

    match tool {
        WorkerTool::Python => from_file(".python-version")
            .or_else(|| from_tool_versions(&["python"]))
            .unwrap_or_else(|| "3.12".to_string()),
        WorkerTool::Bun => from_file(".bun-version")
            .or_else(|| from_tool_versions(&["bun"]))
            .unwrap_or_else(|| "1".to_string()),
        WorkerTool::Node => from_file(".nvmrc")
            .or_else(|| from_file(".node-version"))
            .or_else(|| from_tool_versions(&["nodejs", "node"]))
            .unwrap_or_else(|| "22".to_string()),
        WorkerTool::Go => from_tool_versions(&["golang", "go"])
            .or_else(|| {
                let gomod = source.read_text("go.mod")?;
                gomod
                    .lines()
                    .find(|l| l.starts_with("go "))
                    .and_then(first_version_token)
            })
            .unwrap_or_else(|| "1.24".to_string()),
    }
}

fn first_version_token(s: &str) -> Option<String> {
    let start = s.find(|c: char| c.is_ascii_digit())?;
    let rest = &s[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    let ver = rest[..end].trim_end_matches('.');
    (!ver.is_empty()).then(|| ver.to_string())
}

fn extract_env_vars(raw_toml: &str) -> Vec<String> {
    let mut vars = BTreeSet::new();
    for line in raw_toml.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("{env.") {
            let after = &rest[start + 5..];
            let Some(end) = after.find('}') else {
                break;
            };
            let (name, _) = crate::config::parse_env_expr(&after[..end]);
            if !name.is_empty() {
                vars.insert(name.to_string());
            }
            rest = &after[end + 1..];
        }
    }
    vars.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn render_dockerfile(
    config_file: &str,
    app_name: &str,
    bin_name: &str,
    bebox_image: &str,
    tier2_native_build: bool,
    worker_tools: &[(WorkerTool, String)],
    go_workers: &[(String, String)],
    unknown_workers: &[(String, String)],
    required_env_vars: &[String],
    state_dir: &str,
    sql_dir: Option<&str>,
    source: &dyn ProjectSource,
) -> String {
    let mut out = format!(
        "# syntax=docker/dockerfile:1\n\
         # Generated by `bebox build --target image` from `{config_file}` for `{app_name}`.\n\
         # Ready for Railway, Fly.io, Render, Cloudflare Containers, Cloud Run, ECS, and Docker.\n\
         #\n\
         # Build from project root:\n\
         #   docker build -f <this-file> -t {bin_name} .\n"
    );

    if !required_env_vars.is_empty() {
        out.push_str("#\n# Runtime environment variables referenced in config (`{env.*}`):\n");
        for v in required_env_vars {
            let _ = writeln!(out, "#   - {v}");
        }
    }

    // Optional Stage A: `boxc` static compilation when Tier 2 `.rs` native handlers exist.
    // Uses `rust:1-bookworm` (with `cargo`/`rustc`) and copies the prebuilt `bebox` binary
    // from `{bebox_image}` so `docker build` works out of the box without requiring Rust
    // inside the minimal `debian:bookworm-slim` runtime image.
    if tier2_native_build {
        let _ = write!(
            out,
            "\n# Tier 2 native Rust (`.rs`) handlers detected: compile slim standalone `boxc` binary.\n\
             FROM rust:1-bookworm AS boxc-build\n\
             COPY --from={bebox_image} /usr/local/bin/bebox /usr/local/bin/bebox\n\
             WORKDIR /src\n\
             COPY . .\n\
             RUN bebox -c {config_file} build --target native --dist -o /out/{bin_name}\n"
        );
    }

    // Optional Stage B: Go worker build stage.
    let go_worker_bin = if worker_tools.iter().any(|(t, _)| *t == WorkerTool::Go)
        && source.exists("go.mod")
    {
        let bin = go_workers
            .first()
            .and_then(|(_, cmd)| cmd.split_whitespace().next())
            .and_then(|tok| tok.rsplit('/').next())
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            .unwrap_or("go-worker");
        let _ = write!(
            out,
            "\n# Tier 3 Go worker build stage.\n\
             FROM golang:{go_ver}-bookworm AS go-build\n\
             WORKDIR /app\n\
             COPY . .\n\
             RUN go build -o /out/{bin} .\n",
            go_ver = worker_tools
                .iter()
                .find(|(t, _)| *t == WorkerTool::Go)
                .map(|(_, v)| v.as_str())
                .unwrap_or("1.23"),
        );
        if go_workers.len() > 1 {
            out.push_str(
                "# TODO: multiple Go workers detected; add additional `go build` lines above as needed.\n",
            );
        }
        Some(bin.to_string())
    } else {
        None
    };

    // Optional Stage C: JS dependencies stage (only when a Tier 3 Bun/Node worker is used;
    // Tier 1B `.ts`/`.js` handlers run in-process inside `bebox` with zero Node/Bun!).
    let js_worker_tool = worker_tools
        .iter()
        .find(|(t, _)| matches!(t, WorkerTool::Bun | WorkerTool::Node));
    let has_pkg_json = source.exists("package.json");
    if let Some((jtool, jver)) = js_worker_tool
        && has_pkg_json
    {
        let (stage_img, copy_files, install_cmd) = js_deps_stage(source, *jtool, jver);
        let _ = write!(
            out,
            "\n# Tier 3 JavaScript worker dependencies.\n\
             FROM {stage_img} AS js-deps\n\
             WORKDIR /app\n\
             COPY {copy_files} ./\n\
             RUN {install_cmd}\n"
        );
    }

    // Final runtime image: `python:*-slim-bookworm` if Tier 3 Python worker is used,
    // else minimal `debian:bookworm-slim` with `ca-certificates` for outbound HTTPS/JWKS.
    out.push_str("\n# Production runtime image (zero Redis, embedded dimedb + SystemDb).\n");
    if let Some((_, py_ver)) = worker_tools.iter().find(|(t, _)| *t == WorkerTool::Python) {
        let _ = write!(
            out,
            "FROM python:{py_ver}-slim-bookworm\n\
             RUN apt-get update \\\n\
             && apt-get install -y --no-install-recommends ca-certificates \\\n\
             && rm -rf /var/lib/apt/lists/*\n"
        );
    } else {
        out.push_str(
            "FROM debian:bookworm-slim\n\
             RUN apt-get update \\\n\
             && apt-get install -y --no-install-recommends ca-certificates \\\n\
             && rm -rf /var/lib/apt/lists/*\n",
        );
    }

    if tier2_native_build {
        let _ = writeln!(
            out,
            "COPY --from=boxc-build /out/{bin_name} /usr/local/bin/{bin_name}"
        );
    } else {
        let _ = writeln!(
            out,
            "COPY --from={bebox_image} /usr/local/bin/bebox /usr/local/bin/bebox"
        );
    }

    for (t, ver) in worker_tools {
        match t {
            WorkerTool::Bun => {
                let _ = writeln!(
                    out,
                    "COPY --from=oven/bun:{ver} /usr/local/bin/bun /usr/local/bin/bun"
                );
            }
            WorkerTool::Node => {
                let _ = writeln!(
                    out,
                    "COPY --from=node:{ver}-bookworm-slim /usr/local/bin/node /usr/local/bin/node"
                );
            }
            WorkerTool::Python | WorkerTool::Go => {}
        }
    }

    let to_app_path = |dir: &str| {
        if dir.starts_with('/') {
            dir.to_string()
        } else {
            format!("/app/{}", dir.trim_start_matches("./"))
        }
    };
    let app_state_path = to_app_path(state_dir);
    let mut writable_dirs: Vec<String> = vec!["/data".to_string(), "/app/data".to_string()];
    if !writable_dirs.contains(&app_state_path) {
        writable_dirs.push(app_state_path.clone());
    }
    if let Some(sdir) = sql_dir {
        let app_sql_path = to_app_path(sdir);
        if !writable_dirs.contains(&app_sql_path) {
            writable_dirs.push(app_sql_path);
        }
    }
    let writable_args = writable_dirs
        .iter()
        .map(|d| format!("\"{d}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let writable_comment = writable_dirs.join(", ");

    let _ = write!(
        out,
        "\n# Run as unprivileged `bebox` user; `/app` stays owned by root so handlers\n\
         # cannot mutate `bebox.toml` or code, while {writable_comment} are writable.\n\
         RUN useradd --system --uid 10001 --user-group --create-home bebox \\\n\
         && install -d -o root -g root -m 755 /app \\\n\
         && install -d -o bebox -g bebox -m 750 {writable_args}\n\
         WORKDIR /app\n"
    );

    if worker_tools.iter().any(|(t, _)| *t == WorkerTool::Python) {
        if source.exists("uv.lock") && source.exists("pyproject.toml") {
            out.push_str(
                "COPY pyproject.toml uv.lock ./\n\
                 RUN pip install --no-cache-dir uv \\\n\
                 && uv export --frozen --no-dev --no-emit-project -o /tmp/requirements.txt \\\n\
                 && pip install --no-cache-dir -r /tmp/requirements.txt \\\n\
                 && rm -f /tmp/requirements.txt\n",
            );
        } else if source.exists("requirements.txt") {
            out.push_str(
                "COPY requirements.txt ./\n\
                 RUN pip install --no-cache-dir -r requirements.txt\n",
            );
        }
    }

    if !tier2_native_build {
        out.push_str("COPY . .\n");
    } else if !worker_tools.is_empty() {
        // Tier 3 worker scripts live in `/app` alongside the standalone `boxc` binary.
        out.push_str("COPY . .\n");
    }

    if js_worker_tool.is_some() && has_pkg_json {
        out.push_str("COPY --from=js-deps /app/node_modules ./node_modules\n");
    }
    if let Some(ref bin) = go_worker_bin {
        let _ = writeln!(out, "COPY --from=go-build /out/{bin} /usr/local/bin/{bin}");
    }

    for (wname, cmd) in unknown_workers {
        let _ = writeln!(
            out,
            "\n# TODO: `[workers.{wname}]` runs `{cmd}` — install its runtime package here as root."
        );
    }

    // Re-ensure writable data directory ownership after `COPY . .`.
    let _ = writeln!(out, "RUN chown -R bebox:bebox {writable_args}");

    let healthcheck_cmd = if tier2_native_build {
        format!("[\"/usr/local/bin/{bin_name}\", \"--healthcheck\"]")
    } else {
        "[\"bebox\", \"healthcheck\"]".to_string()
    };

    let _ = writeln!(
        out,
        "\nVOLUME [\"/data\"]\n\
         USER bebox\n\
         ENV RUST_LOG=info\n\
         # Enables automatic `0.0.0.0:${{PORT:-8080}}` binding on Railway, Render, Cloud Run & Fly.io.\n\
         ENV BEBOX_CONTAINER=1\n\
         EXPOSE 8080\n\
         STOPSIGNAL SIGTERM\n\
         HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \\\n\
           CMD {healthcheck_cmd}"
    );

    if tier2_native_build {
        let _ = writeln!(out, "ENTRYPOINT [\"/usr/local/bin/{bin_name}\"]");
    } else if config_file == "bebox.toml" {
        out.push_str(
            "ENTRYPOINT [\"bebox\"]\n\
             CMD [\"serve\"]\n",
        );
    } else {
        let _ = writeln!(
            out,
            "ENTRYPOINT [\"bebox\", \"-c\", \"{config_file}\"]\n\
             CMD [\"serve\"]"
        );
    }

    out
}

fn js_deps_stage(
    source: &dyn ProjectSource,
    tool: WorkerTool,
    ver: &str,
) -> (String, String, &'static str) {
    if source.exists("bun.lock") {
        (
            format!("oven/bun:{ver}"),
            "package.json bun.lock".into(),
            "bun install --frozen-lockfile --production",
        )
    } else if source.exists("bun.lockb") {
        (
            format!("oven/bun:{ver}"),
            "package.json bun.lockb".into(),
            "bun install --frozen-lockfile --production",
        )
    } else if source.exists("package-lock.json") {
        (
            format!("node:{ver}-bookworm-slim"),
            "package.json package-lock.json".into(),
            "npm ci --omit=dev",
        )
    } else if source.exists("pnpm-lock.yaml") {
        (
            format!("node:{ver}-bookworm-slim"),
            "package.json pnpm-lock.yaml".into(),
            "corepack enable && pnpm install --frozen-lockfile --prod",
        )
    } else if source.exists("yarn.lock") {
        (
            format!("node:{ver}-bookworm-slim"),
            "package.json yarn.lock".into(),
            "corepack enable && yarn install --frozen-lockfile --production",
        )
    } else if tool == WorkerTool::Bun {
        (
            format!("oven/bun:{ver}"),
            "package.json".into(),
            "bun install --production",
        )
    } else {
        (
            format!("node:{ver}-bookworm-slim"),
            "package.json".into(),
            "npm install --omit=dev",
        )
    }
}

fn render_dockerignore(out_dir: &str, state_dir: &str, sql_dir: Option<&str>) -> String {
    let mut extra_dirs = BTreeSet::new();
    for raw in std::iter::once(state_dir).chain(sql_dir) {
        let clean = raw.trim_start_matches("./").trim_matches('/');
        if !clean.is_empty() && !raw.starts_with('/') && clean != "data" {
            extra_dirs.insert(clean.to_string());
        }
    }
    let mut extra_block = String::new();
    for d in extra_dirs {
        let _ = writeln!(extra_block, "{d}");
    }
    format!(
        "# Generated by `bebox build --target image` for the sibling `Dockerfile`.\n\
         .git\n\
         node_modules\n\
         target\n\
         .venv\n\
         __pycache__\n\
         .bebox\n\
         data\n\
         {extra_block}\
         {out_dir}\n\
         *.cartridge\n\
         # Keep local secrets out of the build context; supply `{{env.*}}` at runtime.\n\
         .env\n\
         .env.*\n"
    )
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

fn validate_safe_dockerfile_value(label: &str, s: &str) -> Result<(), String> {
    if s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '"' | '\'' | '$' | '`' | '\\' | ';' | '&' | '|' | '<' | '>' | ' '
            )
    }) {
        return Err(format!(
            "unsafe characters in `{label}` (`{s}`) for Dockerfile generation"
        ));
    }
    Ok(())
}

fn validate_safe_dockerfile_path(label: &str, s: &str) -> Result<(), String> {
    validate_safe_dockerfile_value(label, s)?;
    for comp in Path::new(s).components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(format!(
                "`{label}` (`{s}`) must not contain `..` parent traversal in Dockerfile generation"
            ));
        }
    }
    Ok(())
}
