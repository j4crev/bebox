//! Unified `bebox.toml` parser and compiler.
//!
//! Takes a single `bebox.toml` manifest and compiles it down to:
//! 1. A genuine [`unsworn_core::Project`] (retaining 100% of Unsworn's routing,
//!    auth, `require`, validation, rate limiting, response caching, MCP, `plan`,
//!    and `diff`).
//! 2. A genuine [`dimedb_wasm::dynamic::DynamicSchema`] (with optional preset,
//!    inline tables/commands/rules, or external `schema = "dimedb.toml"`).
//! 3. Reactive `[[stream]]` and native `[[ws]]` definitions with full preflight policy enforcement.

mod js_graph;
mod plan;
mod schema;
mod source;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "state")]
use dimedb_wasm::dynamic::DynamicSchema;
use toml::Value as TomlValue;
use unsworn_core::project;

pub use js_graph::{
    discover_js_module_graph, extract_static_esm_specifiers, is_js_or_ts_path,
    resolve_js_module_specifier,
};
pub use plan::{check_plan_safety, is_hidden_static_path};
#[cfg(feature = "sql")]
pub use plan::{check_sql_schema_safety, format_plan_warning, render_sql_plan};
pub use schema::*;
pub use source::{
    CartridgeSource, EnvFile, FsSource, MemorySource, ProjectSource, load_dev_env, pack_cartridge,
    parse_dotenv, parse_env_expr, resolve_project_path,
};

#[cfg(feature = "state")]
use plan::synthesize_dimedb_toml;
use plan::{
    build_branch_mcp_tools, is_loopback_addr, resolve_env_template,
    validate_bebox_native_env_usage, validate_static_route_dirs,
};
use schema::validate_tls_domain;
use source::normalize_rel;

/// Adapter letting `unsworn_core::compile` read our synthesized `unsworn.toml`
/// while resolving schemas/route files against the real [`ProjectSource`].
struct SynthesizedHost<'a> {
    source: &'a dyn ProjectSource,
    virtual_config_name: &'a str,
    virtual_config_toml: &'a str,
}

impl project::Host for SynthesizedHost<'_> {
    fn read(&self, path: &str) -> Option<String> {
        if path == self.virtual_config_name {
            Some(self.virtual_config_toml.to_string())
        } else if path == "__bebox_stream.__sse"
            || path == "__bebox_ws.__ws"
            || path == "__bebox_branch.__br"
        {
            Some(String::new())
        } else {
            self.source.read_text(path)
        }
    }

    fn exists(&self, path: &str) -> bool {
        path == self.virtual_config_name
            || path == "__bebox_stream.__sse"
            || path == "__bebox_ws.__ws"
            || path == "__bebox_branch.__br"
            || self.source.exists(path)
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        self.source.list(dir)
    }

    fn env(&self, key: &str) -> Option<String> {
        self.source.env(key)
    }
}

/// Compiles a unified `bebox.toml` from `source` into an `unsworn-core` [`Project`]
/// and (when `[state]` is present) a `dimedb` [`DynamicSchema`].
pub fn compile_project(
    source: &dyn ProjectSource,
    config_file: &str,
) -> Result<CompiledBebox, String> {
    compile_project_inner(source, config_file, false)
}

/// Compiles a unified `bebox.toml` symbolically for build/packaging steps (`bebox pack`,
/// `bebox build --target native`, `bebox build --target image`) without requiring runtime
/// `{env.VAR}` secrets to be present on the build machine.
pub fn compile_project_symbolic(
    source: &dyn ProjectSource,
    config_file: &str,
) -> Result<CompiledBebox, String> {
    compile_project_inner(source, config_file, true)
}

fn compile_project_inner(
    source: &dyn ProjectSource,
    config_file: &str,
    symbolic: bool,
) -> Result<CompiledBebox, String> {
    let raw_src = source
        .read_text(config_file)
        .ok_or_else(|| format!("could not read `{config_file}`"))?;
    let mut table: toml::Table =
        toml::from_str(&raw_src).map_err(|e| format!("invalid TOML in `{config_file}`: {e}"))?;

    // Reject `{env.*}` placed in unsupported `bebox`-native fields instead of
    // silently treating them as literal strings.
    validate_bebox_native_env_usage(&table)?;

    // 1. Extract `[app]` and bebox-only `[server]` extensions (`durable_rate_limits`, `shutdown_timeout_secs`)
    let mut durable_rate_limits = false;
    let mut shutdown_timeout_secs = 15u64;
    if let Some(TomlValue::Table(srv)) = table.get_mut("server") {
        if let Some(v) = srv.remove("durable_rate_limits") {
            durable_rate_limits = v.as_bool().ok_or_else(|| {
                "invalid `[server].durable_rate_limits`: expected boolean".to_string()
            })?;
        }
        if let Some(v) = srv.remove("shutdown_timeout_secs") {
            let secs = v.as_integer().ok_or_else(|| {
                "invalid `[server].shutdown_timeout_secs`: expected positive integer".to_string()
            })?;
            if secs < 1 {
                return Err("`[server].shutdown_timeout_secs` must be >= 1".to_string());
            }
            shutdown_timeout_secs = secs as u64;
        }
    }

    let app: AppConfig = match table.remove("app") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[app]` section: {e}"))?,
        None => AppConfig {
            name: "bebox-app".to_string(),
            version: 1,
        },
    };

    // 1b. Extract `[sql]` (`rodedb` relational + JSONB + search database) and validate its SQL schema
    //     and any declared `[sql.queries]` offline!
    #[cfg(feature = "sql")]
    let (sql_config, sql_schema_sql, sql_catalog, sql_queries) = match table.remove("sql") {
        Some(v) => {
            let mut cfg: SqlConfig = v
                .try_into()
                .map_err(|e| format!("invalid `[sql]` section: {e}"))?;
            cfg.dir = resolve_env_template(source, &cfg.dir, symbolic)?;
            let schema_sql = if let Some(ref sql) = cfg.schema_sql {
                Some(sql.clone())
            } else if let Some(ref path) = cfg.schema {
                let text = source
                    .read_text(path)
                    .ok_or_else(|| format!("could not read `[sql].schema` file `{path}`"))?;
                Some(text)
            } else {
                None
            };
            let catalog = match &schema_sql {
                Some(sql) => Some(
                    // Static build-time schema verification via `rodedb::catalog_from_sql`!
                    rodedb::catalog_from_sql(sql)
                        .map_err(|e| format!("invalid `[sql]` schema: {e}"))?,
                ),
                None => Some(rodedb::Catalog::new()),
            };
            let mut compiled_queries = Vec::with_capacity(cfg.queries.len());
            if let Some(ref cat) = catalog {
                for (qname, qsql) in &cfg.queries {
                    let prepared = rodedb::prepare_query(cat, qsql)
                        .map_err(|e| format!("invalid `[sql.queries.{qname}]`: {e}"))?;
                    let codegen = prepared.codegen_spec();
                    compiled_queries.push(CompiledSqlQuery {
                        name: qname.clone(),
                        sql: qsql.clone(),
                        plan_summary: prepared.plan_summary,
                        warnings: prepared.warnings,
                        codegen,
                    });
                }
            }
            (Some(cfg), schema_sql, catalog, compiled_queries)
        }
        None => (None, None, None, Vec::new()),
    };

    #[cfg(not(feature = "sql"))]
    let (sql_config, sql_schema_sql): (Option<SqlConfig>, Option<String>) = match table
        .remove("sql")
    {
        Some(_) => {
            return Err(
                "project configures `[sql]` (`rodedb`), but this binary was compiled without the `sql` Cargo feature"
                    .to_string(),
            );
        }
        None => (None, None),
    };

    // 2. Extract `[[stream]]`, `[[job]]`, `[[cron]]`, `[[workflow]]`, `[admin]`, and `[cluster]`
    let streams: Vec<StreamRoute> = match table.remove("stream") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[[stream]]` section: {e}"))?,
        None => Vec::new(),
    };

    let ws_routes: Vec<WsRoute> = match table.remove("ws") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[[ws]]` section: {e}"))?,
        None => Vec::new(),
    };

    let jobs: Vec<JobConfig> = match table.remove("job") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[[job]]` section: {e}"))?,
        None => Vec::new(),
    };

    let crons: Vec<CronConfig> = match table.remove("cron") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[[cron]]` section: {e}"))?,
        None => Vec::new(),
    };

    let workflows: Vec<WorkflowConfig> = match table.remove("workflow") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[[workflow]]` section: {e}"))?,
        None => Vec::new(),
    };

    let mut blobs: BTreeMap<String, BlobBucketConfig> = match table.remove("blobs") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[blobs]` section: {e}"))?,
        None => BTreeMap::new(),
    };
    for (bname, bcfg) in &mut blobs {
        if bname.trim().is_empty() {
            return Err("`[blobs.<name>]` bucket name cannot be empty".to_string());
        }
        if let Some(ref v) = bcfg.dir {
            bcfg.dir = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = bcfg.bucket {
            bcfg.bucket = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = bcfg.endpoint {
            bcfg.endpoint = Some(resolve_env_template(source, v, symbolic)?);
        }
        bcfg.region = resolve_env_template(source, &bcfg.region, symbolic)?;
        if let Some(ref v) = bcfg.prefix {
            bcfg.prefix = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = bcfg.access_key_id {
            bcfg.access_key_id = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = bcfg.secret_access_key {
            bcfg.secret_access_key = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = bcfg.session_token {
            bcfg.session_token = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = bcfg.public_url {
            bcfg.public_url = Some(resolve_env_template(source, v, symbolic)?);
        }
        if bcfg.max_object_bytes == 0 {
            return Err(format!("`[blobs.{bname}].max_object_bytes` must be >= 1"));
        }
    }

    let mut admin: AdminConfig = match table.remove("admin") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[admin]` section: {e}"))?,
        None => AdminConfig::default(),
    };
    if let Some(ref tok) = admin.token {
        let resolved = resolve_env_template(source, tok, symbolic)?;
        if !symbolic && resolved.trim().is_empty() {
            return Err(
                "`[admin].token` resolved to an empty value; refusing to fall back to unauthenticated admin access"
                    .to_string(),
            );
        }
        admin.token = Some(resolved);
    }
    if let Some(ref raw_listen) = admin.listen {
        let resolved_listen = resolve_env_template(source, raw_listen, symbolic)?;
        if (!symbolic || !resolved_listen.contains("__BEBOX_ENV_"))
            && !is_loopback_addr(&resolved_listen)
            && admin
                .token
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(format!(
                "`[admin].token` is required when `[admin].listen` binds non-loopback address `{resolved_listen}`"
            ));
        }
        admin.listen = Some(resolved_listen);
    }

    let mut cluster: Option<ClusterConfig> = match table.remove("cluster") {
        Some(v) => Some(
            v.try_into()
                .map_err(|e| format!("invalid `[cluster]` section: {e}"))?,
        ),
        None => None,
    };
    if let Some(ref mut c) = cluster {
        c.listen = resolve_env_template(source, &c.listen, symbolic)?;
        if let Some(ref sl) = c.state_listen {
            c.state_listen = Some(resolve_env_template(source, sl, symbolic)?);
        }
        for peer in &mut c.peers {
            peer.addr = resolve_env_template(source, &peer.addr, symbolic)?;
            if let Some(ref sa) = peer.state_addr {
                peer.state_addr = Some(resolve_env_template(source, sa, symbolic)?);
            }
            peer.url = resolve_env_template(source, &peer.url, symbolic)?;
        }
        if let Some(ref tok) = c.auth_token {
            let resolved = resolve_env_template(source, tok, symbolic)?;
            if !symbolic && resolved.trim().is_empty() {
                return Err(
                    "`[cluster].auth_token` resolved to an empty value; refusing to start with an empty cluster secret"
                        .to_string(),
                );
            }
            c.auth_token = Some(resolved);
        }
        if (!symbolic || !c.listen.contains("__BEBOX_ENV_"))
            && !is_loopback_addr(&c.listen)
            && c.auth_token
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(format!(
                "`[cluster].auth_token` is required when listening on non-loopback address `{}`",
                c.listen
            ));
        }
        let state_listen = c.effective_state_listen();
        if (!symbolic || !state_listen.contains("__BEBOX_ENV_"))
            && !is_loopback_addr(&state_listen)
            && c.auth_token
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(format!(
                "`[cluster].auth_token` is required when `[cluster].state_listen` binds non-loopback address `{state_listen}`"
            ));
        }
    }

    let mut tls: Option<TlsConfig> = match table.remove("tls") {
        Some(v) => Some(
            v.try_into()
                .map_err(|e| format!("invalid `[tls]` section: {e}"))?,
        ),
        None => None,
    };
    if let Some(ref mut t) = tls {
        if let Some(ref v) = t.cert {
            t.cert = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = t.key {
            t.key = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = t.acme_email {
            t.acme_email = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = t.acme_directory {
            t.acme_directory = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = t.cache_dir {
            t.cache_dir = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = t.http_listen {
            t.http_listen = Some(resolve_env_template(source, v, symbolic)?);
        }
        if t.cert.is_some() != t.key.is_some() {
            return Err("`[tls].cert` and `[tls].key` must both be set together".into());
        }
        let mut normalized_domains = Vec::with_capacity(t.domains.len());
        for raw_domain in &t.domains {
            let resolved = resolve_env_template(source, raw_domain, symbolic)?;
            if !symbolic || !resolved.contains("__BEBOX_ENV_") {
                validate_tls_domain(&resolved)?;
            }
            let lower = resolved.trim().to_ascii_lowercase();
            if !normalized_domains.contains(&lower) {
                normalized_domains.push(lower);
            }
        }
        t.domains = normalized_domains;
        if let Some(ref email) = t.acme_email
            && (!symbolic || !email.contains("__BEBOX_ENV_"))
        {
            let trimmed = email.trim();
            if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!("invalid `[tls].acme_email` `{email}`"));
            }
        }
        if let Some(ref dir) = t.acme_directory
            && (!symbolic || !dir.contains("__BEBOX_ENV_"))
        {
            let trimmed = dir.trim();
            if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
                return Err(format!(
                    "`[tls].acme_directory` must start with `https://` or `http://`, got `{dir}`"
                ));
            }
        }
        if let Some(ref hl) = t.http_listen
            && (!symbolic || !hl.contains("__BEBOX_ENV_"))
        {
            let trimmed = hl.trim();
            if trimmed.parse::<std::net::SocketAddr>().is_err() {
                return Err(format!(
                    "invalid `[tls].http_listen` socket address `{hl}` (expected e.g. `0.0.0.0:80`)"
                ));
            }
        }
        if t.renew_before_days == 0 {
            return Err("`[tls].renew_before_days` must be >= 1".into());
        }
    }

    let branches: BranchesConfig = match table.remove("branches") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[branches]` section: {e}"))?,
        None => BranchesConfig::default(),
    };
    if branches.max_active == 0 && branches.enabled {
        return Err("`[branches].max_active` must be >= 1 when enabled".into());
    }
    if branches.default_ttl_secs == 0 || branches.max_ttl_secs == 0 {
        return Err("`[branches].default_ttl_secs` and `max_ttl_secs` must be >= 1".into());
    }
    if branches.default_ttl_secs > branches.max_ttl_secs {
        return Err("`[branches].default_ttl_secs` cannot exceed `max_ttl_secs`".into());
    }
    if !matches!(
        branches.default_outbound.as_str(),
        "block" | "mock" | "readonly" | "live"
    ) {
        return Err(format!(
            "invalid `[branches].default_outbound` `{}` (expected `block`, `mock`, `readonly`, or `live`)",
            branches.default_outbound
        ));
    }

    let mut backup: Option<BackupConfig> = match table.remove("backup") {
        Some(v) => Some(
            v.try_into()
                .map_err(|e| format!("invalid `[backup]` section: {e}"))?,
        ),
        None => None,
    };
    if let Some(ref mut b) = backup {
        if let Some(ref v) = b.endpoint {
            b.endpoint = Some(resolve_env_template(source, v, symbolic)?);
        }
        b.bucket = resolve_env_template(source, &b.bucket, symbolic)?;
        b.region = resolve_env_template(source, &b.region, symbolic)?;
        if let Some(ref v) = b.prefix {
            b.prefix = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = b.access_key_id {
            b.access_key_id = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = b.secret_access_key {
            b.secret_access_key = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = b.session_token {
            b.session_token = Some(resolve_env_template(source, v, symbolic)?);
        }
        if let Some(ref v) = b.encryption_key {
            b.encryption_key = Some(resolve_env_template(source, v, symbolic)?);
        }
        if b.enabled {
            let _ = b.wal_interval_ms()?;
            let _ = b.snapshot_interval_ms()?;
            if !b.is_local_file_store()
                && (!symbolic || !b.bucket.contains("__BEBOX_ENV_"))
                && b.bucket.trim().is_empty()
            {
                return Err("`[backup].bucket` cannot be empty".to_string());
            }
            if !b.is_local_file_store()
                && !symbolic
                && (b.access_key_id.as_deref().unwrap_or("").is_empty()
                    || b.secret_access_key.as_deref().unwrap_or("").is_empty())
            {
                return Err(
                    "`[backup]` requires `access_key_id` and `secret_access_key` for S3/R2 endpoints (or use `endpoint = \"file:///path\"` for local backups)"
                        .to_string(),
                );
            }
        }
    }

    let mut workers: BTreeMap<String, WorkerConfig> = match table.remove("workers") {
        Some(v) => v
            .try_into()
            .map_err(|e| format!("invalid `[workers]` section: {e}"))?,
        None => BTreeMap::new(),
    };
    for w in workers.values_mut() {
        if let Some(ref url) = w.url {
            w.url = Some(resolve_env_template(source, url, symbolic)?);
        }
        if let Some(ref cwd) = w.cwd {
            w.cwd = Some(resolve_env_template(source, cwd, symbolic)?);
        }
        let mut resolved_env = BTreeMap::new();
        for (k, v) in &w.env {
            resolved_env.insert(k.clone(), resolve_env_template(source, v, symbolic)?);
        }
        w.env = resolved_env;
    }

    // 3. Extract `[state]` and synthesize `DynamicSchema`
    #[cfg(feature = "state")]
    let (state_config, state_schema, state_schema_toml, state_rules_wasm) =
        match table.remove("state") {
            Some(state_val) => {
                let state_table = state_val
                    .as_table()
                    .ok_or_else(|| "`[state]` must be a TOML table".to_string())?
                    .clone();
                let mut state_cfg: StateConfig =
                    TomlValue::Table(state_table.clone())
                        .try_into()
                        .map_err(|e| format!("invalid `[state]` config: {e}"))?;
                state_cfg.dir = resolve_env_template(source, &state_cfg.dir, symbolic)?;

                let schema_toml = if let Some(schema_path) = &state_cfg.schema {
                    source.read_text(schema_path).ok_or_else(|| {
                        format!("could not read `[state].schema` at `{schema_path}`")
                    })?
                } else {
                    synthesize_dimedb_toml(&app, &state_table)?
                };

                let lock_src = source
                    .read_text("bebox.lock")
                    .or_else(|| source.read_text("dimedb.lock"));
                let (schema, _tag_lock, _changed) =
                    DynamicSchema::from_toml_with_lock(&schema_toml, lock_src.as_deref())?;
                schema.validate()?;

                let rules_wasm =
                    match &state_cfg.rules {
                        Some(path) => Some(source.read_bytes(path).ok_or_else(|| {
                            format!("could not read `[state].rules` at `{path}`")
                        })?),
                        None => None,
                    };

                (Some(state_cfg), Some(schema), Some(schema_toml), rules_wasm)
            }
            None => (None, None, None, None),
        };
    #[cfg(not(feature = "state"))]
    let (state_config, state_schema_toml, state_rules_wasm): (
        Option<StateConfig>,
        Option<String>,
        Option<Vec<u8>>,
    ) = match table.remove("state") {
        Some(_) => {
            return Err(
                "`[state]` is configured in bebox.toml, but this binary was built without the `state` feature"
                    .to_string(),
            );
        }
        None => (None, None, None),
    };

    // 3b. Cross-validate `[[sql.mirror]]` and `[[stream]]` against `[state]` and `[sql]` schemas!
    if let Some(ref scfg) = sql_config {
        for mirror in &scfg.mirrors {
            #[cfg(feature = "state")]
            {
                let Some(ref state_s) = state_schema else {
                    return Err(format!(
                        "`[[sql.mirror]]` from `{}` requires `[state]` to be configured in bebox.toml",
                        mirror.from
                    ));
                };
                if !state_s
                    .tables
                    .iter()
                    .any(|t| t.name.eq_ignore_ascii_case(&mirror.from))
                {
                    return Err(format!(
                        "`[[sql.mirror]]` references unknown `[state]` table `{}`",
                        mirror.from
                    ));
                }
            }
            #[cfg(not(feature = "state"))]
            return Err(format!(
                "`[[sql.mirror]]` from `{}` requires `[state]`, but this binary was built without the `state` feature",
                mirror.from
            ));
            #[cfg(all(feature = "sql", feature = "state"))]
            if let Some(ref cat) = sql_catalog {
                let target_tbl = cat.table(&mirror.to).map_err(|_| {
                    format!(
                        "`[[sql.mirror]]` references unknown `[sql]` table `{}`",
                        mirror.to
                    )
                })?;
                if target_tbl.column_index(&mirror.key_column).is_none() {
                    return Err(format!(
                        "`[[sql.mirror]]` references unknown `key_column` `{}` on `[sql]` table `{}`",
                        mirror.key_column, mirror.to
                    ));
                }
                if target_tbl.column_index(&mirror.row_column).is_none() {
                    return Err(format!(
                        "`[[sql.mirror]]` references unknown `row_column` `{}` on `[sql]` table `{}`",
                        mirror.row_column, mirror.to
                    ));
                }
            }
        }
    }

    for stream in &streams {
        if stream.state_table.is_some() && stream.sql_table.is_some() {
            return Err(format!(
                "`[[stream]]` `{}` cannot set both `state_table` and `sql_table`",
                stream.path
            ));
        }
        if !stream.path.starts_with('/') {
            return Err(format!(
                "`[[stream]]` path `{}` must start with `/`",
                stream.path
            ));
        }
        if stream.state_table.as_deref() == Some("") {
            return Err(format!(
                "`[[stream]]` `{}` sets empty `state_table`",
                stream.path
            ));
        }
        if stream.sql_table.as_deref() == Some("") {
            return Err(format!(
                "`[[stream]]` `{}` sets empty `sql_table`",
                stream.path
            ));
        }
        if let Some(ref stbl) = stream.sql_table {
            #[cfg(feature = "sql")]
            {
                let Some(ref cat) = sql_catalog else {
                    return Err(format!(
                        "`[[stream]]` `{}` sets `sql_table = \"{stbl}\"`, but `[sql]` is not configured",
                        stream.path
                    ));
                };
                if stbl != "*" && cat.table(stbl).is_err() {
                    return Err(format!(
                        "`[[stream]]` `{}` references unknown `[sql]` table `{stbl}`",
                        stream.path
                    ));
                }
            }
            #[cfg(not(feature = "sql"))]
            return Err(format!(
                "`[[stream]]` `{}` sets `sql_table = \"{stbl}\"`, but `[sql]` is not enabled in this build",
                stream.path
            ));
        } else if let Some(ref tbl) = stream.state_table
            && !tbl.is_empty()
            && tbl != "*"
        {
            #[cfg(feature = "state")]
            {
                let Some(ref state_s) = state_schema else {
                    return Err(format!(
                        "`[[stream]]` `{}` references `[state]` table `{tbl}`, but `[state]` is not configured",
                        stream.path
                    ));
                };
                if !state_s
                    .tables
                    .iter()
                    .any(|t| t.name.eq_ignore_ascii_case(tbl))
                {
                    return Err(format!(
                        "`[[stream]]` `{}` references unknown `[state]` table `{tbl}`",
                        stream.path
                    ));
                }
            }
            #[cfg(not(feature = "state"))]
            return Err(format!(
                "`[[stream]]` `{}` sets `state_table = \"{tbl}\"`, but `[state]` is not enabled in this build",
                stream.path
            ));
        } else if stream.state_table.is_none() && stream.sql_table.is_none() {
            return Err(format!(
                "`[[stream]]` `{}` must set either `state_table` or `sql_table`",
                stream.path
            ));
        }
    }

    // 3c. Validate `[[job]]`, `[[workflow]]`, and `[[cron]]` definitions.
    {
        let mut job_names = std::collections::BTreeSet::new();
        for job in &jobs {
            if job.name.trim().is_empty() {
                return Err("`[[job]]` name cannot be empty".to_string());
            }
            if !job_names.insert(job.name.clone()) {
                return Err(format!("duplicate `[[job]]` name `{}`", job.name));
            }
            let (file, _) = split_handler_ref(&job.handler)?;
            if !source.exists(&file) {
                return Err(format!(
                    "`[[job]]` `{}` handler file `{file}` does not exist",
                    job.name
                ));
            }
            if job.concurrency == 0 {
                return Err(format!("`[[job]]` `{}` concurrency must be >= 1", job.name));
            }
        }

        let mut wf_names = std::collections::BTreeSet::new();
        for wf in &workflows {
            if wf.name.trim().is_empty() {
                return Err("`[[workflow]]` name cannot be empty".to_string());
            }
            if !wf_names.insert(wf.name.clone()) {
                return Err(format!("duplicate `[[workflow]]` name `{}`", wf.name));
            }
            let (file, _) = split_handler_ref(&wf.handler)?;
            if !source.exists(&file) {
                return Err(format!(
                    "`[[workflow]]` `{}` handler file `{file}` does not exist",
                    wf.name
                ));
            }
        }

        let mut cron_names = std::collections::BTreeSet::new();
        for cron in &crons {
            if cron.name.trim().is_empty() {
                return Err("`[[cron]]` name cannot be empty".to_string());
            }
            if !cron_names.insert(cron.name.clone()) {
                return Err(format!("duplicate `[[cron]]` name `{}`", cron.name));
            }
            crate::cron::CronSchedule::parse(&cron.schedule)
                .map_err(|e| format!("`[[cron]]` `{}`: {e}", cron.name))?;
            let targets = usize::from(cron.handler.is_some())
                + usize::from(cron.job.is_some())
                + usize::from(cron.workflow.is_some());
            if targets != 1 {
                return Err(format!(
                    "`[[cron]]` `{}` must specify exactly one of `handler`, `job`, or `workflow`",
                    cron.name
                ));
            }
            if let Some(ref h) = cron.handler {
                let (file, _) = split_handler_ref(h)?;
                if !source.exists(&file) {
                    return Err(format!(
                        "`[[cron]]` `{}` handler file `{file}` does not exist",
                        cron.name
                    ));
                }
            }
            if let Some(ref jname) = cron.job
                && !job_names.contains(jname)
            {
                return Err(format!(
                    "`[[cron]]` `{}` references unknown `[[job]]` `{jname}`",
                    cron.name
                ));
            }
            if let Some(ref wname) = cron.workflow
                && !wf_names.contains(wname)
            {
                return Err(format!(
                    "`[[cron]]` `{}` references unknown `[[workflow]]` `{wname}`",
                    cron.name
                ));
            }
        }
    }

    // 4. Inject virtual in-process runtimes for `.wasm` and `.js` so `unsworn-core`
    //    accepts in-process polyglot handler references cleanly.
    let has_mcp_table = table.get("mcp").is_some();
    let runtimes = table
        .entry("runtimes")
        .or_insert_with(|| TomlValue::Table(toml::Table::new()));
    if let Some(rt_table) = runtimes.as_table_mut() {
        let claims_ext = |tbl: &toml::Table, ext: &str| {
            tbl.values().any(|v| {
                v.get("extensions")
                    .and_then(TomlValue::as_array)
                    .is_some_and(|arr| arr.iter().any(|e| e.as_str() == Some(ext)))
            })
        };
        let has_wasm = claims_ext(rt_table, ".wasm");
        let has_js = claims_ext(rt_table, ".js")
            || claims_ext(rt_table, ".mjs")
            || claims_ext(rt_table, ".ts")
            || claims_ext(rt_table, ".mts");
        let has_native = claims_ext(rt_table, ".rs");
        if !has_wasm {
            let mut t = toml::Table::new();
            t.insert(
                "extensions".into(),
                TomlValue::Array(vec![TomlValue::String(".wasm".into())]),
            );
            t.insert(
                "command".into(),
                TomlValue::String("bebox-in-process-wasm".into()),
            );
            rt_table.insert("bebox_wasm".into(), TomlValue::Table(t));
        }
        if !has_js {
            let mut t = toml::Table::new();
            t.insert(
                "extensions".into(),
                TomlValue::Array(vec![
                    TomlValue::String(".js".into()),
                    TomlValue::String(".mjs".into()),
                    TomlValue::String(".ts".into()),
                    TomlValue::String(".mts".into()),
                ]),
            );
            t.insert(
                "command".into(),
                TomlValue::String("bebox-in-process-js".into()),
            );
            rt_table.insert("bebox_js".into(), TomlValue::Table(t));
        }
        if !has_native {
            let mut t = toml::Table::new();
            t.insert(
                "extensions".into(),
                TomlValue::Array(vec![TomlValue::String(".rs".into())]),
            );
            t.insert(
                "command".into(),
                TomlValue::String("bebox-in-process-native".into()),
            );
            rt_table.insert("bebox_native".into(), TomlValue::Table(t));
        }
        // Register virtual SSE stream preflight runtime (`__bebox_stream.__sse`) when `[[stream]]` is used.
        if !streams.is_empty() && !claims_ext(rt_table, ".__sse") {
            let mut t = toml::Table::new();
            t.insert(
                "extensions".into(),
                TomlValue::Array(vec![TomlValue::String(".__sse".into())]),
            );
            t.insert(
                "command".into(),
                TomlValue::String("bebox-in-process-sse".into()),
            );
            rt_table.insert("bebox_sse".into(), TomlValue::Table(t));
        }
        // Register virtual WebSocket preflight runtime (`__bebox_ws.__ws`) when `[[ws]]` is used.
        if !ws_routes.is_empty() && !claims_ext(rt_table, ".__ws") {
            let mut t = toml::Table::new();
            t.insert(
                "extensions".into(),
                TomlValue::Array(vec![TomlValue::String(".__ws".into())]),
            );
            t.insert(
                "command".into(),
                TomlValue::String("bebox-in-process-ws".into()),
            );
            rt_table.insert("bebox_ws".into(), TomlValue::Table(t));
        }
        // Register virtual MCP branch tool runtime (`__bebox_branch.__br`) when `[mcp]` and
        // `[branches.mcp].enabled = true` are configured.
        let inject_branch_mcp = has_mcp_table && branches.enabled && branches.mcp.enabled;
        if inject_branch_mcp && !claims_ext(rt_table, ".__br") {
            let mut t = toml::Table::new();
            t.insert(
                "extensions".into(),
                TomlValue::Array(vec![TomlValue::String(".__br".into())]),
            );
            t.insert(
                "command".into(),
                TomlValue::String("bebox-in-process-branch".into()),
            );
            rt_table.insert("bebox_branch".into(), TomlValue::Table(t));
        }
        // Register every Tier 3 `[workers.<name>]` file extension so `unsworn-core`
        // accepts routes like `handler = "workers/ml.py#predict"` or `.go`/`.rb` files.
        for (wname, wcfg) in &workers {
            let exts: Vec<TomlValue> = wcfg
                .extensions
                .iter()
                .filter(|ext| !claims_ext(rt_table, ext))
                .map(|ext| TomlValue::String(ext.clone()))
                .collect();
            if !exts.is_empty() {
                let mut t = toml::Table::new();
                t.insert("extensions".into(), TomlValue::Array(exts));
                t.insert(
                    "command".into(),
                    TomlValue::String(format!("bebox-tier3-worker-{wname}")),
                );
                rt_table.insert(format!("bebox_worker_{wname}"), TomlValue::Table(t));
            }
        }
    }

    // 4b. Synthesize first-class `GET` preflight routes for every `[[stream]]` SSE endpoint
    //     so `unsworn-core` enforces `[defaults] auth` / `stream.auth`, IP allowlists, CORS,
    //     rate limits, and `unsworn plan --diff` safety gates identically to HTTP routes!
    if !streams.is_empty() {
        let has_default_auth = table
            .get("defaults")
            .and_then(TomlValue::as_table)
            .is_some_and(|d| d.contains_key("auth"));
        let declared_auth_schemes: Vec<String> = table
            .get("auth")
            .and_then(TomlValue::as_table)
            .map(|a| a.keys().cloned().collect())
            .unwrap_or_default();

        let route_entry = table
            .entry("route")
            .or_insert_with(|| TomlValue::Array(Vec::new()));
        if let Some(route_arr) = route_entry.as_array_mut() {
            let mut seen_stream_paths = std::collections::BTreeSet::new();
            for stream in &streams {
                if !seen_stream_paths.insert(stream.path.clone()) {
                    return Err(format!("duplicate `[[stream]]` path `{}`", stream.path));
                }
                if stream.path.starts_with("/_bebox/") || stream.path == "/_bebox" {
                    return Err(format!(
                        "`[[stream]]` path `{}` cannot use reserved `/_bebox` prefix",
                        stream.path
                    ));
                }
                let already_has_route = route_arr.iter().any(|r| {
                    let same_path = r.get("path").and_then(TomlValue::as_str) == Some(&stream.path);
                    let single_get = r
                        .get("method")
                        .and_then(TomlValue::as_str)
                        .is_some_and(|m| m.eq_ignore_ascii_case("GET"));
                    let multi_get =
                        r.get("methods")
                            .and_then(TomlValue::as_array)
                            .is_some_and(|arr| {
                                arr.iter().any(|v| {
                                    v.as_str().is_some_and(|m| m.eq_ignore_ascii_case("GET"))
                                })
                            });
                    same_path && (single_get || multi_get)
                });
                if already_has_route {
                    return Err(format!(
                        "`[[stream]]` `{}` collides with an existing `GET` `[[route]]` on the same path; remove the colliding route so stream auth cannot be bypassed",
                        stream.path
                    ));
                }
                let mut r_tbl = toml::Table::new();
                r_tbl.insert("path".into(), TomlValue::String(stream.path.clone()));
                r_tbl.insert("method".into(), TomlValue::String("GET".into()));
                r_tbl.insert(
                    "handler".into(),
                    TomlValue::String("__bebox_stream.__sse#open".into()),
                );
                if let Some(ref explicit_auth) = stream.auth {
                    r_tbl.insert("auth".into(), TomlValue::String(explicit_auth.clone()));
                } else if !has_default_auth {
                    if declared_auth_schemes.len() == 1 {
                        r_tbl.insert(
                            "auth".into(),
                            TomlValue::String(declared_auth_schemes[0].clone()),
                        );
                    } else if declared_auth_schemes.len() > 1 {
                        return Err(format!(
                            "`[[stream]]` `{}` must set `auth = \"<scheme>\"` (or `[defaults].auth`) when multiple `[auth.*]` schemes are declared",
                            stream.path
                        ));
                    } else {
                        r_tbl.insert("auth".into(), TomlValue::String("none".into()));
                    }
                }
                if let Some(ref req_policy) = stream.require {
                    r_tbl.insert("require".into(), req_policy.clone());
                }
                if let Some(ref ip_policy) = stream.ip {
                    r_tbl.insert("ip".into(), ip_policy.clone());
                }
                route_arr.push(TomlValue::Table(r_tbl));
            }
        }
    }

    // 4b-ii. Synthesize first-class `GET` preflight routes for every `[[ws]]` WebSocket
    //        endpoint so `unsworn-core` enforces auth, CORS, IP, rate limits, and
    //        `bebox plan --diff` safety gates on every WebSocket upgrade handshake.
    if !ws_routes.is_empty() {
        let has_default_auth = table
            .get("defaults")
            .and_then(TomlValue::as_table)
            .is_some_and(|d| d.contains_key("auth"));
        let declared_auth_schemes: Vec<String> = table
            .get("auth")
            .and_then(TomlValue::as_table)
            .map(|a| a.keys().cloned().collect())
            .unwrap_or_default();

        let route_entry = table
            .entry("route")
            .or_insert_with(|| TomlValue::Array(Vec::new()));
        if let Some(route_arr) = route_entry.as_array_mut() {
            let mut seen_ws_paths = std::collections::BTreeSet::new();
            for ws in &ws_routes {
                if !ws.path.starts_with('/') {
                    return Err(format!("`[[ws]]` path `{}` must start with `/`", ws.path));
                }
                if !seen_ws_paths.insert(ws.path.clone()) {
                    return Err(format!("duplicate `[[ws]]` path `{}`", ws.path));
                }
                if ws.path.starts_with("/_bebox/") || ws.path == "/_bebox" {
                    return Err(format!(
                        "`[[ws]]` path `{}` cannot use reserved `/_bebox` prefix",
                        ws.path
                    ));
                }
                let handler_file = ws
                    .handler
                    .split_once('#')
                    .map(|(f, _)| normalize_rel(f))
                    .unwrap_or_else(|| normalize_rel(&ws.handler));
                if !source.exists(&handler_file) {
                    return Err(format!(
                        "`[[ws]]` `{}` handler file `{handler_file}` does not exist",
                        ws.path
                    ));
                }
                if ws.max_message_bytes == 0 {
                    return Err(format!(
                        "`[[ws]]` `{}` `max_message_bytes` must be >= 1",
                        ws.path
                    ));
                }
                let already_has_route = route_arr.iter().any(|r| {
                    let same_path = r.get("path").and_then(TomlValue::as_str) == Some(&ws.path);
                    let single_get = r
                        .get("method")
                        .and_then(TomlValue::as_str)
                        .is_some_and(|m| m.eq_ignore_ascii_case("GET"));
                    let multi_get =
                        r.get("methods")
                            .and_then(TomlValue::as_array)
                            .is_some_and(|arr| {
                                arr.iter().any(|v| {
                                    v.as_str().is_some_and(|m| m.eq_ignore_ascii_case("GET"))
                                })
                            });
                    same_path && (single_get || multi_get)
                });
                if already_has_route {
                    return Err(format!(
                        "`[[ws]]` `{}` collides with an existing `GET` route or `[[stream]]` on the same path",
                        ws.path
                    ));
                }
                let mut r_tbl = toml::Table::new();
                r_tbl.insert("path".into(), TomlValue::String(ws.path.clone()));
                r_tbl.insert("method".into(), TomlValue::String("GET".into()));
                r_tbl.insert(
                    "handler".into(),
                    TomlValue::String("__bebox_ws.__ws#upgrade".into()),
                );
                if let Some(ref explicit_auth) = ws.auth {
                    r_tbl.insert("auth".into(), TomlValue::String(explicit_auth.clone()));
                } else if !has_default_auth {
                    if declared_auth_schemes.len() == 1 {
                        r_tbl.insert(
                            "auth".into(),
                            TomlValue::String(declared_auth_schemes[0].clone()),
                        );
                    } else if declared_auth_schemes.len() > 1 {
                        return Err(format!(
                            "`[[ws]]` `{}` must set `auth = \"<scheme>\"` (or `[defaults].auth`) when multiple `[auth.*]` schemes are declared",
                            ws.path
                        ));
                    } else {
                        r_tbl.insert("auth".into(), TomlValue::String("none".into()));
                    }
                }
                if let Some(ref req_policy) = ws.require {
                    r_tbl.insert("require".into(), req_policy.clone());
                }
                if let Some(ref ip_policy) = ws.ip {
                    r_tbl.insert("ip".into(), ip_policy.clone());
                }
                if let Some(ref cors_policy) = ws.cors {
                    r_tbl.insert("cors".into(), cors_policy.clone());
                }
                if let Some(ref rl_policy) = ws.rate_limit {
                    r_tbl.insert("rate_limit".into(), rl_policy.clone());
                }
                route_arr.push(TomlValue::Table(r_tbl));
            }
        }
    }

    // 4c. Synthesize opt-in MCP-native CoW branch tools (`[branches.mcp].enabled = true`)
    //     directly into `[mcp].tool` so `unsworn-core` handles discovery (`tools/list`),
    //     OAuth scopes, Origin/IP checks, rate limits, and JSON Schema validation uniformly!
    if branches.enabled
        && branches.mcp.enabled
        && let Some(mcp_tbl) = table.get_mut("mcp").and_then(TomlValue::as_table_mut)
    {
        let tool_entry = mcp_tbl
            .entry("tool")
            .or_insert_with(|| TomlValue::Array(Vec::new()));
        let Some(tool_arr) = tool_entry.as_array_mut() else {
            return Err("`[mcp].tool` must be an array of tables (`[[mcp.tool]]`)".into());
        };
        let existing_names: std::collections::BTreeSet<String> = tool_arr
            .iter()
            .filter_map(|v| v.get("name").and_then(TomlValue::as_str).map(String::from))
            .collect();
        let synthesized = build_branch_mcp_tools(&branches.mcp);
        for tool_tbl in synthesized {
            if let Some(name) = tool_tbl.get("name").and_then(TomlValue::as_str)
                && existing_names.contains(name)
            {
                return Err(format!(
                    "`[branches.mcp]` synthesized tool `{name}` collides with an existing `[[mcp.tool]]` of the same name"
                ));
            }
            tool_arr.push(TomlValue::Table(tool_tbl));
        }
    }

    // 5. Serialize synthesized `unsworn.toml` and compile through `unsworn-core`.
    let unsworn_toml =
        toml::to_string(&table).map_err(|e| format!("failed to synthesize unsworn config: {e}"))?;

    let synth_name = "__bebox_unsworn__.toml";
    let host = SynthesizedHost {
        source,
        virtual_config_name: synth_name,
        virtual_config_toml: &unsworn_toml,
    };
    let compiled = if symbolic {
        project::compile_symbolic(&host, synth_name)
    } else {
        project::compile(&host, synth_name)
    };
    let errors: Vec<String> = compiled
        .diagnostics
        .iter()
        .filter(|d| d.level == unsworn_core::Level::Error)
        .map(|d| format!("{}: {}", d.location, d.message))
        .collect();

    let unsworn_project = compiled.project.ok_or_else(|| {
        if errors.is_empty() {
            "failed to compile unsworn project".to_string()
        } else {
            format!(
                "bebox.toml validation errors:\n  - {}",
                errors.join("\n  - ")
            )
        }
    })?;

    if !errors.is_empty() {
        return Err(format!(
            "bebox.toml validation errors:\n  - {}",
            errors.join("\n  - ")
        ));
    }

    validate_static_route_dirs(
        &unsworn_project,
        config_file,
        state_config.as_ref(),
        sql_config.as_ref(),
        tls.as_ref(),
        &jobs,
        &crons,
        &workflows,
        &ws_routes,
        &blobs,
    )?;

    Ok(CompiledBebox {
        app,
        unsworn_project: Arc::new(unsworn_project),
        unsworn_toml,
        admin,
        branches,
        cluster,
        tls,
        backup,
        blobs,
        workers,
        state_config,
        #[cfg(feature = "state")]
        state_schema,
        state_schema_toml,
        state_rules_wasm,
        sql_config,
        sql_schema_sql,
        #[cfg(feature = "sql")]
        sql_catalog,
        #[cfg(feature = "sql")]
        sql_queries,
        streams,
        ws_routes,
        jobs,
        crons,
        workflows,
        durable_rate_limits,
        shutdown_timeout_secs,
        diagnostics: compiled.diagnostics,
    })
}
