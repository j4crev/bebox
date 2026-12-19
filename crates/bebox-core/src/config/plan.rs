//! Plan safety gates, SQL plan rendering, `{env.*}` resolution, static dir validation, and MCP branch tool synthesis.

use std::collections::BTreeMap;

use toml::Value as TomlValue;
use unsworn_core::project::{self, Project};

#[cfg(feature = "state")]
use super::schema::AppConfig;
#[cfg(feature = "sql")]
use super::schema::CompiledBebox;
use super::schema::{
    BlobBucketConfig, BranchesMcpConfig, CronConfig, JobConfig, SqlConfig, StateConfig, TlsConfig,
    WorkflowConfig, WsRoute, split_handler_ref,
};
use super::source::{ProjectSource, parse_env_expr};

/// Checks security policy safety between `old_project` and `new_project` using
/// `unsworn_core::plan::diff`. Returns `Ok(rendered_diff)` if safe or `allow_looser`
/// is true; returns `Err(message)` when any rule is loosened or newly opened without
/// explicit opt-in.
pub fn check_plan_safety(
    old_project: &Project,
    new_project: &Project,
    allow_looser: bool,
) -> Result<(usize, usize, String), String> {
    let old_plan = unsworn_core::plan::Plan::of(old_project);
    let new_plan = unsworn_core::plan::Plan::of(new_project);
    let diff = unsworn_core::plan::diff(&old_plan, &new_plan);
    let looser = diff.looser();
    let opened = diff.opened();
    let rendered = diff.render();
    if (looser > 0 || opened > 0) && !allow_looser {
        return Err(format!(
            "deploy rejected by unsworn plan safety gate ({looser} loosened rule(s), {opened} newly opened route(s)); pass --allow-looser to override:\n{rendered}"
        ));
    }
    Ok((looser, opened, rendered))
}

/// Checks `[sql]` (`rodedb`) schema evolution safety between `old_catalog` and
/// `new_catalog` via `rodedb::diff_catalogs`. Rejects any `DiffSeverity::Breaking`
/// change (dropped table/column, changed primary key, narrowed column type/nullability,
/// or non-null column without a default) unless `allow_breaking` is true.
#[cfg(feature = "sql")]
pub fn check_sql_schema_safety(
    old_catalog: Option<&rodedb::Catalog>,
    new_catalog: Option<&rodedb::Catalog>,
    allow_breaking: bool,
) -> Result<Vec<rodedb::SchemaDiffEntry>, String> {
    let Some(old_cat) = old_catalog else {
        return Ok(Vec::new());
    };
    let diffs = match new_catalog {
        Some(new_cat) => rodedb::diff_catalogs(old_cat, new_cat),
        None => old_cat
            .tables
            .keys()
            .map(|t| rodedb::SchemaDiffEntry {
                severity: rodedb::DiffSeverity::Breaking,
                table: t.clone(),
                description: format!("`[sql]` removed (drops table `{t}`)"),
            })
            .collect(),
    };
    let breaking: Vec<&rodedb::SchemaDiffEntry> = diffs
        .iter()
        .filter(|d| d.severity == rodedb::DiffSeverity::Breaking)
        .collect();
    if !breaking.is_empty() && !allow_breaking {
        let lines: Vec<String> = breaking
            .iter()
            .map(|d| format!("  - [BREAKING] {}: {}", d.table, d.description))
            .collect();
        return Err(format!(
            "deploy rejected by rodedb schema safety gate ({} breaking DDL change(s)); pass --allow-looser to override:\n{}",
            breaking.len(),
            lines.join("\n")
        ));
    }
    Ok(diffs)
}

/// Formats one `rodedb::PlanWarning` into a human-readable diagnostic string.
#[cfg(feature = "sql")]
pub fn format_plan_warning(w: &rodedb::PlanWarning) -> String {
    match w {
        rodedb::PlanWarning::UnindexedFullScan { table, reason } => {
            format!("unindexed full-table scan on `{table}` ({reason})")
        }
        rodedb::PlanWarning::UnindexedJoin { left, right } => {
            format!("unindexed join between `{left}` and `{right}`")
        }
    }
}

/// Renders the `rodedb` `[sql]` section (tables, columns, indexes, mirrors,
/// and statically verified `[sql.queries]` physical plans & warnings) for `bebox plan`.
#[cfg(feature = "sql")]
pub fn render_sql_plan(compiled: &CompiledBebox) -> Option<String> {
    let scfg = compiled.sql_config.as_ref()?;
    let mut out = String::new();
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "=== rodedb [sql] schema (dir={}, memory_limit={}MiB) ===",
        scfg.dir, scfg.memory_limit_mb
    );
    if let Some(ref cat) = compiled.sql_catalog {
        for table in cat.tables.values() {
            let pk_cols: Vec<&str> = table
                .primary_key
                .iter()
                .map(|pk| table.columns[pk.col_idx].name.as_str())
                .collect();
            let cols: Vec<String> = table
                .columns
                .iter()
                .map(|c| {
                    let null_str = if c.nullable { "?" } else { "" };
                    format!("{}:{:?}{null_str}", c.name, c.col_type)
                })
                .collect();
            let _ = writeln!(
                out,
                "  table {} (pk=[{}], epoch={}) [{}]",
                table.name,
                pk_cols.join(", "),
                table.schema_epoch,
                cols.join(", ")
            );
            for idx in &table.indexes {
                let idx_cols: Vec<String> = idx
                    .columns
                    .iter()
                    .map(|ic| format!("{} {:?}", table.columns[ic.col_idx].name, ic.dir))
                    .collect();
                let kind_str = match idx.kind {
                    rodedb::IndexKind::BTree { unique: true } => "UNIQUE BTREE".to_string(),
                    rodedb::IndexKind::BTree { unique: false } => "BTREE".to_string(),
                    rodedb::IndexKind::FullText => "FULLTEXT (BM25)".to_string(),
                    rodedb::IndexKind::Vector { dim, metric } => {
                        format!("VECTOR(dim={dim}, metric={metric:?})")
                    }
                };
                let _ = writeln!(
                    out,
                    "    index {} [{}] on ({})",
                    idx.name,
                    kind_str,
                    idx_cols.join(", ")
                );
            }
        }
    }
    if !scfg.mirrors.is_empty() {
        let _ = writeln!(out, "=== [[sql.mirror]] ([state] -> [sql]) ===");
        for m in &scfg.mirrors {
            let _ = writeln!(
                out,
                "  state.{} -> sql.{} (key={}, row={})",
                m.from, m.to, m.key_column, m.row_column
            );
        }
    }
    if !compiled.sql_queries.is_empty() {
        let _ = writeln!(out, "=== [sql.queries] static plans ===");
        for q in &compiled.sql_queries {
            let _ = writeln!(out, "  query {} -> {}", q.name, q.plan_summary);
            for w in &q.warnings {
                let _ = writeln!(out, "    WARNING: {}", format_plan_warning(w));
            }
        }
    }
    Some(out)
}

pub(super) fn resolve_env_template(
    source: &dyn ProjectSource,
    raw: &str,
    symbolic: bool,
) -> Result<String, String> {
    if !raw.contains("{env.") {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("{env.") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 5..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let (key, default) = parse_env_expr(&after[..end]);
        if key.is_empty() {
            return Err(
                "empty environment variable name in `{env.*}` (use `{env.VAR}` or `{env.VAR:-default}`)"
                    .to_string(),
            );
        }
        match (source.env(key), default) {
            (Some(val), Some(def)) if val.is_empty() => {
                if symbolic {
                    out.push_str(&format!("__BEBOX_ENV_{key}__"));
                } else {
                    out.push_str(def);
                }
            }
            (Some(val), _) => out.push_str(&val),
            (None, _) if symbolic => {
                out.push_str(&format!("__BEBOX_ENV_{key}__"));
            }
            (None, Some(def)) => out.push_str(def),
            (None, None) => {
                return Err(format!(
                    "missing required environment variable `{key}` (set `{key}` or provide a default with `{{env.{key}:-default}}`)"
                ));
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn is_allowed_bebox_env_path(path: &str) -> bool {
    matches!(
        path,
        "state.dir"
            | "sql.dir"
            | "admin.token"
            | "admin.listen"
            | "cluster.listen"
            | "cluster.state_listen"
            | "cluster.auth_token"
            | "cluster.peers[].addr"
            | "cluster.peers[].state_addr"
            | "cluster.peers[].url"
            | "tls.cert"
            | "tls.key"
            | "tls.domains[]"
            | "tls.acme_email"
            | "tls.acme_directory"
            | "tls.cache_dir"
            | "tls.http_listen"
            | "backup.endpoint"
            | "backup.bucket"
            | "backup.region"
            | "backup.prefix"
            | "backup.access_key_id"
            | "backup.secret_access_key"
            | "backup.session_token"
            | "backup.encryption_key"
    ) || (path.starts_with("workers.")
        && (path.ends_with(".url") || path.ends_with(".cwd") || path.contains(".env.")))
        || (path.starts_with("blobs.")
            && (path.ends_with(".dir")
                || path.ends_with(".bucket")
                || path.ends_with(".endpoint")
                || path.ends_with(".region")
                || path.ends_with(".prefix")
                || path.ends_with(".access_key_id")
                || path.ends_with(".secret_access_key")
                || path.ends_with(".session_token")
                || path.ends_with(".public_url")))
}

fn check_toml_env_recursive(
    val: &TomlValue,
    norm_path: &str,
    display_path: &str,
) -> Result<(), String> {
    match val {
        TomlValue::String(s) => {
            if s.contains("{env.") && !is_allowed_bebox_env_path(norm_path) {
                return Err(format!(
                    "`{display_path}` does not support `{{env.*}}` substitution; use a literal value here"
                ));
            }
        }
        TomlValue::Array(arr) => {
            let next_norm = format!("{norm_path}[]");
            for (i, item) in arr.iter().enumerate() {
                check_toml_env_recursive(item, &next_norm, &format!("{display_path}[{i}]"))?;
            }
        }
        TomlValue::Table(tbl) => {
            for (k, v) in tbl {
                let next_norm = if norm_path.is_empty() {
                    k.clone()
                } else {
                    format!("{norm_path}.{k}")
                };
                let next_display = if display_path.is_empty() {
                    k.clone()
                } else {
                    format!("{display_path}.{k}")
                };
                check_toml_env_recursive(v, &next_norm, &next_display)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_bebox_native_env_usage(table: &toml::Table) -> Result<(), String> {
    const NATIVE_SECTIONS: &[&str] = &[
        "app", "state", "sql", "stream", "ws", "job", "cron", "workflow", "admin", "branches",
        "cluster", "tls", "backup", "blobs", "workers",
    ];
    for &sec in NATIVE_SECTIONS {
        if let Some(val) = table.get(sec) {
            check_toml_env_recursive(val, sec, sec)?;
        }
    }
    Ok(())
}

pub(super) fn is_loopback_addr(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        return sock.ip().to_canonical().is_loopback();
    }
    if let Some((host, port_str)) = addr.rsplit_once(':')
        && port_str.parse::<u16>().is_ok()
    {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if bare.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            return ip.to_canonical().is_loopback();
        }
    }
    false
}

#[cfg(feature = "state")]
pub(super) fn synthesize_dimedb_toml(
    app: &AppConfig,
    db_table: &toml::Table,
) -> Result<String, String> {
    let mut out = toml::Table::new();
    let mut app_tbl = toml::Table::new();
    app_tbl.insert("name".into(), TomlValue::String(app.name.clone()));
    app_tbl.insert("version".into(), TomlValue::Integer(app.version as i64));
    if let Some(p) = db_table.get("preset") {
        app_tbl.insert("preset".into(), p.clone());
    }
    if let Some(ps) = db_table.get("presets") {
        app_tbl.insert("presets".into(), ps.clone());
    }
    out.insert("app".into(), TomlValue::Table(app_tbl));

    for key in ["tables", "commands", "replies"] {
        if let Some(v) = db_table.get(key) {
            out.insert(key.into(), v.clone());
        }
    }

    toml::to_string(&out).map_err(|e| format!("failed to synthesize dimedb schema: {e}"))
}

/// Returns `true` if any path segment in `rel` is a hidden dotfile/dotdir
/// (other than `.well-known`) or parent-traversal segment.
pub fn is_hidden_static_path(rel: &str) -> bool {
    rel.split(['/', '\\']).any(|seg| {
        if seg.is_empty() {
            return false;
        }
        seg == "." || seg == ".." || (seg.starts_with('.') && seg != ".well-known")
    })
}

fn clean_relative_project_path(raw: &str) -> Option<String> {
    if raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let p = std::path::Path::new(raw);
    if p.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(os) => {
                let s = os.to_str()?;
                if s != "." {
                    parts.push(s);
                }
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

fn rel_paths_overlap(dir: &str, other: &str) -> bool {
    if dir.is_empty() || other.is_empty() {
        return true;
    }
    dir == other || other.starts_with(&format!("{dir}/")) || dir.starts_with(&format!("{other}/"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_static_route_dirs(
    project: &Project,
    config_file: &str,
    state_config: Option<&StateConfig>,
    sql_config: Option<&SqlConfig>,
    tls: Option<&TlsConfig>,
    jobs: &[JobConfig],
    crons: &[CronConfig],
    workflows: &[WorkflowConfig],
    ws_routes: &[WsRoute],
    blobs: &BTreeMap<String, BlobBucketConfig>,
) -> Result<(), String> {
    let mut static_dirs = Vec::new();
    for route in &project.routes {
        if let project::Action::Static { dir, .. } = &route.action {
            static_dirs.push(dir.as_str());
        }
    }
    if static_dirs.is_empty() {
        return Ok(());
    }

    let mut protected: Vec<(&str, String)> = Vec::new();
    if let Some(c) = clean_relative_project_path(config_file)
        && !c.is_empty()
    {
        protected.push(("config file", c));
    }
    protected.push(("lockfile", "bebox.lock".to_string()));
    protected.push(("lockfile", "dimedb.lock".to_string()));

    if let Some(sc) = state_config {
        if let Some(d) = clean_relative_project_path(&sc.dir)
            && !d.is_empty()
        {
            protected.push(("`[state].dir`", d));
        }
        if let Some(ref s) = sc.schema
            && let Some(p) = clean_relative_project_path(s)
            && !p.is_empty()
        {
            protected.push(("`[state].schema`", p));
        }
        if let Some(ref r) = sc.rules
            && let Some(p) = clean_relative_project_path(r)
            && !p.is_empty()
        {
            protected.push(("`[state].rules`", p));
        }
    }
    if let Some(sc) = sql_config {
        if let Some(d) = clean_relative_project_path(&sc.dir)
            && !d.is_empty()
        {
            protected.push(("`[sql].dir`", d));
        }
        if let Some(ref s) = sc.schema
            && let Some(p) = clean_relative_project_path(s)
            && !p.is_empty()
        {
            protected.push(("`[sql].schema`", p));
        }
    }
    if let Some(t) = tls {
        if let Some(d) = clean_relative_project_path(t.effective_cache_dir())
            && !d.is_empty()
        {
            protected.push(("`[tls].cache_dir`", d));
        }
        if let Some(ref c) = t.cert
            && let Some(p) = clean_relative_project_path(c)
            && !p.is_empty()
        {
            protected.push(("`[tls].cert`", p));
        }
        if let Some(ref k) = t.key
            && let Some(p) = clean_relative_project_path(k)
            && !p.is_empty()
        {
            protected.push(("`[tls].key`", p));
        }
    }

    let mut push_handler = |file: &str| {
        if file.ends_with(".__sse") || file.ends_with(".__ws") || file.ends_with(".__br") {
            return;
        }
        if let Some(p) = clean_relative_project_path(file)
            && !p.is_empty()
        {
            protected.push(("handler source", p));
        }
    };
    for route in &project.routes {
        if let project::Action::Handler(h) = &route.action {
            push_handler(&h.file);
        }
        if let Some(unsworn_core::config::OrOff::On(list)) = &route.low.before {
            for b in list {
                push_handler(&b.file);
            }
        }
        if let Some(unsworn_core::config::OrOff::On(list)) = &route.high.before {
            for b in list {
                push_handler(&b.file);
            }
        }
    }
    for func in project.functions.values() {
        push_handler(&func.handler.file);
    }
    for job in jobs {
        if let Ok((f, _)) = split_handler_ref(&job.handler) {
            push_handler(&f);
        }
    }
    for cron in crons {
        if let Some(ref h) = cron.handler
            && let Ok((f, _)) = split_handler_ref(h)
        {
            push_handler(&f);
        }
    }
    for wf in workflows {
        if let Ok((f, _)) = split_handler_ref(&wf.handler) {
            push_handler(&f);
        }
    }
    for ws in ws_routes {
        if let Ok((f, _)) = split_handler_ref(&ws.handler) {
            push_handler(&f);
        }
    }
    let mut blob_dirs: Vec<String> = Vec::new();
    for (bname, bcfg) in blobs {
        if let Some(ref d) = bcfg.dir {
            if let Some(p) = clean_relative_project_path(d)
                && !p.is_empty()
            {
                blob_dirs.push(p);
            }
        } else if bcfg.bucket.is_none()
            && bcfg
                .endpoint
                .as_deref()
                .is_none_or(|e| e.starts_with("file://"))
        {
            blob_dirs.push(format!("data/blobs/{bname}"));
        }
    }
    for bd in &blob_dirs {
        protected.push(("`[blobs].dir`", bd.clone()));
    }

    for raw_dir in static_dirs {
        let Some(clean_dir) = clean_relative_project_path(raw_dir) else {
            return Err(format!(
                "`static.dir` `{raw_dir}` must be a safe project-relative directory without `..` or absolute paths"
            ));
        };
        if clean_dir.is_empty() {
            return Err(
                "`static.dir` cannot be the project root (`.`); serve a dedicated subdirectory such as `public`"
                    .to_string(),
            );
        }
        if is_hidden_static_path(&clean_dir) {
            return Err(format!(
                "`static.dir` `{raw_dir}` cannot point inside a hidden dot-directory"
            ));
        }
        for (kind, target) in &protected {
            if rel_paths_overlap(&clean_dir, target) {
                return Err(format!(
                    "`static.dir` `{raw_dir}` overlaps sensitive {kind} `{target}` and could expose project internals publicly"
                ));
            }
        }
    }
    Ok(())
}

fn json_value_to_toml(v: &serde_json::Value) -> Option<TomlValue> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(TomlValue::Boolean(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(TomlValue::Integer(i))
            } else if let Some(u) = n.as_u64() {
                Some(TomlValue::Integer(i64::try_from(u).unwrap_or(i64::MAX)))
            } else {
                n.as_f64().map(TomlValue::Float)
            }
        }
        serde_json::Value::String(s) => Some(TomlValue::String(s.clone())),
        serde_json::Value::Array(arr) => Some(TomlValue::Array(
            arr.iter().filter_map(json_value_to_toml).collect(),
        )),
        serde_json::Value::Object(map) => {
            let mut tbl = toml::Table::new();
            for (k, val) in map {
                if let Some(tv) = json_value_to_toml(val) {
                    tbl.insert(k.clone(), tv);
                }
            }
            Some(TomlValue::Table(tbl))
        }
    }
}

pub(super) fn build_branch_mcp_tools(cfg: &BranchesMcpConfig) -> Vec<toml::Table> {
    let make_tool = |name: &str,
                     title: &str,
                     description: &str,
                     export: &str,
                     input_schema: serde_json::Value,
                     read_only: bool,
                     destructive: bool,
                     idempotent: bool| {
        let mut tbl = toml::Table::new();
        tbl.insert("name".into(), TomlValue::String(name.into()));
        tbl.insert("title".into(), TomlValue::String(title.into()));
        tbl.insert("description".into(), TomlValue::String(description.into()));
        tbl.insert(
            "handler".into(),
            TomlValue::String(format!("__bebox_branch.__br#{export}")),
        );
        if let Some(schema_toml) = json_value_to_toml(&input_schema) {
            tbl.insert("input".into(), schema_toml);
        }
        let mut ann = toml::Table::new();
        ann.insert("read_only".into(), TomlValue::Boolean(read_only));
        ann.insert("destructive".into(), TomlValue::Boolean(destructive));
        ann.insert("idempotent".into(), TomlValue::Boolean(idempotent));
        ann.insert("open_world".into(), TomlValue::Boolean(false));
        tbl.insert("annotations".into(), TomlValue::Table(ann));
        if let Some(ref auth_val) = cfg.auth {
            tbl.insert("auth".into(), auth_val.clone());
        }
        tbl
    };

    let mut create_props = serde_json::json!({
        "count": { "type": "integer", "minimum": 1, "description": "Number of sibling branches to fork from one shared snapshot (default: 1)." },
        "from_branch": { "type": "string", "description": "Optional parent branch ID for nested branch-of-a-branch." },
        "from_branch_token": { "type": "string", "description": "Bearer branch_token for `from_branch` (required when `from_branch` is set)." },
        "ttl_secs": { "type": "integer", "minimum": 1, "description": "Optional branch TTL in seconds (clamped to server max)." },
        "max_overlay_mb": { "type": "integer", "minimum": 1, "description": "Optional per-branch overlay memory limit in MiB." },
        "outbound": { "type": "string", "enum": ["block", "mock", "readonly", "live"], "description": "Outbound HTTP policy inside the branch (default: server default)." },
        "mocks": {
            "type": "array",
            "description": "Mock outbound HTTP rules when `outbound = \"mock\"`.",
            "items": { "type": "object" }
        }
    });
    if cfg.allow_cartridge
        && let Some(obj) = create_props.as_object_mut()
    {
        obj.insert(
            "cartridge_base64".into(),
            serde_json::json!({ "type": "string", "description": "Optional base64-encoded candidate .cartridge bundle to run exclusively on this branch." }),
        );
        obj.insert(
            "files".into(),
            serde_json::json!({ "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional inline project file overrides layered over the active project." }),
        );
        obj.insert(
            "allow_breaking_ddl".into(),
            serde_json::json!({ "type": "boolean", "description": "Allow breaking SQL DDL on this branch." }),
        );
    }

    let mut tools = vec![
        make_tool(
            "branch_create",
            "Create Ephemeral CoW Branch",
            "Fork one or more isolated ephemeral Copy-on-Write (CoW) branches over current [state] and [sql] data. Returns branch id(s) and branch token(s) for isolated testing via `branch_call`.",
            "create",
            serde_json::json!({
                "type": "object",
                "properties": create_props
            }),
            false,
            false,
            false,
        ),
        make_tool(
            "branch_call",
            "Call Tool(s) Inside CoW Branch",
            "Execute a single MCP tool (`tool` + `arguments`) OR an ordered batch of MCP tools (`calls: [{ tool, arguments }, ...]`) sequentially inside an isolated ephemeral CoW branch in one round-trip, without modifying production data.",
            "call",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "branch_id": { "type": "string", "description": "Target ephemeral branch ID returned by `branch_create`." },
                    "branch_token": { "type": "string", "description": "Branch access token returned by `branch_create`." },
                    "tool": { "type": "string", "description": "Single MCP tool name to invoke inside the branch (mutually exclusive with `calls`)." },
                    "arguments": { "type": "object", "description": "Arguments object for single `tool` invocation." },
                    "calls": {
                        "type": "array",
                        "minItems": 1,
                        "description": "Ordered batch of MCP tool calls to execute sequentially inside the branch in one round-trip.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "tool": { "type": "string", "description": "MCP tool name." },
                                "arguments": { "type": "object", "description": "Arguments object for this tool call." }
                            },
                            "required": ["tool"]
                        }
                    },
                    "stop_on_error": { "type": "boolean", "description": "In batch mode, halt remaining calls after the first tool error (default: false)." }
                },
                "required": ["branch_id", "branch_token"]
            }),
            false,
            false,
            false,
        ),
        make_tool(
            "branch_diff",
            "Diff Ephemeral CoW Branch",
            "Return the structured `[state]`, `[sql]`, and outbox diff produced by mutations inside an ephemeral CoW branch.",
            "diff",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "branch_id": { "type": "string", "description": "Target ephemeral branch ID." },
                    "branch_token": { "type": "string", "description": "Branch access token." }
                },
                "required": ["branch_id", "branch_token"]
            }),
            true,
            false,
            true,
        ),
        make_tool(
            "branch_rm",
            "Destroy Ephemeral CoW Branch",
            "Destroy an ephemeral CoW branch immediately and release its isolated overlay and snapshot pins.",
            "rm",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "branch_id": { "type": "string", "description": "Target ephemeral branch ID." },
                    "branch_token": { "type": "string", "description": "Branch access token." }
                },
                "required": ["branch_id", "branch_token"]
            }),
            false,
            true,
            true,
        ),
    ];

    if cfg.allow_cartridge {
        tools.push(make_tool(
            "branch_cartridge",
            "Hot-Swap Branch Candidate Cartridge",
            "Hot-swap a candidate `.cartridge` bundle or inline file overrides onto an existing ephemeral CoW branch without affecting production.",
            "cartridge",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "branch_id": { "type": "string", "description": "Target ephemeral branch ID." },
                    "branch_token": { "type": "string", "description": "Branch access token." },
                    "cartridge_base64": { "type": "string", "description": "Optional base64-encoded candidate .cartridge bundle." },
                    "files": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional inline project file overrides." },
                    "allow_breaking_ddl": { "type": "boolean", "description": "Allow breaking SQL DDL on this branch." }
                },
                "required": ["branch_id", "branch_token"]
            }),
            false,
            false,
            false,
        ));
    }

    tools
}
