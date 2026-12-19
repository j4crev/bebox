//! `bebox.toml` schema structs, defaults, and [`CompiledBebox`].

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "state")]
use dimedb_wasm::dynamic::DynamicSchema;
use serde::{Deserialize, Serialize};
use toml::Value as TomlValue;
use unsworn_core::project::Project;

use super::source::normalize_rel;

/// `[app]` section of `bebox.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: u32,
}

fn default_version() -> u32 {
    1
}

/// `[state]` section of `bebox.toml` configuring the embedded `dimedb` in-memory transactional state engine.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct StateConfig {
    /// Local storage directory for `dimedb` WAL and sliced snapshots.
    #[serde(default = "default_state_dir")]
    pub dir: String,
    /// Optional external `dimedb.toml` file path (if omitted, inline `[state]` tables/preset are used).
    pub schema: Option<String>,
    /// Built-in preset name (`"ledger"` or `"holds"`).
    pub preset: Option<String>,
    /// Multiple built-in presets.
    #[serde(default)]
    pub presets: Vec<String>,
    /// Optional path to a `.wasm` rules module for custom `dimedb` commands.
    pub rules: Option<String>,
    /// Optional retry window in milliseconds (`None` by default: allows arbitrary `request_id`s
    /// and retains `ids-*` files forever; when set, bounds `ids-*` retention and requires
    /// UUIDv7-timestamped `request_id`s with Unix ms in the top 48 bits).
    pub retry_window_ms: Option<u64>,
    /// Optional lookup window in milliseconds (`None` by default: falls back to `retry_window_ms`
    /// when a retry window is set, or retains `ids-*` files forever when `retry_window_ms` is `None`).
    pub lookup_window_ms: Option<u64>,
}

fn default_state_dir() -> String {
    "data/state".to_string()
}

/// Declarative `[state]` (`dimedb`) → `[sql]` (`rodedb`) live table mirror (`[[sql.mirror]]`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SqlMirrorConfig {
    /// Source `[state]` (`dimedb`) table name whose committed row mutations are mirrored.
    pub from: String,
    /// Target `[sql]` (`rodedb`) table name to upsert/delete mirrored rows into.
    pub to: String,
    /// Primary-key column name in `to` receiving the `[state]` row key (default: `"id"`).
    #[serde(default = "default_mirror_key_col")]
    pub key_column: String,
    /// JSONB column name in `to` receiving the full `[state]` row document (default: `"data"`).
    #[serde(default = "default_mirror_row_col")]
    pub row_column: String,
}

fn default_mirror_key_col() -> String {
    "id".to_string()
}

fn default_mirror_row_col() -> String {
    "data".to_string()
}

/// `[sql]` section of `bebox.toml` configuring the embedded `rodedb` relational + JSONB + search database.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SqlConfig {
    /// Local storage directory for `rodedb` paged data & WAL files.
    #[serde(default = "default_sql_dir")]
    pub dir: String,
    /// Optional path to a `.sql` schema script (`CREATE TABLE`, `CREATE INDEX`, etc.).
    #[serde(default)]
    pub schema: Option<String>,
    /// Optional inline SQL DDL script (`CREATE TABLE ...; CREATE INDEX ...;`).
    #[serde(default)]
    pub schema_sql: Option<String>,
    /// SIEVE page buffer pool budget in MiB (default: 64 MiB).
    #[serde(default = "default_sql_memory_mb")]
    pub memory_limit_mb: usize,
    /// Declarative `[state]` → `[sql]` live table mirrors (`[[sql.mirror]]`).
    #[serde(default, alias = "mirror")]
    pub mirrors: Vec<SqlMirrorConfig>,
    /// Optional named static SQL queries (`[sql.queries]`) statically bound,
    /// type-checked, and index-analyzed offline by `bebox check` / `bebox plan`.
    #[serde(default)]
    pub queries: BTreeMap<String, String>,
}

/// Statically verified `[sql.queries]` entry prepared offline via `rodedb::prepare_query`.
#[cfg(feature = "sql")]
#[derive(Debug, Clone)]
pub struct CompiledSqlQuery {
    pub name: String,
    pub sql: String,
    pub plan_summary: String,
    pub warnings: Vec<rodedb::PlanWarning>,
    pub codegen: rodedb::QueryCodegenSpec,
}

fn default_sql_dir() -> String {
    "data/sql".to_string()
}

fn default_sql_memory_mb() -> usize {
    64
}

/// Declarative reactive SSE stream (`[[stream]]` in `bebox.toml`) fed directly
/// by `[state]` (`dimedb`) or `[sql]` (`rodedb`) in-process change feeds.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StreamRoute {
    pub path: String,
    /// `[state]` (`dimedb`) table name to subscribe to (or `"*"` for all tables).
    #[serde(default)]
    pub state_table: Option<String>,
    /// `[sql]` (`rodedb`) table name to subscribe to (or `"*"` for all tables).
    #[serde(default)]
    pub sql_table: Option<String>,
    /// Optional auth scheme name (matching `[auth.<name>]` in `bebox.toml`, or `"none"`).
    #[serde(default)]
    pub auth: Option<String>,
    /// Optional query parameter name to filter emitted rows by primary key.
    #[serde(default)]
    pub key_query: Option<String>,
    /// Optional authenticated claim path (e.g. `"sub"` or `"claims.org_id"`) bound to the stream filter key.
    #[serde(default)]
    pub key_claim: Option<String>,
    /// Optional `unsworn` claim/policy requirement (e.g. `require = { role = "admin" }` or expression string).
    #[serde(default)]
    pub require: Option<TomlValue>,
    /// Optional `unsworn` IP allowlist/policy for this stream (e.g. `ip = ["10.0.0.0/8"]`).
    #[serde(default)]
    pub ip: Option<TomlValue>,
    /// Maximum simultaneous SSE connections allowed from a single client IP (default: `32`).
    #[serde(default)]
    pub max_connections_per_ip: Option<usize>,
}

/// Declarative background job queue consumer (`[[job]]` in `bebox.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct JobConfig {
    pub name: String,
    /// Handler reference in `file#export` format (Tier 1A Wasm, Tier 1B JS/TS, Tier 2 Rust, or Tier 3 Worker).
    pub handler: String,
    #[serde(default = "default_job_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_backoff_ms")]
    pub backoff_ms: u64,
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,
    #[serde(default = "default_exec_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_job_concurrency")]
    pub concurrency: usize,
}

fn default_job_max_retries() -> u32 {
    3
}

fn default_workflow_max_retries() -> u32 {
    5
}

fn default_backoff_ms() -> u64 {
    1_000
}

fn default_max_backoff_ms() -> u64 {
    60_000
}

fn default_exec_timeout_ms() -> u64 {
    30_000
}

fn default_job_concurrency() -> usize {
    4
}

/// Policy for missed `[[cron]]` ticks after process downtime or failover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CronMisfire {
    /// Skip missed historical ticks and advance to the next future schedule slot.
    #[default]
    Skip,
    /// Fire a single catch-up run immediately after downtime, then advance to the next future slot.
    CatchUp,
}

/// Declarative recurring UTC cron schedule (`[[cron]]` in `bebox.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CronConfig {
    pub name: String,
    /// 5-field UTC cron (`min hour dom mon dow`), shorthand (`@hourly`, `@daily`, `@weekly`),
    /// or interval (`@every 30s`, `@every 5m`).
    pub schedule: String,
    /// Direct handler (`file#export`) to invoke when the cron fires.
    #[serde(default)]
    pub handler: Option<String>,
    /// Named `[[job]]` to enqueue when the cron fires.
    #[serde(default)]
    pub job: Option<String>,
    /// Named `[[workflow]]` to start when the cron fires.
    #[serde(default)]
    pub workflow: Option<String>,
    #[serde(default)]
    pub misfire: CronMisfire,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_exec_timeout_ms")]
    pub timeout_ms: u64,
}

/// Declarative multi-step durable workflow (`[[workflow]]` in `bebox.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct WorkflowConfig {
    pub name: String,
    /// Handler reference in `file#export` format (version-pinned to the Cartridge that started each run).
    pub handler: String,
    #[serde(default = "default_workflow_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_backoff_ms")]
    pub backoff_ms: u64,
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,
    #[serde(default = "default_exec_timeout_ms")]
    pub timeout_ms: u64,
}

/// Splits a `file#export` handler reference into `(normalized_file, export_name)`.
pub fn split_handler_ref(raw: &str) -> Result<(String, String), String> {
    let (file, export) = raw.split_once('#').ok_or_else(|| {
        format!("invalid handler `{raw}`: expected `path/to/file.ext#exportName`")
    })?;
    let file = normalize_rel(file.trim());
    let export = export.trim().to_string();
    if file.is_empty() || export.is_empty() {
        return Err(format!(
            "invalid handler `{raw}`: both file path and export name must be non-empty"
        ));
    }
    Ok((file, export))
}

/// `[admin]` control-plane configuration in `bebox.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AdminConfig {
    /// Bearer token required for `/_bebox/*` endpoints (supports `{env.VAR}`).
    /// Non-loopback clients are always denied unless a token is configured.
    #[serde(default)]
    pub token: Option<String>,
    /// Optional dedicated bind address for the admin control plane (e.g. `"127.0.0.1:9090"`).
    /// When omitted, `/_bebox/*` is served on the main HTTP listener.
    #[serde(default)]
    pub listen: Option<String>,
    /// Allow runtime `/_bebox/deploy` or `/_bebox/stage` Cartridges to add or modify
    /// `[workers]` OS subprocess commands (default: `false`).
    #[serde(default)]
    pub allow_dynamic_workers: bool,
}

/// One peer node entry inside `[cluster].peers`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClusterPeer {
    pub id: u64,
    /// System/Cartridge Raft TCP transport address (e.g. `"10.0.0.2:9101"`).
    pub addr: String,
    /// Optional App `[state]` Raft TCP transport address (defaults to `addr` port + 1000).
    #[serde(default)]
    pub state_addr: Option<String>,
    /// Peer HTTP/admin URL used for follower-to-leader forwarding (e.g. `"http://10.0.0.2:8080"`).
    pub url: String,
}

impl ClusterPeer {
    /// Returns the effective App `[state]` Raft TCP address for this peer.
    pub fn effective_state_addr(&self) -> String {
        self.state_addr
            .clone()
            .unwrap_or_else(|| offset_port(&self.addr, 1000))
    }
}

/// `[cluster]` multi-node TCP Raft configuration in `bebox.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClusterConfig {
    pub node_id: u64,
    /// Local System/Cartridge Raft TCP bind address (e.g. `"10.0.0.1:9101"`).
    pub listen: String,
    /// Optional local App `[state]` Raft TCP bind address (defaults to `listen` port + 1000).
    #[serde(default)]
    pub state_listen: Option<String>,
    /// Pre-shared Raft cluster auth token (supports `{env.VAR}`; required off loopback).
    #[serde(default)]
    pub auth_token: Option<String>,
    /// `"linearizable"` (default) or `"local"`.
    #[serde(default = "default_read_consistency")]
    pub read_consistency: String,
    /// Automatically forward admin deploys and writes from followers to the Raft leader.
    #[serde(default = "default_true")]
    pub forward_to_leader: bool,
    /// Optional Raft log compaction threshold (committed entries before compaction; default 1024).
    #[serde(default)]
    pub compact_threshold: Option<u64>,
    #[serde(default)]
    pub peers: Vec<ClusterPeer>,
}

impl ClusterConfig {
    /// Returns the effective local App `[state]` Raft TCP bind address.
    pub fn effective_state_listen(&self) -> String {
        self.state_listen
            .clone()
            .unwrap_or_else(|| offset_port(&self.listen, 1000))
    }
}

fn offset_port(addr: &str, delta: u16) -> String {
    if let Some((host, port_str)) = addr.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return format!("{host}:{}", port.wrapping_add(delta));
    }
    addr.to_string()
}

fn default_read_consistency() -> String {
    "linearizable".to_string()
}

fn default_true() -> bool {
    true
}

/// One Tier 3 supervised out-of-process worker (`[workers.<name>]` in `bebox.toml`).
///
/// Supports two modes:
/// 1. **Stdio NDJSON RPC bridge** (default when `url` is omitted): spawns `command`
///    and exchanges `invoke` / `host_call` / `host_result` / `response` JSON lines over
///    stdin/stdout, giving Python/Node/Bun/Go subprocesses full `BoxHost` (`db`, `fetch`,
///    `journal`, `call_fn`) access with zero port management and automatic restart on crash.
/// 2. **Supervised HTTP backend** (when `url` is set, e.g. legacy Express/Rails/Go HTTP
///    server): optionally spawns `command` and forwards matching requests to `url`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct WorkerConfig {
    /// Command and arguments to spawn (e.g. `["python3", "workers/ml.py"]`).
    #[serde(default)]
    pub command: Vec<String>,
    /// File extensions routed to this worker (e.g. `[".py"]`).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Optional working directory for the subprocess.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional extra environment variables (supports `{env.VAR}`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional HTTP base URL if the worker serves HTTP directly instead of stdio RPC.
    #[serde(default)]
    pub url: Option<String>,
    /// Maximum number of warm stdio worker subprocesses in the pool (defaults to CPU core count).
    #[serde(default)]
    pub pool_size: Option<usize>,
}

/// `[tls]` section in `bebox.toml` for native TLS, ACME (Let's Encrypt), and HTTP/3.
/// Default Let's Encrypt ACME v2 production directory URL.
pub const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str =
    "https://acme-v02.api.letsencrypt.org/directory";
/// Default Let's Encrypt ACME v2 staging directory URL.
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TlsConfig {
    /// Enable TLS listener (auto-enabled if `cert`, `self_signed`, or `domains` is provided).
    #[serde(default)]
    pub enabled: bool,
    /// Path to PEM certificate chain (for static/self-signed certs). Supports `{env.VAR}`.
    #[serde(default)]
    pub cert: Option<String>,
    /// Path to PEM private key. Supports `{env.VAR}`.
    #[serde(default)]
    pub key: Option<String>,
    /// Automatic ACME domains (e.g. `["bebox.run", "www.bebox.run"]`).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Contact email for ACME account registration (supports `{env.VAR}`).
    #[serde(default)]
    pub acme_email: Option<String>,
    /// ACME directory URL (defaults to Let's Encrypt production; use `acme_staging = true`
    /// or set explicitly for staging/custom ACME servers). Supports `{env.VAR}`.
    #[serde(default)]
    pub acme_directory: Option<String>,
    /// Use Let's Encrypt staging directory when `acme_directory` is omitted (default: `false`).
    #[serde(default)]
    pub acme_staging: bool,
    /// Directory where ACME account keys and issued certificates are cached (default: `"data/acme"`).
    /// Supports `{env.VAR}`.
    #[serde(default)]
    pub cache_dir: Option<String>,
    /// Days before certificate expiry to trigger automatic ACME renewal (default: `30`).
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u64,
    /// Enable HTTP/3 (QUIC) on the same UDP port as TLS (default: `true` when TLS is on).
    #[serde(default = "default_true")]
    pub http3: bool,
    /// Generate an ephemeral self-signed dev certificate if `cert`/`key` and `domains` are absent.
    #[serde(default)]
    pub self_signed: bool,
    /// Plaintext HTTP bind address for ACME HTTP-01 challenges and HTTP → HTTPS redirects
    /// (e.g. `"0.0.0.0:80"`). Supports `{env.VAR}`.
    /// When omitted and TLS listens on port `443` (with `http_redirect = true` or ACME enabled),
    /// defaults to `<https-ip>:80`.
    #[serde(default)]
    pub http_listen: Option<String>,
    /// Automatically redirect plaintext HTTP requests on the companion HTTP listener to `https://`
    /// (`308 Permanent Redirect`) while serving `/.well-known/acme-challenge/*` directly.
    /// Default: `true`.
    #[serde(default = "default_true")]
    pub http_redirect: bool,
    /// Optional external HTTPS port used in redirect `Location` headers (omitted when `443`).
    /// Defaults to the active HTTPS listener port.
    #[serde(default)]
    pub https_port: Option<u16>,
    /// Send `Strict-Transport-Security: max-age=31536000` on HTTPS responses.
    /// Defaults to `true` for non-self-signed TLS, `false` for `self_signed`.
    #[serde(default)]
    pub hsts: Option<bool>,
}

fn default_renew_before_days() -> u64 {
    30
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert: None,
            key: None,
            domains: Vec::new(),
            acme_email: None,
            acme_directory: None,
            acme_staging: false,
            cache_dir: None,
            renew_before_days: default_renew_before_days(),
            http3: true,
            self_signed: false,
            http_listen: None,
            http_redirect: true,
            https_port: None,
            hsts: None,
        }
    }
}

impl TlsConfig {
    /// Returns `true` if TLS termination should be activated.
    pub fn is_active(&self) -> bool {
        self.enabled || self.self_signed || self.cert.is_some() || !self.domains.is_empty()
    }

    /// Returns `true` if native ACME auto-issuance and renewal should run.
    pub fn acme_enabled(&self) -> bool {
        self.is_active()
            && !self.self_signed
            && self.cert.is_none()
            && self.key.is_none()
            && !self.domains.is_empty()
    }

    /// Returns the effective ACME directory URL.
    pub fn effective_acme_directory(&self) -> &str {
        if let Some(dir) = self
            .acme_directory
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            dir
        } else if self.acme_staging {
            LETS_ENCRYPT_STAGING_DIRECTORY
        } else {
            LETS_ENCRYPT_PRODUCTION_DIRECTORY
        }
    }

    /// Returns the effective ACME cache directory path.
    pub fn effective_cache_dir(&self) -> &str {
        self.cache_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("data/acme")
    }

    /// Returns whether `Strict-Transport-Security` should be emitted on HTTPS responses.
    pub fn effective_hsts(&self) -> bool {
        self.hsts.unwrap_or(self.is_active() && !self.self_signed)
    }
}

pub(super) fn validate_tls_domain(raw: &str) -> Result<(), String> {
    let d = raw.trim();
    if d.is_empty() {
        return Err("`[tls].domains` entries cannot be empty".into());
    }
    if d.starts_with("*.") || d.contains('*') {
        return Err(format!(
            "`[tls].domains` entry `{d}` uses a wildcard; ACME HTTP-01 requires explicit hostnames"
        ));
    }
    if d.len() > 253
        || d.contains("://")
        || d.contains('/')
        || d.contains('\\')
        || d.contains(':')
        || d.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "invalid hostname `{d}` in `[tls].domains` (expected a bare domain like `bebox.run`)"
        ));
    }
    for label in d.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!(
                "invalid DNS label `{label}` in `[tls].domains` entry `{d}`"
            ));
        }
    }
    Ok(())
}

/// `[backup]` section in `bebox.toml` for continuous S3/R2 WAL & snapshot streaming and PITR.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackupConfig {
    /// Enable continuous backup streaming (default: `true` when `[backup]` is present).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional custom S3-compatible endpoint URL (e.g. Cloudflare R2, MinIO, Tigris)
    /// or `file:///path/to/dir` for local filesystem backups.
    /// Defaults to `https://s3.<region>.amazonaws.com` when omitted.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Target bucket name (or directory subdirectory when using `file://`).
    #[serde(default)]
    pub bucket: String,
    /// AWS/S3 region (e.g. `"auto"` for Cloudflare R2, `"us-east-1"` for AWS S3).
    #[serde(default = "default_backup_region")]
    pub region: String,
    /// Optional key prefix inside the bucket (defaults to `[app].name`).
    #[serde(default)]
    pub prefix: Option<String>,
    /// S3 Access Key ID (supports `{env.VAR}`).
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// S3 Secret Access Key (supports `{env.VAR}`).
    #[serde(default)]
    pub secret_access_key: Option<String>,
    /// Optional STS Session Token (supports `{env.VAR}`).
    #[serde(default)]
    pub session_token: Option<String>,
    /// Use path-style URLs (`<endpoint>/<bucket>/<key>`). Auto-enabled when `endpoint` is set.
    #[serde(default)]
    pub force_path_style: Option<bool>,
    /// Incremental WAL flush interval (e.g. `"5s"`, `"10s"`, `"500ms"`). Default: `"5s"`.
    #[serde(default = "default_wal_interval")]
    pub wal_interval: String,
    /// Full consistent base snapshot interval (e.g. `"1h"`, `"15m"`). Default: `"1h"`.
    #[serde(default = "default_snapshot_interval")]
    pub snapshot_interval: String,
    /// Retention window in days for pruning old base snapshots and WAL segments (default: 14).
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Optional 32-byte encryption key (64 hex chars or 32-byte raw passphrase hashed via SHA-256)
    /// enabling client-side ChaCha20-Poly1305 AEAD encryption (supports `{env.VAR}`).
    #[serde(default)]
    pub encryption_key: Option<String>,
    /// When `true` and local data directories are empty on startup, automatically restore the
    /// latest backup from the configured object store before serving traffic.
    #[serde(default)]
    pub auto_restore_if_empty: bool,
}

fn default_backup_region() -> String {
    "auto".to_string()
}

fn default_wal_interval() -> String {
    "5s".to_string()
}

fn default_snapshot_interval() -> String {
    "1h".to_string()
}

fn default_retention_days() -> u32 {
    14
}

impl BackupConfig {
    pub fn wal_interval_ms(&self) -> Result<u64, String> {
        let ms = crate::cron::parse_duration_ms(&self.wal_interval)?;
        if ms == 0 {
            return Err("`[backup].wal_interval` must be > 0".into());
        }
        Ok(ms)
    }

    pub fn snapshot_interval_ms(&self) -> Result<u64, String> {
        let ms = crate::cron::parse_duration_ms(&self.snapshot_interval)?;
        if ms == 0 {
            return Err("`[backup].snapshot_interval` must be > 0".into());
        }
        Ok(ms)
    }

    pub fn effective_prefix(&self, app_name: &str) -> String {
        let raw = self
            .prefix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(app_name);
        raw.trim().trim_matches('/').to_string()
    }

    pub fn effective_endpoint(&self) -> String {
        if let Some(ref ep) = self.endpoint
            && !ep.trim().is_empty()
        {
            return ep.trim().trim_end_matches('/').to_string();
        }
        format!("https://s3.{}.amazonaws.com", self.region)
    }

    pub fn is_local_file_store(&self) -> bool {
        self.endpoint
            .as_deref()
            .is_some_and(|e| e.trim().starts_with("file://"))
    }

    pub fn use_path_style(&self) -> bool {
        self.force_path_style.unwrap_or_else(|| {
            self.endpoint
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty())
        })
    }
}

/// `[branches]` section of `bebox.toml` configuring Ephemeral Copy-on-Write Branches.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BranchesConfig {
    /// Whether ephemeral CoW branches may be created on this node (default: `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum number of concurrent live branches on this node (default: `128`).
    #[serde(default = "default_max_active_branches")]
    pub max_active: usize,
    /// Default branch TTL in seconds when omitted by the caller (default: `900` = 15m).
    #[serde(default = "default_branch_ttl_secs")]
    pub default_ttl_secs: u64,
    /// Maximum allowed branch TTL in seconds (default: `3600` = 1h).
    #[serde(default = "default_max_branch_ttl_secs")]
    pub max_ttl_secs: u64,
    /// Maximum CoW overlay memory budget per branch in MiB (default: `32` MiB).
    #[serde(default = "default_branch_max_overlay_mb")]
    pub max_overlay_mb: usize,
    /// Maximum aggregate CoW overlay memory across all active branches in MiB (default: `512` MiB).
    #[serde(default = "default_branch_max_total_overlay_mb")]
    pub max_total_overlay_mb: usize,
    /// Whether callers may attach a per-branch candidate `.cartridge` or file patch (default: `true`).
    #[serde(default = "default_true")]
    pub allow_candidate_cartridge: bool,
    /// Default outbound HTTP policy for new branches (`"block"`, `"mock"`, `"readonly"`, `"live"`).
    #[serde(default = "default_branch_outbound")]
    pub default_outbound: String,
    /// Opt-in MCP-native branch lifecycle tools (`[branches.mcp]`).
    #[serde(default)]
    pub mcp: BranchesMcpConfig,
}

/// `[branches.mcp]` section of `bebox.toml` exposing opt-in MCP-native branch tools
/// (`branch_create`, `branch_call`, `branch_diff`, `branch_rm`, and optionally
/// `branch_cartridge`) directly on the `[mcp]` endpoint.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BranchesMcpConfig {
    /// Expose branch lifecycle tools on `[mcp]` (default: `false`, explicit opt-in).
    #[serde(default)]
    pub enabled: bool,
    /// Optional per-tool `unsworn` `auth` policy override (e.g. `"jwt"` or
    /// `{ scheme = "jwt", scopes = ["branches"] }`). Inherits `[mcp].auth` when omitted.
    #[serde(default)]
    pub auth: Option<toml::Value>,
    /// Also expose `branch_cartridge` and allow `cartridge_base64`/`files` in `branch_create`
    /// over MCP (default: `false` — code mutation over MCP requires explicit opt-in).
    #[serde(default)]
    pub allow_cartridge: bool,
    /// Maximum number of inner tool calls allowed in one batched `branch_call` request (default: `64`).
    #[serde(default = "default_branch_mcp_max_batch")]
    pub max_batch_calls: usize,
}

fn default_branch_mcp_max_batch() -> usize {
    64
}

impl Default for BranchesMcpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auth: None,
            allow_cartridge: false,
            max_batch_calls: default_branch_mcp_max_batch(),
        }
    }
}

fn default_max_active_branches() -> usize {
    128
}

fn default_branch_ttl_secs() -> u64 {
    900
}

fn default_max_branch_ttl_secs() -> u64 {
    3600
}

fn default_branch_max_overlay_mb() -> usize {
    32
}

fn default_branch_max_total_overlay_mb() -> usize {
    512
}

fn default_branch_outbound() -> String {
    "block".to_string()
}

impl Default for BranchesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_active: default_max_active_branches(),
            default_ttl_secs: default_branch_ttl_secs(),
            max_ttl_secs: default_max_branch_ttl_secs(),
            max_overlay_mb: default_branch_max_overlay_mb(),
            max_total_overlay_mb: default_branch_max_total_overlay_mb(),
            allow_candidate_cartridge: true,
            default_outbound: default_branch_outbound(),
            mcp: BranchesMcpConfig::default(),
        }
    }
}

fn default_blob_region() -> String {
    "auto".to_string()
}

fn default_max_blob_bytes() -> usize {
    64 * 1024 * 1024
}

/// First-class object/blob storage bucket configured under `[blobs.<name>]` in `bebox.toml`.
///
/// Supports zero-config local disk storage (`dir`), S3/Cloudflare R2/MinIO (`bucket` + `endpoint`),
/// and deterministic in-memory `SimObjectStore` in `bebox-sim` / `bebox test`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BlobBucketConfig {
    /// Local filesystem directory when storing blobs on disk (default: `data/blobs/<name>`).
    #[serde(default)]
    pub dir: Option<String>,
    /// S3/R2 bucket name (enables SigV4 S3 backend unless `endpoint` starts with `file://`).
    #[serde(default)]
    pub bucket: Option<String>,
    /// Optional custom S3/R2 endpoint (`https://<acct>.r2.cloudflarestorage.com` or `file:///path`).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// S3 region (defaults to `"auto"` for R2).
    #[serde(default = "default_blob_region")]
    pub region: String,
    /// Optional key prefix applied to all objects in this bucket.
    #[serde(default)]
    pub prefix: Option<String>,
    /// AWS/R2 Access Key ID (supports `{env.VAR}`).
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// AWS/R2 Secret Access Key (supports `{env.VAR}`).
    #[serde(default)]
    pub secret_access_key: Option<String>,
    /// Optional STS session token (supports `{env.VAR}`).
    #[serde(default)]
    pub session_token: Option<String>,
    /// Force path-style addressing (`https://endpoint/bucket/key`).
    #[serde(default)]
    pub force_path_style: Option<bool>,
    /// Optional public base URL used when presigning local/CDN buckets.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Maximum single object size in bytes (default: 64 MiB).
    #[serde(default = "default_max_blob_bytes")]
    pub max_object_bytes: usize,
}

impl Default for BlobBucketConfig {
    fn default() -> Self {
        Self {
            dir: None,
            bucket: None,
            endpoint: None,
            region: default_blob_region(),
            prefix: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            force_path_style: None,
            public_url: None,
            max_object_bytes: default_max_blob_bytes(),
        }
    }
}

fn default_ws_max_message_bytes() -> usize {
    1024 * 1024
}

fn default_ws_ping_interval_secs() -> u64 {
    30
}

/// First-class `[[ws]]` WebSocket endpoint declared in `bebox.toml`.
///
/// Preflight upgrade handshakes pass through the full `unsworn-core` security
/// pipeline (`auth`, `require`, `ip`, `cors`, `rate_limit`, credential revocation,
/// and `bebox plan --diff` safety gates) before upgrading to RFC 6455 WebSockets.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WsRoute {
    /// Route path (supports `{param}` path parameters, e.g. `"/ws/rooms/{room}"`).
    pub path: String,
    /// Handler module path (e.g. `"handlers/chat.ts"` exporting `onConnect`/`onMessage`/`onClose`,
    /// or `"handlers/chat.ts#handle"` for a single unified handler function).
    pub handler: String,
    /// Optional `unsworn` auth scheme override (e.g. `"jwt"`, `"api"`, `"none"`).
    /// Inherits `[defaults].auth` or the sole `[auth.*]` scheme when omitted.
    #[serde(default)]
    pub auth: Option<String>,
    /// Optional `unsworn` claim/role authorization policy (`require = { ... }`).
    #[serde(default)]
    pub require: Option<toml::Value>,
    /// Optional `unsworn` IP policy (`ip = { ... }`).
    #[serde(default)]
    pub ip: Option<toml::Value>,
    /// Optional `unsworn` CORS policy (`cors = ...`).
    #[serde(default)]
    pub cors: Option<toml::Value>,
    /// Optional `unsworn` rate limit policy (`rate_limit = ...`).
    #[serde(default)]
    pub rate_limit: Option<toml::Value>,
    /// Maximum incoming WebSocket message size in bytes (default: 1 MiB).
    #[serde(default = "default_ws_max_message_bytes")]
    pub max_message_bytes: usize,
    /// Maximum concurrent WebSocket connections per client IP (default: 64).
    #[serde(default)]
    pub max_connections_per_ip: Option<usize>,
    /// Keepalive WebSocket ping interval in seconds (`0` disables server pings; default: 30).
    #[serde(default = "default_ws_ping_interval_secs")]
    pub ping_interval_secs: u64,
}

impl WsRoute {
    /// Matches a concrete HTTP request path against this `[[ws]]` route pattern,
    /// extracting any `{param}` path parameters.
    pub fn match_path(&self, req_path: &str) -> Option<BTreeMap<String, String>> {
        let pat_segs: Vec<&str> = self.path.trim_matches('/').split('/').collect();
        let req_segs: Vec<&str> = req_path.trim_matches('/').split('/').collect();
        if pat_segs.len() != req_segs.len() {
            return None;
        }
        let mut params = BTreeMap::new();
        for (p, r) in pat_segs.iter().zip(req_segs.iter()) {
            if let Some(name) = p.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                if name.is_empty() || r.is_empty() {
                    return None;
                }
                params.insert(name.to_string(), (*r).to_string());
            } else if p != r {
                return None;
            }
        }
        Some(params)
    }
}

/// Compiled result of a `bebox.toml` project.
pub struct CompiledBebox {
    pub app: AppConfig,
    pub unsworn_project: Arc<Project>,
    pub unsworn_toml: String,
    pub admin: AdminConfig,
    pub branches: BranchesConfig,
    pub cluster: Option<ClusterConfig>,
    pub tls: Option<TlsConfig>,
    pub backup: Option<BackupConfig>,
    pub blobs: BTreeMap<String, BlobBucketConfig>,
    pub workers: BTreeMap<String, WorkerConfig>,
    pub state_config: Option<StateConfig>,
    #[cfg(feature = "state")]
    pub state_schema: Option<DynamicSchema>,
    pub state_schema_toml: Option<String>,
    pub state_rules_wasm: Option<Vec<u8>>,
    pub sql_config: Option<SqlConfig>,
    pub sql_schema_sql: Option<String>,
    #[cfg(feature = "sql")]
    pub sql_catalog: Option<rodedb::Catalog>,
    #[cfg(feature = "sql")]
    pub sql_queries: Vec<CompiledSqlQuery>,
    pub streams: Vec<StreamRoute>,
    pub ws_routes: Vec<WsRoute>,
    pub jobs: Vec<JobConfig>,
    pub crons: Vec<CronConfig>,
    pub workflows: Vec<WorkflowConfig>,
    /// When `true` (`[server].durable_rate_limits = true`), `rate_limit` token buckets
    /// are persisted durably in `SystemDb`. Defaults to `false` (lock-sharded in-memory).
    pub durable_rate_limits: bool,
    /// Graceful HTTP/scheduler drain timeout in seconds (`[server].shutdown_timeout_secs`, default 15).
    pub shutdown_timeout_secs: u64,
    pub diagnostics: Vec<unsworn_core::Diagnostic>,
}

impl CompiledBebox {
    /// Returns every `(file, optional_export)` handler reference declared across routes,
    /// `before` hooks, `[[function]]`s, `[[job]]`s, `[[cron]]`s, `[[workflow]]`s, and `[[ws]]`.
    pub fn all_handler_refs(&self) -> Vec<(String, Option<String>)> {
        let mut refs = Vec::new();
        for route in &self.unsworn_project.routes {
            if let unsworn_core::project::Action::Handler(h) = &route.action {
                refs.push((h.file.clone(), h.name.clone()));
            }
            if let Some(unsworn_core::config::OrOff::On(list)) = &route.low.before {
                for b in list {
                    refs.push((b.file.clone(), b.name.clone()));
                }
            }
            if let Some(unsworn_core::config::OrOff::On(list)) = &route.high.before {
                for b in list {
                    refs.push((b.file.clone(), b.name.clone()));
                }
            }
        }
        for func in self.unsworn_project.functions.values() {
            refs.push((func.handler.file.clone(), func.handler.name.clone()));
        }
        for job in &self.jobs {
            if let Ok((file, export)) = split_handler_ref(&job.handler) {
                refs.push((file, Some(export)));
            }
        }
        for cron in &self.crons {
            if let Some(ref h) = cron.handler
                && let Ok((file, export)) = split_handler_ref(h)
            {
                refs.push((file, Some(export)));
            }
        }
        for wf in &self.workflows {
            if let Ok((file, export)) = split_handler_ref(&wf.handler) {
                refs.push((file, Some(export)));
            }
        }
        for ws in &self.ws_routes {
            if let Ok((file, export)) = split_handler_ref(&ws.handler) {
                refs.push((file, Some(export)));
            }
        }
        refs
    }
}
