//! Unified `bebox.toml` parser and compiler.
//!
//! Takes a single `bebox.toml` manifest and compiles it down to:
//! 1. A genuine [`unsworn_core::Project`] (retaining 100% of Unsworn's routing,
//!    auth, `require`, validation, rate limiting, response caching, MCP, `plan`,
//!    and `diff`).
//! 2. A genuine [`dimedb_wasm::dynamic::DynamicSchema`] (with optional preset,
//!    inline tables/commands/rules, or external `schema = "dimedb.toml"`).
//! 3. Reactive `[[stream]]` definitions wired directly to `dimedb`'s change feed.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use bebox_abi::{Cartridge, CartridgeManifest};
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::DynamicSchema;
use serde::{Deserialize, Serialize};
use toml::Value as TomlValue;
use unsworn_core::project::{self, Project};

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

fn validate_tls_domain(raw: &str) -> Result<(), String> {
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
                if r.is_empty() {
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

/// Resolves a runtime filesystem path configured in `bebox.toml` (such as `[state].dir`,
/// `[sql].dir`, `[tls]` paths, or `[workers.*].cwd`):
/// - Absolute paths are returned unchanged.
/// - Relative paths resolve against `source.fs_root()` when backed by a project directory
///   (so `bebox -C my-app dev` and `cd my-app && bebox dev` behave identically),
///   falling back to the process working directory for embedded Cartridges.
pub fn resolve_project_path(source: &dyn ProjectSource, raw: &str) -> std::path::PathBuf {
    let p = std::path::Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(root) = source.fs_root() {
        root.join(p)
    } else {
        p.to_path_buf()
    }
}

/// Source abstraction for loading a `bebox` project from disk or a Cartridge/Sim harness.
pub trait ProjectSource {
    fn read_text(&self, path: &str) -> Option<String>;
    fn read_bytes(&self, path: &str) -> Option<Vec<u8>>;
    fn exists(&self, path: &str) -> bool;
    fn list(&self, dir: &str) -> Result<Vec<String>, String>;
    fn env(&self, key: &str) -> Option<String>;
    /// Optional fallback environment map loaded from a dev `.env` file (process env still wins).
    fn env_fallback_map(&self) -> HashMap<String, String> {
        HashMap::new()
    }
    /// Optional real filesystem root (present for [`FsSource`]; `None` for in-memory or Cartridge sources).
    fn fs_root(&self) -> Option<&std::path::Path> {
        None
    }
    /// True only for static `boxc`-embedded `CartridgeSource`s compiled into the binary itself.
    fn allows_embedded_aot(&self) -> bool {
        false
    }
}

/// Which `.env` file (if any) `bebox dev` loads as fallback environment variables.
/// Real process environment variables always take precedence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum EnvFile {
    /// Do not load any `.env` file (`bebox serve`, or `bebox dev --no-env-file`).
    #[default]
    None,
    /// Load `<root>/.env` if present; silently ignore if absent.
    Default,
    /// Load an explicit path (relative to `<root>` or absolute); error if missing.
    Path(std::path::PathBuf),
}

impl EnvFile {
    pub fn resolve_path(&self, root: &std::path::Path) -> Option<std::path::PathBuf> {
        match self {
            EnvFile::None => None,
            EnvFile::Default => Some(root.join(".env")),
            EnvFile::Path(p) => {
                if p.is_absolute() {
                    Some(p.clone())
                } else {
                    Some(root.join(p))
                }
            }
        }
    }
}

/// Loads variables from a `.env` file according to `spec`.
/// Returns `(loaded_path, vars)` when a file was read, or `(None, empty)` when
/// skipped or when `EnvFile::Default` does not exist.
pub fn load_dev_env(
    root: &std::path::Path,
    spec: &EnvFile,
) -> Result<(Option<std::path::PathBuf>, HashMap<String, String>), String> {
    let Some(path) = spec.resolve_path(root) else {
        return Ok((None, HashMap::new()));
    };
    if matches!(spec, EnvFile::Default) && !path.exists() {
        return Ok((None, HashMap::new()));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("could not read env file `{}`: {e}", path.display()))?;
    let vars =
        parse_dotenv(&text).map_err(|e| format!("invalid env file `{}`: {e}", path.display()))?;
    Ok((Some(path), vars))
}

/// Parses `.env` format (`KEY=VALUE`, optional `export ` prefix, single/double
/// quotes, `#` comments). Later lines override earlier lines in the same file.
pub fn parse_dotenv(text: &str) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("export\t"))
            .map(str::trim_start)
            .unwrap_or(line);
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!("line {line_no}: expected KEY=VALUE"));
        };
        let key = raw_key.trim();
        if key.is_empty()
            || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || key.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Err(format!("line {line_no}: invalid variable name `{key}`"));
        }
        let val = parse_dotenv_value(raw_val.trim_start(), line_no)?;
        out.insert(key.to_string(), val);
    }
    Ok(out)
}

fn parse_dotenv_value(raw: &str, line_no: usize) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(format!(
                            "line {line_no}: unterminated escape in double-quoted value"
                        ));
                    }
                },
                other => out.push(other),
            }
        }
        if !closed {
            return Err(format!("line {line_no}: unterminated double-quoted value"));
        }
        let trailing = chars.as_str().trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(format!(
                "line {line_no}: unexpected text after closing quote: `{trailing}`"
            ));
        }
        return Ok(out);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some((inner, after)) = rest.split_once('\'') else {
            return Err(format!("line {line_no}: unterminated single-quoted value"));
        };
        let trailing = after.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(format!(
                "line {line_no}: unexpected text after closing quote: `{trailing}`"
            ));
        }
        return Ok(inner.to_string());
    }
    let mut end = raw.len();
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            end = i;
            break;
        }
    }
    Ok(raw[..end].trim_end().to_string())
}

/// Splits the body of `{env.<inner>}` into `(name, optional_default)` on the
/// first `:-` separator (e.g. `PORT:-8080` -> `("PORT", Some("8080"))`).
pub fn parse_env_expr(inner: &str) -> (&str, Option<&str>) {
    match inner.split_once(":-") {
        Some((name, default)) => (name.trim(), Some(default)),
        None => (inner.trim(), None),
    }
}

/// In-memory [`ProjectSource`] backed by a map of virtual files and env vars.
#[derive(Debug, Clone, Default)]
pub struct MemorySource {
    pub files: BTreeMap<String, Vec<u8>>,
    pub env: HashMap<String, String>,
}

impl MemorySource {
    pub fn with_text(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(path.into(), content.into().into_bytes());
        self
    }

    pub fn with_bytes(mut self, path: impl Into<String>, bytes: Vec<u8>) -> Self {
        self.files.insert(path.into(), bytes);
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.env.insert(key.into(), val.into());
        self
    }
}

impl ProjectSource for MemorySource {
    fn read_text(&self, path: &str) -> Option<String> {
        let p = normalize_rel(path);
        self.files
            .get(&p)
            .and_then(|b| String::from_utf8(b.clone()).ok())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let p = normalize_rel(path);
        self.files.get(&p).cloned()
    }

    fn exists(&self, path: &str) -> bool {
        let p = normalize_rel(path);
        if p.is_empty() || p == "." {
            return !self.files.is_empty();
        }
        let dir_prefix = format!("{}/", p.trim_end_matches('/'));
        self.files.contains_key(&p) || self.files.keys().any(|k| k.starts_with(&dir_prefix))
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let prefix = normalize_rel(dir);
        let prefix_slash = if prefix.is_empty() || prefix == "." {
            String::new()
        } else {
            format!("{prefix}/")
        };
        let mut out = Vec::new();
        for k in self.files.keys() {
            if prefix_slash.is_empty() {
                out.push(k.clone());
            } else if let Some(rest) = k.strip_prefix(&prefix_slash) {
                out.push(rest.to_string());
            }
        }
        Ok(out)
    }

    fn env(&self, key: &str) -> Option<String> {
        self.env.get(key).cloned()
    }
}

/// [`ProjectSource`] backed directly by an in-memory [`Cartridge`] (zero disk I/O).
pub struct CartridgeSource<'a> {
    cartridge: &'a Cartridge,
    config_file: String,
    env: HashMap<String, String>,
    env_fallback: HashMap<String, String>,
    allow_embedded_aot: bool,
}

impl<'a> CartridgeSource<'a> {
    pub fn new(cartridge: &'a Cartridge) -> Self {
        Self {
            cartridge,
            config_file: "bebox.toml".to_string(),
            env: HashMap::new(),
            env_fallback: HashMap::new(),
            allow_embedded_aot: false,
        }
    }

    /// Creates a [`CartridgeSource`] for a `Cartridge` statically embedded inside a `boxc`
    /// standalone binary (`include_bytes!("embedded.cartridge")`), permitting build-time
    /// AOT-precompiled `.cwasm` handlers produced by the matching `boxc` build.
    pub fn new_embedded(cartridge: &'a Cartridge) -> Self {
        Self {
            cartridge,
            config_file: "bebox.toml".to_string(),
            env: HashMap::new(),
            env_fallback: HashMap::new(),
            allow_embedded_aot: true,
        }
    }

    pub fn with_env(mut self, env: HashMap<String, String>) -> Self {
        self.env = env;
        self
    }

    pub fn with_env_fallback(mut self, env_fallback: HashMap<String, String>) -> Self {
        self.env_fallback = env_fallback;
        self
    }
}

impl ProjectSource for CartridgeSource<'_> {
    fn read_text(&self, path: &str) -> Option<String> {
        let p = normalize_rel(path);
        if p == self.config_file {
            return Some(self.cartridge.config_toml.clone());
        }
        if p == "bebox.lock" || p == "dimedb.lock" {
            return self.cartridge.lock_toml.clone();
        }
        self.cartridge
            .modules
            .get(&p)
            .and_then(|b| String::from_utf8(b.clone()).ok())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let p = normalize_rel(path);
        if p == self.config_file {
            return Some(self.cartridge.config_toml.as_bytes().to_vec());
        }
        if p == "bebox.lock" || p == "dimedb.lock" {
            return self
                .cartridge
                .lock_toml
                .as_ref()
                .map(|s| s.as_bytes().to_vec());
        }
        self.cartridge.modules.get(&p).cloned()
    }

    fn exists(&self, path: &str) -> bool {
        let p = normalize_rel(path);
        if p.is_empty() || p == "." {
            return true;
        }
        let dir_prefix = format!("{}/", p.trim_end_matches('/'));
        p == self.config_file
            || ((p == "bebox.lock" || p == "dimedb.lock") && self.cartridge.lock_toml.is_some())
            || self.cartridge.modules.contains_key(&p)
            || self
                .cartridge
                .modules
                .keys()
                .any(|k| k.starts_with(&dir_prefix))
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let prefix = normalize_rel(dir);
        let prefix_slash = if prefix.is_empty() || prefix == "." {
            String::new()
        } else {
            format!("{prefix}/")
        };
        let mut out = Vec::new();
        for k in self.cartridge.modules.keys() {
            if prefix_slash.is_empty() {
                out.push(k.clone());
            } else if let Some(rest) = k.strip_prefix(&prefix_slash) {
                out.push(rest.to_string());
            }
        }
        Ok(out)
    }

    fn env(&self, key: &str) -> Option<String> {
        self.env
            .get(key)
            .cloned()
            .or_else(|| std::env::var(key).ok())
            .or_else(|| self.env_fallback.get(key).cloned())
    }

    fn env_fallback_map(&self) -> HashMap<String, String> {
        self.env_fallback.clone()
    }

    fn allows_embedded_aot(&self) -> bool {
        self.allow_embedded_aot
    }
}

/// Packs a project from any [`ProjectSource`] into a self-contained, versioned [`Cartridge`].
pub fn pack_cartridge(
    source: &dyn ProjectSource,
    config_file: &str,
    version: u64,
    created_at_ms: u64,
) -> Result<Cartridge, String> {
    let config_toml = source
        .read_text(config_file)
        .ok_or_else(|| format!("could not read `{config_file}`"))?;
    let compiled = compile_project_symbolic(source, config_file)?;
    let lock_toml = source
        .read_text("bebox.lock")
        .or_else(|| source.read_text("dimedb.lock"));

    let mut files = std::collections::BTreeSet::new();
    for route in &compiled.unsworn_project.routes {
        match &route.action {
            project::Action::Handler(h) => {
                if !h.file.ends_with(".__sse")
                    && !h.file.ends_with(".__ws")
                    && !h.file.ends_with(".__br")
                {
                    files.insert(normalize_rel(&h.file));
                }
            }
            project::Action::Static { dir, .. } => {
                let d = normalize_rel(dir).trim_matches('/').to_string();
                if let Ok(entries) = source.list(&d) {
                    for rel in entries {
                        let norm_rel = normalize_rel(&rel);
                        if is_hidden_static_path(&norm_rel) {
                            continue;
                        }
                        let full = if d.is_empty() || d == "." {
                            norm_rel
                        } else {
                            format!("{d}/{norm_rel}")
                        };
                        files.insert(full);
                    }
                }
            }
            _ => {}
        }
        if let Some(unsworn_core::config::OrOff::On(list)) = &route.low.before {
            for b in list {
                files.insert(normalize_rel(&b.file));
            }
        }
        if let Some(unsworn_core::config::OrOff::On(list)) = &route.high.before {
            for b in list {
                files.insert(normalize_rel(&b.file));
            }
        }
    }
    for func in compiled.unsworn_project.functions.values() {
        files.insert(normalize_rel(&func.handler.file));
    }
    for job in &compiled.jobs {
        if let Ok((file, _)) = split_handler_ref(&job.handler) {
            files.insert(file);
        }
    }
    for cron in &compiled.crons {
        if let Some(ref h) = cron.handler
            && let Ok((file, _)) = split_handler_ref(h)
        {
            files.insert(file);
        }
    }
    for wf in &compiled.workflows {
        if let Ok((file, _)) = split_handler_ref(&wf.handler) {
            files.insert(file);
        }
    }
    for ws in &compiled.ws_routes {
        let file = ws
            .handler
            .split_once('#')
            .map(|(f, _)| normalize_rel(f))
            .unwrap_or_else(|| normalize_rel(&ws.handler));
        files.insert(file);
    }
    if let Some(state_cfg) = &compiled.state_config {
        if let Some(s) = &state_cfg.schema {
            files.insert(normalize_rel(s));
        }
        if let Some(r) = &state_cfg.rules {
            files.insert(normalize_rel(r));
        }
    }
    if let Some(sql_cfg) = &compiled.sql_config
        && let Some(s) = &sql_cfg.schema
    {
        files.insert(normalize_rel(s));
    }

    // Transitively discover local & `node_modules` JS/TS modules imported by handler entrypoints.
    let js_entries: std::collections::BTreeSet<String> = files
        .iter()
        .filter(|f| is_js_or_ts_path(f))
        .cloned()
        .collect();
    let discovered_js = discover_js_module_graph(source, &js_entries)?;
    files.extend(discovered_js);

    let mut modules = BTreeMap::new();
    for f in files {
        let bytes = source
            .read_bytes(&f)
            .ok_or_else(|| format!("missing cartridge asset `{f}`"))?;
        modules.insert(f, bytes);
    }

    Ok(Cartridge {
        manifest: CartridgeManifest {
            name: compiled.app.name,
            version,
            created_at_ms,
        },
        config_toml,
        lock_toml,
        modules,
    })
}

/// Returns `true` when `path` is a JavaScript or TypeScript module file.
pub fn is_js_or_ts_path(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
}

/// Resolves an ESM import/re-export `specifier` imported from `from_file` against `exists_fn`.
///
/// Supports:
/// - Built-in virtual `@bebox/sdk` (returns `Ok(Some("@bebox/sdk"))`)
/// - Relative `./` and `../` imports with exact extensions, TypeScript `.js`→`.ts` / `.mjs`→`.mts`
///   remapping, extensionless `.ts`/`.mts`/`.js`/`.mjs`, and directory `index.*` files
/// - Bare package specifiers resolved via `node_modules/<pkg>/package.json` (`exports`/`module`/`main`)
pub fn resolve_js_module_specifier<F, R>(
    from_file: &str,
    specifier: &str,
    mut exists_fn: F,
    mut read_text_fn: R,
) -> Result<Option<String>, String>
where
    F: FnMut(&str) -> bool,
    R: FnMut(&str) -> Option<String>,
{
    let spec = specifier.trim();
    if spec.is_empty() {
        return Ok(None);
    }
    if spec == "@bebox/sdk" {
        return Ok(Some("@bebox/sdk".to_string()));
    }
    if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
        let base_norm = normalize_rel(from_file);
        let base_dir = base_norm.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let joined = join_normalized_rel(base_dir, spec).ok_or_else(|| {
            format!("JS/TS import `{spec}` from `{from_file}` escapes the project directory")
        })?;
        for cand in js_resolution_candidates(&joined) {
            if exists_fn(&cand) {
                return Ok(Some(cand));
            }
        }
        return Err(format!(
            "cannot resolve JS/TS import `{spec}` from `{from_file}`"
        ));
    }

    // Bare specifier: try `node_modules/<pkg>` when present in the project.
    let (pkg_name, subpath) = split_npm_specifier(spec);
    if pkg_name.is_empty() || pkg_name.contains("..") || pkg_name.contains('\\') {
        return Err(format!(
            "unsupported JS/TS module specifier `{spec}` imported from `{from_file}`"
        ));
    }
    let pkg_dir = format!("node_modules/{pkg_name}");
    if let Some(sub) = subpath {
        let target = join_normalized_rel(&pkg_dir, &sub).ok_or_else(|| {
            format!("JS/TS import `{spec}` from `{from_file}` escapes `node_modules`")
        })?;
        for cand in js_resolution_candidates(&target) {
            if exists_fn(&cand) {
                return Ok(Some(cand));
            }
        }
    } else if let Some(pkg_json_str) = read_text_fn(&format!("{pkg_dir}/package.json"))
        && let Ok(pkg_val) = serde_json::from_str::<serde_json::Value>(&pkg_json_str)
    {
        for entry in extract_pkg_json_entries(&pkg_val) {
            if let Some(target) = join_normalized_rel(&pkg_dir, &entry) {
                for cand in js_resolution_candidates(&target) {
                    if exists_fn(&cand) {
                        return Ok(Some(cand));
                    }
                }
            }
        }
    }
    for cand in js_resolution_candidates(&pkg_dir) {
        if exists_fn(&cand) {
            return Ok(Some(cand));
        }
    }
    Err(format!(
        "cannot resolve JS/TS package `{spec}` imported from `{from_file}` (install it under `node_modules/` or use a relative import)"
    ))
}

/// Transitively discovers all JS/TS modules reachable from `entry_files` in `source`.
pub fn discover_js_module_graph(
    source: &dyn ProjectSource,
    entry_files: &std::collections::BTreeSet<String>,
) -> Result<std::collections::BTreeSet<String>, String> {
    let mut visited = std::collections::BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = entry_files
        .iter()
        .map(|f| normalize_rel(f))
        .filter(|f| is_js_or_ts_path(f))
        .collect();

    while let Some(file) = queue.pop_front() {
        if !visited.insert(file.clone()) {
            continue;
        }
        let Some(text) = source.read_text(&file) else {
            continue;
        };
        for spec in extract_static_esm_specifiers(&text) {
            let mut consulted_manifests = Vec::new();
            let resolved = resolve_js_module_specifier(
                &file,
                &spec,
                |p| source.exists(p),
                |p| {
                    let res = source.read_text(p);
                    if res.is_some() {
                        consulted_manifests.push(normalize_rel(p));
                    }
                    res
                },
            )?;
            for m in consulted_manifests {
                visited.insert(m);
            }
            if let Some(target) = resolved
                && target != "@bebox/sdk"
                && !visited.contains(&target)
            {
                queue.push_back(target);
            }
        }
    }
    Ok(visited)
}

fn join_normalized_rel(base_dir: &str, rel: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    if !base_dir.is_empty() && base_dir != "." {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg);
            }
        }
    }
    let norm_rel = rel.replace('\\', "/");
    for seg in norm_rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    Some(stack.join("/"))
}

fn js_resolution_candidates(path: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(10);
    if is_js_or_ts_path(path) || path.ends_with(".json") {
        out.push(path.to_string());
        // TypeScript ESM convention: `import "./foo.js"` resolves to `foo.ts`.
        if let Some(stem) = path.strip_suffix(".js") {
            out.push(format!("{stem}.ts"));
            out.push(format!("{stem}.mts"));
        } else if let Some(stem) = path.strip_suffix(".mjs") {
            out.push(format!("{stem}.mts"));
            out.push(format!("{stem}.ts"));
        }
    } else {
        for ext in [".ts", ".mts", ".js", ".mjs", ".json"] {
            out.push(format!("{path}{ext}"));
        }
        for idx in ["/index.ts", "/index.mts", "/index.js", "/index.mjs"] {
            out.push(format!("{path}{idx}"));
        }
    }
    out
}

fn split_npm_specifier(spec: &str) -> (String, Option<String>) {
    if spec.starts_with('@') {
        let mut parts = spec.splitn(3, '/');
        let scope = parts.next().unwrap_or("");
        let pkg = parts.next().unwrap_or("");
        let rest = parts.next().map(str::to_string);
        if pkg.is_empty() {
            (String::new(), None)
        } else {
            (format!("{scope}/{pkg}"), rest)
        }
    } else {
        match spec.split_once('/') {
            Some((pkg, rest)) => (pkg.to_string(), Some(rest.to_string())),
            None => (spec.to_string(), None),
        }
    }
}

fn extract_pkg_json_entries(pkg: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(exp) = pkg.get("exports") {
        match exp {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Object(map) => {
                let root = map.get(".").unwrap_or(exp);
                if let Some(s) = root.as_str() {
                    out.push(s.to_string());
                } else if let Some(rmap) = root.as_object() {
                    for key in ["import", "default", "module", "require"] {
                        if let Some(v) = rmap.get(key) {
                            if let Some(s) = v.as_str() {
                                out.push(s.to_string());
                            } else if let Some(nested) = v.as_object() {
                                for nk in ["default", "import"] {
                                    if let Some(ns) = nested.get(nk).and_then(|x| x.as_str()) {
                                        out.push(ns.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for key in ["module", "main"] {
        if let Some(s) = pkg.get(key).and_then(|v| v.as_str()) {
            out.push(s.to_string());
        }
    }
    out
}

/// Extracts static ESM `import ... from "..."`, `import "..."`, and `export ... from "..."`
/// module specifiers while skipping comments, strings, template literals, and `import/export type`.
pub fn extract_static_esm_specifiers(src: &str) -> Vec<String> {
    #[derive(Debug)]
    enum Tok {
        Ident(String),
        Str(String),
        Punct(char),
    }

    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut toks = Vec::new();

    while i < len {
        let b = bytes[i];
        // Skip whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // String literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let start = i;
            let mut val = String::new();
            while i < len && bytes[i] != quote {
                if bytes[i] == b'\\' && i + 1 < len {
                    val.push(bytes[i + 1] as char);
                    i += 2;
                } else {
                    val.push(bytes[i] as char);
                    i += 1;
                }
            }
            let _ = start;
            if i < len {
                i += 1;
            }
            toks.push(Tok::Str(val));
            continue;
        }
        // Template literal (skip contents)
        if b == b'`' {
            i += 1;
            while i < len && bytes[i] != b'`' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < len {
                i += 1;
            }
            toks.push(Tok::Punct('`'));
            continue;
        }
        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            toks.push(Tok::Ident(src[start..i].to_string()));
            continue;
        }
        toks.push(Tok::Punct(b as char));
        i += 1;
    }

    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut idx = 0usize;
    while idx < toks.len() {
        match &toks[idx] {
            Tok::Punct('{') => {
                depth += 1;
                idx += 1;
            }
            Tok::Punct('}') => {
                depth = (depth - 1).max(0);
                idx += 1;
            }
            Tok::Ident(kw) if depth == 0 && (kw == "import" || kw == "export") => {
                let is_import = kw == "import";
                idx += 1;
                // Skip `import.meta` or dynamic `import(...)`
                if matches!(toks.get(idx), Some(Tok::Punct('.')) | Some(Tok::Punct('('))) {
                    continue;
                }
                // Skip TypeScript `import type ...` / `export type ...`
                if matches!(toks.get(idx), Some(Tok::Ident(t)) if t == "type")
                    && !matches!(toks.get(idx + 1), Some(Tok::Ident(f)) if f == "from")
                    && !matches!(toks.get(idx + 1), Some(Tok::Punct(',')))
                {
                    // Advance past this declaration (until semicolon or next top-level import/export)
                    continue;
                }
                // Bare side-effect import: `import "./foo.ts"`
                if is_import && let Some(Tok::Str(s)) = toks.get(idx) {
                    out.push(s.clone());
                    idx += 1;
                    continue;
                }
                // Scan forward through `{ ... }` / `* as x` / default binding looking for `from "..."`
                let mut sub_brace = 0i32;
                let mut scan = idx;
                while scan < toks.len() {
                    match &toks[scan] {
                        Tok::Punct('{') => sub_brace += 1,
                        Tok::Punct('}') => {
                            sub_brace -= 1;
                            if sub_brace < 0 {
                                break;
                            }
                        }
                        Tok::Punct(';') if sub_brace == 0 => break,
                        Tok::Ident(w) if sub_brace == 0 && w == "from" => {
                            if let Some(Tok::Str(s)) = toks.get(scan + 1) {
                                out.push(s.clone());
                                idx = scan + 2;
                            }
                            break;
                        }
                        Tok::Ident(w)
                            if sub_brace == 0
                                && matches!(
                                    w.as_str(),
                                    "function"
                                        | "async"
                                        | "const"
                                        | "let"
                                        | "var"
                                        | "class"
                                        | "default"
                                        | "interface"
                                        | "enum"
                                ) =>
                        {
                            // Normal `export function/const/...`, not a re-export
                            break;
                        }
                        _ => {}
                    }
                    scan += 1;
                }
            }
            _ => {
                idx += 1;
            }
        }
    }
    out
}

/// Filesystem-backed [`ProjectSource`] rooted at a project directory.
pub struct FsSource {
    root: std::path::PathBuf,
    env_fallback: HashMap<String, String>,
}

impl FsSource {
    pub fn new(root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            root: root.into(),
            env_fallback: HashMap::new(),
        }
    }

    /// Attaches fallback environment variables (e.g. loaded from a dev `.env` file).
    /// Real process environment variables always take precedence.
    pub fn with_env_fallback(mut self, env_fallback: HashMap<String, String>) -> Self {
        self.env_fallback = env_fallback;
        self
    }

    /// Resolves a project-relative path inside `self.root`, rejecting `..`, root prefixes,
    /// backslashes, NUL bytes, and symlinks pointing outside canonical `self.root`.
    fn resolve_safe_path(&self, raw: &str) -> Option<std::path::PathBuf> {
        if raw.contains('\0') || raw.contains('\\') {
            return None;
        }
        let mut clean = std::path::PathBuf::new();
        for comp in std::path::Path::new(raw).components() {
            match comp {
                std::path::Component::Normal(os) => clean.push(os),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return None,
            }
        }
        let candidate = self.root.join(&clean);
        if candidate.exists() {
            let canon_root = self.root.canonicalize().ok()?;
            let canon_target = candidate.canonicalize().ok()?;
            if !canon_target.starts_with(&canon_root) {
                return None;
            }
            Some(canon_target)
        } else {
            Some(candidate)
        }
    }
}

impl ProjectSource for FsSource {
    fn read_text(&self, path: &str) -> Option<String> {
        let p = self.resolve_safe_path(path)?;
        std::fs::read_to_string(p).ok()
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let p = self.resolve_safe_path(path)?;
        std::fs::read(p).ok()
    }

    fn exists(&self, path: &str) -> bool {
        self.resolve_safe_path(path).is_some_and(|p| p.exists())
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let Some(base) = self.resolve_safe_path(dir) else {
            return Err(format!("invalid directory path `{dir}`"));
        };
        if !base.exists() {
            return Ok(Vec::new());
        }
        let canon_root = self
            .root
            .canonicalize()
            .unwrap_or_else(|_| self.root.clone());
        let mut out = Vec::new();
        collect_dir(&base, &base, &canon_root, &mut out).map_err(|e| e.to_string())?;
        out.sort();
        Ok(out)
    }

    fn env(&self, key: &str) -> Option<String> {
        std::env::var(key)
            .ok()
            .or_else(|| self.env_fallback.get(key).cloned())
    }

    fn env_fallback_map(&self) -> HashMap<String, String> {
        self.env_fallback.clone()
    }

    fn fs_root(&self) -> Option<&std::path::Path> {
        Some(&self.root)
    }
}

fn collect_dir(
    root: &std::path::Path,
    dir: &std::path::Path,
    canon_project_root: &std::path::Path,
    out: &mut Vec<String>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let Ok(canon) = path.canonicalize() else {
            continue;
        };
        if !canon.starts_with(canon_project_root) {
            continue;
        }
        if canon.is_dir() {
            collect_dir(root, &path, canon_project_root, out)?;
        } else if let Ok(rel) = path.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn normalize_rel(p: &str) -> String {
    p.trim_start_matches("./").replace('\\', "/")
}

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

fn resolve_env_template(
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

fn validate_bebox_native_env_usage(table: &toml::Table) -> Result<(), String> {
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

fn is_loopback_addr(addr: &str) -> bool {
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
fn synthesize_dimedb_toml(app: &AppConfig, db_table: &toml::Table) -> Result<String, String> {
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
fn validate_static_route_dirs(
    project: &Project,
    config_file: &str,
    state_config: Option<&StateConfig>,
    sql_config: Option<&SqlConfig>,
    tls: Option<&TlsConfig>,
    jobs: &[JobConfig],
    crons: &[CronConfig],
    workflows: &[WorkflowConfig],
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
        if file.ends_with(".__sse") {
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

fn build_branch_mcp_tools(cfg: &BranchesMcpConfig) -> Vec<toml::Table> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_default_syntax_and_expanded_bebox_allowlist() {
        let cfg = r#"
[app]
name = "env-test"

[state]
dir = "{env.STATE_DIR:-data/custom-state}"
preset = "ledger"

[sql]
dir = "{env.SQL_DIR:-data/custom-sql}"

[admin]
token = "{env.ADMIN_TOK:-dev-admin-secret}"
listen = "{env.ADMIN_LISTEN:-127.0.0.1:9099}"

[cluster]
node_id = 1
listen = "{env.CLUSTER_LISTEN:-127.0.0.1:9101}"
state_listen = "{env.CLUSTER_STATE_LISTEN:-127.0.0.1:10101}"
auth_token = "{env.CLUSTER_TOK:-dev-cluster-tok}"

[[cluster.peers]]
id = 1
addr = "{env.PEER1_ADDR:-127.0.0.1:9101}"
state_addr = "{env.PEER1_STATE_ADDR:-127.0.0.1:10101}"
url = "{env.PEER1_URL:-http://127.0.0.1:8080}"

[backup]
enabled = true
endpoint = "{env.S3_ENDPOINT:-https://r2.example.com}"
bucket = "{env.S3_BUCKET:-dev-bucket}"
region = "{env.S3_REGION:-auto}"
prefix = "{env.S3_PREFIX:-staging/app}"
access_key_id = "{env.S3_KEY:-ak}"
secret_access_key = "{env.S3_SECRET:-sk}"

[workers.py]
command = ["python3", "worker.py"]
extensions = [".py"]
cwd = "{env.WORKER_CWD:-.}"
url = "{env.WORKER_URL:-http://127.0.0.1:4000}"
env = { MODEL = "{env.MODEL_NAME:-default-model}" }

[[route]]
path = "/ping"
method = "GET"
respond = { status = 200, text = "ok" }
"#;
        // Defaults apply when env vars are unset or empty.
        let src = MemorySource::default()
            .with_text("bebox.toml", cfg)
            .with_env("S3_BUCKET", "")
            .with_env("S3_REGION", "us-east-1");
        let compiled = compile_project(&src, "bebox.toml").expect("compile with defaults");
        assert_eq!(
            compiled.state_config.as_ref().unwrap().dir,
            "data/custom-state"
        );
        assert_eq!(compiled.sql_config.as_ref().unwrap().dir, "data/custom-sql");
        assert_eq!(compiled.admin.token.as_deref(), Some("dev-admin-secret"));
        assert_eq!(compiled.admin.listen.as_deref(), Some("127.0.0.1:9099"));
        let cl = compiled.cluster.as_ref().unwrap();
        assert_eq!(cl.listen, "127.0.0.1:9101");
        assert_eq!(cl.state_listen.as_deref(), Some("127.0.0.1:10101"));
        assert_eq!(cl.peers[0].addr, "127.0.0.1:9101");
        assert_eq!(cl.peers[0].state_addr.as_deref(), Some("127.0.0.1:10101"));
        assert_eq!(cl.peers[0].url, "http://127.0.0.1:8080");
        let bk = compiled.backup.as_ref().unwrap();
        assert_eq!(bk.bucket, "dev-bucket");
        assert_eq!(bk.region, "us-east-1");
        assert_eq!(bk.prefix.as_deref(), Some("staging/app"));
        let w = &compiled.workers["py"];
        assert_eq!(w.cwd.as_deref(), Some("."));
        assert_eq!(w.url.as_deref(), Some("http://127.0.0.1:4000"));
        assert_eq!(
            w.env.get("MODEL").map(String::as_str),
            Some("default-model")
        );

        // Symbolic compilation also succeeds with no env vars set.
        let sym = compile_project_symbolic(
            &MemorySource::default().with_text("bebox.toml", cfg),
            "bebox.toml",
        )
        .expect("symbolic compile");
        assert!(sym.backup.is_some());
    }

    #[test]
    fn env_rejected_in_unsupported_bebox_native_fields() {
        let cases = [
            (
                "[app]\nname = \"{env.APP_NAME}\"\n[[route]]\npath = \"/\"\nmethod = \"GET\"\nrespond = { status = 200, text = \"ok\" }\n",
                "app.name",
            ),
            (
                "[workers.py]\ncommand = [\"{env.PY_BIN}\", \"w.py\"]\nextensions = [\".py\"]\n[[route]]\npath = \"/\"\nmethod = \"GET\"\nrespond = { status = 200, text = \"ok\" }\n",
                "workers.py.command[0]",
            ),
            (
                "[backup]\nendpoint = \"file:///tmp/b\"\nwal_interval = \"{env.WAL_INT}\"\n[[route]]\npath = \"/\"\nmethod = \"GET\"\nrespond = { status = 200, text = \"ok\" }\n",
                "backup.wal_interval",
            ),
        ];
        for (toml_str, expected_path) in cases {
            let src = MemorySource::default().with_text("bebox.toml", toml_str);
            let err = compile_project(&src, "bebox.toml")
                .err()
                .expect("must fail");
            assert!(
                err.contains(expected_path) && err.contains("does not support `{env.*}`"),
                "unexpected error for {expected_path}: {err}"
            );
        }
    }

    #[test]
    fn parses_and_validates_dotenv() {
        let parsed = parse_dotenv(
            r#"
# comment
FOO=bar
export BAZ="line1\nline2" # trailing
SINGLE='raw \n value'
URL=https://example.com#hash
INLINE=abc # comment
"#,
        )
        .unwrap();
        assert_eq!(parsed.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(parsed.get("BAZ").map(String::as_str), Some("line1\nline2"));
        assert_eq!(
            parsed.get("SINGLE").map(String::as_str),
            Some(r"raw \n value")
        );
        assert_eq!(
            parsed.get("URL").map(String::as_str),
            Some("https://example.com#hash")
        );
        assert_eq!(parsed.get("INLINE").map(String::as_str), Some("abc"));

        assert!(parse_dotenv("BADLINE").is_err());
        assert!(parse_dotenv("9BAD=1").is_err());
        assert!(parse_dotenv("UNCLOSED=\"abc").is_err());
    }
}
