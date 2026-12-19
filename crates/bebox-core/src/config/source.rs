//! Project source abstractions (`FsSource`, `MemorySource`, `CartridgeSource`), `.env` loading, and Cartridge packing.

use std::collections::{BTreeMap, HashMap};

use bebox_abi::{Cartridge, CartridgeManifest};
use unsworn_core::project;

use super::compile_project_symbolic;
use super::js_graph::{discover_js_module_graph, is_js_or_ts_path};
use super::plan::is_hidden_static_path;
use super::schema::split_handler_ref;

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
        let mut visited = std::collections::HashSet::new();
        collect_dir(&base, &base, &canon_root, &mut visited, &mut out)
            .map_err(|e| e.to_string())?;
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
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
    out: &mut Vec<String>,
) -> std::io::Result<()> {
    let dir_canon = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(dir_canon) {
        return Ok(());
    }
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
            collect_dir(root, &path, canon_project_root, visited, out)?;
        } else if let Ok(rel) = path.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

pub(super) fn normalize_rel(p: &str) -> String {
    p.trim_start_matches("./").replace('\\', "/")
}
