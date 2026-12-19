//! Static asset serving (`static` routes in `bebox.toml`), supporting both
//! live filesystem directories (`bebox serve` / `bebox dev`) and self-contained
//! bundled assets inside `.cartridge` deploys, `boxc` standalone binaries, and `bebox-sim`.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use bebox_core::config::{ProjectSource, is_hidden_static_path};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sha2::{Digest, Sha256};
use unsworn_core::pipeline::{
    Body, Problem, Response as PipelineResponse, StaticRequest, problem_response,
};
use unsworn_core::project::{Action, Project};

const SMALL_FILE_THRESHOLD: u64 = 2 * 1024 * 1024;
const MAX_ETAG_CACHE_ENTRIES: usize = 4_096;

type EtagCacheKey = (PathBuf, u64, u128);

fn cached_disk_etag(path: &Path, len: u64, mtime_ns: u128, bytes: &[u8]) -> String {
    static CACHE: OnceLock<Mutex<HashMap<EtagCacheKey, String>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (path.to_path_buf(), len, mtime_ns);
    if let Some(hit) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return hit.clone();
    }
    let etag = compute_etag(bytes);
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_ETAG_CACHE_ENTRIES {
        map.clear();
    }
    map.insert(key, etag.clone());
    etag
}

/// Response body returned by [`serve_static_asset`], enabling zero-copy streaming of
/// arbitrarily large disk-backed static files without buffering them into RAM.
#[derive(Debug, Clone)]
pub enum StaticStreamBody {
    Bytes(Bytes),
    DiskFile { path: PathBuf, start: u64, len: u64 },
}

enum ResolvedAsset {
    InMemory {
        bytes: Bytes,
        etag: Option<String>,
    },
    LargeDisk {
        path: PathBuf,
        len: u64,
        etag: String,
    },
}

/// Backing store for `static` route files on a [`crate::CartridgeSlot`].
#[derive(Debug, Clone)]
pub enum StaticAssetSource {
    /// Reads files on demand from a real filesystem project root (`FsSource`).
    Disk(PathBuf),
    /// Serves files from an immutable in-memory map keyed by normalized project-relative path
    /// (`MemorySource`, `CartridgeSource`, and `boxc` standalone binaries).
    Bundled(BTreeMap<String, Bytes>),
}

impl StaticAssetSource {
    /// Builds a [`StaticAssetSource`] from `source` for all `Action::Static` directories in `project`.
    pub fn from_source(source: &dyn ProjectSource, project: &Project) -> Result<Self, String> {
        if let Some(root) = source.fs_root() {
            return Ok(Self::Disk(root.to_path_buf()));
        }
        let mut bundled = BTreeMap::new();
        let mut dirs = std::collections::BTreeSet::new();
        for route in &project.routes {
            if let Action::Static { dir, .. } = &route.action {
                dirs.insert(normalize_rel(dir));
            }
        }
        for dir in dirs {
            if let Ok(entries) = source.list(&dir) {
                for rel in entries {
                    let norm_rel = normalize_rel(&rel);
                    if is_hidden_static_path(&norm_rel) {
                        continue;
                    }
                    let full = if dir.is_empty() || dir == "." {
                        norm_rel
                    } else {
                        format!("{}/{}", dir.trim_end_matches('/'), norm_rel)
                    };
                    if let Some(bytes) = source.read_bytes(&full) {
                        bundled.insert(full, Bytes::from(bytes));
                    }
                }
            }
        }
        Ok(Self::Bundled(bundled))
    }

    fn is_dir(&self, dir: &str, rel_file: &str) -> bool {
        let Some(clean_rel) = sanitize_subpath(rel_file) else {
            return false;
        };
        if clean_rel.is_empty() {
            return true;
        }
        match self {
            Self::Disk(root) => {
                let Some(clean_dir) = sanitize_subpath(dir) else {
                    return false;
                };
                root.join(clean_dir).join(clean_rel).is_dir()
            }
            Self::Bundled(map) => {
                let prefix = join_key(dir, &clean_rel);
                let slash = format!("{prefix}/");
                !map.contains_key(&prefix) && map.keys().any(|k| k.starts_with(&slash))
            }
        }
    }

    fn resolve_asset(&self, dir: &str, rel_file: &str) -> Option<ResolvedAsset> {
        let clean_dir = sanitize_subpath(dir)?;
        let clean_rel = sanitize_subpath(rel_file)?;
        if clean_rel.is_empty() || is_hidden_static_path(&clean_rel) {
            return None;
        }
        match self {
            Self::Disk(root) => {
                let base_dir = root.join(&clean_dir);
                let target = base_dir.join(&clean_rel);
                // Prevent symlink escape outside the declared static directory.
                let canon_base = base_dir.canonicalize().ok()?;
                let canon_target = target.canonicalize().ok()?;
                if !canon_target.starts_with(&canon_base) {
                    return None;
                }
                let meta = std::fs::metadata(&canon_target).ok()?;
                if !meta.is_file() {
                    return None;
                }
                let len = meta.len();
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                if len <= SMALL_FILE_THRESHOLD {
                    let bytes = std::fs::read(&canon_target).ok()?;
                    let etag = cached_disk_etag(&canon_target, len, mtime_ns, &bytes);
                    Some(ResolvedAsset::InMemory {
                        bytes: Bytes::from(bytes),
                        etag: Some(etag),
                    })
                } else {
                    let etag = format!("W/\"{:x}-{:x}\"", len, mtime_ns);
                    Some(ResolvedAsset::LargeDisk {
                        path: canon_target,
                        len,
                        etag,
                    })
                }
            }
            Self::Bundled(map) => {
                let key = join_key(&clean_dir, &clean_rel);
                map.get(&key)
                    .cloned()
                    .map(|bytes| ResolvedAsset::InMemory { bytes, etag: None })
            }
        }
    }
}

fn read_disk_slice(path: &Path, start: usize, len: usize) -> Option<Bytes> {
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(start as u64)).ok()?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).ok()?;
    Some(Bytes::from(buf))
}

/// Serves a `StaticRequest` against `assets` with MIME detection, strong SHA-256 `ETag`,
/// `If-None-Match` (`304`), `Range` (`206`), `HEAD`, directory `index`, `spa_fallback`,
/// and chunked streaming for large disk-backed files (`> 2 MiB`).
pub fn serve_static_asset(
    assets: &StaticAssetSource,
    req: StaticRequest,
) -> PipelineResponse<StaticStreamBody> {
    if req.method != "GET" && req.method != "HEAD" {
        return problem_response(
            Problem::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "static files only accept GET and HEAD",
            )
            .header(header::ALLOW, "GET, HEAD"),
        );
    }

    if sanitize_subpath(&req.rest).is_none() || is_hidden_static_path(&req.rest) {
        return problem_response(Problem::new(StatusCode::NOT_FOUND, "not found"));
    }

    let mut candidate = req.rest.clone();
    if candidate.is_empty() || candidate.ends_with('/') {
        candidate.push_str(&req.index);
    } else if assets.is_dir(&req.dir, &candidate) {
        candidate = format!("{candidate}/{}", req.index);
    }

    let resolved = assets
        .resolve_asset(&req.dir, &candidate)
        .map(|asset| (candidate, asset))
        .or_else(|| {
            let fallback = req.spa_fallback.as_ref()?;
            let asset = assets.resolve_asset(&req.dir, fallback)?;
            Some((fallback.clone(), asset))
        });

    let Some((served_path, asset)) = resolved else {
        return problem_response(Problem::new(
            StatusCode::NOT_FOUND,
            format!("/{} not found", req.rest),
        ));
    };

    let (etag, total_len) = match &asset {
        ResolvedAsset::InMemory { bytes: b, etag } => (
            etag.clone().unwrap_or_else(|| compute_etag(b)),
            b.len() as u64,
        ),
        ResolvedAsset::LargeDisk { len, etag, .. } => (etag.clone(), *len),
    };
    let content_type = guess_mime(&served_path);

    if if_none_match_matches(&req.headers, &etag) {
        let mut builder = http::Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, &etag)
            .header("x-content-type-options", "nosniff");
        if let Some(ref cc) = req.cache_control
            && let Ok(v) = HeaderValue::from_str(cc)
        {
            builder = builder.header(header::CACHE_CONTROL, v);
        }
        return builder.body(Body::Empty).unwrap();
    }

    let is_head = req.method == "HEAD";

    // Handle single-range byte requests (`Range: bytes=start-end`) honoring `If-Range`
    // (RFC 9110 §13.1.5 requires strong validators for `If-Range`).
    let apply_range = match req.headers.get(header::IF_RANGE) {
        Some(cond) => {
            !etag.starts_with("W/")
                && cond
                    .to_str()
                    .ok()
                    .is_some_and(|s| !s.trim().starts_with("W/") && s.trim() == etag)
        }
        None => true,
    };

    if apply_range
        && let Some(range_hdr) = req.headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some(parsed) = parse_byte_range(range_hdr, total_len)
    {
        return match parsed {
            Ok((start, end)) => {
                let slice_len = end - start + 1;
                let body = if is_head {
                    Body::Empty
                } else {
                    match &asset {
                        ResolvedAsset::InMemory { bytes: b, .. } => {
                            Body::Bytes(b.slice((start as usize)..=(end as usize)))
                        }
                        ResolvedAsset::LargeDisk { path, .. } => {
                            if slice_len <= SMALL_FILE_THRESHOLD {
                                let Some(chunk) =
                                    read_disk_slice(path, start as usize, slice_len as usize)
                                else {
                                    return problem_response(Problem::new(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "failed reading static asset range",
                                    ));
                                };
                                Body::Bytes(chunk)
                            } else {
                                Body::Host(StaticStreamBody::DiskFile {
                                    path: path.clone(),
                                    start,
                                    len: slice_len,
                                })
                            }
                        }
                    }
                };
                let mut builder = http::Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::CONTENT_LENGTH, slice_len.to_string())
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{total_len}"),
                    )
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::ETAG, &etag)
                    .header("x-content-type-options", "nosniff");
                if let Some(ref cc) = req.cache_control
                    && let Ok(v) = HeaderValue::from_str(cc)
                {
                    builder = builder.header(header::CACHE_CONTROL, v);
                }
                builder.body(body).unwrap()
            }
            Err(()) => http::Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
                .body(Body::Empty)
                .unwrap(),
        };
    }

    let body = if is_head || total_len == 0 {
        Body::Empty
    } else {
        match asset {
            ResolvedAsset::InMemory { bytes: b, .. } => Body::Bytes(b),
            ResolvedAsset::LargeDisk { path, len, .. } => Body::Host(StaticStreamBody::DiskFile {
                path,
                start: 0,
                len,
            }),
        }
    };

    let mut builder = http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, total_len.to_string())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, &etag)
        .header("x-content-type-options", "nosniff");

    if let Some(ref cc) = req.cache_control
        && let Ok(v) = HeaderValue::from_str(cc)
    {
        builder = builder.header(header::CACHE_CONTROL, v);
    }

    builder.body(body).unwrap()
}

fn normalize_rel(p: &str) -> String {
    p.trim_start_matches("./")
        .trim_matches('/')
        .replace('\\', "/")
}

fn join_key(dir: &str, rel: &str) -> String {
    let d = dir.trim_matches('/');
    let r = rel.trim_matches('/');
    if d.is_empty() || d == "." {
        r.to_string()
    } else if r.is_empty() {
        d.to_string()
    } else {
        format!("{d}/{r}")
    }
}

/// Validates and normalizes a relative path, rejecting `..`, root prefixes, backslashes, and NULs.
fn sanitize_subpath(raw: &str) -> Option<String> {
    if raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str()?;
                if s == "." {
                    continue;
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

fn compute_etag(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(34);
    hex.push('"');
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex.push('"');
    hex
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let etag_opaque = etag.strip_prefix("W/").unwrap_or(etag);
    for val in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for item in s.split(',') {
            let trimmed = item.trim();
            if trimmed == "*" {
                return true;
            }
            let item_opaque = trimmed.strip_prefix("W/").unwrap_or(trimmed);
            if item_opaque == etag_opaque {
                return true;
            }
        }
    }
    false
}

/// Parses a single `bytes=start-end` / `bytes=start-` / `bytes=-suffix` header.
/// Returns `None` if not a single byte range (so caller serves `200 OK`),
/// `Some(Ok((start, end)))` for a valid range, or `Some(Err(()))` for unsatisfiable (`416`).
fn parse_byte_range(raw: &str, total: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (left, right) = spec.split_once('-')?;
    if total == 0 {
        return Some(Err(()));
    }
    if left.is_empty() {
        let suffix: u64 = right.parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = total.saturating_sub(suffix);
        Some(Ok((start, total - 1)))
    } else {
        let start: u64 = left.parse().ok()?;
        if start >= total {
            return Some(Err(()));
        }
        let end = if right.is_empty() {
            total - 1
        } else {
            let parsed_end: u64 = right.parse().ok()?;
            if parsed_end < start {
                return Some(Err(()));
            }
            parsed_end.min(total - 1)
        };
        Some(Ok((start, end)))
    }
}

fn guess_mime(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}
