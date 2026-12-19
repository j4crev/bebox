//! Object storage abstraction (`ObjectStore`), `BBXBK01` integrity/AEAD envelope,
//! pure-Rust AWS Signature V4 S3/R2 client, local filesystem store, and deterministic
//! fault-injecting `SimObjectStore` for `bebox-sim`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bebox_core::{BackupConfig, BlobBucketConfig};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use sha2::{Digest, Sha256};

use crate::outbound::{HttpsClient, build_https_client};

const ENVELOPE_MAGIC: &[u8; 7] = b"BBXBK01";
const FLAG_ENCRYPTED: u8 = 0x01;

/// Derives a 32-byte ChaCha20-Poly1305 key from a 64-char hex string or arbitrary passphrase.
pub fn derive_encryption_key(raw: &str) -> [u8; 32] {
    let trimmed = raw.trim();
    if trimmed.len() == 64
        && let Some(decoded) = decode_hex_32(trimmed)
    {
        return decoded;
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Wraps `plaintext` inside a verified `BBXBK01` envelope (SHA-256 + optional ChaCha20-Poly1305 AEAD).
pub fn encode_envelope(
    plaintext: &[u8],
    key: Option<&[u8; 32]>,
    nonce_bytes: [u8; 12],
) -> Result<Vec<u8>, String> {
    let sha = Sha256::digest(plaintext);
    let flags = if key.is_some() { FLAG_ENCRYPTED } else { 0u8 };

    let mut header = Vec::with_capacity(40);
    header.extend_from_slice(ENVELOPE_MAGIC);
    header.push(flags);
    header.extend_from_slice(&sha);

    if let Some(k) = key {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, k)
            .map_err(|_| "failed to initialize ChaCha20-Poly1305 key".to_string())?;
        let aead_key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = plaintext.to_vec();
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(&header), &mut buf)
            .map_err(|_| "AEAD encryption failed".to_string())?;
        let mut out = Vec::with_capacity(header.len() + 12 + buf.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(header.len() + plaintext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(plaintext);
        Ok(out)
    }
}

/// Unwraps and cryptographically verifies a `BBXBK01` envelope.
pub fn decode_envelope(blob: &[u8], key: Option<&[u8; 32]>) -> Result<Vec<u8>, String> {
    if blob.len() < 40 || &blob[..7] != ENVELOPE_MAGIC {
        return Err("invalid backup envelope magic (expected BBXBK01)".to_string());
    }
    let header = &blob[..40];
    let flags = blob[7];
    let expected_sha = &blob[8..40];
    let encrypted = (flags & FLAG_ENCRYPTED) != 0;

    let plaintext = if encrypted {
        let k = key.ok_or_else(|| {
            "backup blob is encrypted, but no `[backup].encryption_key` was provided".to_string()
        })?;
        if blob.len() < 40 + 12 + 16 {
            return Err("truncated encrypted backup envelope".to_string());
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&blob[40..52]);
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, k)
            .map_err(|_| "failed to initialize ChaCha20-Poly1305 key".to_string())?;
        let aead_key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = blob[52..].to_vec();
        let plain = aead_key
            .open_in_place(nonce, Aad::from(header), &mut buf)
            .map_err(|_| {
                "backup decryption failed (wrong key or tampered ciphertext)".to_string()
            })?;
        plain.to_vec()
    } else if key.is_some() {
        return Err(
            "backup blob is unencrypted, but `[backup].encryption_key` is configured".to_string(),
        );
    } else {
        blob[40..].to_vec()
    };

    let actual_sha = Sha256::digest(&plaintext);
    if actual_sha.as_slice() != expected_sha {
        return Err("backup integrity check failed: SHA-256 mismatch".to_string());
    }
    Ok(plaintext)
}

/// Object payload paired with its optional persisted MIME `content_type`.
pub type StoredObject = (Vec<u8>, Option<String>);

/// Transport-agnostic object storage backend used by `BackupManager`, `bebox restore`,
/// and first-class `[blobs.<name>]` storage.
pub trait ObjectStore: Send + Sync {
    fn put(&self, key: &str, body: Vec<u8>) -> Result<(), String>;
    /// Stores an object together with an optional MIME `content_type`.
    fn put_with_content_type(
        &self,
        key: &str,
        body: Vec<u8>,
        _content_type: Option<&str>,
    ) -> Result<(), String> {
        self.put(key, body)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String>;
    /// Reads an object together with its persisted MIME `content_type`, if recorded.
    fn get_with_content_type(&self, key: &str) -> Result<Option<StoredObject>, String> {
        Ok(self.get(key)?.map(|b| (b, None)))
    }
    /// Returns the object byte length if present without transferring the full payload.
    fn head(&self, key: &str) -> Result<Option<u64>, String> {
        Ok(self.get(key)?.map(|b| b.len() as u64))
    }
    /// Returns `(size, content_type)` if the object exists without transferring the full payload.
    fn head_with_content_type(&self, key: &str) -> Result<Option<(u64, Option<String>)>, String> {
        Ok(self.head(key)?.map(|s| (s, None)))
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>, String>;
    fn delete(&self, key: &str) -> Result<(), String>;

    /// Optional AWS SigV4 presigned URL (`GET` or `PUT`) for direct client upload/download.
    fn presign_url(
        &self,
        _method: &str,
        _key: &str,
        _expires_in_secs: u64,
        _unix_secs: u64,
    ) -> Result<String, String> {
        Err("presigned URLs require an S3/R2 bucket or `[blobs.<name>].public_url`".to_string())
    }
}

/// Constructs an [`ObjectStore`] for a `[blobs.<name>]` bucket.
///
/// In simulation mode (`sim_mode == true`), returns an isolated in-memory [`SimObjectStore`].
pub fn build_blob_store(
    name: &str,
    cfg: &BlobBucketConfig,
    project_root: Option<&Path>,
    sim_mode: bool,
) -> Result<Arc<dyn ObjectStore>, String> {
    if sim_mode {
        return Ok(Arc::new(SimObjectStore::with_bucket_name(name)));
    }
    if let Some(ep) = cfg.endpoint.as_deref()
        && let Some(raw_path) = ep.trim().strip_prefix("file://")
    {
        let mut base = PathBuf::from(raw_path);
        if !base.is_absolute()
            && let Some(root) = project_root
        {
            base = root.join(base);
        }
        if let Some(b) = cfg.bucket.as_deref().filter(|s| !s.trim().is_empty()) {
            base = base.join(b.trim());
        }
        return Ok(Arc::new(LocalFsObjectStore::new_with_public_url(
            base,
            cfg.public_url.clone(),
        )?));
    }
    if let Some(bucket) = cfg.bucket.as_deref().filter(|s| !s.trim().is_empty()) {
        return Ok(Arc::new(S3ObjectStore::from_blob_config(
            name, bucket, cfg,
        )?));
    }
    let rel_dir = cfg
        .dir
        .clone()
        .unwrap_or_else(|| format!("data/blobs/{name}"));
    let mut base = PathBuf::from(rel_dir);
    if !base.is_absolute()
        && let Some(root) = project_root
    {
        base = root.join(base);
    }
    Ok(Arc::new(LocalFsObjectStore::new_with_public_url(
        base,
        cfg.public_url.clone(),
    )?))
}

/// Constructs an [`ObjectStore`] from a [`BackupConfig`] (`file://` local store or S3/R2 SigV4).
pub fn build_object_store(
    cfg: &BackupConfig,
    project_root: Option<&Path>,
) -> Result<Arc<dyn ObjectStore>, String> {
    if let Some(ep) = cfg.endpoint.as_deref()
        && let Some(raw_path) = ep.trim().strip_prefix("file://")
    {
        let mut base = PathBuf::from(raw_path);
        if !base.is_absolute()
            && let Some(root) = project_root
        {
            base = root.join(base);
        }
        if !cfg.bucket.trim().is_empty() {
            base = base.join(cfg.bucket.trim());
        }
        return Ok(Arc::new(LocalFsObjectStore::new(base)?));
    }
    Ok(Arc::new(S3ObjectStore::from_config(cfg)?))
}

/// Local filesystem / NFS `ObjectStore` (`endpoint = "file:///path"` or `[blobs.<name>].dir`).
pub struct LocalFsObjectStore {
    root: PathBuf,
    canon_root: PathBuf,
    public_url: Option<String>,
    presign_secret: [u8; 32],
}

impl LocalFsObjectStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, String> {
        Self::new_with_public_url(root, None)
    }

    pub fn new_with_public_url(
        root: impl Into<PathBuf>,
        public_url: Option<String>,
    ) -> Result<Self, String> {
        use ring::rand::SecureRandom;
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|e| {
            format!(
                "failed to create object store dir `{}`: {e}",
                root.display()
            )
        })?;
        let canon_root = std::fs::canonicalize(&root).map_err(|e| {
            format!(
                "failed to canonicalize object store dir `{}`: {e}",
                root.display()
            )
        })?;
        let mut presign_secret = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut presign_secret)
            .map_err(|_| "CSPRNG failure initializing local presign key".to_string())?;
        Ok(Self {
            root,
            canon_root,
            public_url,
            presign_secret,
        })
    }

    fn key_path(&self, key: &str) -> Result<PathBuf, String> {
        let clean = key.trim_start_matches('/');
        if clean.is_empty() || clean.contains('\0') || clean.contains('\\') {
            return Err(format!("invalid object key `{key}`"));
        }
        let mut p = self.root.clone();
        for seg in clean.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(format!("unsafe object key segment in `{key}`"));
            }
            p.push(seg);
        }
        // Reject symlinks escaping `canon_root` for the target or any existing ancestor.
        let mut check = p.as_path();
        loop {
            if check.exists() || check.symlink_metadata().is_ok() {
                let canon = std::fs::canonicalize(check)
                    .map_err(|e| format!("failed to resolve object path for `{key}`: {e}"))?;
                if !canon.starts_with(&self.canon_root) {
                    return Err(format!("object key `{key}` escapes storage root"));
                }
                break;
            }
            match check.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => check = parent,
                _ => break,
            }
        }
        Ok(p)
    }

    fn meta_path(&self, key: &str) -> Result<PathBuf, String> {
        let clean = key.trim_start_matches('/');
        if clean.is_empty() || clean.contains('\0') || clean.contains('\\') {
            return Err(format!("invalid object key `{key}`"));
        }
        let mut p = self.root.join(".bebox_meta");
        for seg in clean.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(format!("unsafe object key segment in `{key}`"));
            }
            p.push(seg);
        }
        Ok(p)
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn put(&self, key: &str, body: Vec<u8>) -> Result<(), String> {
        self.put_with_content_type(key, body, None)
    }

    fn put_with_content_type(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), String> {
        use std::io::Write;
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let target = self.key_path(key)?;
        let parent = target
            .parent()
            .ok_or_else(|| format!("invalid object key parent for `{key}`"))?;
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create parent dir `{}`: {e}", parent.display()))?;
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|e| format!("failed to resolve parent dir `{}`: {e}", parent.display()))?;
        if !canon_parent.starts_with(&self.canon_root) {
            return Err(format!("object key `{key}` escapes storage root"));
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(".bebox_tmp_{}_{ns}_{seq}", std::process::id()));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("failed creating `{}`: {e}", tmp.display()))?;
        if let Err(e) = f.write_all(&body).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("failed writing `{}`: {e}", tmp.display()));
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp, &target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "failed renaming `{}` -> `{}`: {e}",
                tmp.display(),
                target.display()
            ));
        }

        let meta_target = self.meta_path(key)?;
        if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(mp) = meta_target.parent() {
                std::fs::create_dir_all(mp)
                    .map_err(|e| format!("failed creating meta dir `{}`: {e}", mp.display()))?;
                let meta_tmp =
                    mp.join(format!(".bebox_meta_tmp_{}_{ns}_{seq}", std::process::id()));
                std::fs::write(&meta_tmp, ct.as_bytes())
                    .map_err(|e| format!("failed writing meta `{}`: {e}", meta_tmp.display()))?;
                if let Err(e) = std::fs::rename(&meta_tmp, &meta_target) {
                    let _ = std::fs::remove_file(&meta_tmp);
                    return Err(format!(
                        "failed renaming meta `{}` -> `{}`: {e}",
                        meta_tmp.display(),
                        meta_target.display()
                    ));
                }
            }
        } else {
            let _ = std::fs::remove_file(&meta_target);
        }
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let target = self.key_path(key)?;
        match std::fs::read(&target) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("failed reading `{}`: {e}", target.display())),
        }
    }

    fn get_with_content_type(&self, key: &str) -> Result<Option<StoredObject>, String> {
        let Some(bytes) = self.get(key)? else {
            return Ok(None);
        };
        let meta_target = self.meta_path(key)?;
        let ct = std::fs::read_to_string(&meta_target)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Some((bytes, ct)))
    }

    fn head(&self, key: &str) -> Result<Option<u64>, String> {
        let target = self.key_path(key)?;
        match std::fs::metadata(&target) {
            Ok(meta) => Ok(Some(meta.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("failed stating `{}`: {e}", target.display())),
        }
    }

    fn head_with_content_type(&self, key: &str) -> Result<Option<(u64, Option<String>)>, String> {
        let Some(size) = self.head(key)? else {
            return Ok(None);
        };
        let meta_target = self.meta_path(key)?;
        let ct = std::fs::read_to_string(&meta_target)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Some((size, ct)))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let norm_prefix = prefix.trim_start_matches('/');
        let mut out = Vec::new();
        collect_local_keys(&self.root, &self.root, norm_prefix, &mut out)?;
        out.sort();
        Ok(out)
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let target = self.key_path(key)?;
        if let Ok(meta_target) = self.meta_path(key) {
            let _ = std::fs::remove_file(&meta_target);
        }
        match std::fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("failed deleting `{}`: {e}", target.display())),
        }
    }

    fn presign_url(
        &self,
        method: &str,
        key: &str,
        expires_in_secs: u64,
        unix_secs: u64,
    ) -> Result<String, String> {
        let Some(ref base) = self.public_url else {
            return Err(
                "local blob bucket has no `public_url`; configure S3/R2 or `[blobs.<name>].public_url` to presign URLs"
                    .to_string(),
            );
        };
        let encoded_key = encode_s3_path(key);
        let exp = unix_secs.saturating_add(expires_in_secs);
        let upper_method = method.to_ascii_uppercase();
        let canonical = format!("{upper_method}\n{encoded_key}\n{exp}");
        let sig = hex_lower(&hmac_sha256(&self.presign_secret, canonical.as_bytes()));
        Ok(format!(
            "{}/{encoded_key}?method={}&expires={exp}&sig={sig}",
            base.trim_end_matches('/'),
            encode_uri_component(&upper_method)
        ))
    }
}

fn collect_local_keys(
    root: &Path,
    dir: &Path,
    prefix: &str,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "failed reading backup dir `{}`: {e}",
                dir.display()
            ));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            if dir == root && path.file_name().is_some_and(|n| n == ".bebox_meta") {
                continue;
            }
            collect_local_keys(root, &path, prefix, out)?;
        } else if let Ok(rel) = path.strip_prefix(root) {
            let key = rel.to_string_lossy().replace('\\', "/");
            if !key.ends_with(".bebox_tmp") && key.starts_with(prefix) {
                out.push(key);
            }
        }
    }
    Ok(())
}

/// Deterministic in-memory [`ObjectStore`] with outage & tamper fault injection for `bebox-sim`.
#[derive(Clone, Default)]
pub struct SimObjectStore {
    bucket_name: String,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    content_types: Arc<Mutex<BTreeMap<String, String>>>,
    offline: Arc<AtomicBool>,
    fail_next_puts: Arc<AtomicUsize>,
    put_count: Arc<AtomicUsize>,
}

impl SimObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_bucket_name(name: impl Into<String>) -> Self {
        Self {
            bucket_name: name.into(),
            ..Self::default()
        }
    }

    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    pub fn set_fail_next_puts(&self, count: usize) {
        self.fail_next_puts.store(count, Ordering::SeqCst);
    }

    pub fn put_count(&self) -> usize {
        self.put_count.load(Ordering::SeqCst)
    }

    pub fn keys(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }

    pub fn get_raw(&self, key: &str) -> Option<Vec<u8>> {
        self.objects.lock().unwrap().get(key).cloned()
    }

    /// Flips one byte in an uploaded object to verify integrity & AEAD tamper rejection.
    pub fn tamper_byte(&self, key: &str, offset: usize) -> bool {
        let mut map = self.objects.lock().unwrap();
        if let Some(buf) = map.get_mut(key)
            && offset < buf.len()
        {
            buf[offset] ^= 0xFF;
            return true;
        }
        false
    }
}

impl ObjectStore for SimObjectStore {
    fn put(&self, key: &str, body: Vec<u8>) -> Result<(), String> {
        self.put_with_content_type(key, body, None)
    }

    fn put_with_content_type(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), String> {
        if self.offline.load(Ordering::SeqCst) {
            return Err("SimObjectStore: simulated 503 Service Unavailable".to_string());
        }
        let mut rem = self.fail_next_puts.load(Ordering::SeqCst);
        while rem > 0 {
            match self.fail_next_puts.compare_exchange_weak(
                rem,
                rem - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Err("SimObjectStore: injected transient PUT failure".to_string()),
                Err(cur) => rem = cur,
            }
        }
        self.put_count.fetch_add(1, Ordering::SeqCst);
        let k = key.trim_start_matches('/').to_string();
        self.objects.lock().unwrap().insert(k.clone(), body);
        let mut cts = self.content_types.lock().unwrap();
        if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
            cts.insert(k, ct.to_string());
        } else {
            cts.remove(&k);
        }
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        if self.offline.load(Ordering::SeqCst) {
            return Err("SimObjectStore: simulated 503 Service Unavailable".to_string());
        }
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(key.trim_start_matches('/'))
            .cloned())
    }

    fn get_with_content_type(&self, key: &str) -> Result<Option<StoredObject>, String> {
        let Some(bytes) = self.get(key)? else {
            return Ok(None);
        };
        let ct = self
            .content_types
            .lock()
            .unwrap()
            .get(key.trim_start_matches('/'))
            .cloned();
        Ok(Some((bytes, ct)))
    }

    fn head(&self, key: &str) -> Result<Option<u64>, String> {
        if self.offline.load(Ordering::SeqCst) {
            return Err("SimObjectStore: simulated 503 Service Unavailable".to_string());
        }
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(key.trim_start_matches('/'))
            .map(|v| v.len() as u64))
    }

    fn head_with_content_type(&self, key: &str) -> Result<Option<(u64, Option<String>)>, String> {
        let Some(size) = self.head(key)? else {
            return Ok(None);
        };
        let ct = self
            .content_types
            .lock()
            .unwrap()
            .get(key.trim_start_matches('/'))
            .cloned();
        Ok(Some((size, ct)))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        if self.offline.load(Ordering::SeqCst) {
            return Err("SimObjectStore: simulated 503 Service Unavailable".to_string());
        }
        let p = prefix.trim_start_matches('/');
        Ok(self
            .objects
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(p))
            .cloned()
            .collect())
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        if self.offline.load(Ordering::SeqCst) {
            return Err("SimObjectStore: simulated 503 Service Unavailable".to_string());
        }
        let k = key.trim_start_matches('/');
        self.objects.lock().unwrap().remove(k);
        self.content_types.lock().unwrap().remove(k);
        Ok(())
    }

    fn presign_url(
        &self,
        method: &str,
        key: &str,
        expires_in_secs: u64,
        unix_secs: u64,
    ) -> Result<String, String> {
        let bucket = if self.bucket_name.is_empty() {
            "sim"
        } else {
            self.bucket_name.as_str()
        };
        let uri = format!("/{}/{}", encode_uri_component(bucket), encode_s3_path(key));
        Ok(presign_sigv4_url(
            "https",
            &method.to_ascii_uppercase(),
            "sim-blobs.local",
            &uri,
            "auto",
            "SIM_ACCESS_KEY",
            "SIM_SECRET_KEY",
            None,
            unix_secs,
            expires_in_secs,
        ))
    }
}

/// Pure-Rust AWS Signature V4 S3/R2/MinIO/Tigris client over `bebox`'s existing `HttpsClient`.
pub struct S3ObjectStore {
    endpoint: String,
    bucket: String,
    region: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    path_style: bool,
    client: HttpsClient,
}

type S3RawResponse = (u16, BTreeMap<String, String>, Vec<u8>);

fn shared_s3_client() -> Result<HttpsClient, String> {
    static CLIENT: std::sync::OnceLock<Mutex<Option<HttpsClient>>> = std::sync::OnceLock::new();
    let slot = CLIENT.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *guard {
        return Ok(existing.clone());
    }
    let created = build_https_client(&[], false)?;
    *guard = Some(created.clone());
    Ok(created)
}

impl S3ObjectStore {
    pub fn from_blob_config(
        name: &str,
        bucket: &str,
        cfg: &BlobBucketConfig,
    ) -> Result<Self, String> {
        let access_key_id = cfg
            .access_key_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("`[blobs.{name}].access_key_id` is required for S3/R2"))?;
        let secret_access_key = cfg
            .secret_access_key
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("`[blobs.{name}].secret_access_key` is required for S3/R2"))?;
        let region = cfg.region.trim().to_string();
        let endpoint = cfg
            .endpoint
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let path_style = cfg
            .force_path_style
            .unwrap_or_else(|| cfg.endpoint.is_some());
        Ok(Self {
            endpoint,
            bucket: bucket.trim().to_string(),
            region,
            access_key_id,
            secret_access_key,
            session_token: cfg.session_token.clone().filter(|s| !s.is_empty()),
            path_style,
            client: shared_s3_client()?,
        })
    }

    pub fn from_config(cfg: &BackupConfig) -> Result<Self, String> {
        let access_key_id = cfg
            .access_key_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "`[backup].access_key_id` is required for S3/R2".to_string())?;
        let secret_access_key = cfg
            .secret_access_key
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "`[backup].secret_access_key` is required for S3/R2".to_string())?;
        if cfg.bucket.trim().is_empty() {
            return Err("`[backup].bucket` cannot be empty".to_string());
        }
        Ok(Self {
            endpoint: cfg.effective_endpoint(),
            bucket: cfg.bucket.trim().to_string(),
            region: cfg.region.trim().to_string(),
            access_key_id,
            secret_access_key,
            session_token: cfg.session_token.clone().filter(|s| !s.is_empty()),
            path_style: cfg.use_path_style(),
            client: shared_s3_client()?,
        })
    }

    fn build_url_and_host(
        &self,
        key: Option<&str>,
        query: Option<&str>,
    ) -> Result<(String, String, String), String> {
        let (scheme, authority) = self
            .endpoint
            .split_once("://")
            .ok_or_else(|| format!("invalid S3 endpoint `{}`", self.endpoint))?;
        let authority = authority.trim_end_matches('/');
        let encoded_key = key.map(encode_s3_path).unwrap_or_default();

        let (host, canonical_uri) = if self.path_style {
            let uri = if encoded_key.is_empty() {
                format!("/{}", encode_uri_component(&self.bucket))
            } else {
                format!("/{}/{}", encode_uri_component(&self.bucket), encoded_key)
            };
            (authority.to_string(), uri)
        } else {
            let host = format!("{}.{authority}", self.bucket);
            let uri = if encoded_key.is_empty() {
                "/".to_string()
            } else {
                format!("/{encoded_key}")
            };
            (host, uri)
        };

        let url = match query {
            Some(q) if !q.is_empty() => format!("{scheme}://{host}{canonical_uri}?{q}"),
            _ => format!("{scheme}://{host}{canonical_uri}"),
        };
        Ok((url, host, canonical_uri))
    }

    fn send_signed(
        &self,
        method: &str,
        key: Option<&str>,
        canonical_query: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), String> {
        let (status, _, bytes) = self.send_signed_raw(method, key, canonical_query, body)?;
        Ok((status, bytes))
    }

    fn send_signed_raw(
        &self,
        method: &str,
        key: Option<&str>,
        canonical_query: &str,
        body: Vec<u8>,
    ) -> Result<S3RawResponse, String> {
        self.send_signed_raw_with_content_type(method, key, canonical_query, body, None)
    }

    fn send_signed_raw_with_content_type(
        &self,
        method: &str,
        key: Option<&str>,
        canonical_query: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<S3RawResponse, String> {
        let (url, host, canonical_uri) = self.build_url_and_host(key, Some(canonical_query))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ct_clean = content_type.map(str::trim).filter(|s| !s.is_empty());
        let signed = sign_sigv4_with_content_type(
            method,
            &host,
            &canonical_uri,
            canonical_query,
            &body,
            &self.region,
            &self.access_key_id,
            &self.secret_access_key,
            self.session_token.as_deref(),
            ct_clean,
            now_secs,
        );

        let mut req_builder = http::Request::builder()
            .method(method)
            .uri(&url)
            .header("host", &host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_hash)
            .header("authorization", &signed.authorization);
        if let Some(ct) = ct_clean {
            req_builder = req_builder.header("content-type", ct);
        }
        if let Some(ref tok) = self.session_token {
            req_builder = req_builder.header("x-amz-security-token", tok);
        }
        let req = req_builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| format!("failed to build S3 HTTP request: {e}"))?;

        let client = self.client.clone();
        let fut = async move {
            let resp =
                tokio::time::timeout(std::time::Duration::from_secs(30), client.request(req))
                    .await
                    .map_err(|_| "S3 HTTP request timed out".to_string())?
                    .map_err(|e| format!("S3 HTTP request failed: {e}"))?;
            let status = resp.status().as_u16();
            let mut resp_headers = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(s) = v.to_str() {
                    resp_headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                }
            }
            let collected = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                http_body_util::Limited::new(resp.into_body(), 64 * 1024 * 1024).collect(),
            )
            .await
            .map_err(|_| "S3 response body read timed out".to_string())?
            .map_err(|e| format!("failed reading S3 response body: {e}"))?;
            Ok::<_, String>((status, resp_headers, collected.to_bytes().to_vec()))
        };

        run_s3_fut(fut)
    }
}

fn run_s3_fut<F: std::future::Future<Output = Result<T, String>> + Send, T: Send>(
    fut: F,
) -> Result<T, String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            // Avoid blocking the single-threaded Tokio driver waiting on itself.
            std::thread::scope(|s| {
                s.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| format!("failed to build tokio runtime for S3 call: {e}"))?
                        .block_on(fut)
                })
                .join()
                .unwrap_or_else(|_| Err("S3 worker thread panicked".to_string()))
            })
        }
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build tokio runtime for S3 call: {e}"))?
            .block_on(fut)
    }
}

impl ObjectStore for S3ObjectStore {
    fn put(&self, key: &str, body: Vec<u8>) -> Result<(), String> {
        self.put_with_content_type(key, body, None)
    }

    fn put_with_content_type(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), String> {
        let (status, _, resp_body) =
            self.send_signed_raw_with_content_type("PUT", Some(key), "", body, content_type)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!(
                "S3 PUT `{key}` failed (HTTP {status}): {}",
                String::from_utf8_lossy(&resp_body)
            ))
        }
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.get_with_content_type(key)?.map(|(b, _)| b))
    }

    fn get_with_content_type(&self, key: &str) -> Result<Option<StoredObject>, String> {
        let (status, headers, resp_body) =
            self.send_signed_raw("GET", Some(key), "", Vec::new())?;
        if status == 404 {
            return Ok(None);
        }
        if (200..300).contains(&status) {
            Ok(Some((resp_body, headers.get("content-type").cloned())))
        } else {
            Err(format!(
                "S3 GET `{key}` failed (HTTP {status}): {}",
                String::from_utf8_lossy(&resp_body)
            ))
        }
    }

    fn head(&self, key: &str) -> Result<Option<u64>, String> {
        Ok(self.head_with_content_type(key)?.map(|(s, _)| s))
    }

    fn head_with_content_type(&self, key: &str) -> Result<Option<(u64, Option<String>)>, String> {
        let (status, headers, resp_body) =
            self.send_signed_raw("HEAD", Some(key), "", Vec::new())?;
        if status == 404 {
            return Ok(None);
        }
        if (200..300).contains(&status) {
            let len = headers
                .get("content-length")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            Ok(Some((len, headers.get("content-type").cloned())))
        } else {
            Err(format!(
                "S3 HEAD `{key}` failed (HTTP {status}): {}",
                String::from_utf8_lossy(&resp_body)
            ))
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut all_keys = Vec::new();
        let mut token: Option<String> = None;
        let norm_prefix = prefix.trim_start_matches('/');

        loop {
            let mut params = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), norm_prefix.to_string()),
            ];
            if let Some(ref t) = token {
                params.push(("continuation-token".to_string(), t.clone()));
            }
            params.sort_by(|a, b| a.0.cmp(&b.0));
            let query = params
                .iter()
                .map(|(k, v)| format!("{}={}", encode_uri_component(k), encode_uri_component(v)))
                .collect::<Vec<_>>()
                .join("&");

            let (status, resp_body) = self.send_signed("GET", None, &query, Vec::new())?;
            if !(200..300).contains(&status) {
                return Err(format!(
                    "S3 ListObjectsV2 `{prefix}` failed (HTTP {status}): {}",
                    String::from_utf8_lossy(&resp_body)
                ));
            }
            let xml = String::from_utf8_lossy(&resp_body);
            for block in extract_xml_blocks(&xml, "Contents") {
                all_keys.extend(extract_xml_tags(block, "Key"));
            }
            let truncated = extract_xml_tags(&xml, "IsTruncated")
                .first()
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if !truncated {
                break;
            }
            token = extract_xml_tags(&xml, "NextContinuationToken")
                .into_iter()
                .next();
            if token.is_none() {
                break;
            }
        }
        all_keys.sort();
        Ok(all_keys)
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let (status, resp_body) = self.send_signed("DELETE", Some(key), "", Vec::new())?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(format!(
                "S3 DELETE `{key}` failed (HTTP {status}): {}",
                String::from_utf8_lossy(&resp_body)
            ))
        }
    }

    fn presign_url(
        &self,
        method: &str,
        key: &str,
        expires_in_secs: u64,
        unix_secs: u64,
    ) -> Result<String, String> {
        let (_, host, canonical_uri) = self.build_url_and_host(Some(key), None)?;
        let scheme = self
            .endpoint
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("https");
        Ok(presign_sigv4_url(
            scheme,
            &method.to_ascii_uppercase(),
            &host,
            &canonical_uri,
            &self.region,
            &self.access_key_id,
            &self.secret_access_key,
            self.session_token.as_deref(),
            unix_secs,
            expires_in_secs,
        ))
    }
}

/// Computes an AWS Signature Version 4 query-string presigned URL (`UNSIGNED-PAYLOAD`)
/// compatible with AWS S3, Cloudflare R2, MinIO, and Tigris.
#[allow(clippy::too_many_arguments)]
pub fn presign_sigv4_url(
    scheme: &str,
    method: &str,
    host: &str,
    canonical_uri: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    unix_secs: u64,
    expires_in_secs: u64,
) -> String {
    let (date_stamp, amz_date) = format_amz_timestamps(unix_secs);
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let credential = format!("{access_key_id}/{credential_scope}");
    let expires_str = expires_in_secs.clamp(1, 7 * 86_400).to_string();

    let mut query_params = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", expires_str),
        ("X-Amz-SignedHeaders", "host".to_string()),
    ];
    if let Some(tok) = session_token {
        query_params.push(("X-Amz-Security-Token", tok.to_string()));
    }
    query_params.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{}={}", encode_uri_component(k), encode_uri_component(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{}\n", host.trim());
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    );
    let canonical_req_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!("{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}")
}

pub(crate) struct SigV4Headers {
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_sigv4(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    body: &[u8],
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    unix_secs: u64,
) -> SigV4Headers {
    sign_sigv4_with_content_type(
        method,
        host,
        canonical_uri,
        canonical_query,
        body,
        region,
        access_key_id,
        secret_access_key,
        session_token,
        None,
        unix_secs,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_sigv4_with_content_type(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    body: &[u8],
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    content_type: Option<&str>,
    unix_secs: u64,
) -> SigV4Headers {
    let (date_stamp, amz_date) = format_amz_timestamps(unix_secs);
    let payload_hash = hex_lower(&Sha256::digest(body));

    let mut headers = vec![
        ("host", host.to_string()),
        ("x-amz-content-sha256", payload_hash.clone()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(ct) = content_type {
        headers.push(("content-type", ct.to_string()));
    }
    if let Some(tok) = session_token {
        headers.push(("x-amz-security-token", tok.to_string()));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_headers: String = headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers: String = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_req_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SigV4Headers {
        amz_date,
        payload_hash,
        authorization,
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn encode_s3_path(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(encode_uri_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

fn extract_xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        out.push(&after_open[..end]);
        rest = &after_open[end + close.len()..];
    }
    out
}

fn extract_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    extract_xml_blocks(xml, tag)
        .into_iter()
        .map(unescape_xml)
        .collect()
}

fn unescape_xml(s: &str) -> String {
    // Unescape `&amp;` LAST so `&amp;lt;` becomes `&lt;` rather than `<`.
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Formats `unix_secs` into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
    (date_stamp, amz_date)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_plain_encrypted_and_tamper_detection() {
        let payload = b"hello bebox pitr backup!";
        let plain_blob = encode_envelope(payload, None, [0u8; 12]).unwrap();
        assert_eq!(decode_envelope(&plain_blob, None).unwrap(), payload);

        // Tampering plaintext fails SHA-256 verification.
        let mut bad_plain = plain_blob.clone();
        let last = bad_plain.len() - 1;
        bad_plain[last] ^= 0x01;
        assert!(decode_envelope(&bad_plain, None).is_err());

        // Encrypted AEAD roundtrip.
        let key = derive_encryption_key("super-secret-backup-key");
        let wrong_key = derive_encryption_key("wrong-key");
        let enc_blob = encode_envelope(payload, Some(&key), [7u8; 12]).unwrap();
        assert_eq!(decode_envelope(&enc_blob, Some(&key)).unwrap(), payload);
        assert!(decode_envelope(&enc_blob, None).is_err());
        assert!(decode_envelope(&enc_blob, Some(&wrong_key)).is_err());

        // Tampering ciphertext fails AEAD verification.
        let mut bad_enc = enc_blob.clone();
        let last = bad_enc.len() - 1;
        bad_enc[last] ^= 0x80;
        assert!(decode_envelope(&bad_enc, Some(&key)).is_err());
    }

    #[test]
    fn sigv4_produces_deterministic_signature_and_headers() {
        let s = sign_sigv4(
            "PUT",
            "example.r2.cloudflarestorage.com",
            "/my-bucket/prod/manifest.json",
            "",
            br#"{"ok":true}"#,
            "auto",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            None,
            1_700_000_000,
        );
        assert_eq!(s.amz_date, "20231114T221320Z");
        assert!(s.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20231114/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(
            s.authorization.rsplit("Signature=").next().unwrap().len(),
            64
        );
    }

    #[test]
    fn xml_key_extraction_handles_list_objects_v2() {
        let xml = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>prod/manifest.json</Key></Contents><Contents><Key>prod/wal/a&amp;b.wal</Key></Contents></ListBucketResult>"#;
        let keys = extract_xml_tags(xml, "Key");
        assert_eq!(keys, vec!["prod/manifest.json", "prod/wal/a&b.wal"]);
    }

    #[test]
    fn sigv4_presigned_url_is_deterministic_and_well_formed() {
        let url = presign_sigv4_url(
            "https",
            "GET",
            "example.r2.cloudflarestorage.com",
            "/uploads/avatars/u1.png",
            "auto",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            Some("TOKEN123"),
            1_700_000_000,
            600,
        );
        assert!(
            url.starts_with("https://example.r2.cloudflarestorage.com/uploads/avatars/u1.png?")
        );
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-Credential=AKIAEXAMPLE%2F20231114%2Fauto%2Fs3%2Faws4_request"));
        assert!(url.contains("X-Amz-Date=20231114T221320Z"));
        assert!(url.contains("X-Amz-Expires=600"));
        assert!(url.contains("X-Amz-Security-Token=TOKEN123"));
        assert!(url.contains("X-Amz-SignedHeaders=host"));
        let sig = url.rsplit("X-Amz-Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn content_type_persists_in_local_fs_and_sim_stores_and_list_hides_meta() {
        let dir = crate::backup::create_private_temp_dir(&std::env::temp_dir(), "blob-ct").unwrap();
        let fs_store = LocalFsObjectStore::new(dir.path()).unwrap();
        fs_store
            .put_with_content_type(
                "docs/a.bin",
                b"hello".to_vec(),
                Some("application/vnd.custom+bin"),
            )
            .unwrap();
        let (bytes, ct) = fs_store
            .get_with_content_type("docs/a.bin")
            .unwrap()
            .unwrap();
        assert_eq!(bytes, b"hello");
        assert_eq!(ct.as_deref(), Some("application/vnd.custom+bin"));
        let (sz, head_ct) = fs_store
            .head_with_content_type("docs/a.bin")
            .unwrap()
            .unwrap();
        assert_eq!(sz, 5);
        assert_eq!(head_ct.as_deref(), Some("application/vnd.custom+bin"));
        assert_eq!(fs_store.list("").unwrap(), vec!["docs/a.bin"]);
        // Overwriting without content_type clears the stale sidecar.
        fs_store
            .put_with_content_type("docs/a.bin", b"world".to_vec(), None)
            .unwrap();
        assert_eq!(
            fs_store
                .get_with_content_type("docs/a.bin")
                .unwrap()
                .unwrap()
                .1,
            None
        );
        fs_store
            .put_with_content_type("docs/b.bin", b"x".to_vec(), Some("image/webp"))
            .unwrap();
        fs_store.delete("docs/b.bin").unwrap();
        assert!(!fs_store.meta_path("docs/b.bin").unwrap().exists());

        let sim = SimObjectStore::new();
        sim.put_with_content_type("k", b"123".to_vec(), Some("text/csv"))
            .unwrap();
        assert_eq!(
            sim.get_with_content_type("k")
                .unwrap()
                .unwrap()
                .1
                .as_deref(),
            Some("text/csv")
        );
        assert_eq!(
            sim.head_with_content_type("k").unwrap().unwrap(),
            (3, Some("text/csv".to_string()))
        );
        sim.delete("k").unwrap();
        assert!(sim.get_with_content_type("k").unwrap().is_none());
    }

    #[test]
    fn sigv4_signs_content_type_when_present() {
        let s = sign_sigv4_with_content_type(
            "PUT",
            "example.r2.cloudflarestorage.com",
            "/my-bucket/file.bin",
            "",
            b"abc",
            "auto",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            None,
            Some("image/webp"),
            1_700_000_000,
        );
        assert!(
            s.authorization
                .contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date")
        );
    }
}
