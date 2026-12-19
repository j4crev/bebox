//! Continuous S3/R2 WAL & snapshot streaming, Point-in-Time Recovery (PITR),
//! cold-boot auto-restore, and local snapshot branching across `SystemDb`,
//! `[state]` (`dimedb`), and `[sql]` (`rodedb`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bebox_core::config::{CompiledBebox, ProjectSource, resolve_project_path};
use bebox_core::{BackupConfig, SystemDb, SystemWalFrame};
#[cfg(feature = "state")]
use dimedb::Options;
#[cfg(feature = "sql")]
use dimedb::disk::Dir;
#[cfg(feature = "state")]
use dimedb::disk::FileDir;
#[cfg(feature = "state")]
use dimedb_wasm::WasmConfig;
#[cfg(feature = "state")]
use dimedb_wasm::dynamic::DynamicEngine;
use serde::{Deserialize, Serialize};

use crate::engine::{BeboxEngine, StateWalFrame, run_blocking_io};
use crate::object_store::{
    ObjectStore, build_object_store, decode_envelope, derive_encryption_key, encode_envelope,
};
use crate::sql_bridge::{AppSql, SqlWalFrame};

const MANIFEST_FILE: &str = "manifest.json";

/// Catalog of base snapshots and incremental WAL segments stored at `<prefix>/manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u32,
    pub app_name: String,
    pub updated_at_ms: u64,
    pub snapshots: Vec<SnapshotMeta>,
}

/// Metadata for one consistent multi-engine base snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub snap_id: String,
    pub created_at_ms: u64,
    pub cartridge_version: u64,
    pub encrypted: bool,
    pub system_seq: u64,
    pub state_seq: Option<u64>,
    pub state_format: Option<String>,
    /// File chunks uploaded for `state_format == "dir-chunks"` (streaming backup).
    #[serde(default)]
    pub state_files: Vec<DirFileMeta>,
    pub sql_seq: Option<u64>,
    #[serde(default)]
    pub wal_segments: Vec<WalSegmentMeta>,
}

/// Metadata for one streamed `[state]` directory file stored as bounded chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirFileMeta {
    pub name: String,
    pub size: u64,
    pub chunk_count: u32,
}

#[cfg(feature = "state")]
const BACKUP_STREAM_CHUNK_BYTES: usize = 8 << 20; // 8 MiB max chunk in RAM

#[cfg(feature = "state")]
fn is_safe_archive_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != ".."
}

#[cfg(feature = "state")]
fn upload_dir_chunked<F>(
    dir: &Path,
    snap_prefix: &str,
    store: &dyn ObjectStore,
    encryption_key: Option<&[u8; 32]>,
    mut next_nonce: F,
) -> Result<Vec<DirFileMeta>, String>
where
    F: FnMut() -> [u8; 12],
{
    use std::io::Read as _;

    let mut names = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed reading backup dir `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "LOCK" {
                continue;
            }
            names.push(name);
        }
    }
    names.sort();

    let mut buf = vec![0u8; BACKUP_STREAM_CHUNK_BYTES];
    let mut metas = Vec::with_capacity(names.len());
    for (file_idx, name) in names.into_iter().enumerate() {
        let path = dir.join(&name);
        let mut f = std::fs::File::open(&path)
            .map_err(|e| format!("failed opening `{}`: {e}", path.display()))?;
        let mut total_bytes = 0u64;
        let mut chunk_idx = 0u32;
        loop {
            let mut filled = 0usize;
            while filled < buf.len() {
                let n = f
                    .read(&mut buf[filled..])
                    .map_err(|e| format!("failed reading `{}`: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 && chunk_idx > 0 {
                break;
            }
            let env = encode_envelope(&buf[..filled], encryption_key, next_nonce())?;
            store.put(
                &format!("{snap_prefix}/state-files/{file_idx}/{chunk_idx}.bin"),
                env,
            )?;
            total_bytes = total_bytes.saturating_add(filled as u64);
            chunk_idx = chunk_idx
                .checked_add(1)
                .ok_or_else(|| format!("backup file `{name}` exceeded chunk count limit"))?;
            if filled < buf.len() {
                break;
            }
        }
        metas.push(DirFileMeta {
            name,
            size: total_bytes,
            chunk_count: chunk_idx,
        });
    }
    Ok(metas)
}

#[cfg(feature = "state")]
fn download_dir_chunked(
    files: &[DirFileMeta],
    snap_prefix: &str,
    dest: &Path,
    store: &dyn ObjectStore,
    encryption_key: Option<&[u8; 32]>,
) -> Result<(), String> {
    use std::io::Write as _;

    std::fs::create_dir_all(dest)
        .map_err(|e| format!("failed creating `{}`: {e}", dest.display()))?;
    for (file_idx, meta) in files.iter().enumerate() {
        if !is_safe_archive_filename(&meta.name) {
            return Err(format!(
                "unsafe file name `{}` in chunked backup manifest",
                meta.name
            ));
        }
        let target = dest.join(&meta.name);
        let mut out = std::fs::File::create(&target)
            .map_err(|e| format!("failed creating `{}`: {e}", target.display()))?;
        let mut written = 0u64;
        for chunk_idx in 0..meta.chunk_count {
            let key = format!("{snap_prefix}/state-files/{file_idx}/{chunk_idx}.bin");
            let blob = store
                .get(&key)?
                .ok_or_else(|| format!("missing backup chunk `{key}`"))?;
            let plain = decode_envelope(&blob, encryption_key)?;
            out.write_all(&plain)
                .map_err(|e| format!("failed writing `{}`: {e}", target.display()))?;
            written = written.saturating_add(plain.len() as u64);
        }
        out.sync_all()
            .map_err(|e| format!("failed syncing `{}`: {e}", target.display()))?;
        if written != meta.size {
            return Err(format!(
                "backup file `{}` size mismatch: expected {}, got {written}",
                meta.name, meta.size
            ));
        }
    }
    Ok(())
}

/// Metadata for one uploaded incremental WAL segment attached to a base snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalSegmentMeta {
    pub engine: String,
    pub key: String,
    pub min_seq: u64,
    pub max_seq: u64,
    pub min_time_ms: u64,
    pub max_time_ms: u64,
    pub frame_count: usize,
}

/// Live backup streamer status surfaced by `GET /_bebox/backup/status` and `bebox backup status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatus {
    pub enabled: bool,
    pub is_leader: bool,
    pub prefix: String,
    pub encrypted: bool,
    pub active_snap_id: Option<String>,
    pub last_snapshot_at_ms: u64,
    pub last_wal_flush_at_ms: u64,
    pub total_snapshots: usize,
    pub total_wal_segments: usize,
    pub earliest_pitr_ms: Option<u64>,
    pub latest_pitr_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Summary of work performed in one backup tick.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupTickReport {
    pub snapshot_taken: bool,
    pub wal_segments_uploaded: usize,
    pub pruned_snapshots: usize,
}

/// Result summary returned by [`restore_to_fs`] and [`restore_to_sim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub snap_id: String,
    pub snapshot_created_at_ms: u64,
    pub target_time_ms: Option<u64>,
    pub system_wal_replayed: usize,
    pub state_wal_replayed: usize,
    pub sql_wal_replayed: usize,
}

/// Binary directory archive magic for online `dimedb` directory snapshots (`BBXDIR01`).
#[cfg(feature = "state")]
const DIR_ARCHIVE_MAGIC: &[u8; 8] = b"BBXDIR01";

/// Compact serializable directory archive for online `dimedb` directory snapshots.
/// Encodes as compact little-endian binary (`BBXDIR01`) and still decodes legacy JSON archives.
#[cfg(feature = "state")]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirArchive {
    files: Vec<(String, Vec<u8>)>,
}

#[cfg(feature = "state")]
impl DirArchive {
    #[cfg(test)]
    fn encode_binary(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
        let count = u32::try_from(files.len())
            .map_err(|_| "too many files in backup dir archive".to_string())?;
        let total = 8usize.saturating_add(4).saturating_add(
            files
                .iter()
                .map(|(n, b)| 4usize + n.len() + 8 + b.len())
                .sum::<usize>(),
        );
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(DIR_ARCHIVE_MAGIC);
        out.extend_from_slice(&count.to_le_bytes());
        for (name, bytes) in files {
            let nlen = u32::try_from(name.len())
                .map_err(|_| format!("backup file name too long: `{name}`"))?;
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }

    fn decode_binary(bytes: &[u8]) -> Result<Self, String> {
        let mut pos = DIR_ARCHIVE_MAGIC.len();
        let read_u32 = |buf: &[u8], p: &mut usize| -> Result<u32, String> {
            let end = p
                .checked_add(4)
                .ok_or_else(|| "truncated dir archive".to_string())?;
            let slice = buf
                .get(*p..end)
                .ok_or_else(|| "truncated dir archive".to_string())?;
            *p = end;
            Ok(u32::from_le_bytes(slice.try_into().unwrap()))
        };
        let read_u64 = |buf: &[u8], p: &mut usize| -> Result<u64, String> {
            let end = p
                .checked_add(8)
                .ok_or_else(|| "truncated dir archive".to_string())?;
            let slice = buf
                .get(*p..end)
                .ok_or_else(|| "truncated dir archive".to_string())?;
            *p = end;
            Ok(u64::from_le_bytes(slice.try_into().unwrap()))
        };
        let count = read_u32(bytes, &mut pos)? as usize;
        let mut files = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let nlen = read_u32(bytes, &mut pos)? as usize;
            let nend = pos
                .checked_add(nlen)
                .ok_or_else(|| "truncated dir archive filename".to_string())?;
            let name_bytes = bytes
                .get(pos..nend)
                .ok_or_else(|| "truncated dir archive filename".to_string())?;
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| "non-UTF-8 filename in dir archive".to_string())?
                .to_string();
            pos = nend;

            let dlen_u64 = read_u64(bytes, &mut pos)?;
            let dlen = usize::try_from(dlen_u64)
                .map_err(|_| "dir archive file entry exceeds platform memory".to_string())?;
            let dend = pos
                .checked_add(dlen)
                .ok_or_else(|| "truncated dir archive payload".to_string())?;
            let data = bytes
                .get(pos..dend)
                .ok_or_else(|| "truncated dir archive payload".to_string())?
                .to_vec();
            pos = dend;
            files.push((name, data));
        }
        if pos != bytes.len() {
            return Err("trailing bytes in binary dir archive".to_string());
        }
        Ok(Self { files })
    }

    #[cfg(test)]
    fn pack_dir(dir: &Path) -> Result<Vec<u8>, String> {
        let mut files = Vec::new();
        let entries = std::fs::read_dir(dir)
            .map_err(|e| format!("failed reading backup dir `{}`: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "LOCK" {
                    continue;
                }
                let bytes = std::fs::read(&path)
                    .map_err(|e| format!("failed reading `{}`: {e}", path.display()))?;
                files.push((name, bytes));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Self::encode_binary(&files)
    }

    fn unpack_dir(bytes: &[u8], dest: &Path) -> Result<(), String> {
        let archive: Self = if bytes.starts_with(DIR_ARCHIVE_MAGIC) {
            Self::decode_binary(bytes)?
        } else {
            serde_json::from_slice(bytes).map_err(|e| format!("invalid dir archive: {e}"))?
        };
        std::fs::create_dir_all(dest)
            .map_err(|e| format!("failed creating `{}`: {e}", dest.display()))?;
        for (name, content) in archive.files {
            if name.is_empty()
                || name.contains('/')
                || name.contains('\\')
                || name.contains('\0')
                || name == "."
                || name == ".."
            {
                return Err(format!("unsafe file name `{name}` in backup archive"));
            }
            let target = dest.join(&name);
            std::fs::write(&target, content)
                .map_err(|e| format!("failed writing `{}`: {e}", target.display()))?;
        }
        Ok(())
    }
}

struct ManagerState {
    manifest: BackupManifest,
    last_snapshot_at_ms: u64,
    last_wal_flush_at_ms: u64,
    last_error: Option<String>,
    snap_seq: u64,
}

/// Leader-guarded continuous backup & WAL streaming manager for a live [`BeboxEngine`].
pub struct BackupManager {
    engine: Arc<BeboxEngine>,
    cfg: BackupConfig,
    prefix: String,
    wal_interval_ms: u64,
    snapshot_interval_ms: u64,
    encryption_key: Option<[u8; 32]>,
    store: Arc<dyn ObjectStore>,
    /// Serializes snapshot creation, WAL flushing, and manifest read-modify-write.
    op_lock: Mutex<()>,
    state: Mutex<ManagerState>,
}

fn max_snap_seq(manifest: &BackupManifest) -> u64 {
    manifest
        .snapshots
        .iter()
        .filter_map(|s| s.snap_id.rsplit('_').next()?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        .max(manifest.snapshots.len() as u64)
}

pub(crate) fn create_private_temp_dir(parent: &Path, label: &str) -> Result<TempDirGuard, String> {
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating temp parent `{}`: {e}", parent.display()))?;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = parent.join(format!(".bebox-{label}-{}-{ns}-{seq}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => return Ok(TempDirGuard(path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed creating temp dir `{}`: {e}",
                    path.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temp dir under `{}`",
        parent.display()
    ))
}

pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl BackupManager {
    /// Creates a [`BackupManager`] wired to `store` and enables incremental WAL capture on `engine`.
    pub fn new(
        engine: Arc<BeboxEngine>,
        cfg: BackupConfig,
        store: Arc<dyn ObjectStore>,
    ) -> Result<Arc<Self>, String> {
        let wal_interval_ms = cfg.wal_interval_ms()?;
        let snapshot_interval_ms = cfg.snapshot_interval_ms()?;
        let app_name = engine.compiled().app.name.clone();
        let prefix = cfg.effective_prefix(&app_name);
        let encryption_key = cfg
            .encryption_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(derive_encryption_key);

        // Adopt any existing manifest from the object store (e.g. after restart or Raft failover).
        // Only treat `Ok(None)` as a fresh empty manifest; fail closed on transient store errors
        // or corrupt JSON so prior backup history is never silently orphaned/overwritten.
        let manifest_key = format!("{prefix}/{MANIFEST_FILE}");
        let manifest = match store.get(&manifest_key) {
            Ok(Some(bytes)) => serde_json::from_slice::<BackupManifest>(&bytes)
                .map_err(|e| format!("corrupt backup manifest `{manifest_key}`: {e}"))?,
            Ok(None) => BackupManifest {
                version: 1,
                app_name,
                updated_at_ms: 0,
                snapshots: Vec::new(),
            },
            Err(e) => {
                return Err(format!(
                    "failed loading backup manifest `{manifest_key}`: {e}"
                ));
            }
        };

        engine.enable_backup_wal_capture();

        let last_snap = manifest
            .snapshots
            .last()
            .map(|s| s.created_at_ms)
            .unwrap_or(0);
        let snap_seq = max_snap_seq(&manifest);

        Ok(Arc::new(Self {
            engine,
            cfg,
            prefix,
            wal_interval_ms,
            snapshot_interval_ms,
            encryption_key,
            store,
            op_lock: Mutex::new(()),
            state: Mutex::new(ManagerState {
                manifest,
                last_snapshot_at_ms: last_snap,
                last_wal_flush_at_ms: last_snap,
                last_error: None,
                snap_seq,
            }),
        }))
    }

    /// Creates a [`BackupManager`] from `engine.compiled().backup` if configured and enabled.
    pub fn from_engine(engine: Arc<BeboxEngine>) -> Result<Option<Arc<Self>>, String> {
        let Some(cfg) = engine.compiled().backup.clone() else {
            return Ok(None);
        };
        if !cfg.enabled {
            return Ok(None);
        }
        let store = build_object_store(&cfg, engine.project_root())?;
        Ok(Some(Self::new(engine, cfg, store)?))
    }

    pub fn store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    fn next_nonce(&self, now_ms: u64) -> [u8; 12] {
        let r = self.engine.rng.next_u64();
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&((now_ms as u32).to_le_bytes()));
        nonce[4..12].copy_from_slice(&r.to_le_bytes());
        nonce
    }

    fn manifest_key(&self) -> String {
        format!("{}/{MANIFEST_FILE}", self.prefix)
    }

    /// Returns the current backup status snapshot.
    pub fn status(&self) -> BackupStatus {
        let st = self.state.lock().unwrap();
        let total_wal: usize = st
            .manifest
            .snapshots
            .iter()
            .map(|s| s.wal_segments.len())
            .sum();
        let earliest = st.manifest.snapshots.first().map(|s| s.created_at_ms);
        let latest = st.manifest.snapshots.last().map(|s| {
            s.wal_segments
                .iter()
                .map(|w| w.max_time_ms)
                .max()
                .unwrap_or(s.created_at_ms)
                .max(s.created_at_ms)
        });
        BackupStatus {
            enabled: self.cfg.enabled,
            is_leader: self.engine.is_cluster_leader(),
            prefix: self.prefix.clone(),
            encrypted: self.encryption_key.is_some(),
            active_snap_id: st.manifest.snapshots.last().map(|s| s.snap_id.clone()),
            last_snapshot_at_ms: st.last_snapshot_at_ms,
            last_wal_flush_at_ms: st.last_wal_flush_at_ms,
            total_snapshots: st.manifest.snapshots.len(),
            total_wal_segments: total_wal,
            earliest_pitr_ms: earliest,
            latest_pitr_ms: latest,
            last_error: st.last_error.clone(),
        }
    }

    /// Runs one deterministic backup tick (leader-only): takes a base snapshot if due,
    /// flushes incremental WAL segments if due, and prunes expired snapshots.
    pub fn tick_once(&self) -> Result<BackupTickReport, String> {
        if !self.cfg.enabled || !self.engine.is_cluster_leader() {
            return Ok(BackupTickReport::default());
        }

        let now_ms = self.engine.clock.now_ms();
        let (need_snap, need_wal) = {
            let st = self.state.lock().unwrap();
            let no_snap = st.manifest.snapshots.is_empty();
            let snap_due = no_snap
                || now_ms.saturating_sub(st.last_snapshot_at_ms) >= self.snapshot_interval_ms;
            let wal_due =
                !no_snap && now_ms.saturating_sub(st.last_wal_flush_at_ms) >= self.wal_interval_ms;
            (snap_due, wal_due)
        };

        let mut report = BackupTickReport::default();
        if need_snap {
            match self.take_snapshot_now() {
                Ok((_, pruned)) => {
                    report.snapshot_taken = true;
                    report.pruned_snapshots = pruned;
                }
                Err(e) => {
                    self.state.lock().unwrap().last_error = Some(e.clone());
                    return Err(e);
                }
            }
        } else if need_wal {
            match self.flush_wal_now() {
                Ok(n) => report.wal_segments_uploaded = n,
                Err(e) => {
                    self.state.lock().unwrap().last_error = Some(e.clone());
                    return Err(e);
                }
            }
        }
        Ok(report)
    }

    /// Takes an immediate consistent multi-engine base snapshot across `SystemDb`, `[state]`,
    /// and `[sql]`, updates `manifest.json`, and prunes snapshots outside `retention_days`.
    pub fn take_snapshot_now(&self) -> Result<(SnapshotMeta, usize), String> {
        let _op = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.take_snapshot_locked()
    }

    fn take_snapshot_locked(&self) -> Result<(SnapshotMeta, usize), String> {
        if !self.engine.is_cluster_leader() {
            return Err("backup snapshot may only run on the Raft leader".to_string());
        }

        // Refresh manifest from object store first in case a previous leader wrote newer entries.
        self.sync_manifest_from_store();

        // Flush pending WAL onto the previous snapshot (if any) before rotating to a new base snapshot.
        let has_prev = !self.state.lock().unwrap().manifest.snapshots.is_empty();
        if has_prev {
            self.flush_wal_locked()?;
        }

        let now_ms = self.engine.clock.now_ms();
        let snap_num = {
            let mut st = self.state.lock().unwrap();
            st.snap_seq = st.snap_seq.saturating_add(1);
            st.snap_seq
        };
        let snap_id = format!("snap_{now_ms:013}_{snap_num:04}");
        let snap_prefix = format!("{}/snapshots/{snap_id}", self.prefix);

        // 1. Export & upload `SystemDb` snapshot.
        let (sys_seq, sys_raw) = self.engine.system_db.export_snapshot_bytes();
        let sys_env = encode_envelope(
            &sys_raw,
            self.encryption_key.as_ref(),
            self.next_nonce(now_ms),
        )?;
        self.store
            .put(&format!("{snap_prefix}/system.snap.bin"), sys_env)?;

        // 2. Export & upload `[state]` (`dimedb`) snapshot if configured (streamed in bounded 8 MiB chunks).
        #[cfg(feature = "state")]
        let (state_seq, state_format, state_files) = if let Some(ref app_state) = self.engine.state
        {
            let seq = app_state.published_seq();
            let tmp_guard = create_private_temp_dir(&std::env::temp_dir(), "state-snap")?;
            let tmp_dir = tmp_guard.path().join("data");
            let used_dir_backup = self.engine.backup_state_dir(&tmp_dir)?;
            if used_dir_backup {
                let files = upload_dir_chunked(
                    &tmp_dir,
                    &snap_prefix,
                    &*self.store,
                    self.encryption_key.as_ref(),
                    || self.next_nonce(now_ms),
                )?;
                drop(tmp_guard);
                self.engine.prune_state_wal_history(seq);
                (Some(seq), Some("dir-chunks".to_string()), files)
            } else {
                drop(tmp_guard);
                let history = self.engine.snapshot_state_wal_history();
                let raw = serde_json::to_vec(&history).map_err(|e| e.to_string())?;
                let env =
                    encode_envelope(&raw, self.encryption_key.as_ref(), self.next_nonce(now_ms))?;
                self.store
                    .put(&format!("{snap_prefix}/state.cmdlog.bin"), env)?;
                (Some(seq), Some("cmdlog".to_string()), Vec::new())
            }
        } else {
            (None, None, Vec::new())
        };
        #[cfg(not(feature = "state"))]
        let (state_seq, state_format, state_files): (
            Option<u64>,
            Option<String>,
            Vec<DirFileMeta>,
        ) = (None, None, Vec::new());

        // 3. Export & upload `[sql]` (`rodedb`) consistent CoW snapshot if configured.
        let sql_seq = if let Some(ref app_sql) = self.engine.sql {
            let seq = app_sql.published_seq();
            let raw = run_blocking_io(|| app_sql.export_snapshot_bytes())?;
            let env = encode_envelope(&raw, self.encryption_key.as_ref(), self.next_nonce(now_ms))?;
            self.store
                .put(&format!("{snap_prefix}/sql.snap.bin"), env)?;
            Some(seq)
        } else {
            None
        };

        let meta = SnapshotMeta {
            snap_id: snap_id.clone(),
            created_at_ms: now_ms,
            cartridge_version: self.engine.active_version(),
            encrypted: self.encryption_key.is_some(),
            system_seq: sys_seq,
            state_seq,
            state_format,
            state_files,
            sql_seq,
            wal_segments: Vec::new(),
        };

        // Upload snapshot meta & clear already-captured WAL frames up to this snapshot's sequences.
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
        self.store
            .put(&format!("{snap_prefix}/meta.json"), meta_bytes)?;

        // Discard buffered WAL frames already covered by this base snapshot; retain any
        // concurrent frames committed after the snapshot sequence!
        let remaining_sys: Vec<SystemWalFrame> = self
            .engine
            .system_db
            .drain_wal_frames()
            .into_iter()
            .filter(|f| f.seq > sys_seq)
            .collect();
        self.engine.system_db.requeue_wal_frames(remaining_sys);

        if let Some(s_seq) = state_seq {
            let remaining_state: Vec<StateWalFrame> = self
                .engine
                .drain_state_wal()
                .into_iter()
                .filter(|f| f.seq > s_seq)
                .collect();
            self.engine.requeue_state_wal(remaining_state);
        }
        if let Some(q_seq) = sql_seq {
            let remaining_sql: Vec<SqlWalFrame> = self
                .engine
                .drain_sql_wal()
                .into_iter()
                .filter(|f| f.seq > q_seq)
                .collect();
            self.engine.requeue_sql_wal(remaining_sql);
        }

        // Update manifest & enforce retention window (always keeping at least the newest snapshot).
        let (manifest_bytes, pruned_keys, pruned_count) = {
            let mut st = self.state.lock().unwrap();
            st.manifest.version = 1;
            st.manifest.updated_at_ms = now_ms;
            st.manifest.snapshots.push(meta.clone());
            st.last_snapshot_at_ms = now_ms;
            st.last_wal_flush_at_ms = now_ms;
            st.last_error = None;

            let retention_ms = u64::from(self.cfg.retention_days).saturating_mul(86_400_000);
            let cutoff_ms = now_ms.saturating_sub(retention_ms);
            let mut to_delete_keys = Vec::new();
            let mut kept = Vec::new();
            let total = st.manifest.snapshots.len();
            for (idx, snap) in st.manifest.snapshots.drain(..).enumerate() {
                let is_newest = idx + 1 == total;
                if !is_newest && retention_ms > 0 && snap.created_at_ms < cutoff_ms {
                    let sp = format!("{}/snapshots/{}", self.prefix, snap.snap_id);
                    to_delete_keys.push(format!("{sp}/meta.json"));
                    to_delete_keys.push(format!("{sp}/system.snap.bin"));
                    to_delete_keys.push(format!("{sp}/state.dir.bin"));
                    to_delete_keys.push(format!("{sp}/state.cmdlog.bin"));
                    to_delete_keys.push(format!("{sp}/sql.snap.bin"));
                    for (file_idx, fmeta) in snap.state_files.iter().enumerate() {
                        for chunk_idx in 0..fmeta.chunk_count {
                            to_delete_keys
                                .push(format!("{sp}/state-files/{file_idx}/{chunk_idx}.bin"));
                        }
                    }
                    for w in &snap.wal_segments {
                        to_delete_keys.push(w.key.clone());
                    }
                } else {
                    kept.push(snap);
                }
            }
            let pruned = total.saturating_sub(kept.len());
            st.manifest.snapshots = kept;
            let bytes = serde_json::to_vec_pretty(&st.manifest).map_err(|e| e.to_string())?;
            (bytes, to_delete_keys, pruned)
        };

        self.store.put(&self.manifest_key(), manifest_bytes)?;
        for key in pruned_keys {
            let _ = self.store.delete(&key);
        }
        Ok((meta, pruned_count))
    }

    /// Flushes all pending incremental WAL frames for `SystemDb`, `[state]`, and `[sql]`
    /// onto the active base snapshot. Re-queues frames cleanly on transient S3/R2 errors.
    pub fn flush_wal_now(&self) -> Result<usize, String> {
        let _op = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.flush_wal_locked()
    }

    fn flush_wal_locked(&self) -> Result<usize, String> {
        if !self.engine.is_cluster_leader() {
            return Ok(0);
        }
        self.sync_manifest_from_store();

        let active_snap_id = {
            let st = self.state.lock().unwrap();
            st.manifest.snapshots.last().map(|s| s.snap_id.clone())
        };
        let Some(snap_id) = active_snap_id else {
            let _ = self.take_snapshot_locked()?;
            return Ok(0);
        };

        let now_ms = self.engine.clock.now_ms();
        let mut uploaded_metas = Vec::new();

        // 1. Flush `SystemDb` WAL frames.
        let sys_frames = self.engine.system_db.drain_wal_frames();
        if !sys_frames.is_empty() {
            let min_seq = sys_frames.first().map(|f| f.seq).unwrap_or(0);
            let max_seq = sys_frames.last().map(|f| f.seq).unwrap_or(0);
            let min_time = sys_frames.iter().map(|f| f.time_ms).min().unwrap_or(now_ms);
            let max_time = sys_frames.iter().map(|f| f.time_ms).max().unwrap_or(now_ms);
            let key = format!(
                "{}/wal/system/{snap_id}/{min_seq:016}-{max_seq:016}-{max_time:013}.wal",
                self.prefix
            );
            let raw = serde_json::to_vec(&sys_frames).map_err(|e| e.to_string())?;
            let env = encode_envelope(&raw, self.encryption_key.as_ref(), self.next_nonce(now_ms))?;
            if let Err(e) = self.store.put(&key, env) {
                self.engine.system_db.requeue_wal_frames(sys_frames);
                self.state.lock().unwrap().last_error = Some(e.clone());
                return Err(e);
            }
            uploaded_metas.push(WalSegmentMeta {
                engine: "system".to_string(),
                key,
                min_seq,
                max_seq,
                min_time_ms: min_time,
                max_time_ms: max_time,
                frame_count: sys_frames.len(),
            });
        }

        // 2. Flush `[state]` (`dimedb`) WAL frames.
        let state_frames = self.engine.drain_state_wal();
        if !state_frames.is_empty() {
            let min_seq = state_frames.first().map(|f| f.seq).unwrap_or(0);
            let max_seq = state_frames.last().map(|f| f.seq).unwrap_or(0);
            let min_time = state_frames
                .iter()
                .map(|f| f.time_ms)
                .min()
                .unwrap_or(now_ms);
            let max_time = state_frames
                .iter()
                .map(|f| f.time_ms)
                .max()
                .unwrap_or(now_ms);
            let key = format!(
                "{}/wal/state/{snap_id}/{min_seq:016}-{max_seq:016}-{max_time:013}.wal",
                self.prefix
            );
            let raw = serde_json::to_vec(&state_frames).map_err(|e| e.to_string())?;
            let env = encode_envelope(&raw, self.encryption_key.as_ref(), self.next_nonce(now_ms))?;
            if let Err(e) = self.store.put(&key, env) {
                self.engine.requeue_state_wal(state_frames);
                self.state.lock().unwrap().last_error = Some(e.clone());
                return Err(e);
            }
            uploaded_metas.push(WalSegmentMeta {
                engine: "state".to_string(),
                key,
                min_seq,
                max_seq,
                min_time_ms: min_time,
                max_time_ms: max_time,
                frame_count: state_frames.len(),
            });
        }

        // 3. Flush `[sql]` (`rodedb`) `RODERP01` WAL frames.
        let sql_frames = self.engine.drain_sql_wal();
        if !sql_frames.is_empty() {
            let min_seq = sql_frames.first().map(|f| f.seq).unwrap_or(0);
            let max_seq = sql_frames.last().map(|f| f.seq).unwrap_or(0);
            let min_time = sql_frames.iter().map(|f| f.time_ms).min().unwrap_or(now_ms);
            let max_time = sql_frames.iter().map(|f| f.time_ms).max().unwrap_or(now_ms);
            let key = format!(
                "{}/wal/sql/{snap_id}/{min_seq:016}-{max_seq:016}-{max_time:013}.wal",
                self.prefix
            );
            let raw = serde_json::to_vec(&sql_frames).map_err(|e| e.to_string())?;
            let env = encode_envelope(&raw, self.encryption_key.as_ref(), self.next_nonce(now_ms))?;
            if let Err(e) = self.store.put(&key, env) {
                self.engine.requeue_sql_wal(sql_frames);
                self.state.lock().unwrap().last_error = Some(e.clone());
                return Err(e);
            }
            uploaded_metas.push(WalSegmentMeta {
                engine: "sql".to_string(),
                key,
                min_seq,
                max_seq,
                min_time_ms: min_time,
                max_time_ms: max_time,
                frame_count: sql_frames.len(),
            });
        }

        let uploaded = uploaded_metas.len();
        let manifest_bytes_opt = {
            let mut st = self.state.lock().unwrap();
            st.last_wal_flush_at_ms = now_ms;
            st.last_error = None;
            if uploaded > 0 {
                if let Some(last) = st.manifest.snapshots.last_mut()
                    && last.snap_id == snap_id
                {
                    last.wal_segments.extend(uploaded_metas);
                }
                st.manifest.updated_at_ms = now_ms;
                Some(serde_json::to_vec_pretty(&st.manifest).map_err(|e| e.to_string())?)
            } else {
                None
            }
        };

        if let Some(bytes) = manifest_bytes_opt {
            self.store.put(&self.manifest_key(), bytes)?;
        }
        Ok(uploaded)
    }

    fn sync_manifest_from_store(&self) {
        if let Ok(Some(bytes)) = self.store.get(&self.manifest_key())
            && let Ok(remote) = serde_json::from_slice::<BackupManifest>(&bytes)
        {
            let mut st = self.state.lock().unwrap();
            let same_ts_changed = remote.updated_at_ms == st.manifest.updated_at_ms
                && (remote.snapshots.len() != st.manifest.snapshots.len()
                    || remote
                        .snapshots
                        .last()
                        .map(|s| (s.snap_id.as_str(), s.wal_segments.len()))
                        != st
                            .manifest
                            .snapshots
                            .last()
                            .map(|s| (s.snap_id.as_str(), s.wal_segments.len())));
            if remote.updated_at_ms > st.manifest.updated_at_ms || same_ts_changed {
                st.last_snapshot_at_ms = remote
                    .snapshots
                    .last()
                    .map(|s| s.created_at_ms)
                    .unwrap_or(st.last_snapshot_at_ms);
                st.snap_seq = st.snap_seq.max(max_snap_seq(&remote));
                st.manifest = remote;
            }
        }
    }
}

/// Spawns the production background Tokio backup streamer loop for `bebox serve` / `boxc`.
pub fn spawn_background_backup(
    manager: Arc<BackupManager>,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let interval = poll_interval.max(Duration::from_millis(250));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let mgr = Arc::clone(&manager);
            let res = tokio::task::spawn_blocking(move || mgr.tick_once()).await;
            if let Ok(Err(e)) = res {
                tracing::warn!(error = %e, "background backup tick failed (will retry)");
            }
        }
    })
}

/// Loads [`BackupManifest`] from `store` for `prefix`.
pub fn load_backup_manifest(
    store: &dyn ObjectStore,
    prefix: &str,
) -> Result<Option<BackupManifest>, String> {
    let key = format!("{}/{MANIFEST_FILE}", prefix.trim_matches('/'));
    let Some(bytes) = store.get(&key)? else {
        return Ok(None);
    };
    let manifest = serde_json::from_slice::<BackupManifest>(&bytes)
        .map_err(|e| format!("invalid backup manifest `{key}`: {e}"))?;
    Ok(Some(manifest))
}

/// Selects the latest base snapshot at or before `target_time_ms` (or latest overall if `None`).
fn select_snapshot(
    manifest: &BackupManifest,
    target_time_ms: Option<u64>,
) -> Result<&SnapshotMeta, String> {
    if manifest.snapshots.is_empty() {
        return Err("no backup snapshots found in manifest".to_string());
    }
    match target_time_ms {
        None => Ok(manifest.snapshots.last().unwrap()),
        Some(target) => manifest
            .snapshots
            .iter()
            .rev()
            .find(|s| s.created_at_ms <= target)
            .ok_or_else(|| {
                let earliest = manifest.snapshots.first().unwrap().created_at_ms;
                format!(
                    "no snapshot exists at or before target timestamp {target}ms (earliest recoverable snapshot is {earliest}ms)"
                )
            }),
    }
}

/// Restores `SystemDb`, `[state]`, and `[sql]` from `store` into real filesystem directories
/// for `compiled`, replaying incremental WAL segments up to `target_time_ms` (PITR).
///
/// Writes into temporary staging directories first and swaps into place atomically only after
/// all integrity/AEAD checks and WAL replays succeed.
#[allow(clippy::too_many_arguments)]
pub fn restore_to_fs(
    compiled: &CompiledBebox,
    source: &dyn ProjectSource,
    store: &dyn ObjectStore,
    prefix: &str,
    encryption_key: Option<&[u8; 32]>,
    target_time_ms: Option<u64>,
    out_root_override: Option<&Path>,
    force: bool,
) -> Result<RestoreReport, String> {
    let manifest = load_backup_manifest(store, prefix)?
        .ok_or_else(|| format!("no backup manifest found at `{prefix}/{MANIFEST_FILE}`"))?;
    let snap = select_snapshot(&manifest, target_time_ms)?;

    let resolve_dir = |rel: &str| -> PathBuf {
        if let Some(ov) = out_root_override {
            let p = Path::new(rel);
            if p.is_absolute() {
                ov.join(p.file_name().unwrap_or_default())
            } else {
                ov.join(p)
            }
        } else {
            resolve_project_path(source, rel)
        }
    };

    let base_rel = compiled
        .state_config
        .as_ref()
        .map(|c| c.dir.as_str())
        .or_else(|| compiled.sql_config.as_ref().map(|c| c.dir.as_str()))
        .unwrap_or("data");
    let target_sys_dir = resolve_dir(base_rel).join("__bebox_system");
    let target_state_dir = compiled.state_config.as_ref().map(|c| resolve_dir(&c.dir));
    let target_sql_dir = compiled.sql_config.as_ref().map(|c| resolve_dir(&c.dir));

    if !force {
        if dir_has_data(&target_sys_dir) {
            return Err(format!(
                "target system db dir `{}` is non-empty (pass `--force` to overwrite)",
                target_sys_dir.display()
            ));
        }
        if let Some(ref d) = target_state_dir
            && dir_has_data(d)
        {
            return Err(format!(
                "target [state] dir `{}` is non-empty (pass `--force` to overwrite)",
                d.display()
            ));
        }
        if let Some(ref d) = target_sql_dir
            && dir_has_data(d)
        {
            return Err(format!(
                "target [sql] dir `{}` is non-empty (pass `--force` to overwrite)",
                d.display()
            ));
        }
    }

    let stage_parent = target_sys_dir
        .parent()
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stage_guard = create_private_temp_dir(stage_parent, "restore")?;
    let stage_root = stage_guard.path();

    let stage_sys = stage_root.join("system");
    let stage_state = stage_root.join("state");
    let stage_sql = stage_root.join("sql");

    let snap_prefix = format!("{}/snapshots/{}", prefix.trim_matches('/'), snap.snap_id);

    // 1. Restore `SystemDb` + PITR WAL replay.
    let sys_wal_replayed = {
        let blob = store
            .get(&format!("{snap_prefix}/system.snap.bin"))?
            .ok_or_else(|| format!("missing `{snap_prefix}/system.snap.bin`"))?;
        let plain = decode_envelope(&blob, encryption_key)?;
        let sys_db = SystemDb::open(&stage_sys)?;
        sys_db.restore_snapshot_bytes(&plain)?;

        let mut replayed = 0usize;
        let mut last_seq = snap.system_seq;
        let mut segs: Vec<&WalSegmentMeta> = snap
            .wal_segments
            .iter()
            .filter(|w| w.engine == "system")
            .collect();
        segs.sort_by_key(|w| (w.min_seq, w.max_time_ms));
        for seg in segs {
            if let Some(target) = target_time_ms
                && seg.min_time_ms > target
            {
                continue;
            }
            let wblob = store
                .get(&seg.key)?
                .ok_or_else(|| format!("missing WAL segment `{}`", seg.key))?;
            let wplain = decode_envelope(&wblob, encryption_key)?;
            let frames: Vec<SystemWalFrame> = serde_json::from_slice(&wplain)
                .map_err(|e| format!("corrupt system WAL `{}`: {e}", seg.key))?;
            for f in frames {
                if f.seq <= last_seq {
                    continue;
                }
                if let Some(target) = target_time_ms
                    && f.time_ms > target
                {
                    continue;
                }
                sys_db.replay_wal_frame(&f.cmd_bytes)?;
                last_seq = f.seq;
                replayed += 1;
            }
        }
        drop(sys_db);
        replayed
    };

    // 2. Restore `[state]` (`dimedb`) + PITR WAL replay.
    #[cfg_attr(not(feature = "state"), allow(unused_mut))]
    let mut state_wal_replayed = 0usize;
    #[cfg(feature = "state")]
    if let (Some(schema), Some(state_seq)) = (&compiled.state_schema, snap.state_seq) {
        let fmt = snap.state_format.as_deref().unwrap_or("cmdlog");
        let base_cmds: Vec<StateWalFrame> = if fmt == "dir-chunks" {
            download_dir_chunked(
                &snap.state_files,
                &snap_prefix,
                &stage_state,
                store,
                encryption_key,
            )?;
            Vec::new()
        } else if fmt == "dir" {
            let blob = store
                .get(&format!("{snap_prefix}/state.dir.bin"))?
                .ok_or_else(|| format!("missing `{snap_prefix}/state.dir.bin`"))?;
            let plain = decode_envelope(&blob, encryption_key)?;
            DirArchive::unpack_dir(&plain, &stage_state)?;
            Vec::new()
        } else {
            std::fs::create_dir_all(&stage_state).map_err(|e| e.to_string())?;
            let blob = store
                .get(&format!("{snap_prefix}/state.cmdlog.bin"))?
                .ok_or_else(|| format!("missing `{snap_prefix}/state.cmdlog.bin`"))?;
            let plain = decode_envelope(&blob, encryption_key)?;
            serde_json::from_slice(&plain)
                .map_err(|e| format!("corrupt state cmdlog snapshot: {e}"))?
        };

        let fd = FileDir::open(&stage_state).map_err(|e| e.to_string())?;
        let opts = Options {
            abort_on_writer_panic: true,
            ..Options::default()
        };
        let dyn_eng = DynamicEngine::start_with_rules(
            fd,
            schema.clone(),
            compiled.state_rules_wasm.as_deref(),
            opts,
            WasmConfig::default(),
        )?;

        for f in base_cmds {
            if let Some(target) = target_time_ms
                && f.time_ms > target
            {
                continue;
            }
            let _ = dyn_eng.call_json(&f.command, f.request_id, &f.args)?;
        }

        let mut last_seq = state_seq;
        let mut segs: Vec<&WalSegmentMeta> = snap
            .wal_segments
            .iter()
            .filter(|w| w.engine == "state")
            .collect();
        segs.sort_by_key(|w| (w.min_seq, w.max_time_ms));
        for seg in segs {
            if let Some(target) = target_time_ms
                && seg.min_time_ms > target
            {
                continue;
            }
            let wblob = store
                .get(&seg.key)?
                .ok_or_else(|| format!("missing WAL segment `{}`", seg.key))?;
            let wplain = decode_envelope(&wblob, encryption_key)?;
            let frames: Vec<StateWalFrame> = serde_json::from_slice(&wplain)
                .map_err(|e| format!("corrupt state WAL `{}`: {e}", seg.key))?;
            for f in frames {
                if f.seq <= last_seq {
                    continue;
                }
                if let Some(target) = target_time_ms
                    && f.time_ms > target
                {
                    continue;
                }
                let _ = dyn_eng.call_json(&f.command, f.request_id, &f.args)?;
                last_seq = f.seq;
                state_wal_replayed += 1;
            }
        }
        drop(dyn_eng);
    }
    #[cfg(not(feature = "state"))]
    if snap.state_seq.is_some() {
        return Err(
            "backup contains [state] data, but bebox-runtime was built without the `state` feature"
                .to_string(),
        );
    }

    // 3. Restore `[sql]` (`rodedb`) + PITR WAL replay.
    let mut sql_wal_replayed = 0usize;
    if let (Some(sql_cfg), Some(sql_seq)) = (&compiled.sql_config, snap.sql_seq) {
        std::fs::create_dir_all(&stage_sql).map_err(|e| e.to_string())?;
        let blob = store
            .get(&format!("{snap_prefix}/sql.snap.bin"))?
            .ok_or_else(|| format!("missing `{snap_prefix}/sql.snap.bin`"))?;
        let plain = decode_envelope(&blob, encryption_key)?;
        let app_sql = AppSql::open_file(
            &stage_sql,
            sql_cfg.memory_limit_mb,
            compiled.sql_schema_sql.as_deref(),
        )?;
        let _ = app_sql.install_snapshot_bytes(&plain)?;

        let mut last_seq = sql_seq;
        let mut segs: Vec<&WalSegmentMeta> = snap
            .wal_segments
            .iter()
            .filter(|w| w.engine == "sql")
            .collect();
        segs.sort_by_key(|w| (w.min_seq, w.max_time_ms));
        for seg in segs {
            if let Some(target) = target_time_ms
                && seg.min_time_ms > target
            {
                continue;
            }
            let wblob = store
                .get(&seg.key)?
                .ok_or_else(|| format!("missing WAL segment `{}`", seg.key))?;
            let wplain = decode_envelope(&wblob, encryption_key)?;
            let frames: Vec<SqlWalFrame> = serde_json::from_slice(&wplain)
                .map_err(|e| format!("corrupt sql WAL `{}`: {e}", seg.key))?;
            for f in frames {
                if f.seq <= last_seq {
                    continue;
                }
                if let Some(target) = target_time_ms
                    && f.time_ms > target
                {
                    continue;
                }
                let _ = app_sql.apply_replication_frame(0, &f.frame)?;
                last_seq = f.seq;
                sql_wal_replayed += 1;
            }
        }
        drop(app_sql);
    }

    // 4. Swap verified staged directories into target paths.
    if let Some(ref dest) = target_state_dir
        && stage_state.exists()
    {
        replace_dir(&stage_state, dest)?;
    }
    if let Some(ref dest) = target_sql_dir
        && stage_sql.exists()
    {
        replace_dir(&stage_sql, dest)?;
    }
    replace_dir(&stage_sys, &target_sys_dir)?;
    drop(stage_guard);

    Ok(RestoreReport {
        snap_id: snap.snap_id.clone(),
        snapshot_created_at_ms: snap.created_at_ms,
        target_time_ms,
        system_wal_replayed: sys_wal_replayed,
        state_wal_replayed,
        sql_wal_replayed,
    })
}

/// Restores `SystemDb`, `[state]`, and `[sql]` directly into in-memory `SimDir`s for
/// deterministic `bebox-sim` PITR testing.
#[cfg(feature = "sql")]
#[allow(clippy::too_many_arguments)]
pub fn restore_to_sim<D, S>(
    compiled: &CompiledBebox,
    store: &dyn ObjectStore,
    prefix: &str,
    encryption_key: Option<&[u8; 32]>,
    target_time_ms: Option<u64>,
    state_dir: D,
    sys_dir: S,
    sql_dir: rodedb::SimDir,
) -> Result<RestoreReport, String>
where
    D: Dir + Clone + Send + Sync + 'static,
    D::File: Send,
    S: Dir + Clone + Send + Sync + 'static,
    S::File: Send,
{
    let manifest = load_backup_manifest(store, prefix)?
        .ok_or_else(|| format!("no backup manifest found at `{prefix}/{MANIFEST_FILE}`"))?;
    let snap = select_snapshot(&manifest, target_time_ms)?;
    let snap_prefix = format!("{}/snapshots/{}", prefix.trim_matches('/'), snap.snap_id);

    // 1. Restore `SystemDb`.
    let sys_wal_replayed = {
        let blob = store
            .get(&format!("{snap_prefix}/system.snap.bin"))?
            .ok_or_else(|| format!("missing `{snap_prefix}/system.snap.bin`"))?;
        let plain = decode_envelope(&blob, encryption_key)?;
        let sys_db = SystemDb::start(sys_dir)?;
        sys_db.restore_snapshot_bytes(&plain)?;

        let mut replayed = 0usize;
        let mut last_seq = snap.system_seq;
        let mut segs: Vec<&WalSegmentMeta> = snap
            .wal_segments
            .iter()
            .filter(|w| w.engine == "system")
            .collect();
        segs.sort_by_key(|w| (w.min_seq, w.max_time_ms));
        for seg in segs {
            if let Some(target) = target_time_ms
                && seg.min_time_ms > target
            {
                continue;
            }
            let wblob = store
                .get(&seg.key)?
                .ok_or_else(|| format!("missing WAL segment `{}`", seg.key))?;
            let wplain = decode_envelope(&wblob, encryption_key)?;
            let frames: Vec<SystemWalFrame> = serde_json::from_slice(&wplain)
                .map_err(|e| format!("corrupt system WAL `{}`: {e}", seg.key))?;
            for f in frames {
                if f.seq <= last_seq {
                    continue;
                }
                if let Some(target) = target_time_ms
                    && f.time_ms > target
                {
                    continue;
                }
                sys_db.replay_wal_frame(&f.cmd_bytes)?;
                last_seq = f.seq;
                replayed += 1;
            }
        }
        replayed
    };

    // 2. Restore `[state]` (`dimedb`).
    #[cfg_attr(not(feature = "state"), allow(unused_mut))]
    let mut state_wal_replayed = 0usize;
    #[cfg(feature = "state")]
    if let (Some(schema), Some(state_seq)) = (&compiled.state_schema, snap.state_seq) {
        let blob = store
            .get(&format!("{snap_prefix}/state.cmdlog.bin"))?
            .ok_or_else(|| format!("missing `{snap_prefix}/state.cmdlog.bin`"))?;
        let plain = decode_envelope(&blob, encryption_key)?;
        let base_cmds: Vec<StateWalFrame> = serde_json::from_slice(&plain)
            .map_err(|e| format!("corrupt state cmdlog snapshot: {e}"))?;

        let dyn_eng = DynamicEngine::start_with_rules(
            state_dir,
            schema.clone(),
            compiled.state_rules_wasm.as_deref(),
            Options {
                abort_on_writer_panic: true,
                ..Options::default()
            },
            WasmConfig::default(),
        )?;
        for f in base_cmds {
            if let Some(target) = target_time_ms
                && f.time_ms > target
            {
                continue;
            }
            let _ = dyn_eng.call_json(&f.command, f.request_id, &f.args)?;
        }

        let mut last_seq = state_seq;
        let mut segs: Vec<&WalSegmentMeta> = snap
            .wal_segments
            .iter()
            .filter(|w| w.engine == "state")
            .collect();
        segs.sort_by_key(|w| (w.min_seq, w.max_time_ms));
        for seg in segs {
            if let Some(target) = target_time_ms
                && seg.min_time_ms > target
            {
                continue;
            }
            let wblob = store
                .get(&seg.key)?
                .ok_or_else(|| format!("missing WAL segment `{}`", seg.key))?;
            let wplain = decode_envelope(&wblob, encryption_key)?;
            let frames: Vec<StateWalFrame> = serde_json::from_slice(&wplain)
                .map_err(|e| format!("corrupt state WAL `{}`: {e}", seg.key))?;
            for f in frames {
                if f.seq <= last_seq {
                    continue;
                }
                if let Some(target) = target_time_ms
                    && f.time_ms > target
                {
                    continue;
                }
                let _ = dyn_eng.call_json(&f.command, f.request_id, &f.args)?;
                last_seq = f.seq;
                state_wal_replayed += 1;
            }
        }
    }
    #[cfg(not(feature = "state"))]
    {
        let _ = state_dir;
        if snap.state_seq.is_some() {
            return Err(
                "backup contains [state] data, but bebox-runtime was built without the `state` feature"
                    .to_string(),
            );
        }
    }

    // 3. Restore `[sql]` (`rodedb`).
    let mut sql_wal_replayed = 0usize;
    if let (Some(sql_cfg), Some(sql_seq)) = (&compiled.sql_config, snap.sql_seq) {
        let blob = store
            .get(&format!("{snap_prefix}/sql.snap.bin"))?
            .ok_or_else(|| format!("missing `{snap_prefix}/sql.snap.bin`"))?;
        let plain = decode_envelope(&blob, encryption_key)?;
        let app_sql = AppSql::open_sim_dir(
            sql_dir,
            sql_cfg.memory_limit_mb,
            compiled.sql_schema_sql.as_deref(),
        )?;
        let _ = app_sql.install_snapshot_bytes(&plain)?;

        let mut last_seq = sql_seq;
        let mut segs: Vec<&WalSegmentMeta> = snap
            .wal_segments
            .iter()
            .filter(|w| w.engine == "sql")
            .collect();
        segs.sort_by_key(|w| (w.min_seq, w.max_time_ms));
        for seg in segs {
            if let Some(target) = target_time_ms
                && seg.min_time_ms > target
            {
                continue;
            }
            let wblob = store
                .get(&seg.key)?
                .ok_or_else(|| format!("missing WAL segment `{}`", seg.key))?;
            let wplain = decode_envelope(&wblob, encryption_key)?;
            let frames: Vec<SqlWalFrame> = serde_json::from_slice(&wplain)
                .map_err(|e| format!("corrupt sql WAL `{}`: {e}", seg.key))?;
            for f in frames {
                if f.seq <= last_seq {
                    continue;
                }
                if let Some(target) = target_time_ms
                    && f.time_ms > target
                {
                    continue;
                }
                let _ = app_sql.apply_replication_frame(0, &f.frame)?;
                last_seq = f.seq;
                sql_wal_replayed += 1;
            }
        }
    }

    Ok(RestoreReport {
        snap_id: snap.snap_id.clone(),
        snapshot_created_at_ms: snap.created_at_ms,
        target_time_ms,
        system_wal_replayed: sys_wal_replayed,
        state_wal_replayed,
        sql_wal_replayed,
    })
}

/// Cold-boot auto-restore: when `[backup].auto_restore_if_empty = true` and local data dirs
/// are empty, automatically restores the latest backup before opening engines.
pub fn maybe_auto_restore_on_boot(
    compiled: &CompiledBebox,
    source: &dyn ProjectSource,
) -> Result<Option<RestoreReport>, String> {
    let Some(ref bcfg) = compiled.backup else {
        return Ok(None);
    };
    if !bcfg.enabled || !bcfg.auto_restore_if_empty {
        return Ok(None);
    }

    let base_rel = compiled
        .state_config
        .as_ref()
        .map(|c| c.dir.as_str())
        .or_else(|| compiled.sql_config.as_ref().map(|c| c.dir.as_str()))
        .unwrap_or("data");
    let sys_dir = resolve_project_path(source, base_rel).join("__bebox_system");
    let state_non_empty = compiled
        .state_config
        .as_ref()
        .is_some_and(|c| dir_has_data(&resolve_project_path(source, &c.dir)));
    let sql_non_empty = compiled
        .sql_config
        .as_ref()
        .is_some_and(|c| dir_has_data(&resolve_project_path(source, &c.dir)));
    if dir_has_data(&sys_dir) || state_non_empty || sql_non_empty {
        return Ok(None);
    }

    let store = build_object_store(bcfg, source.fs_root())?;
    let prefix = bcfg.effective_prefix(&compiled.app.name);
    if load_backup_manifest(store.as_ref(), &prefix)?.is_none() {
        return Ok(None);
    }
    let enc_key = bcfg
        .encryption_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(derive_encryption_key);
    let report = restore_to_fs(
        compiled,
        source,
        store.as_ref(),
        &prefix,
        enc_key.as_ref(),
        None,
        None,
        true,
    )?;
    tracing::info!(
        snap_id = %report.snap_id,
        sys_wal = report.system_wal_replayed,
        state_wal = report.state_wal_replayed,
        sql_wal = report.sql_wal_replayed,
        "auto-restored empty data directories from remote backup on boot"
    );
    Ok(Some(report))
}

/// Parses a PITR target timestamp: either Unix epoch milliseconds (`1700000050000`)
/// or an ISO-8601 / RFC3339 UTC timestamp (`2026-12-04T23:55:00Z` / `2026-12-04T23:55:00.250Z`).
pub fn parse_pitr_timestamp_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Ok(ms) = s.parse::<u64>() {
        return Ok(ms);
    }
    let body = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix('z'))
        .ok_or_else(|| {
            format!(
                "invalid PITR timestamp `{raw}`: expected epoch ms or RFC3339 UTC ending in `Z`"
            )
        })?;
    let (date_part, time_part) = body
        .split_once('T')
        .or_else(|| body.split_once('t'))
        .ok_or_else(|| {
            format!("invalid PITR timestamp `{raw}`: missing `T` date/time separator")
        })?;
    let dparts: Vec<&str> = date_part.split('-').collect();
    if dparts.len() != 3 {
        return Err(format!(
            "invalid date `{date_part}` in PITR timestamp `{raw}`"
        ));
    }
    let year: i64 = dparts[0]
        .parse()
        .map_err(|_| format!("invalid year in `{raw}`"))?;
    let month: u32 = dparts[1]
        .parse()
        .map_err(|_| format!("invalid month in `{raw}`"))?;
    let day: u32 = dparts[2]
        .parse()
        .map_err(|_| format!("invalid day in `{raw}`"))?;
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err(format!("out-of-range date in `{raw}`")),
    };
    if day < 1 || day > max_day {
        return Err(format!("out-of-range date in `{raw}`"));
    }

    let (hms, frac_ms) = if let Some((l, r)) = time_part.split_once('.') {
        if !r.is_ascii() {
            return Err(format!("invalid fractional seconds in `{raw}`"));
        }
        let padded = format!("{:0<3}", &r[..r.len().min(3)]);
        let ms: u64 = padded
            .parse()
            .map_err(|_| format!("invalid fractional seconds in `{raw}`"))?;
        (l, ms)
    } else {
        (time_part, 0)
    };
    let tparts: Vec<&str> = hms.split(':').collect();
    if tparts.len() != 3 {
        return Err(format!("invalid time `{hms}` in PITR timestamp `{raw}`"));
    }
    let hh: u64 = tparts[0]
        .parse()
        .map_err(|_| format!("invalid hour in `{raw}`"))?;
    let mm: u64 = tparts[1]
        .parse()
        .map_err(|_| format!("invalid minute in `{raw}`"))?;
    let ss: u64 = tparts[2]
        .parse()
        .map_err(|_| format!("invalid second in `{raw}`"))?;
    if hh > 23 || mm > 59 || ss > 59 {
        return Err(format!("out-of-range time in `{raw}`"));
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return Err(format!("timestamp `{raw}` precedes Unix epoch"));
    }
    let total_secs = (days as u64) * 86_400 + hh * 3600 + mm * 60 + ss;
    Ok(total_secs * 1000 + frac_ms)
}

/// Howard Hinnant's exact civil-date to Unix days algorithm (1970-01-01 = 0).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> Result<i64, String> {
    if !(1..=12).contains(&month) {
        return Err(format!("invalid date {year}-{month:02}-{day:02}"));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if !(1..=max_day).contains(&day) {
        return Err(format!("invalid date {year}-{month:02}-{day:02}"));
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + (doe as i64) - 719_468)
}

fn dir_has_data(dir: &Path) -> bool {
    let Ok(mut entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.any(|e| {
        e.ok()
            .is_some_and(|ent| ent.file_name() != "LOCK" && ent.file_name() != "__bebox_system")
    })
}

fn replace_dir(src: &Path, dst: &Path) -> Result<(), String> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating parent `{}`: {e}", parent.display()))?;

    // Stage on `dst`'s parent filesystem so the final swap is an atomic rename
    // (avoiding destructive deletion of `dst` before verifying the copy succeeded).
    let stage_guard = create_private_temp_dir(parent, "swap")?;
    let staged = stage_guard.path().join("next");
    if std::fs::rename(src, &staged).is_err() {
        std::fs::create_dir_all(&staged)
            .map_err(|e| format!("failed creating `{}`: {e}", staged.display()))?;
        copy_dir_contents(src, &staged)?;
    }

    if !dst.exists() {
        std::fs::rename(&staged, dst).map_err(|e| {
            format!(
                "failed moving `{}` -> `{}`: {e}",
                staged.display(),
                dst.display()
            )
        })?;
        return Ok(());
    }

    // Preserve nested `__bebox_system` if `dst` is also its parent.
    let nested_sys = dst.join("__bebox_system");
    let staged_nested_sys = staged.join("__bebox_system");
    let moved_nested = if nested_sys.exists() {
        std::fs::rename(&nested_sys, &staged_nested_sys)
            .map_err(|e| format!("failed preserving `{}`: {e}", nested_sys.display()))?;
        true
    } else {
        false
    };

    let backup = stage_guard.path().join("old");
    if let Err(e) = std::fs::rename(dst, &backup) {
        if moved_nested {
            let _ = std::fs::rename(&staged_nested_sys, &nested_sys);
        }
        return Err(format!("failed moving old `{}` aside: {e}", dst.display()));
    }
    if let Err(e) = std::fs::rename(&staged, dst) {
        let _ = std::fs::rename(&backup, dst);
        if moved_nested {
            let _ = std::fs::rename(&staged_nested_sys, &nested_sys);
        }
        return Err(format!(
            "failed swapping staged dir into `{}`: {e}",
            dst.display()
        ));
    }
    Ok(())
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<(), String> {
    for entry in std::fs::read_dir(src)
        .map_err(|e| format!("failed reading staged `{}`: {e}", src.display()))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            std::fs::create_dir_all(&dp)
                .map_err(|e| format!("failed creating `{}`: {e}", dp.display()))?;
            copy_dir_contents(&sp, &dp)?;
        } else {
            std::fs::copy(&sp, &dp).map_err(|e| {
                format!(
                    "failed copying `{}` -> `{}`: {e}",
                    sp.display(),
                    dp.display()
                )
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pitr_timestamps() {
        assert_eq!(
            parse_pitr_timestamp_ms("1700000000000").unwrap(),
            1_700_000_000_000
        );
        assert_eq!(
            parse_pitr_timestamp_ms("2023-11-14T22:13:20Z").unwrap(),
            1_700_000_000_000
        );
        assert_eq!(
            parse_pitr_timestamp_ms("2023-11-14T22:13:20.456Z").unwrap(),
            1_700_000_000_456
        );
        assert!(parse_pitr_timestamp_ms("not-a-date").is_err());
    }

    #[cfg(feature = "state")]
    #[test]
    fn dir_archive_binary_framing_and_legacy_json_fallback() {
        let tmp = create_private_temp_dir(&std::env::temp_dir(), "dir-archive").unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("data.bin"), b"\x00\x01\x02hello").unwrap();
        std::fs::write(src.join("LOCK"), b"skip").unwrap();

        let packed = DirArchive::pack_dir(&src).unwrap();
        assert!(packed.starts_with(DIR_ARCHIVE_MAGIC));

        let dst_bin = tmp.path().join("dst_bin");
        DirArchive::unpack_dir(&packed, &dst_bin).unwrap();
        assert_eq!(
            std::fs::read(dst_bin.join("data.bin")).unwrap(),
            b"\x00\x01\x02hello"
        );
        assert!(!dst_bin.join("LOCK").exists());

        // Truncated binary archive and path traversal must be rejected.
        assert!(DirArchive::unpack_dir(&packed[..packed.len() - 1], &dst_bin).is_err());
        let bad = DirArchive::encode_binary(&[("../escape".to_string(), b"x".to_vec())]).unwrap();
        assert!(DirArchive::unpack_dir(&bad, &tmp.path().join("dst_bad")).is_err());

        // Legacy JSON archive format still unpacks cleanly.
        let legacy = serde_json::to_vec(&DirArchive {
            files: vec![("legacy.bin".to_string(), vec![9, 8, 7])],
        })
        .unwrap();
        let dst_legacy = tmp.path().join("dst_legacy");
        DirArchive::unpack_dir(&legacy, &dst_legacy).unwrap();
        assert_eq!(
            std::fs::read(dst_legacy.join("legacy.bin")).unwrap(),
            vec![9, 8, 7]
        );
    }

    #[cfg(feature = "state")]
    #[test]
    fn chunked_dir_backup_streams_files_with_encryption_and_rejects_traversal() {
        use crate::object_store::SimObjectStore;

        let tmp = create_private_temp_dir(&std::env::temp_dir(), "dir-chunked").unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        let big = vec![0xABu8; 256 * 1024];
        std::fs::write(src.join("big.bin"), &big).unwrap();
        std::fs::write(src.join("empty.bin"), b"").unwrap();
        std::fs::write(src.join("LOCK"), b"skip").unwrap();

        let store = SimObjectStore::new();
        let key = derive_encryption_key("test-backup-key");
        let mut ctr = 0u64;
        let files = upload_dir_chunked(&src, "app/snapshots/s1", &store, Some(&key), || {
            ctr += 1;
            let mut n = [0u8; 12];
            n[4..12].copy_from_slice(&ctr.to_le_bytes());
            n
        })
        .unwrap();
        assert_eq!(files.len(), 2);

        let dst = tmp.path().join("dst");
        download_dir_chunked(&files, "app/snapshots/s1", &dst, &store, Some(&key)).unwrap();
        assert_eq!(std::fs::read(dst.join("big.bin")).unwrap(), big);
        assert_eq!(std::fs::read(dst.join("empty.bin")).unwrap(), b"");
        assert!(!dst.join("LOCK").exists());

        // Path traversal in manifest must fail closed.
        let bad = vec![DirFileMeta {
            name: "../escape".to_string(),
            size: 1,
            chunk_count: 1,
        }];
        assert!(
            download_dir_chunked(
                &bad,
                "app/snapshots/s1",
                &tmp.path().join("bad"),
                &store,
                Some(&key)
            )
            .is_err()
        );
    }
}
