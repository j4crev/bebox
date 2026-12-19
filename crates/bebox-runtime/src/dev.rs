//! `bebox dev` filesystem live-reload controller.
//!
//! Watches `bebox.toml`, handlers (`.ts`, `.js`, `.wasm`, `.py`, `.go`, etc.),
//! and schema files. On any change, packs a new [`Cartridge`] and hot-swaps the
//! live [`BeboxEngine`] via `CartridgeOp::Deploy` in milliseconds without
//! restarting `dimedb`, losing state, or dropping active `[[stream]]` SSE streams.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bebox_abi::CartridgeOp;
use bebox_core::config::{EnvFile, FsSource, load_dev_env, pack_cartridge};
use sha2::{Digest, Sha256};

use crate::engine::{BeboxEngine, DeployReceipt};

/// Snapshot of watched project file digests.
type FileSnapshot = BTreeMap<String, [u8; 32]>;

/// Result of one live-reload check pass.
#[derive(Debug)]
pub enum ReloadOutcome {
    Unchanged,
    Reloaded(DeployReceipt),
    Error(String),
}

/// Stateful filesystem watcher that hot-swaps Cartridges into a live [`BeboxEngine`].
pub struct DevReloader {
    root: PathBuf,
    config_file: String,
    env_file: EnvFile,
    engine: Arc<BeboxEngine>,
    last_snapshot: FileSnapshot,
}

impl DevReloader {
    pub fn new(
        root: impl Into<PathBuf>,
        config_file: impl Into<String>,
        engine: Arc<BeboxEngine>,
    ) -> Self {
        Self::with_env_file(root, config_file, EnvFile::None, engine)
    }

    pub fn with_env_file(
        root: impl Into<PathBuf>,
        config_file: impl Into<String>,
        env_file: EnvFile,
        engine: Arc<BeboxEngine>,
    ) -> Self {
        let root = root.into();
        let config_file = config_file.into();
        let dev_env = match load_dev_env(&root, &env_file) {
            Ok((_, vars)) => vars,
            Err(err) => {
                tracing::warn!(error = %err, "bebox dev failed to read env file on startup sync");
                std::collections::HashMap::new()
            }
        };
        engine.set_dev_env(dev_env.clone());
        let source = FsSource::new(&root).with_env_fallback(dev_env);
        if let Err(err) = engine.sync_dev_disk_on_startup(&source, &config_file) {
            tracing::warn!(
                error = %err,
                active_version = engine.active_version(),
                "bebox dev startup disk sync failed; keeping restored cartridge"
            );
        }
        let last_snapshot = scan_project_files(&root, &env_file);
        Self {
            root,
            config_file,
            env_file,
            engine,
            last_snapshot,
        }
    }

    /// Scans the project directory once; if any watched file changed, packs a new
    /// Cartridge and hot-swaps it into `self.engine` without restarting `dimedb`.
    pub fn check_once(&mut self) -> ReloadOutcome {
        let current = scan_project_files(&self.root, &self.env_file);
        if current == self.last_snapshot {
            return ReloadOutcome::Unchanged;
        }
        self.last_snapshot = current;

        let dev_env = match load_dev_env(&self.root, &self.env_file) {
            Ok((_, vars)) => vars,
            Err(e) => return ReloadOutcome::Error(e),
        };
        self.engine.set_dev_env(dev_env.clone());
        let source = FsSource::new(&self.root).with_env_fallback(dev_env);
        let next_ver = self.engine.max_loaded_version().saturating_add(1);
        let now_ms = self.engine.clock.now_ms();
        match pack_cartridge(&source, &self.config_file, next_ver, now_ms).and_then(|c| {
            self.engine
                .apply_cartridge_op_checked(0, CartridgeOp::Deploy(c), true)
        }) {
            Ok(receipt) => ReloadOutcome::Reloaded(receipt),
            Err(e) => ReloadOutcome::Error(e),
        }
    }

    /// Spawns a background live-reload task running scans/compilation off the async worker threads.
    pub fn spawn(self, interval: Duration) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let reloader = Arc::new(std::sync::Mutex::new(self));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let r = Arc::clone(&reloader);
                let Ok((outcome, active_version)) = tokio::task::spawn_blocking(move || {
                    let mut g = r.lock().unwrap_or_else(|e| e.into_inner());
                    let out = g.check_once();
                    let ver = g.engine.active_version();
                    (out, ver)
                })
                .await
                else {
                    continue;
                };
                match outcome {
                    ReloadOutcome::Unchanged => {}
                    ReloadOutcome::Reloaded(receipt) => {
                        tracing::info!(
                            version = receipt.active_version,
                            compile_us = receipt.compile_us,
                            "bebox dev hot-swapped cartridge (zero restart, dimedb preserved)"
                        );
                    }
                    ReloadOutcome::Error(err) => {
                        tracing::warn!(
                            error = %err,
                            active_version,
                            "bebox dev reload failed; keeping previous healthy cartridge"
                        );
                    }
                }
            }
        });
        stop
    }
}

fn scan_project_files(root: &Path, env_file: &EnvFile) -> FileSnapshot {
    let mut out = BTreeMap::new();
    walk_dir(root, root, &mut out);
    if let Some(env_path) = env_file.resolve_path(root)
        && env_path.is_file()
        && let Ok(bytes) = std::fs::read(&env_path)
    {
        let mut h = Sha256::new();
        if let Ok(meta) = std::fs::metadata(&env_path)
            && let Ok(mt) = meta.modified()
            && let Ok(dur) = mt.duration_since(UNIX_EPOCH)
        {
            h.update(dur.as_nanos().to_le_bytes());
        }
        h.update(&bytes);
        out.insert("__bebox_env_file__".to_string(), h.finalize().into());
    }
    out
}

fn walk_dir(root: &Path, dir: &Path, out: &mut FileSnapshot) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "dist" | "data" | "node_modules" | "__pycache__"
        ) || name_str.starts_with('.')
        {
            continue;
        }
        if path.is_dir() {
            walk_dir(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if let Ok(bytes) = std::fs::read(&path) {
                let mut h = Sha256::new();
                if let Ok(meta) = entry.metadata()
                    && let Ok(mt) = meta.modified()
                    && let Ok(dur) = mt.duration_since(UNIX_EPOCH)
                {
                    h.update(dur.as_nanos().to_le_bytes());
                }
                h.update(&bytes);
                out.insert(rel, h.finalize().into());
            }
        }
    }
}
