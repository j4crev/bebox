//! In-process polyglot handler runtimes and unified `BeboxEngine`.
//!
//! Feature-gated so `boxc` standalone builds only link the runtimes a project
//! actually uses (`js`, `ts-compiler`, `wasm`, `wasm-jit`, `cluster`).

/// Semantic version of the running `bebox` runtime binary (`CARGO_PKG_VERSION`).
pub const BEBOX_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "tls")]
pub mod acme;
pub mod backup;
pub mod branch;
#[cfg(feature = "cluster")]
pub mod cluster;
pub mod compression;
pub mod dev;
pub mod engine;
pub mod js;
pub mod native;
pub mod object_store;
pub mod outbound;
pub mod pku;
pub mod scheduler;
pub mod server;
pub mod sql_bridge;
pub mod static_files;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "ts-compiler")]
pub mod ts;
pub mod wasm;
pub mod worker;
pub mod ws;

#[cfg(feature = "tls")]
pub use acme::{
    AcmeAccountKey, AcmeBackgroundHandle, AcmeClient, AcmeManager, AcmeRenewalOutcome, AcmeStatus,
    CertInfo, inspect_leaf_cert_pem, inspect_x509_der, spawn_background_acme,
};
#[cfg(feature = "sql")]
pub use backup::restore_to_sim;
pub use backup::{
    BackupManager, BackupManifest, BackupStatus, BackupTickReport, RestoreReport, SnapshotMeta,
    WalSegmentMeta, load_backup_manifest, maybe_auto_restore_on_boot, parse_pitr_timestamp_ms,
    restore_to_fs, spawn_background_backup,
};
pub use branch::{
    BeboxBranch, BranchManager, BranchMockRule, BranchOutboundPolicy, BranchOutbox, BranchSummary,
    CreateBranchRequest,
};
#[cfg(feature = "state")]
pub use branch::{FusedStateBranch, StateBranch};
#[cfg(feature = "cluster")]
pub use cluster::BeboxClusterNode;
pub use dev::{DevReloader, ReloadOutcome};
#[cfg(feature = "state")]
pub use engine::{AppState, FusedStateBackend};
pub use engine::{
    BeboxEngine, BeboxMetrics, BoxClock, BoxRng, BufferedByteStream, CartridgeSlot, DeployReceipt,
    HandledResponse, LiveHandledResponse, LiveStreamResponse, OutboundByteStream, OutboundExecutor,
    StateWalFrame, SystemClock, SystemRng,
};
pub use js::JsHandlerRuntime;
pub use native::{NativeHandlerFn, NativeHandlerRuntime};
pub use object_store::{
    LocalFsObjectStore, ObjectStore, S3ObjectStore, SimObjectStore, build_blob_store,
    build_object_store, decode_envelope, derive_encryption_key, encode_envelope, presign_sigv4_url,
};
pub use outbound::{HttpsClient, HyperOutbound, build_https_client};
pub use pku::{PkuStatus, PkuVault};
pub use scheduler::{
    SchedulerTickReport, drain_scheduler_at_now, spawn_background_scheduler,
    spawn_background_scheduler_with_shutdown, tick_scheduler_once,
};
pub use server::{
    HttpCompanionHandle, HttpRedirectConfig, open_and_serve, resolve_listen_addr, serve_engine,
    serve_engine_with_shutdown,
};
#[cfg(feature = "tls")]
pub use server::{
    resolve_http_listen_addr, serve_http_companion_parts, spawn_http_companion_listener,
};
pub use sql_bridge::{AppSql, AppTx, SqlReplicator, SqlStreamEvent, SqlWalFrame};
pub use static_files::{StaticAssetSource, serve_static_asset};
#[cfg(feature = "tls")]
pub use tls::{AcmeChallengeStore, DynamicCertResolver, TlsRuntime};
pub use wasm::{WasmHandlerConfig, WasmHandlerRuntime};
pub use worker::WorkerRuntime;
pub use ws::{BeboxWsHub, WsOutboundCommand, WsPermit};
