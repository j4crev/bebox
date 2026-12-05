//! In-process polyglot handler runtimes and unified `BeboxEngine`.
//!
//! Feature-gated so `boxc` standalone builds only link the runtimes a project
//! actually uses (`js`, `ts-compiler`, `wasm`, `wasm-jit`, `cluster`).

#[cfg(feature = "cluster")]
pub mod cluster;
pub mod dev;
pub mod engine;
pub mod js;
pub mod native;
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

#[cfg(feature = "cluster")]
pub use cluster::BeboxClusterNode;
pub use dev::{DevReloader, ReloadOutcome};
pub use engine::{
    AppState, BeboxEngine, BoxClock, BoxRng, CartridgeSlot, DeployReceipt, FusedStateBackend,
    HandledResponse, OutboundExecutor, SystemClock, SystemRng,
};
pub use js::JsHandlerRuntime;
pub use native::{NativeHandlerFn, NativeHandlerRuntime};
pub use outbound::{HttpsClient, HyperOutbound, build_https_client};
pub use pku::{PkuStatus, PkuVault};
pub use scheduler::{
    SchedulerTickReport, drain_scheduler_at_now, spawn_background_scheduler, tick_scheduler_once,
};
pub use server::{open_and_serve, resolve_listen_addr, serve_engine};
pub use sql_bridge::{AppSql, AppTx, SqlReplicator, SqlStreamEvent};
pub use static_files::{StaticAssetSource, serve_static_asset};
#[cfg(feature = "tls")]
pub use tls::{AcmeChallengeStore, DynamicCertResolver, TlsRuntime};
pub use wasm::{WasmHandlerConfig, WasmHandlerRuntime};
pub use worker::WorkerRuntime;
