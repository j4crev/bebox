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
    AppDb, BeboxEngine, BoxClock, BoxRng, CartridgeSlot, DeployReceipt, FusedDbBackend,
    HandledResponse, OutboundExecutor, SystemClock, SystemRng,
};
pub use js::JsHandlerRuntime;
pub use native::{NativeHandlerFn, NativeHandlerRuntime};
pub use outbound::HyperOutbound;
pub use pku::{PkuStatus, PkuVault};
#[cfg(feature = "tls")]
pub use tls::{AcmeChallengeStore, DynamicCertResolver, TlsRuntime};
pub use wasm::{WasmHandlerConfig, WasmHandlerRuntime};
pub use worker::WorkerRuntime;
