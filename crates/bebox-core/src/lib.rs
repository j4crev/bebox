//! Core compilation, Read-Set Cache Invalidation, and Durable Execution Journal for `bebox`.

pub mod boxc;
pub mod cache;
pub mod config;
pub mod image;
pub mod journal;
pub mod system_db;
pub mod tier0;

pub use boxc::{BuildOptimizers, GeneratedNativeBuild, generate_native_crate};
pub use image::{
    DEFAULT_BEBOX_IMAGE, GeneratedContainerImage, WorkerTool, generate_container_image,
};
pub use tier0::{can_fuse_tier0, generate_tier0_state_module};
#[cfg(feature = "sql")]
pub use tier0::{can_fuse_tier0_sql, generate_tier0_sql_module};

pub use cache::{ReadSetCache, RequestStore};
pub use config::{
    AdminConfig, AppConfig, CartridgeSource, ClusterConfig, ClusterPeer, CompiledBebox, SqlConfig,
    SqlMirrorConfig, StateConfig, StreamRoute, TlsConfig, WorkerConfig, check_plan_safety,
    compile_project, compile_project_symbolic, pack_cartridge, resolve_project_path,
};
#[cfg(feature = "sql")]
pub use config::{
    CompiledSqlQuery, check_sql_schema_safety, format_plan_warning, render_sql_plan,
};
pub use journal::DurableJournal;
pub use system_db::{RevocationRow, StoredHttpRow, SystemDb, SystemProgram, encode_composite_key};
