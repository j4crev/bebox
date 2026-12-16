//! Core compilation, Read-Set Cache Invalidation, and Durable Execution Journal for `bebox`.

pub mod boxc;
pub mod cache;
pub mod config;
pub mod cron;
pub mod image;
pub mod journal;
pub mod system_db;
pub mod tier0;

pub use boxc::{
    BeboxDepSource, BuildOptimizers, DEFAULT_BEBOX_GIT_TAG, DEFAULT_BEBOX_GIT_URL,
    GeneratedNativeBuild, generate_native_crate, generate_native_crate_with_source,
    is_valid_bebox_workspace,
};
pub use cron::{CronSchedule, parse_duration_ms};
pub use image::{
    DEFAULT_BEBOX_IMAGE, GeneratedContainerImage, WorkerTool, generate_container_image,
};
#[cfg(feature = "state")]
pub use tier0::{can_fuse_tier0, generate_tier0_state_module};
#[cfg(feature = "sql")]
pub use tier0::{can_fuse_tier0_sql, generate_tier0_sql_module};

pub use cache::{ReadSetCache, RequestStore};
pub use config::{
    AdminConfig, AppConfig, BackupConfig, BlobBucketConfig, CartridgeSource, ClusterConfig,
    ClusterPeer, CompiledBebox, CronConfig, CronMisfire, EnvFile, JobConfig,
    LETS_ENCRYPT_PRODUCTION_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY, SqlConfig, SqlMirrorConfig,
    StateConfig, StreamRoute, TlsConfig, WorkerConfig, WorkflowConfig, WsRoute, check_plan_safety,
    compile_project, compile_project_symbolic, discover_js_module_graph, load_dev_env,
    pack_cartridge, parse_dotenv, parse_env_expr, resolve_js_module_specifier,
    resolve_project_path, split_handler_ref,
};
#[cfg(feature = "sql")]
pub use config::{CompiledSqlQuery, check_sql_schema_safety, format_plan_warning, render_sql_plan};
pub use journal::DurableJournal;
pub use system_db::{
    CronStateRow, JobRow, JobStatus, MAX_STORED_CARTRIDGES, RevocationRow,
    SYSTEM_DB_LOOKUP_WINDOW_MS, SYSTEM_DB_RETRY_WINDOW_MS, StoredHttpRow, SystemDb, SystemProgram,
    SystemSnapshot, SystemWalFrame, WorkflowRow, WorkflowStatus, encode_composite_key,
    select_evictable_cartridges,
};
