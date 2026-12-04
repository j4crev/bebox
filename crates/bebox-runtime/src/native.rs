//! Tier 2 native in-process Rust handler runtime with `catch_unwind` panic
//! containment and optional hardware PKU memory-domain gating.
//!
//! Native handlers compile directly into the `bebox` binary (via `boxc` /
//! `bebox build --target native`) and execute at 100% native CPU speed with
//! ~50 ns dispatch overhead and zero IPC or Wasm linear-memory copying.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, RwLock};

use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};

use crate::pku::PkuVault;

/// Signature of a statically compiled Tier 2 native Rust handler.
pub type NativeHandlerFn =
    Arc<dyn Fn(&HandlerRequest, &dyn BoxHost) -> HandlerResponse + Send + Sync>;

/// Registry of statically linked Tier 2 native Rust handlers.
#[derive(Default)]
pub struct NativeHandlerRuntime {
    handlers: RwLock<HashMap<String, NativeHandlerFn>>,
}

impl NativeHandlerRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a native Rust handler under its `bebox.toml` reference
    /// (e.g. `"handlers/fast_audit.rs#fastAudit"`).
    pub fn register<F>(&self, handler_ref: impl Into<String>, f: F)
    where
        F: Fn(&HandlerRequest, &dyn BoxHost) -> HandlerResponse + Send + Sync + 'static,
    {
        self.handlers
            .write()
            .unwrap()
            .insert(handler_ref.into(), Arc::new(f));
    }

    pub fn has_handler(&self, handler_ref: &str) -> bool {
        self.handlers.read().unwrap().contains_key(handler_ref)
    }

    /// Executes a Tier 2 native handler inside:
    /// 1. Hardware PKU memory-domain lock (if available on the CPU), revoking
    ///    access to the host's `[outbound]` secret vault in ~20 ns, and
    /// 2. `std::panic::catch_unwind`, so a handler panic unwinds cleanly into
    ///    an HTTP `500` without aborting `dimedb` or losing in-memory state.
    pub fn invoke(
        &self,
        file: &str,
        export_name: &str,
        req: &HandlerRequest,
        host: &dyn BoxHost,
        pku: Option<&Arc<PkuVault>>,
    ) -> Result<HandlerResponse, String> {
        let key = format!("{file}#{export_name}");
        let func = {
            let guard = self.handlers.read().unwrap();
            guard
                .get(&key)
                .or_else(|| guard.get(file))
                .cloned()
                .ok_or_else(|| {
                    format!("Tier 2 native handler `{key}` is not compiled into this binary")
                })?
        };

        let run = || catch_unwind(AssertUnwindSafe(|| (func)(req, host)));
        let outcome = match pku {
            Some(vault) => vault.with_domain_locked(run),
            None => run(),
        };

        match outcome {
            Ok(resp) => Ok(resp),
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "non-string panic payload".to_string()
                };
                Err(format!("native handler `{key}` panicked: {msg}"))
            }
        }
    }
}
