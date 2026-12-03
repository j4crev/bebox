//! Durable execution step journal.
//!
//! Records completed side-effect step outputs keyed by `(request_id, step_key)`.
//! When backed by [`SystemDb`], completed steps are committed durably to the
//! `dimedb` WAL so retries after a hard process crash or restart replay
//! journaled steps without firing duplicate external calls.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::system_db::SystemDb;

pub struct DurableJournal {
    system_db: Option<Arc<SystemDb>>,
    mem: Mutex<HashMap<(String, String), Value>>,
}

impl Default for DurableJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl DurableJournal {
    pub fn new() -> Self {
        Self {
            system_db: None,
            mem: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_system_db(system_db: Arc<SystemDb>) -> Self {
        Self {
            system_db: Some(system_db),
            mem: Mutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, request_id: &str, step_key: &str) -> Option<Value> {
        if let Some(sys) = &self.system_db {
            return sys.journal_get(request_id, step_key);
        }
        self.mem
            .lock()
            .unwrap()
            .get(&(request_id.to_string(), step_key.to_string()))
            .cloned()
    }

    pub fn put(&self, request_id: &str, step_key: &str, value: Value) {
        if let Some(sys) = &self.system_db {
            let _ = sys.journal_put(request_id, step_key, &value);
            return;
        }
        self.mem
            .lock()
            .unwrap()
            .insert((request_id.to_string(), step_key.to_string()), value);
    }
}
