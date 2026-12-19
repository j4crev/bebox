//! Whole-backend Deterministic Simulation Testing (`bebox-sim`).
//!
//! Runs the entire `bebox` stack—`unsworn-core` router & policies, Tier 1A Wasm
//! handlers, Tier 1B QuickJS handlers, real `dimedb` WAL/snapshots on [`SimDir`],
//! `ReadSetCache`, `DurableJournal`, and mocked `[outbound]` HTTP—under a single
//! `u64` seed and controllable virtual clock with zero real sockets or files.

pub mod cluster;
pub mod runner;
pub mod sim_dir;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bebox_abi::{OutboundRequest, OutboundResponse};
use bebox_core::config::ProjectSource;
use bebox_runtime::{
    AppSql, BeboxEngine, BoxClock, BoxRng, HandledResponse, OutboundExecutor, SchedulerTickReport,
    drain_scheduler_at_now, tick_scheduler_once,
};
use bytes::Bytes;
pub use cluster::{SimCluster, SimNode};
pub use rodedb::SimDir as SqlSimDir;
pub use runner::{
    TestCaseResult, TestFileInput, TestRunOptions, TestSuiteReport, discover_test_files,
    run_project_tests, run_test_files,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub use sim_dir::SimDir;
use unsworn_core::pipeline::FetchError;

/// Controllable deterministic virtual clock.
pub struct SimClock {
    now_ms: AtomicU64,
    start_ms: u64,
}

impl SimClock {
    pub fn new(start_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_ms),
            start_ms,
        }
    }

    pub fn advance_ms(&self, delta: u64) -> u64 {
        let mut cur = self.now_ms.load(Ordering::SeqCst);
        loop {
            let next = cur.saturating_add(delta);
            match self
                .now_ms
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }
}

impl BoxClock for SimClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn monotonic(&self) -> Duration {
        let cur = self.now_ms.load(Ordering::SeqCst);
        Duration::from_millis(cur.saturating_sub(self.start_ms))
    }
}

/// Deterministic SplitMix64 PRNG driven by a single `u64` seed.
pub struct SimRng {
    state: AtomicU64,
}

impl SimRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: AtomicU64::new(seed),
        }
    }
}

impl BoxRng for SimRng {
    fn next_u64(&self) -> u64 {
        let mut z = self
            .state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Recorded outbound call captured by [`MockOutbound`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordedOutbound {
    pub service: String,
    pub url: String,
    pub method: String,
    pub path: String,
    pub injected_headers: BTreeMap<String, String>,
    pub body: Option<Value>,
}

type OutboundResponder = Box<
    dyn Fn(&str, &BTreeMap<String, String>, &OutboundRequest) -> Result<OutboundResponse, String>
        + Send
        + Sync,
>;

type RawHttpMock =
    Box<dyn Fn(&http::Request<Bytes>) -> Result<http::Response<Bytes>, String> + Send + Sync>;

/// Deterministic mock `[outbound]`, JWKS/verifier fetch, and reverse-proxy responder with call recording.
pub struct MockOutbound {
    calls: Mutex<Vec<RecordedOutbound>>,
    responder: Mutex<OutboundResponder>,
    raw_http_mocks: Mutex<Vec<(String, RawHttpMock)>>,
}

impl MockOutbound {
    pub fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            responder: Mutex::new(Box::new(|_url, _hdrs, req| {
                Ok(OutboundResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    multi_headers: Vec::new(),
                    body: json!({
                        "mock": true,
                        "service": req.service,
                        "method": req.method,
                        "path": req.path,
                    }),
                    body_base64: None,
                })
            })),
            raw_http_mocks: Mutex::new(Vec::new()),
        }
    }

    pub fn set_responder<F>(&self, f: F)
    where
        F: Fn(
                &str,
                &BTreeMap<String, String>,
                &OutboundRequest,
            ) -> Result<OutboundResponse, String>
            + Send
            + Sync
            + 'static,
    {
        *self.responder.lock().unwrap() = Box::new(f);
    }

    /// Registers a deterministic mock HTTP/HTTPS endpoint matched by URL prefix (used by
    /// remote JWKS `[auth.jwt] url = "https://..."` and `proxy` routes inside `SimBox`).
    pub fn register_http_mock<F>(&self, url_prefix: impl Into<String>, handler: F)
    where
        F: Fn(&http::Request<Bytes>) -> Result<http::Response<Bytes>, String>
            + Send
            + Sync
            + 'static,
    {
        self.raw_http_mocks
            .lock()
            .unwrap()
            .push((url_prefix.into(), Box::new(handler)));
    }

    /// Registers a static JSON response for any outgoing fetch/proxy matching `url_prefix`.
    pub fn register_http_json(&self, url_prefix: impl Into<String>, status: u16, body: Value) {
        let bytes = Bytes::from(serde_json::to_vec(&body).unwrap_or_default());
        self.register_http_mock(url_prefix, move |_req| {
            Ok(http::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(bytes.clone())
                .unwrap())
        });
    }

    pub fn calls(&self) -> Vec<RecordedOutbound> {
        self.calls.lock().unwrap().clone()
    }
}

impl Default for MockOutbound {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundExecutor for MockOutbound {
    fn execute(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
    ) -> Result<OutboundResponse, String> {
        self.calls.lock().unwrap().push(RecordedOutbound {
            service: req.service.clone(),
            url: service_url.to_string(),
            method: req.method.clone(),
            path: req.path.clone(),
            injected_headers: injected_headers.clone(),
            body: req.body.clone(),
        });
        let f = self.responder.lock().unwrap();
        (f)(service_url, injected_headers, req)
    }

    fn fetch_raw(
        &self,
        request: http::Request<Bytes>,
        _timeout: Duration,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Bytes>, FetchError>> + Send + '_>> {
        let url = request.uri().to_string();
        let res = {
            let mocks = self.raw_http_mocks.lock().unwrap();
            match mocks
                .iter()
                .rev()
                .find(|(prefix, _)| url.starts_with(prefix))
            {
                Some((_, h)) => h(&request).map_err(FetchError::Connect),
                None => Err(FetchError::Connect(format!(
                    "no MockOutbound HTTP mock registered for `{url}`"
                ))),
            }
        };
        Box::pin(async move {
            let resp = res?;
            if resp.body().len() > limit {
                return Err(FetchError::Read("mock response exceeded size limit".into()));
            }
            Ok(resp)
        })
    }

    fn proxy_raw(
        &self,
        request: http::Request<Bytes>,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Bytes>, String>> + Send + '_>> {
        let url = request.uri().to_string();
        let res = {
            let mocks = self.raw_http_mocks.lock().unwrap();
            match mocks
                .iter()
                .rev()
                .find(|(prefix, _)| url.starts_with(prefix))
            {
                Some((_, h)) => h(&request),
                None => Err(format!("no MockOutbound proxy mock registered for `{url}`")),
            }
        };
        Box::pin(async move { res })
    }
}

/// One recorded HTTP exchange in the simulation flight recorder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightRecord {
    pub now_ms: u64,
    pub method: String,
    pub uri: String,
    pub status: u16,
    pub body_json: Value,
    pub steps: Vec<String>,
}

/// Whole-backend deterministic simulator.
pub struct SimBox {
    pub seed: u64,
    pub engine: Arc<BeboxEngine>,
    pub clock: Arc<SimClock>,
    pub rng: Arc<SimRng>,
    pub outbound: Arc<MockOutbound>,
    pub dir: SimDir,
    pub sys_dir: SimDir,
    pub sql_dir: rodedb::SimDir,
    transcript: Mutex<Vec<FlightRecord>>,
}

impl SimBox {
    /// Boots the full `bebox` stack deterministically from `seed` with zero real I/O.
    pub fn start(source: &dyn ProjectSource, config_file: &str, seed: u64) -> Result<Self, String> {
        let base_time_ms = 1_700_000_000_000u64.wrapping_add(seed % 1_000_000);
        let clock = Arc::new(SimClock::new(base_time_ms));
        let outbound = Arc::new(MockOutbound::new());
        let dir = SimDir::new(seed);
        let sys_dir = SimDir::new(seed.wrapping_add(0x5157_E110));
        let sql_dir = rodedb::SimDir::new(seed.wrapping_add(0x5702_E000));
        Self::start_with_state(
            source,
            config_file,
            seed,
            dir,
            sys_dir,
            Some(sql_dir),
            clock,
            outbound,
        )
    }

    /// Boots a `SimBox` against pre-existing simulated disks (`dimedb`, `SystemDb`,
    /// and optional `rodedb::SimDir`), clock, and outbound recorder—allowing tests to
    /// drop a `SimBox` and restart a brand-new process against the exact same WAL/snapshots
    /// (or a `rodedb::SimDir::crash_snapshot` with torn writes) to verify crash-recovery semantics.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_state(
        source: &dyn ProjectSource,
        config_file: &str,
        seed: u64,
        dir: SimDir,
        sys_dir: SimDir,
        sql_dir: Option<rodedb::SimDir>,
        clock: Arc<SimClock>,
        outbound: Arc<MockOutbound>,
    ) -> Result<Self, String> {
        let rng = Arc::new(SimRng::new(seed));
        let compiled = bebox_core::compile_project(source, config_file)?;
        let sql_dir =
            sql_dir.unwrap_or_else(|| rodedb::SimDir::new(seed.wrapping_add(0x5702_E000)));
        let sim_sql = match &compiled.sql_config {
            Some(scfg) => Some(Arc::new(AppSql::open_sim_dir(
                sql_dir.clone(),
                scfg.memory_limit_mb,
                compiled.sql_schema_sql.as_deref(),
            )?)),
            None => None,
        };
        let engine = BeboxEngine::start_with_dirs_and_sql(
            source,
            config_file,
            Some(dir.clone()),
            Some(sys_dir.clone()),
            sim_sql,
            Arc::clone(&clock) as Arc<dyn BoxClock>,
            Arc::clone(&rng) as Arc<dyn BoxRng>,
            Arc::clone(&outbound) as Arc<dyn OutboundExecutor>,
            true,
        )?;

        Ok(Self {
            seed,
            engine,
            clock,
            rng,
            outbound,
            dir,
            sys_dir,
            sql_dir,
            transcript: Mutex::new(Vec::new()),
        })
    }

    pub fn advance_ms(&self, delta: u64) -> u64 {
        self.clock.advance_ms(delta)
    }

    /// Executes a single deterministic scheduler tick (drains SQL outbox, evaluates due
    /// `[[cron]]` schedules, runs due `[[job]]` entries, and advances due `[[workflow]]` runs).
    pub fn tick(&self) -> Result<SchedulerTickReport, String> {
        tick_scheduler_once(&self.engine)
    }

    /// Repeatedly ticks the scheduler at the current virtual timestamp until all
    /// immediately-due jobs, crons, and workflow turns settle.
    pub fn drain_scheduler(&self) -> Result<SchedulerTickReport, String> {
        drain_scheduler_at_now(&self.engine, 64)
    }

    /// Advances virtual time by `delta_ms` and drains all newly-due jobs, crons, and workflows.
    pub fn advance_and_drain(&self, delta_ms: u64) -> Result<SchedulerTickReport, String> {
        self.advance_ms(delta_ms);
        self.drain_scheduler()
    }

    pub async fn send(
        &self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> HandledResponse {
        let mut builder = http::Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let body_bytes = match body {
            Some(v) => {
                builder = builder.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(&v).unwrap_or_default())
            }
            None => Bytes::new(),
        };
        let req = builder.body(body_bytes).unwrap();
        let resp = self
            .engine
            .handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await;

        let body_json = serde_json::from_slice(&resp.body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&resp.body).to_string()));
        self.transcript.lock().unwrap().push(FlightRecord {
            now_ms: self.clock.now_ms(),
            method: method.to_string(),
            uri: uri.to_string(),
            status: resp.status.as_u16(),
            body_json,
            steps: resp.steps.clone(),
        });
        resp
    }

    pub fn transcript(&self) -> Vec<FlightRecord> {
        self.transcript.lock().unwrap().clone()
    }
}
