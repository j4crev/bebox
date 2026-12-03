//! Comprehensive release-mode throughput & latency percentile benchmark suite for `bebox`.
//!
//! Run in release mode:
//!   cargo run --release -p bebox-bench
//!   cargo run --release -p bebox-bench -- --json /tmp/bebox-bench.json

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bebox_abi::{BoxHost, CartridgeOp, HandlerRequest, HandlerResponse};
use bebox_core::config::{
    ClusterConfig, ClusterPeer, FsSource, MemorySource, pack_cartridge,
};
use bebox_runtime::engine::NoopOutbound;
use bebox_runtime::{BeboxClusterNode, BeboxEngine, SystemClock, SystemRng};
use bebox_sim::MockOutbound;
use bytes::Bytes;
use dimedb::disk::FileDir;
use dimedb_consensus::Role;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize)]
struct BenchResult {
    name: String,
    category: String,
    concurrency: usize,
    requests: usize,
    elapsed_ms: f64,
    rps: f64,
    mean_us: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    notes: String,
}

fn summarize(
    name: &str,
    category: &str,
    concurrency: usize,
    mut latencies_ns: Vec<u64>,
    elapsed: Duration,
    notes: &str,
) -> BenchResult {
    latencies_ns.sort_unstable();
    let n = latencies_ns.len().max(1);
    let elapsed_s = elapsed.as_secs_f64().max(1e-9);
    let rps = (latencies_ns.len() as f64) / elapsed_s;
    let mean_us = (latencies_ns.iter().map(|&v| v as f64).sum::<f64>() / n as f64) / 1_000.0;
    let pct = |p: f64| -> f64 {
        let idx = (((n - 1) as f64) * p).round() as usize;
        (latencies_ns[idx.min(n - 1)] as f64) / 1_000.0
    };
    BenchResult {
        name: name.to_string(),
        category: category.to_string(),
        concurrency,
        requests: latencies_ns.len(),
        elapsed_ms: elapsed_s * 1_000.0,
        rps,
        mean_us,
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        notes: notes.to_string(),
    }
}

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_tcp_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

/// Tier 2 `#![forbid(unsafe_code)]`-equivalent native Rust handler reading directly from `dimedb`.
fn fast_audit_native(req: &HandlerRequest, host: &dyn BoxHost) -> HandlerResponse {
    let id_val = req
        .params
        .get("id")
        .cloned()
        .unwrap_or_else(|| json!(1001));
    let id_num = id_val
        .as_u64()
        .or_else(|| id_val.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(1001);
    match host.db_get("accounts", &json!(id_num)) {
        Ok(Some(acct)) => HandlerResponse::json(
            200,
            json!({
                "tier": "native-rust-pku",
                "id": id_num,
                "balance": acct["balance"],
                "credited": acct["credited"],
                "debited": acct["debited"],
            }),
        ),
        Ok(None) => HandlerResponse::json(404, json!({ "error": "not found" })),
        Err(e) => HandlerResponse::json(500, json!({ "error": e })),
    }
}

async fn run_engine_bench<F>(
    name: &str,
    category: &str,
    engine: Arc<BeboxEngine>,
    concurrency: usize,
    warmup: usize,
    total_requests: usize,
    notes: &str,
    make_req: F,
) -> BenchResult
where
    F: Fn(usize) -> http::Request<Bytes> + Send + Sync + 'static,
{
    let make_req = Arc::new(make_req);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    for i in 0..warmup {
        let resp = engine.handle_request(make_req(i), ip).await;
        assert!(
            resp.status.as_u16() < 400,
            "warmup failed in `{name}`: {} {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }

    let per_worker = (total_requests / concurrency.max(1)).max(1);
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for w in 0..concurrency {
        let eng = Arc::clone(&engine);
        let mk = Arc::clone(&make_req);
        let bname = name.to_string();
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(per_worker);
            let base = warmup + w * per_worker;
            for j in 0..per_worker {
                let req = mk(base + j);
                let s = Instant::now();
                let resp = eng.handle_request(req, ip).await;
                let dt = s.elapsed().as_nanos() as u64;
                assert!(
                    resp.status.as_u16() < 400,
                    "request failed in `{bname}`: {} {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
                lats.push(dt);
            }
            lats
        }));
    }

    let mut all_lats = Vec::with_capacity(per_worker * concurrency);
    for h in handles {
        all_lats.extend(h.await.unwrap());
    }
    let elapsed = t0.elapsed();
    summarize(name, category, concurrency, all_lats, elapsed, notes)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_out = args
        .windows(2)
        .find(|w| w[0] == "--json")
        .map(|w| PathBuf::from(&w[1]));

    let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let example_dir = ws_root.join("examples/polyglot-wallet");
    let src = FsSource::new(&example_dir);

    let tmp_base = unique_tmp_dir("bebox-bench");
    let db_dir = FileDir::open(&tmp_base.join("db")).unwrap();
    let sys_dir = FileDir::open(&tmp_base.join("sys")).unwrap();

    let engine = BeboxEngine::start_with_dirs(
        &src,
        "bebox.toml",
        Some(db_dir),
        Some(sys_dir),
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(MockOutbound::default()),
        false,
    )
    .expect("start BeboxEngine");
    engine
        .native
        .register("handlers/fast_audit.rs#fast_audit", fast_audit_native);

    let pku = engine.pku.status();
    eprintln!(
        "=== bebox benchmark suite (pku_hw={}, pkey={:?}) ===",
        pku.hardware_enabled, pku.pkey
    );

    // Seed account 1001 with huge balance for read & debit benchmarks.
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let seed_req = http::Request::builder()
        .method("POST")
        .uri("/accounts")
        .header("x-api-key", "dev-key")
        .header("content-type", "application/json")
        .body(Bytes::from_static(
            br#"{"account":1001,"balance":100000000}"#,
        ))
        .unwrap();
    let seed_resp = engine.handle_request(seed_req, ip).await;
    assert_eq!(seed_resp.status.as_u16(), 201);

    // Also add uncached Tier 2 native and Tier 1B TS read routes (since `/accounts/{id}` and
    // `/accounts/{id}/fast-audit` in `examples/polyglot-wallet/bebox.toml` both configure
    // `cache = { ttl = "60s" }`) by hot-swapping Cartridge v2.
    let mut v2 = pack_cartridge(&src, "bebox.toml", 2, 1_700_000_000_000).unwrap();
    v2.config_toml.push_str(
        r#"
[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true } }

[[route]]
path = "/accounts/{id}/fast-audit-uncached"
method = "GET"
auth = "api_key"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/fast_audit.rs#fast_audit"

[[route]]
path = "/accounts/{id}/ts-uncached"
method = "GET"
auth = "api_key"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/wallet.ts#getAccount"
"#,
    );
    let swap_receipt = engine
        .apply_cartridge_op_checked(1, CartridgeOp::Deploy(v2), true)
        .expect("deploy v2 with health + ts-uncached");

    let mut results: Vec<BenchResult> = Vec::new();

    // 1. Static declarative route (unsworn-core router baseline)
    results.push(
        run_engine_bench(
            "static_route_c1",
            "Router",
            Arc::clone(&engine),
            1,
            500,
            20_000,
            "GET /health (static JSON, auth=none)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/health")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );
    results.push(
        run_engine_bench(
            "static_route_c16",
            "Router",
            Arc::clone(&engine),
            16,
            500,
            40_000,
            "GET /health @ 16 concurrent tasks",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/health")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );

    // 2. Exact Read-Set HTTP Cache Hit (authenticated)
    results.push(
        run_engine_bench(
            "read_set_cache_hit_c16",
            "Cache",
            Arc::clone(&engine),
            16,
            200,
            40_000,
            "GET /accounts/1001 (api_key + ReadSetCache hit)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );

    // 3. Tier 2 Native Rust + Hardware PKU domain gate reading live dimedb (uncached)
    results.push(
        run_engine_bench(
            "tier2_native_pku_read_c1",
            "Tier 2 Native",
            Arc::clone(&engine),
            1,
            200,
            20_000,
            "GET /accounts/1001/fast-audit-uncached (native Rust + WRPKRU + dimedb)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001/fast-audit-uncached")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );
    results.push(
        run_engine_bench(
            "tier2_native_pku_read_c16",
            "Tier 2 Native",
            Arc::clone(&engine),
            16,
            500,
            40_000,
            "GET /accounts/1001/fast-audit-uncached @ 16 tasks",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001/fast-audit-uncached")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );

    // 4. Tier 1A Rust Wasmtime handler reading live dimedb (uncached, pooled instance)
    results.push(
        run_engine_bench(
            "tier1a_rust_wasm_read_c1",
            "Tier 1A Wasm",
            Arc::clone(&engine),
            1,
            200,
            10_000,
            "GET /accounts/1001/audit (Rust Wasmtime InstancePre pool + dimedb)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001/audit")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );
    results.push(
        run_engine_bench(
            "tier1a_rust_wasm_read_c16",
            "Tier 1A Wasm",
            Arc::clone(&engine),
            16,
            400,
            32_000,
            "GET /accounts/1001/audit @ 16 tasks (pooled instances)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001/audit")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );

    // 5. Tier 1B TypeScript (QuickJS-NG) reading live dimedb (uncached, pooled isolate)
    results.push(
        run_engine_bench(
            "tier1b_ts_quickjs_read_c1",
            "Tier 1B JS/TS",
            Arc::clone(&engine),
            1,
            200,
            10_000,
            "GET /accounts/1001/ts-uncached (QuickJS-NG pooled isolate + dimedb)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001/ts-uncached")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );
    results.push(
        run_engine_bench(
            "tier1b_ts_quickjs_read_c16",
            "Tier 1B JS/TS",
            Arc::clone(&engine),
            16,
            400,
            32_000,
            "GET /accounts/1001/ts-uncached @ 16 tasks (pooled isolates)",
            |_| {
                http::Request::builder()
                    .method("GET")
                    .uri("/accounts/1001/ts-uncached")
                    .header("x-api-key", "dev-key")
                    .body(Bytes::new())
                    .unwrap()
            },
        )
        .await,
    );

    // 6. Durable fsynced transactional writes via TS -> dimedb (c=1 and c=16 group-commit!)
    let acct_seq = Arc::new(AtomicU64::new(10_000));
    let seq1 = Arc::clone(&acct_seq);
    results.push(
        run_engine_bench(
            "durable_ts_write_c1",
            "Durable Write",
            Arc::clone(&engine),
            1,
            20,
            400,
            "POST /accounts (QuickJS -> dimedb fsync WAL)",
            move |_| {
                let id = seq1.fetch_add(1, Ordering::Relaxed);
                http::Request::builder()
                    .method("POST")
                    .uri("/accounts")
                    .header("x-api-key", "dev-key")
                    .header("content-type", "application/json")
                    .body(Bytes::from(format!(r#"{{"account":{id},"balance":100}}"#)))
                    .unwrap()
            },
        )
        .await,
    );
    let seq16 = Arc::clone(&acct_seq);
    results.push(
        run_engine_bench(
            "durable_ts_write_c16",
            "Durable Write",
            Arc::clone(&engine),
            16,
            32,
            1_600,
            "POST /accounts @ 16 concurrent group-commit tasks",
            move |_| {
                let id = seq16.fetch_add(1, Ordering::Relaxed);
                http::Request::builder()
                    .method("POST")
                    .uri("/accounts")
                    .header("x-api-key", "dev-key")
                    .header("content-type", "application/json")
                    .body(Bytes::from(format!(r#"{{"account":{id},"balance":100}}"#)))
                    .unwrap()
            },
        )
        .await,
    );

    // 7. Live HTTP/1.1 TCP Loopback Server (Hyper keep-alive pool @ 16 clients)
    {
        let port = free_tcp_port();
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let listener = TcpListener::bind(addr).await.unwrap();
        let eng_srv = Arc::clone(&engine);
        let srv_handle = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let eng = Arc::clone(&eng_srv);
                let peer_ip = peer.ip();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let eng = Arc::clone(&eng);
                        async move {
                            use hyper::body::Body as _;
                            let (parts, incoming) = req.into_parts();
                            let body = if incoming.is_end_stream() {
                                Bytes::new()
                            } else {
                                incoming
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes())
                                    .unwrap_or_default()
                            };
                            let h = eng
                                .handle_request(http::Request::from_parts(parts, body), peer_ip)
                                .await;
                            let mut b = http::Response::builder().status(h.status);
                            for (k, v) in &h.headers {
                                b = b.header(k, v);
                            }
                            Ok::<_, Infallible>(b.body(Full::new(h.body)).unwrap_or_else(|_| {
                                http::Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            }))
                        }
                    });
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        for (label, path, total, note) in [
            (
                "http_tcp_cache_hit_c16",
                "/accounts/1001",
                16_000,
                "Real Hyper HTTP/1.1 TCP -> ReadSetCache hit",
            ),
            (
                "http_tcp_tier2_native_c16",
                "/accounts/1001/fast-audit-uncached",
                16_000,
                "Real Hyper HTTP/1.1 TCP -> uncached Tier 2 native + dimedb",
            ),
        ] {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build(connector);

            let uri = format!("http://127.0.0.1:{port}{path}");
            let concurrency = 16usize;

            // Warm all 16 concurrent pooled TCP keep-alive connections symmetrically before timing!
            let mut warm_hs = Vec::with_capacity(concurrency);
            for _ in 0..concurrency {
                let cl = client.clone();
                let u = uri.clone();
                warm_hs.push(tokio::spawn(async move {
                    for _ in 0..32 {
                        let req = http::Request::builder()
                            .method("GET")
                            .uri(&u)
                            .header("x-api-key", "dev-key")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp = cl.request(req).await.unwrap();
                        assert_eq!(resp.status().as_u16(), 200);
                        let _ = resp.into_body().collect().await.unwrap();
                    }
                }));
            }
            for wh in warm_hs {
                wh.await.unwrap();
            }

            let per_worker = total / concurrency;
            let t0 = Instant::now();
            let mut hs = Vec::with_capacity(concurrency);
            for _ in 0..concurrency {
                let cl = client.clone();
                let u = uri.clone();
                hs.push(tokio::spawn(async move {
                    let mut lats = Vec::with_capacity(per_worker);
                    for _ in 0..per_worker {
                        let req = http::Request::builder()
                            .method("GET")
                            .uri(&u)
                            .header("x-api-key", "dev-key")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let s = Instant::now();
                        let resp = cl.request(req).await.unwrap();
                        assert_eq!(resp.status().as_u16(), 200);
                        let _ = resp.into_body().collect().await.unwrap();
                        lats.push(s.elapsed().as_nanos() as u64);
                    }
                    lats
                }));
            }
            let mut all_lats = Vec::with_capacity(total);
            for h in hs {
                all_lats.extend(h.await.unwrap());
            }
            results.push(summarize(label, "HTTP/TCP", concurrency, all_lats, t0.elapsed(), note));
        }

        srv_handle.abort();
    }

    // 8. Tier 3 Python supervised worker (bidirectional stdio NDJSON -> dimedb)
    {
        let py_dir = tmp_base.join("py-bench");
        std::fs::create_dir_all(py_dir.join("workers")).unwrap();
        let sdk_python = ws_root.join("sdk/python").canonicalize().unwrap();
        let worker_py = py_dir.join("workers/bench.py");
        std::fs::write(
            &worker_py,
            r#"
from bebox import handler, json_response, serve_worker

@handler("get")
def get_acct(req, ctx):
    row = ctx.db.get("accounts", 1001)
    return json_response(200, {"balance": row["balance"] if row else 0})

if __name__ == "__main__":
    serve_worker()
"#,
        )
        .unwrap();
        std::fs::write(
            py_dir.join("bebox.toml"),
            format!(
                r#"
[app]
name = "py-bench"

[db]
dir = "{}/db"
preset = "ledger"

[workers.python]
command = ["python3", "{}"]
extensions = [".py"]
env = {{ PYTHONPATH = "{}" }}

[[route]]
path = "/py/get"
method = "GET"
auth = "none"
handler = "workers/bench.py#get"
"#,
                py_dir.display(),
                worker_py.display(),
                sdk_python.display(),
            ),
        )
        .unwrap();
        let py_src = FsSource::new(&py_dir);
        let py_eng = BeboxEngine::open_from_source(
            &py_src,
            "bebox.toml",
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(NoopOutbound),
            false,
        )
        .unwrap();
        py_eng
            .db
            .as_ref()
            .unwrap()
            .call_json("CreateAccount", 1, &json!({"account": 1001, "balance": 500}))
            .unwrap();

        results.push(
            run_engine_bench(
                "tier3_python_worker_read_c1",
                "Tier 3 Python",
                Arc::clone(&py_eng),
                1,
                50,
                2_000,
                "GET /py/get (Python3 stdio RPC -> ctx.db.get, c=1)",
                |_| {
                    http::Request::builder()
                        .method("GET")
                        .uri("/py/get")
                        .body(Bytes::new())
                        .unwrap()
                },
            )
            .await,
        );
        results.push(
            run_engine_bench(
                "tier3_python_worker_read_c16",
                "Tier 3 Python",
                py_eng,
                16,
                64,
                6_400,
                "GET /py/get @ 16 tasks (pooled Python3 workers -> ctx.db.get)",
                |_| {
                    http::Request::builder()
                        .method("GET")
                        .uri("/py/get")
                        .body(Bytes::new())
                        .unwrap()
                },
            )
            .await,
        );
    }

    // 9. Tier 1A Go `wasip1` reactor (in-process Wasmtime -> dimedb)
    if Command::new("go").arg("version").output().is_ok_and(|o| o.status.success()) {
        let go_dir = tmp_base.join("go-bench");
        std::fs::create_dir_all(&go_dir).unwrap();
        let sdk_go = ws_root.join("sdk/go").canonicalize().unwrap();
        std::fs::write(
            go_dir.join("go.mod"),
            format!(
                "module gobench\n\ngo 1.24\n\nrequire github.com/bebox-dev/bebox-go v0.0.0\nreplace github.com/bebox-dev/bebox-go => {}\n",
                sdk_go.display()
            ),
        )
        .unwrap();
        std::fs::write(
            go_dir.join("main.go"),
            r#"package main

import bebox "github.com/bebox-dev/bebox-go"

type Acct struct {
	Balance uint64 `json:"balance"`
}

func init() {
	bebox.Handle("get", func(req *bebox.Request, ctx *bebox.Context) (bebox.Response, error) {
		var row Acct
		_, _ = ctx.DB.Get("accounts", 1001, &row)
		return bebox.JSON(200, map[string]any{"balance": row.Balance}), nil
	})
}

func main() {}
"#,
        )
        .unwrap();
        let wasm_out = go_dir.join("go_bench.wasm");
        let built = Command::new("go")
            .current_dir(&go_dir)
            .env("GOOS", "wasip1")
            .env("GOARCH", "wasm")
            .args(["build", "-buildmode=c-shared", "-o"])
            .arg(&wasm_out)
            .arg(".")
            .output()
            .unwrap();
        if built.status.success() {
            let wasm_bytes = std::fs::read(&wasm_out).unwrap();
            let go_src = MemorySource::default()
                .with_text(
                    "bebox.toml",
                    format!(
                        r#"
[app]
name = "go-bench"

[db]
dir = "{}/db"
preset = "ledger"

[[route]]
path = "/go/get"
method = "GET"
auth = "none"
handler = "handlers/go_bench.wasm#get"
"#,
                        go_dir.display()
                    ),
                )
                .with_bytes("handlers/go_bench.wasm", wasm_bytes);
            let go_eng = BeboxEngine::open_from_source(
                &go_src,
                "bebox.toml",
                Arc::new(SystemClock::new()),
                Arc::new(SystemRng::new()),
                Arc::new(NoopOutbound),
                false,
            )
            .unwrap();
            go_eng
                .db
                .as_ref()
                .unwrap()
                .call_json("CreateAccount", 1, &json!({"account": 1001, "balance": 500}))
                .unwrap();

            results.push(
                run_engine_bench(
                    "tier1a_go_wasip1_read_c1",
                    "Tier 1A Go Wasm",
                    Arc::clone(&go_eng),
                    1,
                    100,
                    5_000,
                    "GET /go/get (Go wasip1 reactor pool + dimedb)",
                    |_| {
                        http::Request::builder()
                            .method("GET")
                            .uri("/go/get")
                            .body(Bytes::new())
                            .unwrap()
                    },
                )
                .await,
            );
            results.push(
                run_engine_bench(
                    "tier1a_go_wasip1_read_c16",
                    "Tier 1A Go Wasm",
                    go_eng,
                    16,
                    200,
                    16_000,
                    "GET /go/get @ 16 tasks (pooled Go wasip1 reactors)",
                    |_| {
                        http::Request::builder()
                            .method("GET")
                            .uri("/go/get")
                            .body(Bytes::new())
                            .unwrap()
                    },
                )
                .await,
            );
        }
    }

    // 10. Live 3-node Encrypted TCP Raft Cluster (X25519 + PSK + ChaCha20-Poly1305)
    {
        let raft_tmp = tmp_base.join("raft-3node");
        let sys_ports = [free_tcp_port(), free_tcp_port(), free_tcp_port()];
        let db_ports = [free_tcp_port(), free_tcp_port(), free_tcp_port()];
        let peers: Vec<ClusterPeer> = (0..3)
            .map(|i| ClusterPeer {
                id: (i + 1) as u64,
                addr: format!("127.0.0.1:{}", sys_ports[i]),
                db_addr: Some(format!("127.0.0.1:{}", db_ports[i])),
                url: format!("http://127.0.0.1:{}", 19081 + i),
            })
            .collect();

        let mut engines = Vec::new();
        let mut nodes = Vec::new();
        for i in 0..3 {
            let cfg = ClusterConfig {
                node_id: (i + 1) as u64,
                listen: format!("127.0.0.1:{}", sys_ports[i]),
                db_listen: Some(format!("127.0.0.1:{}", db_ports[i])),
                auth_token: Some("bench-encrypted-raft-psk".into()),
                read_consistency: "local".into(),
                forward_to_leader: true,
                peers: peers.clone(),
            };
            let (eng, node) = BeboxClusterNode::start_node(
                &src,
                "bebox.toml",
                &raft_tmp.join(format!("node-{}", i + 1)),
                &cfg,
                Arc::new(SystemClock::new()),
                Arc::new(SystemRng::new()),
                Arc::new(MockOutbound::default()),
                false,
            )
            .expect("start cluster node");
            engines.push(eng);
            nodes.push(node);
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let db_leader_idx = loop {
            if let Some(pos) = nodes.iter().position(|n| n.db_role() == Some(Role::Leader)) {
                break pos;
            }
            assert!(Instant::now() < deadline, "raft election timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        let leader_eng = Arc::clone(&engines[db_leader_idx]);
        let rseq = Arc::new(AtomicU64::new(500_000));
        let rseq1 = Arc::clone(&rseq);
        results.push(
            run_engine_bench(
                "encrypted_raft3_write_c1",
                "3-Node Raft (AEAD)",
                Arc::clone(&leader_eng),
                1,
                10,
                150,
                "3-node encrypted TCP Raft RPO=0 quorum write (c=1)",
                move |_| {
                    let id = rseq1.fetch_add(1, Ordering::Relaxed);
                    http::Request::builder()
                        .method("POST")
                        .uri("/accounts")
                        .header("x-api-key", "dev-key")
                        .header("content-type", "application/json")
                        .body(Bytes::from(format!(r#"{{"account":{id},"balance":100}}"#)))
                        .unwrap()
                },
            )
            .await,
        );
        let rseq16 = Arc::clone(&rseq);
        results.push(
            run_engine_bench(
                "encrypted_raft3_write_c16",
                "3-Node Raft (AEAD)",
                Arc::clone(&leader_eng),
                16,
                32,
                640,
                "3-node encrypted TCP Raft RPO=0 quorum write (c=16)",
                move |_| {
                    let id = rseq16.fetch_add(1, Ordering::Relaxed);
                    http::Request::builder()
                        .method("POST")
                        .uri("/accounts")
                        .header("x-api-key", "dev-key")
                        .header("content-type", "application/json")
                        .body(Bytes::from(format!(r#"{{"account":{id},"balance":100}}"#)))
                        .unwrap()
                },
            )
            .await,
        );

        drop(leader_eng);
        drop(engines);
        for node in nodes {
            if let Ok(inner) = Arc::try_unwrap(node) {
                inner.close();
            }
        }
    }

    // Print human-readable Markdown summary table
    println!();
    println!(
        "| Scenario | Category | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | Notes |"
    );
    println!("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |");
    for r in &results {
        println!(
            "| `{}` | {} | {} | {} | {} | {:.1} | {:.1} | {:.1} | {} |",
            r.name,
            r.category,
            r.concurrency,
            r.requests,
            fmt_commas(r.rps.round() as u64),
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.notes,
        );
    }
    println!();
    println!(
        "Cartridge v1 -> v2 live hot-swap compile+activate time: {:.2} ms ({} µs)",
        swap_receipt.compile_us as f64 / 1_000.0,
        swap_receipt.compile_us
    );

    if let Some(out_path) = json_out {
        let payload = json!({
            "pku_hardware": pku.hardware_enabled,
            "cartridge_hotswap_us": swap_receipt.compile_us,
            "results": results,
        });
        std::fs::write(&out_path, serde_json::to_string_pretty(&payload).unwrap())
            .expect("write json output");
        eprintln!("Wrote JSON results to {}", out_path.display());
    }

    drop(engine);
    let _ = std::fs::remove_dir_all(&tmp_base);
}

fn fmt_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        let rem = s.len() - i;
        if i > 0 && rem % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}
