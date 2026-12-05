use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bebox_core::config::{FsSource, MemorySource, TlsConfig};
use bebox_core::{BuildOptimizers, generate_native_crate};
use bebox_runtime::engine::NoopOutbound;
use bebox_runtime::{BeboxEngine, DevReloader, ReloadOutcome, SystemClock, SystemRng, TlsRuntime};
use bebox_sim::SimBox;
use bytes::Buf;
use serde_json::Value;

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got `{}`: {e}",
            String::from_utf8_lossy(bytes)
        )
    })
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

#[tokio::test]
async fn tier3_python_worker_bidirectional_db_journal_and_crash_recovery() {
    let tmp = unique_tmp_dir("bebox-tier3-py");
    let sdk_python = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk/python")
        .canonicalize()
        .unwrap();

    let worker_py = tmp.join("workers/ml_worker.py");
    std::fs::create_dir_all(worker_py.parent().unwrap()).unwrap();
    std::fs::write(
        &worker_py,
        r#"
import os, sys
from bebox import handler, json_response, serve_worker

@handler("create_and_score")
def create_and_score(req, ctx):
    acct = int(req.body["account"])
    bal = int(req.body["balance"])
    res = ctx.state.call("CreateAccount", ctx.request_id, {"account": acct, "balance": bal})
    score = ctx.journal("ml_score", lambda: {"risk": "low", "pid": os.getpid(), "bal": bal})
    return json_response(201, {"account": acct, "db": res, "score": score})

@handler("get_account")
def get_account(req, ctx):
    acct = int(req.params["id"])
    row = ctx.state.get("accounts", acct)
    if row is None:
        return json_response(404, {"error": "not found"})
    return json_response(200, {"id": acct, "balance": row["balance"], "pid": os.getpid()})

@handler("crash_once")
def crash_once(req, ctx):
    os._exit(1)

if __name__ == "__main__":
    serve_worker()
"#,
    )
    .unwrap();

    let config = format!(
        r#"
[app]
name = "py-tier3-demo"

[state]
preset = "ledger"

[workers.python]
command = ["python3", "{}"]
extensions = [".py"]
env = {{ PYTHONPATH = "{}" }}

[[route]]
path = "/py/accounts"
method = "POST"
auth = "none"
handler = "workers/ml_worker.py#create_and_score"

[[route]]
path = "/py/accounts/{{id}}"
method = "GET"
auth = "none"
cache = {{ ttl = "60s" }}
handler = "workers/ml_worker.py#get_account"

[[route]]
path = "/py/crash"
method = "POST"
auth = "none"
handler = "workers/ml_worker.py#crash_once"
"#,
        worker_py.display(),
        sdk_python.display(),
    );
    std::fs::write(tmp.join("bebox.toml"), config).unwrap();

    let src = FsSource::new(&tmp);
    let sim = SimBox::start(&src, "bebox.toml", 77).expect("SimBox start with Tier 3 python");

    // 1. Python worker writes to embedded `dimedb` AND journals into `SystemDb`!
    let c = sim
        .send(
            "POST",
            "/py/accounts",
            &[("idempotency-key", "py-req-1")],
            Some(serde_json::json!({"account": 77, "balance": 900})),
        )
        .await;
    assert_eq!(
        c.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&c.body)
    );
    let cj = parse_json(&c.body);
    assert_eq!(cj["db"]["outcome"], "done");
    assert_eq!(cj["score"]["risk"], "low");

    // 2. Python worker reads from `dimedb` -> cached with exact ReadSet tracking!
    let g1 = sim.send("GET", "/py/accounts/77", &[], None).await;
    assert_eq!(g1.status.as_u16(), 200);
    let g1j = parse_json(&g1.body);
    assert_eq!(g1j["balance"], 900);
    let first_pid = g1j["pid"].as_i64().unwrap();
    assert!(
        !g1.read_set.rows.is_empty(),
        "Tier 3 Python worker db.get must populate ReadSet!"
    );

    // 3. Mutate account 77 directly in `dimedb` -> ReadSet cache invalidates automatically!
    let db = sim.engine.state.as_ref().unwrap();
    let deb = db
        .call_json(
            "Debit",
            9999,
            &serde_json::json!({"account": 77, "amount": 150}),
        )
        .unwrap();
    assert_eq!(deb["outcome"], "done");
    // Give the change-feed thread a brief moment to invalidate the cache.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let g2 = sim.send("GET", "/py/accounts/77", &[], None).await;
    assert_eq!(g2.status.as_u16(), 200);
    assert_eq!(
        parse_json(&g2.body)["balance"],
        750,
        "ReadSetCache must invalidate stale Tier 3 Python response after dimedb mutation"
    );

    // 4. Crash the Python subprocess -> supervisor automatically respawns it on next request!
    let crash = sim.send("POST", "/py/crash", &[], None).await;
    assert_eq!(crash.status.as_u16(), 500);

    // Clear cache by mutating again so the next GET actually invokes the respawned Python worker!
    let _ = db
        .call_json(
            "Debit",
            10000,
            &serde_json::json!({"account": 77, "amount": 50}),
        )
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let g3 = sim.send("GET", "/py/accounts/77", &[], None).await;
    assert_eq!(g3.status.as_u16(), 200);
    let g3j = parse_json(&g3.body);
    assert_eq!(g3j["balance"], 700);
    assert_ne!(
        g3j["pid"].as_i64().unwrap(),
        first_pid,
        "crashed Tier 3 Python worker must have been automatically respawned with a fresh PID"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn go_wasip1_reactor_runs_in_process_with_db_and_deterministic_sim() {
    let tmp = unique_tmp_dir("bebox-go-wasm");
    let sdk_go = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk/go")
        .canonicalize()
        .unwrap();

    std::fs::write(
        tmp.join("go.mod"),
        format!(
            "module gowasmtest\n\ngo 1.24\n\nrequire github.com/j4crev/bebox/sdk/go v0.0.0\nreplace github.com/j4crev/bebox/sdk/go => {}\n",
            sdk_go.display()
        ),
    )
    .unwrap();

    std::fs::write(
        tmp.join("main.go"),
        r#"package main

import (
	"strconv"
	bebox "github.com/j4crev/bebox/sdk/go"
)

type AccountRow struct {
	Balance  uint64 `json:"balance"`
	Credited uint64 `json:"credited"`
	Debited  uint64 `json:"debited"`
}

func init() {
	bebox.Handle("create", func(req *bebox.Request, ctx *bebox.Context) (bebox.Response, error) {
		var body struct {
			Account uint64 `json:"account"`
			Balance uint64 `json:"balance"`
		}
		if err := req.DecodeBody(&body); err != nil {
			return bebox.JSON(400, map[string]any{"error": err.Error()}), nil
		}
		res, err := ctx.State.Call("CreateAccount", ctx.RequestID, map[string]any{
			"account": body.Account,
			"balance": body.Balance,
		})
		if err != nil {
			return bebox.JSON(500, map[string]any{"error": err.Error()}), nil
		}
		now, _ := ctx.NowMs()
		r, _ := ctx.RandU64()
		return bebox.JSON(201, map[string]any{
			"lang":    "go-wasip1",
			"account": body.Account,
			"result":  res,
			"now_ms":  now,
			"rand":    r,
		}), nil
	})

	bebox.Handle("get", func(req *bebox.Request, ctx *bebox.Context) (bebox.Response, error) {
		idStr, _ := req.Params["id"].(string)
		id, _ := strconv.ParseUint(idStr, 10, 64)
		var row AccountRow
		found, err := ctx.State.Get("accounts", id, &row)
		if err != nil {
			return bebox.JSON(500, map[string]any{"error": err.Error()}), nil
		}
		if !found {
			return bebox.JSON(404, map[string]any{"error": "not found"}), nil
		}
		return bebox.JSON(200, map[string]any{
			"lang":    "go-wasip1",
			"id":      id,
			"balance": row.Balance,
		}), nil
	})
}

func main() {}
"#,
    )
    .unwrap();

    let wasm_out = tmp.join("go_handler.wasm");
    let build = Command::new("go")
        .current_dir(&tmp)
        .env("GOOS", "wasip1")
        .env("GOARCH", "wasm")
        .args(["build", "-buildmode=c-shared", "-o"])
        .arg(&wasm_out)
        .arg(".")
        .output()
        .expect("run go build GOOS=wasip1");
    assert!(
        build.status.success(),
        "Go wasip1 build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let wasm_bytes = std::fs::read(&wasm_out).unwrap();

    let src = MemorySource::default()
        .with_text(
            "bebox.toml",
            r#"
[app]
name = "go-wasm-demo"

[state]
preset = "ledger"

[[route]]
path = "/go/accounts"
method = "POST"
auth = "none"
handler = "handlers/go_handler.wasm#create"

[[route]]
path = "/go/accounts/{id}"
method = "GET"
auth = "none"
handler = "handlers/go_handler.wasm#get"
"#,
        )
        .with_bytes("handlers/go_handler.wasm", wasm_bytes);

    // Run twice with the exact same SimBox seed and assert bit-for-bit identical output!
    let mut outputs = Vec::new();
    for _ in 0..2 {
        let sim = SimBox::start(&src, "bebox.toml", 2026).expect("SimBox start with Go wasip1");
        let c = sim
            .send(
                "POST",
                "/go/accounts",
                &[("idempotency-key", "go-1")],
                Some(serde_json::json!({"account": 55, "balance": 1234})),
            )
            .await;
        assert_eq!(
            c.status.as_u16(),
            201,
            "body={}",
            String::from_utf8_lossy(&c.body)
        );
        let g = sim.send("GET", "/go/accounts/55", &[], None).await;
        assert_eq!(
            g.status.as_u16(),
            200,
            "body={}",
            String::from_utf8_lossy(&g.body)
        );
        assert_eq!(parse_json(&g.body)["balance"], 1234);
        assert_eq!(parse_json(&g.body)["lang"], "go-wasip1");
        outputs.push((c.body, g.body));
    }
    assert_eq!(
        outputs[0], outputs[1],
        "Go wasip1 Wasm reactor must be 100% deterministic inside bebox-sim"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tier0_boxc_synthesizes_and_compiles_native_rust_dimedb_engine() {
    let example_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/polyglot-wallet");
    let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let src = FsSource::new(&example_dir);
    let build_dir = unique_tmp_dir("bebox-tier0-boxc");

    let generated = generate_native_crate(
        &src,
        "bebox.toml",
        &build_dir,
        &ws_root,
        BuildOptimizers::default(),
    )
    .expect("generate_native_crate");

    assert!(
        generated.tier0_fused,
        "polyglot-wallet ledger preset must fuse to Tier 0 native Rust dimedb!"
    );
    let tier0_rs = std::fs::read_to_string(build_dir.join("src/tier0_state.rs"))
        .expect("read generated tier0_state.rs");
    assert!(tier0_rs.contains("#![forbid(unsafe_code)]"));
    assert!(tier0_rs.contains("pub struct Tier0State"));
    assert!(tier0_rs.contains("pub struct Tier0Engine"));
    assert!(tier0_rs.contains("pub fn get_accounts"));

    // Actually type-check the synthesized crate (including `src/tier0_state.rs`) with `cargo check`!
    let check = Command::new("cargo")
        .current_dir(&build_dir)
        .env("CARGO_TARGET_DIR", ws_root.join("target"))
        .args(["check"])
        .output()
        .expect("run cargo check on generated Tier 0 crate");
    assert!(
        check.status.success(),
        "generated Tier 0 crate failed `cargo check`:\n{}",
        String::from_utf8_lossy(&check.stderr)
    );

    let _ = std::fs::remove_dir_all(&build_dir);
}

#[tokio::test]
async fn bebox_dev_live_reload_hot_swaps_cartridge_preserving_dimedb_state() {
    let tmp = unique_tmp_dir("bebox-dev-reload");
    std::fs::create_dir_all(tmp.join("handlers")).unwrap();
    std::fs::write(
        tmp.join("handlers/app.ts"),
        r#"
export function create(req, ctx) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, { account: req.body.account, balance: req.body.balance });
  return { status: 201, json: { version: "v1", res } };
}
export function read(req, ctx) {
  const row = ctx.state.get("accounts", Number(req.params.id));
  return { status: row ? 200 : 404, json: { version: "v1", row } };
}
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("bebox.toml"),
        format!(
            r#"
[app]
name = "dev-reload-test"

[state]
dir = "{}/data"
preset = "ledger"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/app.ts#create"

[[route]]
path = "/accounts/{{id}}"
method = "GET"
auth = "none"
handler = "handlers/app.ts#read"
"#,
            tmp.display()
        ),
    )
    .unwrap();

    let src = FsSource::new(&tmp);
    let engine = BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(NoopOutbound),
        true,
    )
    .expect("open engine");
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let mut reloader = DevReloader::new(&tmp, "bebox.toml", Arc::clone(&engine));
    assert!(matches!(reloader.check_once(), ReloadOutcome::Unchanged));

    // 1. Write state into embedded `dimedb` under v1.
    let create_req = http::Request::builder()
        .method("POST")
        .uri("/accounts")
        .header("content-type", "application/json")
        .body(bytes::Bytes::from_static(br#"{"account":9,"balance":450}"#))
        .unwrap();
    let r1 = engine.handle_request(create_req, ip).await;
    assert_eq!(r1.status.as_u16(), 201);
    assert_eq!(parse_json(&r1.body)["version"], "v1");

    // 2. Edit handler on disk -> `DevReloader` hot-swaps Cartridge to v2 without restarting `dimedb`!
    std::fs::write(
        tmp.join("handlers/app.ts"),
        r#"
export function create(req, ctx) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, { account: req.body.account, balance: req.body.balance });
  return { status: 201, json: { version: "v2", res } };
}
export function read(req, ctx) {
  const row = ctx.state.get("accounts", Number(req.params.id));
  return { status: row ? 200 : 404, json: { version: "v2", row } };
}
"#,
    )
    .unwrap();

    match reloader.check_once() {
        ReloadOutcome::Reloaded(receipt) => assert_eq!(receipt.active_version, 2),
        other => panic!("expected ReloadOutcome::Reloaded(v2), got {other:?}"),
    }

    // 3. New v2 code serves immediately AND `dimedb` account 9 is still intact!
    let get_req = http::Request::builder()
        .method("GET")
        .uri("/accounts/9")
        .body(bytes::Bytes::new())
        .unwrap();
    let r2 = engine.handle_request(get_req, ip).await;
    assert_eq!(r2.status.as_u16(), 200);
    let r2j = parse_json(&r2.body);
    assert_eq!(r2j["version"], "v2");
    assert_eq!(r2j["row"]["balance"], 450);

    // 4. Broken edit keeps v2 serving safely!
    std::fs::write(tmp.join("bebox.toml"), "this is = [broken toml").unwrap();
    assert!(matches!(reloader.check_once(), ReloadOutcome::Error(_)));
    assert_eq!(engine.active_version(), 2);

    drop(reloader);
    drop(engine);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn native_tls13_acme_challenge_cert_hotswap_and_live_http3_quic() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Initialize TLS 1.3 + HTTP/3 QUIC with self-signed dev cert.
    let tls_cfg = TlsConfig {
        enabled: true,
        self_signed: true,
        http3: true,
        ..TlsConfig::default()
    };
    let tls = TlsRuntime::from_config(&tls_cfg).expect("init TlsRuntime");

    // 2. Verify ACME HTTP-01 challenge store & zero-downtime live certificate swap.
    tls.acme_challenges
        .set("acme-token-xyz", "acme-token-xyz.thumbprint123");
    assert_eq!(
        tls.acme_challenges.get("acme-token-xyz").as_deref(),
        Some("acme-token-xyz.thumbprint123")
    );
    let orig_pem = tls.resolver.active_cert_pem();
    let renewed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    tls.swap_pem(&renewed.cert.pem(), &renewed.key_pair.serialize_pem())
        .expect("live cert swap");
    assert_ne!(tls.resolver.active_cert_pem(), orig_pem);

    // 3. Boot a real live HTTP/3 (QUIC) UDP server backed by `BeboxEngine`!
    let src = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "h3-demo"

[[route]]
path = "/health"
method = "GET"
auth = "none"
respond = { status = 200, json = { ok = true, transport = "http3" } }
"#,
    );
    let sim = SimBox::start(&src, "bebox.toml", 88).expect("SimBox start");
    // Rebuild fresh TlsRuntime so client trusts the exact self-signed cert DER.
    let tls_live = TlsRuntime::from_config(&tls_cfg).expect("init live TlsRuntime");
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server_ep = tls_live
        .start_http3(bind_addr, Arc::clone(&sim.engine))
        .expect("start HTTP/3 UDP server");
    let server_addr = server_ep.local_addr().unwrap();

    // 4. Connect a real `quinn` + `h3` HTTP/3 client over UDP and send `GET /health`!
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            tls_live.cert_der.clone(),
        ))
        .unwrap();
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
    ));
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(quic_client);

    let conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .expect("QUIC handshake");
    let h3_conn = h3_quinn::Connection::new(conn);
    let (mut driver, mut send_req) = h3::client::new(h3_conn).await.expect("h3 client");
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://localhost/health")
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.expect("send h3 req");
    stream.finish().await.expect("finish h3 req");
    let resp = stream.recv_response().await.expect("recv h3 resp");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers()
            .get("x-bebox-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("h3")
    );

    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("recv h3 data") {
        body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    let j = parse_json(&body);
    assert_eq!(j["ok"], true);
    assert_eq!(j["transport"], "http3");

    // 5. Verify `GET /_bebox/health` over HTTP/3 also reports `bebox_version`.
    let h3_health_req = http::Request::builder()
        .method("GET")
        .uri("https://localhost/_bebox/health")
        .body(())
        .unwrap();
    let mut h3_health_stream = send_req
        .send_request(h3_health_req)
        .await
        .expect("send h3 health req");
    h3_health_stream
        .finish()
        .await
        .expect("finish h3 health req");
    let h3_health_resp = h3_health_stream
        .recv_response()
        .await
        .expect("recv h3 health resp");
    assert_eq!(h3_health_resp.status().as_u16(), 200);
    let mut h3_health_body = Vec::new();
    while let Some(mut chunk) = h3_health_stream
        .recv_data()
        .await
        .expect("recv h3 health data")
    {
        h3_health_body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    let hj = parse_json(&h3_health_body);
    assert_eq!(hj["ok"], true);
    assert_eq!(hj["bebox_version"], env!("CARGO_PKG_VERSION"));

    server_ep.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
}
