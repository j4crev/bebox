//! End-to-end integration tests verifying Milestones 1 & 2 (and subsequent milestones)
//! of the bebox engineering improvement plan.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use bebox_abi::{OutboundResponse, decode_base64, encode_base64};
use bebox_core::config::{CartridgeSource, FsSource, MemorySource, pack_cartridge};
use bebox_runtime::{BeboxEngine, LiveHandledResponse, OutboundByteStream, SystemClock, SystemRng};
use bebox_sim::SimBox;
use bytes::Bytes;
use serde_json::{Value, json};

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got `{}`: {e}",
            String::from_utf8_lossy(bytes)
        )
    })
}

fn make_memory_source(files: BTreeMap<String, Vec<u8>>) -> MemorySource {
    let mut mem = MemorySource::default();
    for (k, v) in files {
        mem = mem.with_bytes(k, v);
    }
    mem
}

#[tokio::test]
async fn milestone1_multifile_ts_imports_and_cartridge_roundtrip() {
    let mut files = BTreeMap::new();
    files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "multifile-ts"

[[route]]
path = "/compute"
method = "GET"
handler = "handlers/compute.ts#handle"
"#
        .to_vec(),
    );
    files.insert(
        "handlers/compute.ts".to_string(),
        br#"import { add, factor } from "../lib/math";
import { label } from "../lib/format.js";
import meta from "../lib/meta.json";
import { greet } from "acme-pkg";

export let invocationCount = 0;

export async function handle(req: any, ctx: any) {
  invocationCount += 1;
  const a = Number(req.query.a ?? "2");
  const b = Number(req.query.b ?? "3");
  const sum = await Promise.resolve(add(a, b) * factor);
  return {
    status: 200,
    json: {
      sum,
      label: label(sum),
      metaVersion: meta.version,
      greeting: greet("bebox"),
      count: invocationCount,
    },
  };
}
"#
        .to_vec(),
    );
    files.insert(
        "lib/math.ts".to_string(),
        br#"export const factor = 10;

function add(x: number, y: number): number {
  return x + y;
}

export {
  add,
};
"#
        .to_vec(),
    );
    files.insert(
        "lib/format.ts".to_string(),
        br#"export function label(n: number): string {
  return `total=${n}`;
}
"#
        .to_vec(),
    );
    files.insert(
        "lib/meta.json".to_string(),
        br#"{"version":"2026.1"}"#.to_vec(),
    );
    files.insert(
        "node_modules/acme-pkg/package.json".to_string(),
        br#"{"name":"acme-pkg","module":"dist/index.mjs"}"#.to_vec(),
    );
    files.insert(
        "node_modules/acme-pkg/dist/index.mjs".to_string(),
        br#"export function greet(name) {
  return `hello ${name}`;
}
"#
        .to_vec(),
    );

    let mem = make_memory_source(files);

    // 1. Run directly from MemorySource.
    let sim = SimBox::start(&mem, "bebox.toml", 7).expect("SimBox start");
    let resp = sim.send("GET", "/compute?a=4&b=5", &[], None).await;
    assert_eq!(
        resp.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&resp.body)
    );
    let body = parse_json(&resp.body);
    assert_eq!(body["sum"], 90);
    assert_eq!(body["label"], "total=90");
    assert_eq!(body["metaVersion"], "2026.1");
    assert_eq!(body["greeting"], "hello bebox");

    // 2. Pack into a `.cartridge` and verify transitive imports are discovered automatically.
    let packed = pack_cartridge(&mem, "bebox.toml", 1, 1_700_000_000_000).expect("pack_cartridge");
    let cartridge = CartridgeSource::new(&packed);
    let sim2 = SimBox::start(&cartridge, "bebox.toml", 7).expect("SimBox from cartridge");
    let resp2 = sim2.send("GET", "/compute?a=1&b=2", &[], None).await;
    assert_eq!(
        resp2.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&resp2.body)
    );
    let body2 = parse_json(&resp2.body);
    assert_eq!(body2["sum"], 30);
    assert_eq!(body2["label"], "total=30");
    assert_eq!(body2["metaVersion"], "2026.1");
    assert_eq!(body2["greeting"], "hello bebox");
}

#[tokio::test]
async fn milestone1_web_globals_deterministic_crypto_and_sourcemap_errors() {
    let mut files = BTreeMap::new();
    files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "web-globals"

[[route]]
path = "/globals"
method = "GET"
handler = "handlers/globals.ts#handle"

[[route]]
path = "/boom"
method = "GET"
handler = "handlers/boom.ts#handle"
"#
        .to_vec(),
    );
    files.insert(
        "handlers/globals.ts".to_string(),
        r#"export async function handle(req: any, ctx: any) {
  const url = new URL("https://example.com/v1/items?tag=a&tag=b#frag");
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const bytes = enc.encode("héllo-bebox");
  const roundtrip = dec.decode(bytes);
  const b64 = btoa("hello world");
  const unb64 = atob(b64);
  const cloned = structuredClone({ nested: { x: 42 }, arr: [1, 2, 3] });
  console.log("web globals invoked", url.pathname);

  const uuid = crypto.randomUUID();
  const rand = new Uint8Array(8);
  crypto.getRandomValues(rand);

  const digestBuf = await crypto.subtle.digest("SHA-256", enc.encode("payload"));
  const digestHex = Array.from(new Uint8Array(digestBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode("super-secret"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode("hello"));
  const verified = await crypto.subtle.verify("HMAC", key, sig, enc.encode("hello"));
  const verifiedBad = await crypto.subtle.verify("HMAC", key, sig, enc.encode("tampered"));
  const eq = crypto.timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]));
  const neq = crypto.timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]));

  return {
    status: 200,
    json: {
      host: url.host,
      pathname: url.pathname,
      tags: url.searchParams.getAll("tag"),
      hash: url.hash,
      roundtrip,
      b64,
      unb64,
      cloned,
      uuid,
      rand: Array.from(rand),
      digestHex,
      verified,
      verifiedBad,
      eq,
      neq,
    },
  };
}
"#
        .as_bytes()
        .to_vec(),
    );
    files.insert(
        "handlers/boom.ts".to_string(),
        br#"interface Input {
  a: number;
  b: string;
}

function helper(x: Input): never {
  // Line 7
  // Line 8
  // Line 9
  throw new Error("intentional-ts-boom");
}

export function handle(): any {
  return helper({ a: 1, b: "ok" });
}
"#
        .to_vec(),
    );

    let mem = make_memory_source(files);
    let sim1 = SimBox::start(&mem, "bebox.toml", 999).expect("sim1");
    let sim2 = SimBox::start(&mem, "bebox.toml", 999).expect("sim2");

    let r1 = sim1.send("GET", "/globals", &[], None).await;
    let r2 = sim2.send("GET", "/globals", &[], None).await;
    assert_eq!(
        r1.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&r1.body)
    );
    let b1 = parse_json(&r1.body);
    let b2 = parse_json(&r2.body);

    // Bit-for-bit deterministic across two SimBox runs with the same seed.
    assert_eq!(b1, b2);
    assert_eq!(b1["host"], "example.com");
    assert_eq!(b1["pathname"], "/v1/items");
    assert_eq!(b1["tags"], json!(["a", "b"]));
    assert_eq!(b1["hash"], "#frag");
    assert_eq!(b1["roundtrip"], "héllo-bebox");
    assert_eq!(b1["b64"], "aGVsbG8gd29ybGQ=");
    assert_eq!(b1["unb64"], "hello world");
    assert_eq!(b1["cloned"]["nested"]["x"], 42);
    // Known SHA-256 of "payload":
    let expected_sha256: String = ring::digest::digest(&ring::digest::SHA256, b"payload")
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(b1["digestHex"], expected_sha256);
    assert_eq!(b1["verified"], true);
    assert_eq!(b1["verifiedBad"], false);
    assert_eq!(b1["eq"], true);
    assert_eq!(b1["neq"], false);

    // Check source-mapped line number on error (throw is at line 10 of handlers/boom.ts).
    let boom = sim1.send("GET", "/boom", &[], None).await;
    assert_eq!(boom.status.as_u16(), 500);
    let err_str = String::from_utf8_lossy(&boom.body);
    assert!(
        err_str.contains("intentional-ts-boom") && err_str.contains("handlers/boom.ts:10"),
        "expected source-mapped `handlers/boom.ts:10` in error: {err_str}"
    );
}

#[tokio::test]
async fn milestone2_raw_body_webhook_hmac_binary_response_and_fetch_all() {
    let mut files = BTreeMap::new();
    files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "binary-and-fanout"

[outbound.api]
url = "https://api.example.test"

[[route]]
path = "/webhook"
method = "POST"
handler = "handlers/webhook.ts#handle"

[[route]]
path = "/echo-binary"
method = "POST"
handler = "handlers/binary.ts#handle"

[[route]]
path = "/fanout"
method = "GET"
handler = "handlers/fanout.ts#handle"
"#
        .to_vec(),
    );
    files.insert(
        "handlers/webhook.ts".to_string(),
        br#"export async function handle(req: any) {
  const sigHex = req.headers["x-sig"] || "";
  const secret = new TextEncoder().encode("whsec_test");
  const key = await crypto.subtle.importKey(
    "raw",
    secret,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  // Sign the exact raw bytes (preserving formatting/whitespace).
  const expectedBuf = await crypto.subtle.sign("HMAC", key, req.rawBody);
  const expectedHex = Array.from(new Uint8Array(expectedBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const valid = crypto.timingSafeEqual(
    new TextEncoder().encode(sigHex),
    new TextEncoder().encode(expectedHex),
  );
  return {
    status: valid ? 200 : 401,
    json: { valid, rawText: req.rawBodyText(), expectedHex },
  };
}
"#
        .to_vec(),
    );
    files.insert(
        "handlers/binary.ts".to_string(),
        br#"export function handle(req: any) {
  const src: Uint8Array = req.rawBody;
  const out = new Uint8Array(src.length);
  for (let i = 0; i < src.length; i++) {
    out[i] = src[i] ^ 0xff;
  }
  return {
    status: 200,
    headers: { "content-type": "application/octet-stream" },
    bytes: out,
  };
}
"#
        .to_vec(),
    );
    files.insert(
        "handlers/fanout.ts".to_string(),
        br#"export function handle(_req: any, ctx: any) {
  const results = ctx.fetchAll([
    { service: "api", method: "GET", path: "/one" },
    { service: "api", method: "POST", path: "/bin", bodyText: "raw-text-payload" },
  ]);
  return {
    status: 200,
    json: {
      count: results.length,
      first: results[0].body,
      secondBase64: results[1].body_base64 ?? null,
    },
  };
}
"#
        .to_vec(),
    );

    let mem = make_memory_source(files);
    let sim = SimBox::start(&mem, "bebox.toml", 42).expect("sim");

    // 1. Verify raw-body HMAC signature with non-canonical JSON spacing.
    let raw_payload = b"{ \"event\" :   \"charge.succeeded\" , \"amount\": 4200 }";
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"whsec_test");
    let tag = ring::hmac::sign(&key, raw_payload);
    let sig_hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();

    let req = http::Request::builder()
        .method("POST")
        .uri("/webhook")
        .header("content-type", "application/json")
        .header("x-sig", &sig_hex)
        .body(Bytes::from_static(raw_payload))
        .unwrap();
    let resp = sim
        .engine
        .handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    assert_eq!(
        resp.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&resp.body)
    );
    let wb = parse_json(&resp.body);
    assert_eq!(wb["valid"], true);
    assert_eq!(wb["rawText"], String::from_utf8_lossy(raw_payload).as_ref());

    // Tampered whitespace fails HMAC verification.
    let bad_req = http::Request::builder()
        .method("POST")
        .uri("/webhook")
        .header("content-type", "application/json")
        .header("x-sig", &sig_hex)
        .body(Bytes::from_static(
            br#"{"event":"charge.succeeded","amount":4200}"#,
        ))
        .unwrap();
    let bad_resp = sim
        .engine
        .handle_request(bad_req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    assert_eq!(bad_resp.status.as_u16(), 401);

    // 2. Binary request & binary response round-trip (non-UTF-8 bytes preserved verbatim).
    let bin_in: Vec<u8> = vec![0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0xde, 0xad];
    let bin_req = http::Request::builder()
        .method("POST")
        .uri("/echo-binary")
        .header("content-type", "application/octet-stream")
        .body(Bytes::from(bin_in.clone()))
        .unwrap();
    let bin_resp = sim
        .engine
        .handle_request(bin_req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    assert_eq!(bin_resp.status.as_u16(), 200);
    let expected_out: Vec<u8> = bin_in.iter().map(|b| b ^ 0xff).collect();
    assert_eq!(bin_resp.body.as_ref(), expected_out.as_slice());

    // 3. Concurrent `ctx.fetchAll` fan-out + raw text request & binary outbound response.
    sim.outbound.set_responder(|_url, _hdrs, req| {
        if req.path == "/bin" {
            assert_eq!(req.body_text.as_deref(), Some("raw-text-payload"));
            Ok(OutboundResponse {
                status: 200,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/octet-stream".to_string(),
                )]),
                multi_headers: Vec::new(),
                body: Value::Null,
                body_base64: Some(encode_base64(&[0xca, 0xfe, 0xba, 0xbe])),
            })
        } else {
            Ok(OutboundResponse {
                status: 200,
                headers: BTreeMap::new(),
                multi_headers: Vec::new(),
                body: json!({ "ok": req.path }),
                body_base64: None,
            })
        }
    });
    let fanout = sim.send("GET", "/fanout", &[], None).await;
    assert_eq!(
        fanout.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&fanout.body)
    );
    let fb = parse_json(&fanout.body);
    assert_eq!(fb["count"], 2);
    assert_eq!(fb["first"]["ok"], "/one");
    let decoded = decode_base64(fb["secondBase64"].as_str().unwrap()).unwrap();
    assert_eq!(decoded, vec![0xca, 0xfe, 0xba, 0xbe]);
}

struct MockStreamOutbound;

impl bebox_runtime::OutboundExecutor for MockStreamOutbound {
    fn execute(
        &self,
        _service_url: &str,
        _injected_headers: &BTreeMap<String, String>,
        _req: &bebox_abi::OutboundRequest,
    ) -> Result<OutboundResponse, String> {
        Ok(OutboundResponse {
            status: 200,
            headers: BTreeMap::new(),
            multi_headers: Vec::new(),
            body: Value::Null,
            body_base64: None,
        })
    }

    fn execute_stream(
        &self,
        _service_url: &str,
        _injected_headers: &BTreeMap<String, String>,
        _req: &bebox_abi::OutboundRequest,
        _timeout: std::time::Duration,
    ) -> Result<(u16, BTreeMap<String, String>, Box<dyn OutboundByteStream>), String> {
        struct VecStream(std::collections::VecDeque<Vec<u8>>);
        impl OutboundByteStream for VecStream {
            fn next_chunk(&mut self, _max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
                Ok(self.0.pop_front())
            }
        }
        let chunks = std::collections::VecDeque::from(vec![
            b"token-1 ".to_vec(),
            b"token-2 ".to_vec(),
            b"token-3".to_vec(),
        ]);
        Ok((
            200,
            BTreeMap::from([("content-type".to_string(), "text/plain".to_string())]),
            Box::new(VecStream(chunks)),
        ))
    }
}

#[tokio::test]
async fn milestone2_live_sse_streaming_and_large_disk_static_file() {
    let root =
        std::env::temp_dir().join(format!("bebox-improvement-stream-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("handlers")).unwrap();
    std::fs::create_dir_all(root.join("public")).unwrap();

    // Write a 3 MiB static file on disk (well above chunk size; also tests non-413 DiskFile streaming).
    let large_size = 3 * 1024 * 1024;
    let large_payload: Vec<u8> = (0..large_size).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("public/big.bin"), &large_payload).unwrap();

    std::fs::write(
        root.join("bebox.toml"),
        br#"[app]
name = "streaming-test"

[outbound.llm]
url = "https://llm.example.test"

[[route]]
path = "/{*path}"
method = "GET"
static = { dir = "public" }

[[route]]
path = "/sse"
method = "GET"
handler = "handlers/sse.ts#handle"
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("handlers/sse.ts"),
        br#"export function handle(_req: any, ctx: any) {
  const upstream = ctx.fetchStream({ service: "llm", method: "GET", path: "/stream" });
  ctx.stream.sse({ "x-stream-source": "bebox" });
  while (true) {
    const chunk = upstream.readText();
    if (chunk === null) break;
    ctx.stream.event("token", chunk);
  }
  upstream.close();
  ctx.stream.close();
  return { status: 200 };
}
"#,
    )
    .unwrap();

    let src = FsSource::new(root.to_path_buf());
    let engine = Arc::new(
        BeboxEngine::start_with_dirs_and_sql::<bebox_sim::SimDir, bebox_sim::SimDir>(
            &src,
            "bebox.toml",
            None,
            None,
            None,
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(MockStreamOutbound),
            true,
        )
        .expect("engine"),
    );

    // 1. Live SSE stream via handle_request_live.
    let sse_req = http::Request::builder()
        .method("GET")
        .uri("/sse")
        .body(Bytes::new())
        .unwrap();
    let live = engine
        .handle_request_live(sse_req, IpAddr::V4(Ipv4Addr::LOCALHOST), false)
        .await;
    match live {
        LiveHandledResponse::Stream(mut s) => {
            assert_eq!(s.status.as_u16(), 200);
            assert_eq!(
                s.headers.get("content-type").and_then(|v| v.to_str().ok()),
                Some("text/event-stream")
            );
            assert_eq!(
                s.headers
                    .get("x-stream-source")
                    .and_then(|v| v.to_str().ok()),
                Some("bebox")
            );
            let mut collected = Vec::new();
            while let Some(chunk) = s.rx.recv().await {
                collected.extend_from_slice(&chunk);
            }
            let text = String::from_utf8(collected).unwrap();
            assert_eq!(
                text,
                "event: token\ndata: token-1 \n\nevent: token\ndata: token-2 \n\nevent: token\ndata: token-3\n\n"
            );
        }
        LiveHandledResponse::Buffered(r) => {
            panic!(
                "expected LiveHandledResponse::Stream, got buffered status={} body={}",
                r.status,
                String::from_utf8_lossy(&r.body)
            );
        }
    }

    // 2. Large static file on disk streams via `disk_stream` without buffering whole body into `resp.body`.
    let static_req = http::Request::builder()
        .method("GET")
        .uri("/big.bin")
        .body(Bytes::new())
        .unwrap();
    let static_resp = engine
        .handle_request_live(static_req, IpAddr::V4(Ipv4Addr::LOCALHOST), false)
        .await;
    match static_resp {
        LiveHandledResponse::Buffered(r) => {
            assert_eq!(r.status.as_u16(), 200);
            assert!(
                r.body.is_empty(),
                "expected disk-backed large static file not to buffer bytes in HandledResponse.body"
            );
            let (disk_path, disk_start, disk_len) =
                r.disk_stream.expect("expected disk_stream descriptor");
            assert_eq!(disk_len, large_size as u64);
            assert_eq!(disk_start, 0);
            let on_disk = std::fs::read(&disk_path).unwrap();
            assert_eq!(on_disk, large_payload);
        }
        LiveHandledResponse::Stream(_) => panic!("expected Buffered with disk_stream"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn milestone3_dual_raft_leader_colocation_scheduler_and_pitr_wal() {
    use bebox_core::config::{BackupConfig, ClusterConfig, ClusterPeer};
    use bebox_runtime::{
        BackupManager, BeboxClusterNode, BoxClock, BoxRng, ObjectStore, SimObjectStore,
        load_backup_manifest, tick_scheduler_once,
    };
    use bebox_sim::{MockOutbound, SimClock};
    use std::time::Duration;

    fn pick_free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    let mut files = BTreeMap::new();
    files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "dual-raft-align"

[state]
dir = "data/state"
preset = "ledger"

[sql]
dir = "data/sql"
schema = "schema.sql"

[[job]]
name = "sync_ledger"
handler = "handlers/job.ts#run"
concurrency = 2

[[route]]
path = "/notes"
method = "POST"
handler = "handlers/note.ts#create"
"#
        .to_vec(),
    );
    files.insert(
        "schema.sql".to_string(),
        b"CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);\n"
            .to_vec(),
    );
    files.insert(
        "handlers/job.ts".to_string(),
        br#"export function run(req: any, ctx: any) {
  const id = Number(req.body.id);
  const res = ctx.state.call("CreateAccount", ctx.requestId, { account: id, balance: 100 });
  ctx.sql.exec("INSERT INTO notes (id, body) VALUES (?, ?)", [id, `credited-${id}`]);
  return { status: 200, json: { ok: true, res } };
}
"#
        .to_vec(),
    );
    files.insert(
        "handlers/note.ts".to_string(),
        br#"export function create(req: any, ctx: any) {
  const id = Number(req.body.id);
  const body = String(req.body.body);
  ctx.sql.exec("INSERT INTO notes (id, body) VALUES (?, ?)", [id, body]);
  return { status: 201, json: { id, body } };
}
"#
        .to_vec(),
    );
    let src = make_memory_source(files);

    let sys_ports = [pick_free_port(), pick_free_port(), pick_free_port()];
    let state_ports = [pick_free_port(), pick_free_port(), pick_free_port()];
    let all_peers: Vec<ClusterPeer> = (0..3)
        .map(|i| ClusterPeer {
            id: (i + 1) as u64,
            addr: format!("127.0.0.1:{}", sys_ports[i]),
            state_addr: Some(format!("127.0.0.1:{}", state_ports[i])),
            url: format!("http://127.0.0.1:{}", 18080 + i),
        })
        .collect();

    let base_tmp = std::env::temp_dir().join(format!("bebox-m3-dual-raft-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_tmp);
    std::fs::create_dir_all(&base_tmp).unwrap();

    let shared_clock = Arc::new(SimClock::new(1_700_000_000_000));
    let shared_store = Arc::new(SimObjectStore::new());
    let backup_cfg = BackupConfig {
        enabled: true,
        endpoint: Some("file:///tmp/unused-m3".into()),
        bucket: "sim-bucket".into(),
        region: "auto".into(),
        prefix: Some("prod/m3".into()),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        force_path_style: Some(true),
        wal_interval: "1s".into(),
        snapshot_interval: "1h".into(),
        retention_days: 14,
        encryption_key: None,
        auto_restore_if_empty: false,
    };

    let mut engines = Vec::new();
    let mut nodes = Vec::new();
    let mut managers = Vec::new();
    for i in 0..3 {
        let node_id = (i + 1) as u64;
        let cfg = ClusterConfig {
            node_id,
            listen: format!("127.0.0.1:{}", sys_ports[i]),
            state_listen: Some(format!("127.0.0.1:{}", state_ports[i])),
            auth_token: Some("m3-dual-raft-psk".into()),
            read_consistency: "local".into(),
            forward_to_leader: true,
            compact_threshold: None,
            peers: all_peers.clone(),
        };
        let (eng, node) = BeboxClusterNode::start_node(
            &src,
            "bebox.toml",
            &base_tmp.join(format!("node-{node_id}")),
            &cfg,
            Arc::clone(&shared_clock) as Arc<dyn BoxClock>,
            Arc::new(SystemRng::new()) as Arc<dyn BoxRng>,
            Arc::new(MockOutbound::new()),
            true,
        )
        .expect("start dual-raft cluster node");
        let mgr = BackupManager::new(
            Arc::clone(&eng),
            backup_cfg.clone(),
            Arc::clone(&shared_store) as Arc<dyn ObjectStore>,
        )
        .expect("BackupManager");
        engines.push(eng);
        nodes.push(node);
        managers.push(mgr);
    }

    // Background leader co-location MUST align both Raft groups onto the exact same NodeId.
    let aligned_leader_id = nodes[0]
        .wait_for_aligned_leader(Duration::from_secs(10))
        .expect("dual-Raft groups must converge on an aligned leader");
    let leader_idx = (aligned_leader_id - 1) as usize;

    // Wait briefly for all nodes to observe the converged leader.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !engines[leader_idx].is_cluster_leader() || nodes[leader_idx].is_split_leader() {
        assert!(
            std::time::Instant::now() < deadline,
            "leader node did not observe unified leadership"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(nodes[leader_idx].leader_id(), Some(aligned_leader_id));
    assert_eq!(nodes[leader_idx].state_leader_id(), Some(aligned_leader_id));
    assert!(!nodes[leader_idx].is_split_leader());

    // Take initial base snapshot on aligned leader (followers must no-op).
    for (i, mgr) in managers.iter().enumerate() {
        let rep = mgr.tick_once().unwrap();
        if i == leader_idx {
            assert!(rep.snapshot_taken);
        } else {
            assert!(!rep.snapshot_taken);
            assert_eq!(rep.wal_segments_uploaded, 0);
        }
    }

    // Enqueue a job that mutates BOTH `[state]` AND `[sql]`, then tick scheduler on all nodes.
    let _ = engines[leader_idx]
        .enqueue_job("sync_ledger", &json!({ "id": 77 }), 0, Some("sync-77"))
        .expect("enqueue_job");
    let mut total_completed = 0usize;
    for (i, eng) in engines.iter().enumerate() {
        let rep = tick_scheduler_once(eng).expect("tick_scheduler_once");
        if i == leader_idx {
            total_completed += rep.jobs_completed;
            assert_eq!(rep.jobs_failed, 0, "job must not fail with NotLeader");
        } else {
            assert_eq!(rep.total_work(), 0, "followers must not run scheduler work");
        }
    }
    assert_eq!(total_completed, 1);

    // Also do an HTTP SQL write on the aligned leader, advance clock, and flush WAL.
    let req = http::Request::builder()
        .method("POST")
        .uri("/notes")
        .header("content-type", "application/json")
        .body(Bytes::from_static(br#"{"id":88,"body":"from-http"}"#))
        .unwrap();
    let http_resp = engines[leader_idx]
        .handle_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    assert_eq!(
        http_resp.status.as_u16(),
        201,
        "body={}",
        String::from_utf8_lossy(&http_resp.body)
    );

    shared_clock.advance_ms(2_000);
    let wal_rep = managers[leader_idx].tick_once().unwrap();
    assert!(
        wal_rep.wal_segments_uploaded >= 1,
        "expected SQL/state WAL segments captured via Raft apply & uploaded on backup leader"
    );
    let manifest = load_backup_manifest(shared_store.as_ref(), "prod/m3")
        .unwrap()
        .expect("manifest exists");
    assert_eq!(manifest.snapshots.len(), 1);
    assert!(
        manifest.snapshots[0]
            .wal_segments
            .iter()
            .any(|s| s.engine == "sql"),
        "expected SQL WAL frames captured from Raft on_app_blob: {:?}",
        manifest.snapshots[0].wal_segments
    );

    drop(managers);
    drop(engines);
    for node in nodes {
        if let Ok(inner) = Arc::try_unwrap(node) {
            inner.close();
        }
    }
    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[tokio::test]
async fn milestone4_concurrent_scheduler_and_non_fsync_rate_limits() {
    use bebox_runtime::spawn_background_scheduler_with_shutdown;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    // 1. Non-fsync sharded in-memory rate limits by default: hitting a rate-limited route
    //    must NOT write to `SystemDb` (seq stays unchanged) while still enforcing the limit!
    let mut rl_files = BTreeMap::new();
    rl_files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "fast-ratelimit"

[[route]]
path = "/ping"
method = "GET"
rate_limit = { requests = 3, per = "10s", key = "header.x-client" }
respond = { status = 200, json = { ok = true } }
"#
        .to_vec(),
    );
    let rl_src = make_memory_source(rl_files);
    let sim = SimBox::start(&rl_src, "bebox.toml", 55).expect("sim");
    assert!(!sim.engine.cache.durable_rate_limits());

    let seq_before = sim.engine.system_db.published_meta_seq();
    for _ in 0..3 {
        let r = sim.send("GET", "/ping", &[("x-client", "c1")], None).await;
        assert_eq!(r.status.as_u16(), 200);
    }
    let blocked = sim.send("GET", "/ping", &[("x-client", "c1")], None).await;
    assert_eq!(blocked.status.as_u16(), 429);
    // Zero SystemDb WAL commits!
    assert_eq!(
        sim.engine.system_db.published_meta_seq(),
        seq_before,
        "default lock-sharded in-memory rate limits must emit zero SystemDb writes"
    );

    // 2. Concurrent background scheduler: two slow jobs on a queue with concurrency=2
    //    must run concurrently (both active at the same time via barrier/sleep) rather
    //    than sequentially on one blocking thread!
    struct BlockingOutbound {
        in_flight: AtomicUsize,
        peak_in_flight: AtomicUsize,
    }
    impl bebox_runtime::OutboundExecutor for BlockingOutbound {
        fn execute(
            &self,
            _service_url: &str,
            _injected_headers: &BTreeMap<String, String>,
            _req: &bebox_abi::OutboundRequest,
        ) -> Result<OutboundResponse, String> {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(180));
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(OutboundResponse {
                status: 200,
                headers: BTreeMap::new(),
                multi_headers: Vec::new(),
                body: json!({ "ok": true }),
                body_base64: None,
            })
        }
    }

    let mut job_files = BTreeMap::new();
    job_files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "concurrent-jobs"

[outbound.slow]
url = "https://slow.example.test"

[[job]]
name = "work"
handler = "handlers/work.ts#run"
concurrency = 2
timeout_ms = 5000
"#
        .to_vec(),
    );
    job_files.insert(
        "handlers/work.ts".to_string(),
        br#"export function run(req: any, ctx: any) {
  ctx.fetch("slow", "POST", "/sleep", { body: req.body });
  return { status: 200, json: { done: req.body.n } };
}
"#
        .to_vec(),
    );
    let job_src = make_memory_source(job_files);
    let slow_out = Arc::new(BlockingOutbound {
        in_flight: AtomicUsize::new(0),
        peak_in_flight: AtomicUsize::new(0),
    });
    let engine = Arc::new(
        BeboxEngine::start_with_dirs_and_sql::<bebox_sim::SimDir, bebox_sim::SimDir>(
            &job_src,
            "bebox.toml",
            None,
            Some(bebox_sim::SimDir::new(77)),
            None,
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::clone(&slow_out) as Arc<dyn bebox_runtime::OutboundExecutor>,
            true,
        )
        .expect("engine"),
    );

    let j1 = engine
        .enqueue_job("work", &json!({ "n": 1 }), 0, None)
        .expect("enqueue 1");
    let j2 = engine
        .enqueue_job("work", &json!({ "n": 2 }), 0, None)
        .expect("enqueue 2");
    let id1 = j1["id"].as_str().unwrap().to_string();
    let id2 = j2["id"].as_str().unwrap().to_string();

    let (tx, rx) = tokio::sync::watch::channel(false);
    let t0 = Instant::now();
    let sched_handle = spawn_background_scheduler_with_shutdown(
        Arc::clone(&engine),
        Duration::from_millis(15),
        rx,
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let s1 = engine.system_db.get_job(&id1).map(|j| j.status);
        let s2 = engine.system_db.get_job(&id2).map(|j| j.status);
        if s1 == Some(bebox_core::JobStatus::Done) && s2 == Some(bebox_core::JobStatus::Done) {
            break;
        }
        assert!(Instant::now() < deadline, "jobs did not complete in time");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let elapsed = t0.elapsed();
    let _ = tx.send(true);
    sched_handle.await.expect("scheduler clean shutdown");

    assert_eq!(
        slow_out.peak_in_flight.load(Ordering::SeqCst),
        2,
        "expected both jobs to run concurrently (peak_in_flight == 2); elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn milestone5_tier2_dockerfile_and_milestone6_graceful_shutdown_and_metrics() {
    use bebox_core::{DEFAULT_BEBOX_IMAGE, generate_container_image};
    use bebox_runtime::{HyperOutbound, serve_engine_with_shutdown};
    use http_body_util::{BodyExt, Full};
    use std::time::Duration;

    // 1. Milestone 5: Tier 2 `--target image` uses `rust:1-bookworm` + copies `bebox` binary.
    let mut t2_files = BTreeMap::new();
    t2_files.insert(
        "bebox.toml".to_string(),
        br#"[app]
name = "tier2-img-check"

[[route]]
path = "/fast"
method = "GET"
handler = "handlers/fast.rs#fast"
"#
        .to_vec(),
    );
    t2_files.insert(
        "handlers/fast.rs".to_string(),
        b"use bebox_abi::{BoxHost, HandlerRequest, HandlerResponse};\n\
          pub fn fast(_req: &HandlerRequest, _host: &dyn BoxHost) -> Result<HandlerResponse, String> {\n\
              Ok(HandlerResponse::text(200, \"ok\"))\n\
          }\n"
            .to_vec(),
    );
    let t2_src = make_memory_source(t2_files);
    let img_out = std::env::temp_dir().join(format!("bebox-m5-img-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&img_out);
    let gen_img =
        generate_container_image(&t2_src, "bebox.toml", &img_out, None).expect("generate image");
    let df = std::fs::read_to_string(&gen_img.dockerfile_path).unwrap();
    assert!(df.contains("FROM rust:1-bookworm AS boxc-build"), "df={df}");
    assert!(
        df.contains(&format!(
            "COPY --from={DEFAULT_BEBOX_IMAGE} /usr/local/bin/bebox /usr/local/bin/bebox"
        )),
        "df={df}"
    );
    let _ = std::fs::remove_dir_all(&img_out);

    // 2. Milestone 6: Admin-protected `/_bebox/metrics` + graceful shutdown draining an in-flight request!
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let listen_addr = format!("127.0.0.1:{port}");

    struct SlowHandlerOutbound(std::sync::Arc<tokio::sync::Notify>);
    impl bebox_runtime::OutboundExecutor for SlowHandlerOutbound {
        fn execute(
            &self,
            _service_url: &str,
            _injected_headers: &BTreeMap<String, String>,
            _req: &bebox_abi::OutboundRequest,
        ) -> Result<OutboundResponse, String> {
            self.0.notify_one();
            std::thread::sleep(Duration::from_millis(250));
            Ok(OutboundResponse {
                status: 200,
                headers: BTreeMap::new(),
                multi_headers: Vec::new(),
                body: json!({ "drained": true }),
                body_base64: None,
            })
        }
    }

    let mut srv_files = BTreeMap::new();
    srv_files.insert(
        "bebox.toml".to_string(),
        format!(
            r#"[app]
name = "lifecycle-demo"

[server]
listen = "{listen_addr}"
shutdown_timeout_secs = 5

[admin]
token = "metrics-secret"

[outbound.slow]
url = "https://slow.example.test"

[[route]]
path = "/ok"
method = "GET"
respond = {{ status = 200, json = {{ ok = true }} }}

[[route]]
path = "/slow"
method = "GET"
handler = "handlers/slow.ts#handle"
"#
        )
        .into_bytes(),
    );
    srv_files.insert(
        "handlers/slow.ts".to_string(),
        br#"export function handle(_req: any, ctx: any) {
  const res = ctx.fetch("slow", "GET", "/work");
  return { status: 200, json: { ok: true, upstream: res.body } };
}
"#
        .to_vec(),
    );
    let srv_src = make_memory_source(srv_files);
    let entered_slow = Arc::new(tokio::sync::Notify::new());
    let engine = Arc::new(
        BeboxEngine::start_with_dirs_and_sql::<bebox_sim::SimDir, bebox_sim::SimDir>(
            &srv_src,
            "bebox.toml",
            None,
            Some(bebox_sim::SimDir::new(88)),
            None,
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::new()),
            Arc::new(SlowHandlerOutbound(Arc::clone(&entered_slow))),
            true,
        )
        .expect("engine"),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let client = HyperOutbound::new(tokio::runtime::Handle::current())
        .client()
        .clone();
    let srv_task = tokio::spawn(serve_engine_with_shutdown(
        Arc::clone(&engine),
        client.clone(),
        None,
        Some(listen_addr.clone()),
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // Wait for server socket to accept connections.
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(&listen_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Hit `/ok` once so metrics register a 2xx request.
    let ok_resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{listen_addr}/ok"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("GET /ok");
    assert_eq!(ok_resp.status().as_u16(), 200);

    // `/_bebox/metrics` MUST reject unauthenticated requests (fail-closed admin).
    let unauth_m = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{listen_addr}/_bebox/metrics"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("unauth metrics");
    assert_eq!(unauth_m.status().as_u16(), 401);

    // Authenticated `/_bebox/metrics` returns valid Prometheus text format!
    let auth_m = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{listen_addr}/_bebox/metrics"))
                .header("authorization", "Bearer metrics-secret")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("auth metrics");
    assert_eq!(auth_m.status().as_u16(), 200);
    assert!(
        auth_m
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/plain; version=0.0.4")
    );
    let metrics_body = String::from_utf8(
        auth_m
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_body.contains("bebox_http_requests_total{status_class=\"2xx\"}"));
    assert!(metrics_body.contains("bebox_http_request_duration_seconds_count"));
    assert!(metrics_body.contains("bebox_cache_hits_total"));
    assert!(metrics_body.contains("bebox_jobs_pending"));
    assert!(metrics_body.contains("bebox_cartridge_active_version 1"));

    // Start an in-flight `/slow` request, wait until handler is executing, then trigger shutdown!
    let slow_client = client.clone();
    let slow_uri = format!("http://{listen_addr}/slow");
    let slow_fut = tokio::spawn(async move {
        let resp = slow_client
            .request(
                http::Request::builder()
                    .method("GET")
                    .uri(slow_uri)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .expect("in-flight slow request must complete cleanly during graceful shutdown");
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    });

    // Wait until `/slow` is inside the handler before signaling shutdown.
    entered_slow.notified().await;
    let _ = shutdown_tx.send(());

    // The in-flight request MUST drain cleanly with 200 OK!
    let (slow_status, slow_body) = slow_fut.await.expect("slow task join");
    assert_eq!(slow_status, 200);
    let parsed_slow = parse_json(&slow_body);
    assert_eq!(parsed_slow["upstream"]["drained"], true);

    // Server loop MUST exit cleanly with Ok(())!
    srv_task
        .await
        .expect("server join")
        .expect("serve_engine_with_shutdown returned Ok");
}
