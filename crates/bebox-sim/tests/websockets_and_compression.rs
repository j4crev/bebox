use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bebox_core::config::ProjectSource;
use bebox_runtime::outbound::build_https_client;
use bebox_runtime::server::serve_engine_with_shutdown;
use bebox_sim::SimBox;
use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt as _, Full};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

struct MemSource {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemSource {
    fn new(entries: &[(&str, &str)]) -> Self {
        let mut files = BTreeMap::new();
        for (k, v) in entries {
            files.insert((*k).to_string(), v.as_bytes().to_vec());
        }
        Self { files }
    }
}

impl ProjectSource for MemSource {
    fn read_text(&self, path: &str) -> Option<String> {
        self.files
            .get(path)
            .and_then(|b| String::from_utf8(b.clone()).ok())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        self.files.get(path).cloned()
    }

    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let prefix = if dir.is_empty() || dir == "." {
            String::new()
        } else {
            format!("{}/", dir.trim_end_matches('/'))
        };
        Ok(self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix).map(ToString::to_string))
            .collect())
    }

    fn env(&self, _key: &str) -> Option<String> {
        None
    }
}

async fn pick_free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn live_websockets_auth_rooms_http_push_and_http_compression() {
    let src = MemSource::new(&[
        (
            "bebox.toml",
            r#"
[app]
name = "ws-and-compress-demo"

[auth.api]
type = "api_key"
header = "X-Api-Key"
keys = ["secret-alice", "secret-bob"]

[[ws]]
path = "/ws/rooms/{room}"
auth = "api"
handler = "handlers/chat.ts"
ping_interval_secs = 0

[[route]]
method = "POST"
path = "/announce/{room}"
auth = "none"
handler = "handlers/chat.ts#announce"

[[route]]
method = "GET"
path = "/large-json"
auth = "none"
handler = "handlers/chat.ts#largeJson"

[[route]]
method = "GET"
path = "/small-json"
auth = "none"
handler = "handlers/chat.ts#smallJson"

[[route]]
method = "GET"
path = "/binary"
auth = "none"
handler = "handlers/chat.ts#binaryBlob"
"#,
        ),
        (
            "handlers/chat.ts",
            r#"
export function onConnect(req, ctx) {
  const room = req.params.room;
  ctx.ws.join(room);
  return {
    json: {
      type: "welcome",
      room,
      connId: req.context.conn_id,
      user: req.headers["x-user"] || null,
    },
  };
}

export function onMessage(req, ctx) {
  const room = req.params.room;
  if (req.rawBody && req.rawBody.length > 0 && req.body === null) {
    // Echo binary frame back with leading 0x42 marker.
    const out = new Uint8Array(req.rawBody.length + 1);
    out[0] = 0x42;
    out.set(req.rawBody, 1);
    ctx.ws.send(out);
    return;
  }
  ctx.ws.broadcast(
    room,
    {
      type: "chat",
      room,
      from: req.headers["x-user"] || "anon",
      text: req.body && req.body.text ? req.body.text : String(req.body),
    },
    { excludeSelf: true },
  );
}

export function onClose(req, ctx) {
  ctx.ws.broadcast(req.params.room, {
    type: "left",
    connId: req.context.conn_id,
  });
}

export function announce(req, ctx) {
  const delivered = ctx.ws.broadcast(req.params.room, {
    type: "server_push",
    message: req.body.message,
  });
  return { status: 200, json: { delivered } };
}

export function largeJson() {
  const items = [];
  for (let i = 0; i < 80; i++) {
    items.push({ id: i, title: "Bebox Automatic Compression Payload Row #" + i, tags: ["zstd", "br", "gzip"] });
  }
  return { status: 200, json: { count: items.length, items } };
}

export function smallJson() {
  return { status: 200, json: { ok: true } };
}

export function binaryBlob() {
  const buf = new Uint8Array(4096);
  for (let i = 0; i < buf.length; i++) buf[i] = i & 0xff;
  return { status: 200, headers: { "content-type": "image/png" }, bytes: buf };
}
"#,
        ),
    ]);

    let sim = SimBox::start(&src, "bebox.toml", 99).unwrap();
    let addr = pick_free_addr().await;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let engine_srv = Arc::clone(&sim.engine);
    let srv_client = build_https_client(&[], false).unwrap();
    let srv_addr = addr.to_string();
    let srv_handle = tokio::spawn(async move {
        let _ =
            serve_engine_with_shutdown(engine_srv, srv_client, None, Some(srv_addr), async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // Wait for server socket to become ready.
    let client = build_https_client(&[], false).unwrap();
    for _ in 0..40 {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("http://{addr}/healthz"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        if client.request(req).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Unauthenticated WebSocket upgrade is rejected with 401 by unsworn preflight!
    let unauth_req = format!("ws://{addr}/ws/rooms/general")
        .into_client_request()
        .unwrap();
    let err = tokio_tungstenite::connect_async(unauth_req)
        .await
        .expect_err("unauthenticated WS must fail");
    let err_str = err.to_string();
    assert!(
        err_str.contains("401"),
        "expected 401 Unauthorized on unauth WS upgrade, got: {err_str}"
    );

    // 2. Non-upgrade GET to [[ws]] route returns 426 Upgrade Required.
    let plain_get = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{addr}/ws/rooms/general"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_get.status().as_u16(), 426);

    // 3. Connect Alice & Bob with valid API keys to room `general`.
    let mut req_alice = format!("ws://{addr}/ws/rooms/general")
        .into_client_request()
        .unwrap();
    req_alice
        .headers_mut()
        .insert("x-api-key", "secret-alice".parse().unwrap());
    req_alice
        .headers_mut()
        .insert("x-user", "alice".parse().unwrap());
    let (mut ws_alice, resp_alice) = tokio_tungstenite::connect_async(req_alice).await.unwrap();
    assert_eq!(resp_alice.status().as_u16(), 101);

    let welcome_alice: Value = match ws_alice.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected welcome text frame, got {other:?}"),
    };
    assert_eq!(welcome_alice["type"], "welcome");
    assert_eq!(welcome_alice["room"], "general");
    assert_eq!(welcome_alice["user"], "alice");

    let mut req_bob = format!("ws://{addr}/ws/rooms/general")
        .into_client_request()
        .unwrap();
    req_bob
        .headers_mut()
        .insert("x-api-key", "secret-bob".parse().unwrap());
    req_bob
        .headers_mut()
        .insert("x-user", "bob".parse().unwrap());
    let (mut ws_bob, _) = tokio_tungstenite::connect_async(req_bob).await.unwrap();
    let welcome_bob: Value = match ws_bob.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected bob welcome frame, got {other:?}"),
    };
    assert_eq!(welcome_bob["user"], "bob");
    assert_eq!(sim.engine.ws_hub.active_connections(), 2);
    assert_eq!(sim.engine.ws_hub.room_size("general"), 2);

    // 4. Alice sends a chat message -> Bob receives broadcast (excludeSelf=true).
    ws_alice
        .send(Message::Text(
            json!({ "text": "hello bob!" }).to_string().into(),
        ))
        .await
        .unwrap();
    let bob_got: Value = match ws_bob.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected broadcast to bob, got {other:?}"),
    };
    assert_eq!(bob_got["type"], "chat");
    assert_eq!(bob_got["from"], "alice");
    assert_eq!(bob_got["text"], "hello bob!");

    // 5. Binary frame roundtrip on Alice.
    ws_alice
        .send(Message::Binary(vec![0x01, 0x02, 0x03].into()))
        .await
        .unwrap();
    match ws_alice.next().await.unwrap().unwrap() {
        Message::Binary(b) => assert_eq!(b.as_ref(), &[0x42, 0x01, 0x02, 0x03]),
        other => panic!("expected binary echo frame, got {other:?}"),
    }

    // 6. Regular HTTP POST route pushes a real-time message into the WS room via ctx.ws.broadcast!
    let push_resp = client
        .request(
            http::Request::builder()
                .method("POST")
                .uri(format!("http://{addr}/announce/general"))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    json!({ "message": "deploy complete" }).to_string(),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(push_resp.status().as_u16(), 200);
    let push_body = push_resp.into_body().collect().await.unwrap().to_bytes();
    let push_json: Value = serde_json::from_slice(&push_body).unwrap();
    assert_eq!(push_json["delivered"], 2);

    for ws in [&mut ws_alice, &mut ws_bob] {
        let pushed: Value = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected server_push frame, got {other:?}"),
        };
        assert_eq!(pushed["type"], "server_push");
        assert_eq!(pushed["message"], "deploy complete");
    }

    // 7. Close Alice -> Bob receives `left` event from `onClose`, and hub decrements cleanly.
    ws_alice.close(None).await.unwrap();
    let left_ev: Value = match ws_bob.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected left frame, got {other:?}"),
    };
    assert_eq!(left_ev["type"], "left");
    ws_bob.close(None).await.unwrap();

    // 8. Automatic HTTP response compression: zstd, br, gzip, plus skipping small & binary responses!
    // (a) zstd
    let zstd_resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{addr}/large-json"))
                .header("accept-encoding", "gzip, br, zstd")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zstd_resp.headers().get("content-encoding").unwrap(), "zstd");
    assert!(
        zstd_resp
            .headers()
            .get("vary")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Accept-Encoding")
    );
    let zstd_bytes = zstd_resp.into_body().collect().await.unwrap().to_bytes();
    let zstd_decoded = zstd::stream::decode_all(zstd_bytes.as_ref()).unwrap();
    let zstd_json: Value = serde_json::from_slice(&zstd_decoded).unwrap();
    assert_eq!(zstd_json["count"], 80);
    assert!(zstd_bytes.len() < zstd_decoded.len());

    // (b) brotli
    let br_resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{addr}/large-json"))
                .header("accept-encoding", "br, gzip")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(br_resp.headers().get("content-encoding").unwrap(), "br");
    let br_bytes = br_resp.into_body().collect().await.unwrap().to_bytes();
    let mut br_decoded = Vec::new();
    brotli::Decompressor::new(br_bytes.as_ref(), 4096)
        .read_to_end(&mut br_decoded)
        .unwrap();
    let br_json: Value = serde_json::from_slice(&br_decoded).unwrap();
    assert_eq!(br_json["count"], 80);

    // (c) gzip
    let gz_resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{addr}/large-json"))
                .header("accept-encoding", "gzip")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gz_resp.headers().get("content-encoding").unwrap(), "gzip");
    let gz_bytes = gz_resp.into_body().collect().await.unwrap().to_bytes();
    let mut gz_decoded = Vec::new();
    flate2::read::GzDecoder::new(gz_bytes.as_ref())
        .read_to_end(&mut gz_decoded)
        .unwrap();
    let gz_json: Value = serde_json::from_slice(&gz_decoded).unwrap();
    assert_eq!(gz_json["count"], 80);

    // (d) Small JSON (< 1 KiB) is NOT compressed.
    let small_resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{addr}/small-json"))
                .header("accept-encoding", "zstd, br, gzip")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(small_resp.headers().get("content-encoding").is_none());

    // (e) Binary image/png payload is NOT compressed.
    let bin_resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://{addr}/binary"))
                .header("accept-encoding", "zstd, br, gzip")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(bin_resp.headers().get("content-encoding").is_none());

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_handle).await;
}
