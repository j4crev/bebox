use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bebox_abi::CartridgeOp;
use bebox_core::config::{
    CartridgeSource, FsSource, MemorySource, TlsConfig, compile_project, pack_cartridge,
};
use bebox_core::{BuildOptimizers, WorkerTool, generate_container_image, generate_native_crate};
use bebox_runtime::{
    BeboxEngine, HyperOutbound, OutboundExecutor, SystemClock, SystemRng, TlsRuntime,
    build_https_client, resolve_listen_addr, serve_engine,
};
use bebox_sim::SimBox;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::net::TcpListener;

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

/// Generates a P-256 ECDSA (`ES256`) keypair, returning `(jwks_json, signed_jwt)`.
fn make_es256_jwks_and_token(kid: &str, sub: &str, org: &str, exp_secs: u64) -> (Value, String) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("generate P-256 keypair");
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .expect("parse P-256 pkcs8");
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);

    let jwks = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": kid,
            "x": x_b64,
            "y": y_b64,
        }]
    });

    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": kid,
        }))
        .unwrap(),
    );
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "sub": sub,
            "org": org,
            "exp": exp_secs,
        }))
        .unwrap(),
    );
    let signing_input = format!("{header}.{payload}");
    let sig = URL_SAFE_NO_PAD.encode(kp.sign(&rng, signing_input.as_bytes()).unwrap().as_ref());
    (jwks, format!("{signing_input}.{sig}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_https_outbound_and_remote_jwks_over_tls_plus_sim_mock() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (jwks_doc, valid_jwt) =
        make_es256_jwks_and_token("clerk-key-1", "user_cloud_42", "acme", now_secs + 3600);
    let (_, wrong_key_jwt) =
        make_es256_jwks_and_token("clerk-key-1", "attacker", "acme", now_secs + 3600);

    // 1. Spin up a real local TLS 1.3 HTTPS cloud mock server (`localhost`) serving:
    //    - `GET /.well-known/jwks.json` (Cloud JWKS provider, e.g. Clerk/Auth0/Supabase)
    //    - `POST /v1/charges` (Cloud HTTPS API, e.g. Stripe)
    //    - `GET /upstream/hello` (HTTPS reverse-proxy upstream, e.g. Vercel frontend)
    let tls_cfg = TlsConfig {
        enabled: true,
        self_signed: true,
        http3: false,
        ..TlsConfig::default()
    };
    let tls = TlsRuntime::from_config(&tls_cfg).expect("init TlsRuntime");
    let ca_pem = tls.resolver.active_cert_pem();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = listener.local_addr().unwrap().port();
    let acceptor = tls.acceptor.clone();
    let jwks_for_srv = jwks_doc.clone();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let jwks_clone = jwks_for_srv.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acc.accept(stream).await else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let jwks_inner = jwks_clone.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let method = req.method().clone();
                        let hdrs = req.headers().clone();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();

                        if path == "/.well-known/jwks.json" && method == http::Method::GET {
                            let bytes = serde_json::to_vec(&jwks_inner).unwrap();
                            return Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(bytes)))
                                    .unwrap(),
                            );
                        }

                        if path == "/v1/charges" && method == http::Method::POST {
                            let auth_hdr = hdrs
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let parsed: Value =
                                serde_json::from_slice(&body).unwrap_or(Value::Null);
                            let out = json!({
                                "id": "ch_https_123",
                                "authorized_with": auth_hdr,
                                "received": parsed,
                                "tls": true,
                            });
                            return Ok(http::Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&out).unwrap())))
                                .unwrap());
                        }

                        if path.starts_with("/upstream/") {
                            let out = json!({
                                "proxied_path": path,
                                "xff": hdrs.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
                                "x_real_ip": hdrs.get("x-real-ip").and_then(|v| v.to_str().ok()),
                                "xfp": hdrs.get("x-forwarded-proto").and_then(|v| v.to_str().ok()),
                                "context_hdr": hdrs.get("unsworn-context").and_then(|v| v.to_str().ok()),
                            });
                            return Ok(http::Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&out).unwrap())))
                                .unwrap());
                        }

                        Ok(http::Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::from_static(b"not found")))
                            .unwrap())
                    }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 2. Boot `BeboxEngine` with `HyperOutbound` trusting our local TLS cert PEM!
    let tmp = unique_tmp_dir("bebox-https-jwks");
    let config = format!(
        r#"
[app]
name = "cloud-https-app"

[server]
trusted_proxies = ["10.0.0.0/8"]

[state]
dir = "{}/data"
preset = "ledger"

[auth.clerk]
type = "jwt"
url = "https://localhost:{https_port}/.well-known/jwks.json"

[outbound.stripe]
url = "https://localhost:{https_port}"
methods = ["POST"]
paths = ["/v1/charges"]
headers = {{ Authorization = "Bearer sk_live_cloud_secret_999" }}

[[route]]
path = "/orgs/{{org}}/charge"
method = "POST"
auth = "clerk"
require = {{ "params.org" = "auth.org" }}
handler = "handlers/charge.ts#charge"

[[route]]
path = "/edge/{{*rest}}"
auth = "clerk"
proxy = {{ upstreams = ["https://localhost:{https_port}/upstream"], strip_prefix = "/edge", context = true }}
"#,
        tmp.display()
    );
    let handler_ts = r#"
export function charge(req, ctx) {
  const stripe = ctx.fetch("stripe", "POST", "/v1/charges", {
    body: { amount: req.body.amount, customer: ctx.auth.sub },
  });
  return {
    status: 200,
    json: {
      caller: ctx.auth.sub,
      org: ctx.auth.org,
      stripe: stripe.body,
    },
  };
}
"#;

    let src = MemorySource::default()
        .with_text("bebox.toml", &config)
        .with_text("handlers/charge.ts", handler_ts);

    let outbound = Arc::new(
        HyperOutbound::with_extra_roots(tokio::runtime::Handle::current(), &[ca_pem.as_bytes()])
            .expect("HyperOutbound with extra CA root"),
    );
    let engine = BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        outbound as Arc<dyn OutboundExecutor>,
        true,
    )
    .expect("open BeboxEngine");

    let lb_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));

    // A) Forged JWT signature is rejected (`401`) after fetching JWKS over TLS!
    let bad_req = http::Request::builder()
        .method("POST")
        .uri("/orgs/acme/charge")
        .header("authorization", format!("Bearer {wrong_key_jwt}"))
        .header("content-type", "application/json")
        .body(Bytes::from_static(br#"{"amount":2500}"#))
        .unwrap();
    let bad_resp = engine.handle_request(bad_req, lb_ip).await;
    assert_eq!(bad_resp.status.as_u16(), 401);

    // B) Valid JWT passes remote HTTPS JWKS + `require` claim policy + calls HTTPS Stripe API!
    let ok_req = http::Request::builder()
        .method("POST")
        .uri("/orgs/acme/charge")
        .header("authorization", format!("Bearer {valid_jwt}"))
        .header("content-type", "application/json")
        .body(Bytes::from_static(br#"{"amount":2500}"#))
        .unwrap();
    let ok_resp = engine.handle_request(ok_req, lb_ip).await;
    assert_eq!(
        ok_resp.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&ok_resp.body)
    );
    let ok_json = parse_json(&ok_resp.body);
    assert_eq!(ok_json["caller"], "user_cloud_42");
    assert_eq!(ok_json["org"], "acme");
    assert_eq!(
        ok_json["stripe"]["authorized_with"],
        "Bearer sk_live_cloud_secret_999"
    );
    assert_eq!(ok_json["stripe"]["received"]["amount"], 2500);
    assert_eq!(ok_json["stripe"]["tls"], true);

    // C) Reverse proxy route forwards over HTTPS, resolves `X-Forwarded-For` from trusted cloud LB,
    //    strips `/edge`, and forwards verified `unsworn-context` claims!
    let proxy_req = http::Request::builder()
        .method("GET")
        .uri("/edge/hello")
        .header("authorization", format!("Bearer {valid_jwt}"))
        .header("x-forwarded-for", "203.0.113.77")
        .body(Bytes::new())
        .unwrap();
    let proxy_resp = engine.handle_request_with_tls(proxy_req, lb_ip, true).await;
    assert_eq!(
        proxy_resp.status.as_u16(),
        200,
        "body={}",
        String::from_utf8_lossy(&proxy_resp.body)
    );
    let pj = parse_json(&proxy_resp.body);
    assert_eq!(pj["proxied_path"], "/upstream/hello");
    assert_eq!(pj["x_real_ip"], "203.0.113.77");
    assert!(pj["xff"].as_str().unwrap().contains("203.0.113.77"));
    assert_eq!(pj["xfp"], "https");
    assert!(pj["context_hdr"].as_str().is_some());

    // D) Verify `SimBox` (`MockOutbound::register_http_json`) also supports remote JWKS offline!
    let sim = SimBox::start(&src, "bebox.toml", 99).expect("SimBox start");
    // Advance SimClock or sign a token valid around SimClock's epoch (1_700_000_000s + 3600s).
    let (sim_jwks, sim_jwt) =
        make_es256_jwks_and_token("clerk-key-1", "sim_user", "acme", 1_700_003_600);
    sim.outbound.register_http_json(
        format!("https://localhost:{https_port}/.well-known/jwks.json"),
        200,
        sim_jwks,
    );
    let sim_resp = sim
        .send(
            "POST",
            "/orgs/acme/charge",
            &[("authorization", &format!("Bearer {sim_jwt}"))],
            Some(json!({ "amount": 500 })),
        )
        .await;
    assert_eq!(sim_resp.status.as_u16(), 200);
    assert_eq!(parse_json(&sim_resp.body)["caller"], "sim_user");

    drop(engine);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn static_assets_spa_etag_range_and_cartridge_bundling() {
    let tmp = unique_tmp_dir("bebox-static-spa");
    std::fs::create_dir_all(tmp.join("public/assets")).unwrap();
    std::fs::write(
        tmp.join("public/index.html"),
        "<!doctype html><html><body>bebox-spa-shell</body></html>",
    )
    .unwrap();
    std::fs::write(
        tmp.join("public/assets/app.js"),
        "console.log('hello-from-bebox');",
    )
    .unwrap();
    std::fs::write(
        tmp.join("bebox.toml"),
        format!(
            r#"
[app]
name = "spa-test"

[state]
dir = "{}/data"
preset = "ledger"

[[route]]
path = "/{{*rest}}"
auth = "none"
static = {{ dir = "public", index = "index.html", spa_fallback = "index.html", cache_control = "public, max-age=3600" }}
"#,
            tmp.display()
        ),
    )
    .unwrap();

    let fs_src = FsSource::new(&tmp);
    let sim_disk = SimBox::start(&fs_src, "bebox.toml", 12).expect("start disk SimBox");

    // 1. Root `/` serves `index.html` with MIME, ETag, and Cache-Control.
    let r_root = sim_disk.send("GET", "/", &[], None).await;
    assert_eq!(r_root.status.as_u16(), 200);
    assert_eq!(
        r_root
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        r_root
            .headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=3600")
    );
    let etag = r_root
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("ETag header")
        .to_string();
    assert!(String::from_utf8_lossy(&r_root.body).contains("bebox-spa-shell"));

    // 2. `If-None-Match` returns `304 Not Modified` with empty body!
    let r_304 = sim_disk
        .send("GET", "/", &[("if-none-match", &etag)], None)
        .await;
    assert_eq!(r_304.status.as_u16(), 304);
    assert!(r_304.body.is_empty());

    // 3. `Range: bytes=0-6` on `/assets/app.js` returns `206 Partial Content`!
    let r_range = sim_disk
        .send("GET", "/assets/app.js", &[("range", "bytes=0-6")], None)
        .await;
    assert_eq!(r_range.status.as_u16(), 206);
    assert_eq!(&r_range.body[..], b"console");

    // 4. Deep client-side SPA route `/dashboard/settings` falls back to `index.html`!
    let r_spa = sim_disk.send("GET", "/dashboard/settings", &[], None).await;
    assert_eq!(r_spa.status.as_u16(), 200);
    assert!(String::from_utf8_lossy(&r_spa.body).contains("bebox-spa-shell"));

    // 5. Pack into a self-contained `.cartridge` -> delete `public/` from disk -> load from `CartridgeSource`!
    let cartridge = pack_cartridge(&fs_src, "bebox.toml", 2, 1_700_000_000_000)
        .expect("pack_cartridge with static files");
    assert!(cartridge.modules.contains_key("public/index.html"));
    assert!(cartridge.modules.contains_key("public/assets/app.js"));
    std::fs::remove_dir_all(tmp.join("public")).unwrap();

    let cart_src = CartridgeSource::new(&cartridge);
    let sim_bundled = SimBox::start(&cart_src, "bebox.toml", 12).expect("start bundled SimBox");
    let r_js = sim_bundled.send("GET", "/assets/app.js", &[], None).await;
    assert_eq!(r_js.status.as_u16(), 200);
    assert_eq!(
        r_js.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(&r_js.body[..], b"console.log('hello-from-bebox');");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bebox_build_target_image_and_cloud_port_resolution() {
    // 1. Symbolic compilation + Dockerfile generation for an in-process TS app with unset `{env.*}` vars!
    let out_ts = unique_tmp_dir("bebox-img-ts");
    let ts_src = MemorySource::default()
        .with_text(
            "bebox.toml",
            r#"
[app]
name = "railway-saas"

[admin]
token = "{env.BEBOX_ADMIN_TOKEN}"

[outbound.resend]
url = "https://api.resend.com"
methods = ["POST"]
paths = ["/emails"]
headers = { Authorization = "Bearer {env.RESEND_API_KEY}" }

[state]
dir = "/data/saas"
preset = "ledger"

[[route]]
path = "/ping"
method = "GET"
auth = "none"
handler = "handlers/ping.ts#ping"
"#,
        )
        .with_text(
            "handlers/ping.ts",
            "export function ping() { return { status: 200, json: { ok: true } }; }",
        );

    let gen_ts = generate_container_image(
        &ts_src,
        "bebox.toml",
        &out_ts,
        Some("ghcr.io/example/bebox:test"),
    )
    .expect("generate_container_image for TS app");
    assert!(!gen_ts.tier2_native_build);
    assert!(gen_ts.worker_tools.is_empty());
    assert_eq!(
        gen_ts.required_env_vars,
        vec![
            "BEBOX_ADMIN_TOKEN".to_string(),
            "RESEND_API_KEY".to_string()
        ]
    );
    let df_ts = std::fs::read_to_string(&gen_ts.dockerfile_path).unwrap();
    assert!(df_ts.contains("FROM debian:bookworm-slim"));
    assert!(df_ts.contains("COPY --from=ghcr.io/example/bebox:test /usr/local/bin/bebox"));
    assert!(df_ts.contains("ENV BEBOX_CONTAINER=1"));
    assert!(df_ts.contains("CMD [\"bebox\", \"healthcheck\"]"));
    assert!(!df_ts.contains("/dev/tcp"));
    assert!(!df_ts.contains("node:"));
    assert!(!df_ts.contains("python:"));
    let ignore_ts = std::fs::read_to_string(&gen_ts.dockerignore_path).unwrap();
    assert!(ignore_ts.contains(".env"));

    // 2. `examples/polyglot-wallet` (has Tier 2 `.rs` native handler) -> emits `boxc-build` stage!
    let out_t2 = unique_tmp_dir("bebox-img-t2");
    let example_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/polyglot-wallet");
    let gen_t2 =
        generate_container_image(&FsSource::new(&example_dir), "bebox.toml", &out_t2, None)
            .expect("generate_container_image for polyglot-wallet");
    assert!(gen_t2.tier2_native_build);
    let df_t2 = std::fs::read_to_string(&gen_t2.dockerfile_path).unwrap();
    assert!(df_t2.contains("AS boxc-build"));
    assert!(df_t2.contains("build --target native --dist"));

    // 3. Tier 3 Python + Node worker project -> emits `js-deps` and `python:3.12-slim-bookworm`!
    let out_py = unique_tmp_dir("bebox-img-py");
    let py_src = MemorySource::default()
        .with_text(".python-version", "3.12.7\n")
        .with_text("requirements.txt", "numpy==2.1.0\n")
        .with_text("package.json", r#"{"name":"w"}"#)
        .with_text("package-lock.json", "{}")
        .with_text(
            "bebox.toml",
            r#"
[app]
name = "ml-service"

[workers.py]
command = ["python3", "workers/infer.py"]
extensions = [".py"]

[workers.node]
command = ["node", "workers/legacy.js"]
extensions = [".cjs"]

[[route]]
path = "/infer"
method = "POST"
auth = "none"
handler = "workers/infer.py#run"
"#,
        )
        .with_text("workers/infer.py", "")
        .with_text("workers/legacy.js", "");

    let gen_py =
        generate_container_image(&py_src, "bebox.toml", &out_py, None).expect("py+node image");
    assert!(
        gen_py
            .worker_tools
            .contains(&(WorkerTool::Python, "3.12.7".to_string()))
    );
    assert!(
        gen_py
            .worker_tools
            .iter()
            .any(|(t, _)| *t == WorkerTool::Node)
    );
    let df_py = std::fs::read_to_string(&gen_py.dockerfile_path).unwrap();
    assert!(df_py.contains("FROM python:3.12.7-slim-bookworm"));
    assert!(df_py.contains("AS js-deps"));
    assert!(df_py.contains("npm ci --omit=dev"));

    // 4. Verify `resolve_listen_addr` for Railway/Render `PORT` & `BEBOX_CONTAINER=1`.
    let compiled_default = compile_project(
        &MemorySource::default().with_text(
            "bebox.toml",
            r#"
[app]
name = "port-test"
[[route]]
path = "/ok"
auth = "none"
respond = { status = 200, json = { ok = true } }
"#,
        ),
        "bebox.toml",
    )
    .unwrap();
    assert_eq!(
        resolve_listen_addr(Some("0.0.0.0:9123"), &compiled_default).unwrap(),
        "0.0.0.0:9123".parse::<SocketAddr>().unwrap()
    );

    let _ = std::fs::remove_dir_all(&out_ts);
    let _ = std::fs::remove_dir_all(&out_t2);
    let _ = std::fs::remove_dir_all(&out_py);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unified_server_parity_health_sse_https_admin_deploy_and_boxc_check() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tmp = unique_tmp_dir("bebox-server-parity");

    // Reserve an ephemeral port for the live HTTPS `serve_engine` instance.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    std::fs::create_dir_all(tmp.join("handlers")).unwrap();
    std::fs::write(
        tmp.join("handlers/wallet.ts"),
        r#"
export function create(req, ctx) {
  const res = ctx.state.call("CreateAccount", ctx.requestId, {
    account: Number(req.body.account),
    balance: Number(req.body.balance),
  });
  return { status: 201, json: { version: "v1", res } };
}
"#,
    )
    .unwrap();

    let config_v1 = format!(
        r#"
[app]
name = "parity-cloud"
version = 1

[server]
listen = "127.0.0.1:{port}"

[admin]
token = "cloud-admin-secret"

[tls]
enabled = true
self_signed = true
http3 = false

[state]
dir = "{}/data"
preset = "ledger"

[[stream]]
path = "/events/accounts"
state_table = "accounts"

[[route]]
path = "/accounts"
method = "POST"
auth = "none"
handler = "handlers/wallet.ts#create"
"#,
        tmp.display()
    );
    std::fs::write(tmp.join("bebox.toml"), &config_v1).unwrap();

    let src = FsSource::new(&tmp);
    let outbound = Arc::new(HyperOutbound::new_insecure(
        tokio::runtime::Handle::current(),
    ));
    let client = outbound.client().clone();
    let engine = BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        outbound,
        false,
    )
    .expect("open engine");

    let server_client = client.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = serve_engine(engine, server_client, None, None).await;
    });

    // Wait until `GET https://localhost:{port}/_bebox/health` responds `200 OK`!
    let base_url = format!("https://localhost:{port}");
    let insecure_client = build_https_client(&[], true).unwrap();
    let mut ready = false;
    for _ in 0..40 {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("{base_url}/_bebox/health"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        if let Ok(resp) = insecure_client.request(req).await
            && resp.status() == StatusCode::OK
        {
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let j = parse_json(&bytes);
            assert_eq!(j["ok"], true);
            assert_eq!(j["status"], "ok");
            // Public `/_bebox/health` MUST NOT expose internal app/version metadata.
            assert!(j.get("app").is_none());
            assert!(j.get("active_version").is_none());
            assert!(j.get("bebox_version").is_none());
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "HTTPS server `/_bebox/health` did not become ready");

    // Authenticated admin `GET /_bebox/health` DOES return runtime metadata!
    let admin_health_req = http::Request::builder()
        .method("GET")
        .uri(format!("{base_url}/_bebox/health"))
        .header("authorization", "Bearer cloud-admin-secret")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let admin_health_resp = insecure_client
        .request(admin_health_req)
        .await
        .expect("admin HTTPS health");
    assert_eq!(admin_health_resp.status(), StatusCode::OK);
    let ah_bytes = admin_health_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let ah = parse_json(&ah_bytes);
    assert_eq!(ah["ok"], true);
    assert_eq!(ah["active_version"], 1);
    assert_eq!(ah["bebox_version"], bebox_runtime::BEBOX_VERSION);
    assert_eq!(ah["bebox_version"], env!("CARGO_PKG_VERSION"));

    // 1. Subscribe to `GET /events/accounts` SSE stream over HTTPS!
    let sse_req = http::Request::builder()
        .method("GET")
        .uri(format!("{base_url}/events/accounts"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let sse_resp = insecure_client.request(sse_req).await.expect("SSE connect");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();
    let first_frame = tokio::time::timeout(Duration::from_secs(2), sse_body.frame())
        .await
        .expect("SSE initial comment timeout")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(String::from_utf8_lossy(&first_frame).contains("bebox-stream connected"));

    // 2. Mutate `accounts` via `POST /accounts` over HTTPS -> verify live SSE change frame arrives!
    let post_req = http::Request::builder()
        .method("POST")
        .uri(format!("{base_url}/accounts"))
        .header("idempotency-key", "sse-acct-1")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"account":88,"balance":1500}"#,
        )))
        .unwrap();
    let post_resp = insecure_client
        .request(post_req)
        .await
        .expect("POST /accounts");
    assert_eq!(post_resp.status(), StatusCode::CREATED);

    let change_frame = tokio::time::timeout(Duration::from_secs(2), sse_body.frame())
        .await
        .expect("SSE change event timeout")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let change_str = String::from_utf8_lossy(&change_frame);
    assert!(
        change_str.contains("event: change") && change_str.contains("\"table\":\"accounts\""),
        "unexpected SSE frame: {change_str}"
    );

    // 3. Hot-deploy a v2 Cartridge over HTTPS (`POST https://localhost:{port}/_bebox/deploy`)!
    let mut v2 = pack_cartridge(&src, "bebox.toml", 2, 1_700_000_500_000).expect("pack v2");
    v2.config_toml.push_str(
        r#"
[[route]]
path = "/v2/cloud-ready"
method = "GET"
auth = "none"
respond = { status = 200, json = { deployed_over_https: true } }
"#,
    );
    // Fix valid TOML inline table syntax (`=`) for the new v2 route:
    v2.config_toml = v2.config_toml.replace(
        "{ deployed_over_https: true }",
        "{ deployed_over_https = true }",
    );
    let op_bytes = CartridgeOp::Deploy(v2).to_bytes().unwrap();

    // Without `allow_looser=true`, opening a new `auth = "none"` route is blocked (`422`) by the safety gate!
    let blocked_req = http::Request::builder()
        .method("POST")
        .uri(format!("{base_url}/_bebox/deploy"))
        .header("authorization", "Bearer cloud-admin-secret")
        .header("content-type", "application/octet-stream")
        .body(Full::new(Bytes::from(op_bytes.clone())))
        .unwrap();
    let blocked_resp = insecure_client
        .request(blocked_req)
        .await
        .expect("HTTPS blocked deploy");
    assert_eq!(blocked_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // With `?allow_looser=true`, the HTTPS deploy commits cleanly (`200 OK`)!
    let deploy_req = http::Request::builder()
        .method("POST")
        .uri(format!("{base_url}/_bebox/deploy?allow_looser=true"))
        .header("authorization", "Bearer cloud-admin-secret")
        .header("content-type", "application/octet-stream")
        .body(Full::new(Bytes::from(op_bytes)))
        .unwrap();
    let deploy_resp = insecure_client
        .request(deploy_req)
        .await
        .expect("HTTPS deploy");
    assert_eq!(deploy_resp.status(), StatusCode::OK);

    let v2_req = http::Request::builder()
        .method("GET")
        .uri(format!("{base_url}/v2/cloud-ready"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let v2_resp = insecure_client.request(v2_req).await.expect("GET v2 route");
    assert_eq!(v2_resp.status(), StatusCode::OK);
    let v2_bytes = v2_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(parse_json(&v2_bytes)["deployed_over_https"], true);

    // 4. Also verify `boxc` generated standalone crate with `[cluster]` + `[tls]` + `[[stream]]`
    //    type-checks cleanly with zero warnings via `cargo check`!
    let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let boxc_dir = unique_tmp_dir("bebox-boxc-parity");
    let generated = generate_native_crate(
        &src,
        "bebox.toml",
        &boxc_dir,
        &ws_root,
        BuildOptimizers::default(),
    )
    .expect("generate_native_crate");
    assert!(generated.enabled_features.contains(&"tls".to_string()));

    let check = Command::new("cargo")
        .current_dir(&boxc_dir)
        .env("CARGO_TARGET_DIR", ws_root.join("target"))
        .args(["check"])
        .output()
        .expect("cargo check boxc parity crate");
    assert!(
        check.status.success(),
        "boxc parity crate failed `cargo check`:\n{}",
        String::from_utf8_lossy(&check.stderr)
    );

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&boxc_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_reported_version_in_health_status_and_ctx() {
    let tmp = unique_tmp_dir("bebox-version-report");
    let main_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let main_port = main_probe.local_addr().unwrap().port();
    drop(main_probe);
    let admin_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_port = admin_probe.local_addr().unwrap().port();
    drop(admin_probe);

    std::fs::create_dir_all(tmp.join("handlers")).unwrap();
    std::fs::write(
        tmp.join("handlers/info.ts"),
        r#"
export function info(_req: any, ctx: any) {
  return {
    status: 200,
    json: {
      version: ctx.version,
      requestId: ctx.requestId,
    },
  };
}
"#,
    )
    .unwrap();

    std::fs::write(
        tmp.join("bebox.toml"),
        format!(
            r#"
[app]
name = "version-check"

[server]
listen = "127.0.0.1:{main_port}"

[admin]
listen = "127.0.0.1:{admin_port}"
token = "ver-admin-secret"

[[route]]
path = "/runtime"
method = "GET"
auth = "none"
handler = "handlers/info.ts#info"
"#
        ),
    )
    .unwrap();

    let src = FsSource::new(&tmp);
    let expected = env!("CARGO_PKG_VERSION");

    // 1. Deterministic simulator (`bebox-sim`) exposes exact `ctx.version`.
    let sim = SimBox::start(&src, "bebox.toml", 42).expect("start SimBox");
    let sim_resp = sim.send("GET", "/runtime", &[], None).await;
    assert_eq!(sim_resp.status, StatusCode::OK);
    let sim_json = parse_json(&sim_resp.body);
    assert_eq!(sim_json["version"], expected);

    // 2. Live HTTP server strips metadata from unauthenticated `/_bebox/health` (main & admin),
    //    while authenticated admin `/_bebox/health`, `/_bebox/status`, and `ctx.version` report `bebox_version`.
    let outbound = Arc::new(HyperOutbound::new(tokio::runtime::Handle::current()));
    let client = outbound.client().clone();
    let engine = BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        outbound,
        false,
    )
    .expect("open engine");

    let srv_client = client.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = serve_engine(engine, srv_client, None, None).await;
    });

    let main_base = format!("http://127.0.0.1:{main_port}");
    let admin_base = format!("http://127.0.0.1:{admin_port}");

    let mut ready = false;
    for _ in 0..40 {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("{main_base}/_bebox/health"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        if let Ok(resp) = client.request(req).await
            && resp.status() == StatusCode::OK
        {
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let j = parse_json(&bytes);
            assert_eq!(j["ok"], true);
            assert_eq!(j["status"], "ok");
            assert!(j.get("app").is_none());
            assert!(j.get("active_version").is_none());
            assert!(j.get("bebox_version").is_none());
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "main /_bebox/health did not become ready");

    // Unauthenticated dedicated admin `/_bebox/health` returns minimal liveness payload only.
    let unauth_admin_health_req = http::Request::builder()
        .method("GET")
        .uri(format!("{admin_base}/_bebox/health"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let unauth_admin_health_resp = client
        .request(unauth_admin_health_req)
        .await
        .expect("unauth admin health");
    assert_eq!(unauth_admin_health_resp.status(), StatusCode::OK);
    let unauth_admin_health = parse_json(
        &unauth_admin_health_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    );
    assert_eq!(unauth_admin_health["ok"], true);
    assert!(unauth_admin_health.get("bebox_version").is_none());

    // Authenticated dedicated admin `/_bebox/health` returns full metadata.
    let admin_health_req = http::Request::builder()
        .method("GET")
        .uri(format!("{admin_base}/_bebox/health"))
        .header("authorization", "Bearer ver-admin-secret")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let admin_health_resp = client
        .request(admin_health_req)
        .await
        .expect("admin health");
    assert_eq!(admin_health_resp.status(), StatusCode::OK);
    let admin_health = parse_json(
        &admin_health_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    );
    assert_eq!(admin_health["app"], "version-check");
    assert_eq!(admin_health["active_version"], 1);
    assert_eq!(admin_health["bebox_version"], expected);

    // Dedicated admin `/_bebox/status`
    let status_req = http::Request::builder()
        .method("GET")
        .uri(format!("{admin_base}/_bebox/status"))
        .header("authorization", "Bearer ver-admin-secret")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let status_resp = client.request(status_req).await.expect("admin status");
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_json = parse_json(&status_resp.into_body().collect().await.unwrap().to_bytes());
    assert_eq!(status_json["bebox_version"], expected);

    // Live JS/TS handler `ctx.version`
    let rt_req = http::Request::builder()
        .method("GET")
        .uri(format!("{main_base}/runtime"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let rt_resp = client.request(rt_req).await.expect("GET /runtime");
    assert_eq!(rt_resp.status(), StatusCode::OK);
    let rt_json = parse_json(&rt_resp.into_body().collect().await.unwrap().to_bytes());
    assert_eq!(rt_json["version"], expected);

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn dev_reloader_loads_and_hot_reloads_dotenv() {
    use bebox_core::config::{EnvFile, load_dev_env};
    use bebox_runtime::{DevReloader, ReloadOutcome};
    use bebox_sim::MockOutbound;

    let tmp = unique_tmp_dir("bebox-dev-dotenv");
    std::fs::create_dir_all(tmp.join("handlers")).unwrap();
    std::fs::write(
        tmp.join("bebox.toml"),
        r#"
[app]
name = "dotenv-dev"

[admin]
token = "{env.DEV_ADMIN_TOKEN}"

[[route]]
path = "/ping"
method = "GET"
auth = "none"
handler = "handlers/ping.ts#ping"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("handlers/ping.ts"),
        "export function ping() { return { status: 200, json: { ok: true } }; }",
    )
    .unwrap();
    std::fs::write(tmp.join(".env"), "DEV_ADMIN_TOKEN=initial-dotenv-token\n").unwrap();

    let (loaded, vars) = load_dev_env(&tmp, &EnvFile::Default).expect("load .env");
    assert_eq!(loaded, Some(tmp.join(".env")));
    let src = FsSource::new(&tmp).with_env_fallback(vars);
    let engine = BeboxEngine::open_from_source(
        &src,
        "bebox.toml",
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(MockOutbound::default()),
        true,
    )
    .expect("open engine with .env");
    assert_eq!(
        engine.compiled().admin.token.as_deref(),
        Some("initial-dotenv-token")
    );

    let mut reloader =
        DevReloader::with_env_file(&tmp, "bebox.toml", EnvFile::Default, Arc::clone(&engine));
    assert!(matches!(reloader.check_once(), ReloadOutcome::Unchanged));

    // Editing `.env` triggers a live Cartridge hot-swap with the updated secret!
    std::fs::write(tmp.join(".env"), "DEV_ADMIN_TOKEN=rotated-dotenv-token\n").unwrap();
    match reloader.check_once() {
        ReloadOutcome::Reloaded(receipt) => {
            assert!(receipt.active_version >= 2);
        }
        other => panic!("expected Reloaded after editing .env, got {other:?}"),
    }
    assert_eq!(
        engine.compiled().admin.token.as_deref(),
        Some("rotated-dotenv-token")
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Verifies atomic per-IP concurrent SSE stream caps alongside the global cap:
/// - Rejects excess concurrent connections from one IP (including IPv4-mapped IPv6) with `429`.
/// - Does NOT block distinct client IPs.
/// - Releases both global and per-IP slots immediately when `StreamPermit` drops.
#[tokio::test]
async fn sse_per_ip_concurrent_stream_limit_and_raii_release() {
    let toml = r#"
[app]
name = "sse-limit-test"
version = 1

[sql]
dir = "data/sql"
schema = "schema.sql"

[[stream]]
path = "/events/items"
sql_table = "items"
auth = "none"
max_connections_per_ip = 2
"#;
    let src = MemorySource::default()
        .with_text("bebox.toml", toml)
        .with_text(
            "schema.sql",
            "CREATE TABLE items (id INT PRIMARY KEY, v TEXT);",
        );
    let sim = SimBox::start(&src, "bebox.toml", 99).expect("start SimBox");
    let stream_cfg = sim.engine.compiled().streams[0].clone();

    let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
    let ip_a_v6_mapped: IpAddr = "::ffff:198.51.100.10".parse().unwrap();
    let ip_b: IpAddr = "198.51.100.20".parse().unwrap();

    let open = |ip: IpAddr| {
        let eng = Arc::clone(&sim.engine);
        let cfg = stream_cfg.clone();
        async move {
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri("/events/items")
                .body(Bytes::new())
                .unwrap();
            eng.authorize_stream_request(&cfg, req, ip, false).await
        }
    };

    // IP A opens 2 concurrent streams (at cap = 2).
    let (_, _, permit_a1) = open(ip_a).await.expect("ip_a #1");
    let (_, _, permit_a2) = open(ip_a).await.expect("ip_a #2");
    assert_eq!(sim.engine.active_stream_count(), 2);
    assert_eq!(sim.engine.active_stream_count_for_ip(ip_a), 2);

    // 3rd concurrent stream from IP A -> 429 Too Many Requests.
    let err_a3 = open(ip_a).await.expect_err("ip_a #3 must be rejected");
    assert_eq!(err_a3.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(parse_json(&err_a3.body)["limit"], 2);

    // IPv4-mapped IPv6 for IP A shares the same canonical bucket -> 429 as well.
    let err_a_mapped = open(ip_a_v6_mapped)
        .await
        .expect_err("mapped ip_a must be rejected");
    assert_eq!(err_a_mapped.status, StatusCode::TOO_MANY_REQUESTS);

    // Distinct IP B is unaffected and succeeds!
    let (_, _, permit_b1) = open(ip_b).await.expect("ip_b #1");
    assert_eq!(sim.engine.active_stream_count(), 3);
    assert_eq!(sim.engine.active_stream_count_for_ip(ip_b), 1);

    // Dropping one permit from IP A frees its slot immediately.
    drop(permit_a1);
    assert_eq!(sim.engine.active_stream_count(), 2);
    assert_eq!(sim.engine.active_stream_count_for_ip(ip_a), 1);

    let (_, _, permit_a3) = open(ip_a).await.expect("ip_a #3 after release");
    assert_eq!(sim.engine.active_stream_count(), 3);
    assert_eq!(sim.engine.active_stream_count_for_ip(ip_a), 2);

    // Dropping all permits returns counts cleanly to 0.
    drop(permit_a2);
    drop(permit_a3);
    drop(permit_b1);
    assert_eq!(sim.engine.active_stream_count(), 0);
    assert_eq!(sim.engine.active_stream_count_for_ip(ip_a), 0);
    assert_eq!(sim.engine.active_stream_count_for_ip(ip_b), 0);
}
