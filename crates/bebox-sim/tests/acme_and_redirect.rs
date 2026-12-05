//! End-to-end tests for native RFC 8555 ACME v2 HTTP-01 auto-issuance,
//! automatic renewal, live TLS/HTTP3 hot-swapping, HSTS, admin `/_bebox/tls/*`,
//! and companion HTTP → HTTPS `308 Permanent Redirect` security.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bebox_core::config::{
    LETS_ENCRYPT_PRODUCTION_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY, MemorySource, TlsConfig,
    compile_project,
};
use bebox_runtime::{
    AcmeChallengeStore, AcmeManager, AcmeRenewalOutcome, HttpRedirectConfig, TlsRuntime,
    build_https_client, inspect_leaf_cert_pem, resolve_http_listen_addr, serve_engine,
    spawn_http_companion_listener,
};
use bebox_sim::SimBox;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use tokio::net::TcpListener;

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
}

fn base64url_decode(s: &str) -> Vec<u8> {
    let mut val = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => panic!("invalid base64url char: {b}"),
        } as u32;
        val = (val << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((val >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

struct MockOrderState {
    domains: Vec<String>,
    authz_ids: Vec<String>,
    status: String,
    cert_pem: Option<String>,
}

struct MockAuthzState {
    domain: String,
    token: String,
    status: String,
}

struct MockAcmeState {
    base_url: String,
    http_challenge_port: u16,
    ca_cert: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    ca_pem: String,
    account_pub: Mutex<Option<Vec<u8>>>,
    account_thumbprint: Mutex<Option<String>>,
    orders: Mutex<HashMap<String, MockOrderState>>,
    authzs: Mutex<HashMap<String, MockAuthzState>>,
    force_bad_nonce_once: AtomicUsize,
    orders_created: AtomicUsize,
    challenges_verified: AtomicUsize,
    nonce_seq: AtomicUsize,
}

impl MockAcmeState {
    fn next_nonce(&self) -> String {
        let n = self.nonce_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("mock-nonce-{n}")
    }

    fn verify_jws(&self, body: &[u8]) -> Result<(serde_json::Value, serde_json::Value), String> {
        let env: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("invalid JWS JSON: {e}"))?;
        let prot_b64 = env["protected"].as_str().ok_or("missing JWS protected")?;
        let payload_b64 = env["payload"].as_str().ok_or("missing JWS payload")?;
        let sig_b64 = env["signature"].as_str().ok_or("missing JWS signature")?;

        let prot: serde_json::Value =
            serde_json::from_slice(&base64url_decode(prot_b64)).map_err(|e| e.to_string())?;
        assert_eq!(prot["alg"], "ES256");

        let pub_bytes = if let Some(jwk) = prot.get("jwk") {
            let x = base64url_decode(jwk["x"].as_str().ok_or("missing jwk.x")?);
            let y = base64url_decode(jwk["y"].as_str().ok_or("missing jwk.y")?);
            let mut raw = Vec::with_capacity(65);
            raw.push(0x04);
            raw.extend_from_slice(&x);
            raw.extend_from_slice(&y);
            let canonical = format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                jwk["x"].as_str().unwrap(),
                jwk["y"].as_str().unwrap()
            );
            let thumb = base64url_encode(
                ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref(),
            );
            *self.account_pub.lock().unwrap() = Some(raw.clone());
            *self.account_thumbprint.lock().unwrap() = Some(thumb);
            raw
        } else {
            self.account_pub
                .lock()
                .unwrap()
                .clone()
                .ok_or("JWS used kid before account registration")?
        };

        let signing_input = format!("{prot_b64}.{payload_b64}");
        let sig = base64url_decode(sig_b64);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_bytes)
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| "ES256 JWS signature verification failed".to_string())?;

        let payload = if payload_b64.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&base64url_decode(payload_b64)).map_err(|e| e.to_string())?
        };
        Ok((prot, payload))
    }
}

struct MockAcmeServer {
    directory_url: String,
    ca_pem: String,
    state: Arc<MockAcmeState>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockAcmeServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_mock_acme_server(http_challenge_port: u16, force_bad_nonce: bool) -> MockAcmeServer {
    // Generate a real self-signed Mock CA root certificate with IsCa = Ca.
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Bebox Mock ACME Root CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(MockAcmeState {
        base_url: base_url.clone(),
        http_challenge_port,
        ca_cert,
        ca_key,
        ca_pem: ca_pem.clone(),
        account_pub: Mutex::new(None),
        account_thumbprint: Mutex::new(None),
        orders: Mutex::new(HashMap::new()),
        authzs: Mutex::new(HashMap::new()),
        force_bad_nonce_once: AtomicUsize::new(usize::from(force_bad_nonce)),
        orders_created: AtomicUsize::new(0),
        challenges_verified: AtomicUsize::new(0),
        nonce_seq: AtomicUsize::new(0),
    });

    let st_bg = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let st = Arc::clone(&st_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let st = Arc::clone(&st);
                    async move { Ok::<_, Infallible>(handle_mock_acme(st, req).await) }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    MockAcmeServer {
        directory_url: format!("{base_url}/directory"),
        ca_pem,
        state,
        handle,
    }
}

async fn handle_mock_acme(
    st: Arc<MockAcmeState>,
    req: http::Request<hyper::body::Incoming>,
) -> http::Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    let nonce = st.next_nonce();

    if path == "/directory" && method == http::Method::GET {
        let dir = serde_json::json!({
            "newNonce": format!("{}/new-nonce", st.base_url),
            "newAccount": format!("{}/new-account", st.base_url),
            "newOrder": format!("{}/new-order", st.base_url),
        });
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&dir).unwrap())))
            .unwrap();
    }

    if path == "/new-nonce" {
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", nonce)
            .body(Full::new(Bytes::new()))
            .unwrap();
    }

    // All other ACME endpoints require valid ES256 JWS.
    let (_prot, payload) = match st.verify_jws(&body) {
        Ok(v) => v,
        Err(e) => {
            return http::Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header("replay-nonce", nonce)
                .header("content-type", "application/problem+json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&serde_json::json!({
                        "type": "urn:ietf:params:acme:error:malformed",
                        "detail": e,
                    }))
                    .unwrap(),
                )))
                .unwrap();
        }
    };

    // Inject one `badNonce` error on the very first newAccount to verify client retry logic!
    if path == "/new-account"
        && st
            .force_bad_nonce_once
            .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        return http::Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header("replay-nonce", nonce)
            .header("content-type", "application/problem+json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&serde_json::json!({
                    "type": "urn:ietf:params:acme:error:badNonce",
                    "detail": "simulated stale nonce",
                }))
                .unwrap(),
            )))
            .unwrap();
    }

    if path == "/new-account" {
        return http::Response::builder()
            .status(StatusCode::CREATED)
            .header("replay-nonce", nonce)
            .header("location", format!("{}/acct/1", st.base_url))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"status":"valid"}"#)))
            .unwrap();
    }

    if path == "/new-order" {
        let oid = st.orders_created.fetch_add(1, Ordering::SeqCst) + 1;
        let order_id = format!("ord-{oid}");
        let domains: Vec<String> = payload["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id["value"].as_str().unwrap().to_string())
            .collect();

        let mut authz_ids = Vec::new();
        let mut authz_urls = Vec::new();
        {
            let mut authzs = st.authzs.lock().unwrap();
            for (idx, dom) in domains.iter().enumerate() {
                let aid = format!("{order_id}-a{idx}");
                let tok = format!("tok-{aid}");
                authzs.insert(
                    aid.clone(),
                    MockAuthzState {
                        domain: dom.clone(),
                        token: tok,
                        status: "pending".into(),
                    },
                );
                authz_urls.push(format!("{}/authz/{aid}", st.base_url));
                authz_ids.push(aid);
            }
        }
        st.orders.lock().unwrap().insert(
            order_id.clone(),
            MockOrderState {
                domains,
                authz_ids,
                status: "pending".into(),
                cert_pem: None,
            },
        );
        let resp_json = serde_json::json!({
            "status": "pending",
            "authorizations": authz_urls,
            "finalize": format!("{}/finalize/{order_id}", st.base_url),
        });
        return http::Response::builder()
            .status(StatusCode::CREATED)
            .header("replay-nonce", nonce)
            .header("location", format!("{}/order/{order_id}", st.base_url))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&resp_json).unwrap(),
            )))
            .unwrap();
    }

    if let Some(aid) = path.strip_prefix("/authz/") {
        let authzs = st.authzs.lock().unwrap();
        let a = authzs.get(aid).unwrap();
        let resp_json = serde_json::json!({
            "status": a.status,
            "identifier": { "type": "dns", "value": a.domain },
            "challenges": [{
                "type": "http-01",
                "url": format!("{}/challenge/{aid}", st.base_url),
                "token": a.token,
                "status": a.status,
            }]
        });
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", nonce)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&resp_json).unwrap(),
            )))
            .unwrap();
    }

    if let Some(aid) = path.strip_prefix("/challenge/") {
        let (token, expected_thumb) = {
            let authzs = st.authzs.lock().unwrap();
            let a = authzs.get(aid).unwrap();
            (
                a.token.clone(),
                st.account_thumbprint.lock().unwrap().clone().unwrap(),
            )
        };
        let expected_key_auth = format!("{token}.{expected_thumb}");

        // ACTUALLY perform live HTTP-01 verification against bebox's companion HTTP listener!
        let verify_url = format!(
            "http://127.0.0.1:{}/.well-known/acme-challenge/{token}",
            st.http_challenge_port
        );
        let http_client = build_https_client(&[], false).unwrap();
        let verify_req = http::Request::builder()
            .method(http::Method::GET)
            .uri(&verify_url)
            .header("host", "bebox.run")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let valid = match http_client.request(verify_req).await {
            Ok(resp) if resp.status() == StatusCode::OK => {
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8_lossy(&bytes).trim() == expected_key_auth
            }
            _ => false,
        };

        {
            let mut authzs = st.authzs.lock().unwrap();
            if let Some(a) = authzs.get_mut(aid) {
                a.status = if valid { "valid" } else { "invalid" }.into();
            }
        }
        if valid {
            st.challenges_verified.fetch_add(1, Ordering::SeqCst);
        }

        return http::Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", nonce)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&serde_json::json!({
                    "type": "http-01",
                    "status": if valid { "valid" } else { "invalid" },
                    "token": token,
                }))
                .unwrap(),
            )))
            .unwrap();
    }

    if let Some(oid) = path.strip_prefix("/finalize/") {
        let csr_b64 = payload["csr"].as_str().unwrap();
        let csr_der = base64url_decode(csr_b64);
        let pub_key = CsrP256PublicKey(extract_csr_pubkey_bytes(&csr_der));

        let mut orders = st.orders.lock().unwrap();
        let ord = orders.get_mut(oid).unwrap();
        let mut params = rcgen::CertificateParams::new(ord.domains.clone()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let leaf = params.signed_by(&pub_key, &st.ca_cert, &st.ca_key).unwrap();
        let chain_pem = format!("{}\n{}", leaf.pem(), st.ca_pem);

        ord.status = "valid".into();
        ord.cert_pem = Some(chain_pem);

        let resp_json = serde_json::json!({
            "status": "valid",
            "authorizations": ord.authz_ids.iter().map(|a| format!("{}/authz/{a}", st.base_url)).collect::<Vec<_>>(),
            "finalize": format!("{}/finalize/{oid}", st.base_url),
            "certificate": format!("{}/cert/{oid}", st.base_url),
        });
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", nonce)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&resp_json).unwrap(),
            )))
            .unwrap();
    }

    if let Some(oid) = path.strip_prefix("/order/") {
        let orders = st.orders.lock().unwrap();
        let ord = orders.get(oid).unwrap();
        let resp_json = serde_json::json!({
            "status": ord.status,
            "authorizations": ord.authz_ids.iter().map(|a| format!("{}/authz/{a}", st.base_url)).collect::<Vec<_>>(),
            "finalize": format!("{}/finalize/{oid}", st.base_url),
            "certificate": ord.cert_pem.as_ref().map(|_| format!("{}/cert/{oid}", st.base_url)),
        });
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", nonce)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&resp_json).unwrap(),
            )))
            .unwrap();
    }

    if let Some(oid) = path.strip_prefix("/cert/") {
        let orders = st.orders.lock().unwrap();
        let pem = orders.get(oid).unwrap().cert_pem.clone().unwrap();
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", nonce)
            .header("content-type", "application/pem-certificate-chain")
            .body(Full::new(Bytes::from(pem)))
            .unwrap();
    }

    http::Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("replay-nonce", nonce)
        .body(Full::new(Bytes::from_static(b"not found")))
        .unwrap()
}

#[tokio::test]
async fn acme_http01_issuance_bad_nonce_retry_hotswap_domain_change_and_reload() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cache_dir = unique_temp_dir("bebox-acme-e2e");

    // 1. Bind companion HTTP listener on an ephemeral port.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();

    // 2. Start Mock ACME v2 CA server (with simulated badNonce on first attempt).
    let mock_acme = start_mock_acme_server(http_port, true).await;

    let tls_cfg = TlsConfig {
        enabled: true,
        domains: vec!["localhost".to_string()],
        acme_email: Some("ops@bebox.run".to_string()),
        acme_directory: Some(mock_acme.directory_url.clone()),
        cache_dir: Some(cache_dir.to_string_lossy().into_owned()),
        http3: false,
        ..TlsConfig::default()
    };

    // 3. Boot TlsRuntime (starts with bootstrap self-signed cert) + companion HTTP listener.
    let tls = Arc::new(TlsRuntime::from_config(&tls_cfg).expect("init TlsRuntime"));
    let bootstrap_pem = tls.resolver.active_cert_pem();
    assert!(
        inspect_leaf_cert_pem(&bootstrap_pem)
            .unwrap()
            .is_self_signed
    );

    let _http_guard = spawn_http_companion_listener(
        http_listener,
        tls.acme_challenges.clone(),
        HttpRedirectConfig {
            redirect_enabled: true,
            target_https_port: 443,
            allowed_domains: vec!["localhost".to_string()],
        },
    );

    // 4. Spin up a tiny TLS echo server backed by `tls.acceptor` to verify live hot-swap.
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    let acc = tls.acceptor.clone();
    let https_task = tokio::spawn(async move {
        while let Ok((stream, _)) = https_listener.accept().await {
            let acc = acc.clone();
            tokio::spawn(async move {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(|_req: http::Request<hyper::body::Incoming>| async {
                        Ok::<_, Infallible>(
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok-tls")))
                                .unwrap(),
                        )
                    });
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    // 5. Run ACME auto-issuance via AcmeManager.
    let client = build_https_client(&[], false).unwrap();
    let manager = AcmeManager::new(
        tls_cfg.clone(),
        Arc::clone(&tls),
        client.clone(),
        Some(format!("127.0.0.1:{http_port}")),
    )
    .with_polling(Duration::from_millis(20), Duration::from_secs(10));

    let outcome = manager.check_and_renew(false).await.expect("ACME issuance");
    assert!(matches!(outcome, AcmeRenewalOutcome::Issued { .. }));
    assert_eq!(mock_acme.state.orders_created.load(Ordering::SeqCst), 1);
    assert_eq!(
        mock_acme.state.challenges_verified.load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        mock_acme.state.force_bad_nonce_once.load(Ordering::SeqCst),
        0,
        "badNonce retry should have fired"
    );

    // 6. Verify live TLS handshake succeeds using ONLY the Mock CA root (not self-signed!).
    let ca_trusted_client = build_https_client(&[mock_acme.ca_pem.as_bytes()], false).unwrap();
    let resp = ca_trusted_client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("https://localhost:{https_port}/"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("HTTPS request verified by Mock ACME CA");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"ok-tls");

    // 7. Verify atomic persistence & Unix 0600 key permissions.
    assert!(cache_dir.join("fullchain.pem").exists());
    assert!(cache_dir.join("privkey.pem").exists());
    assert!(cache_dir.join("account.key.pem").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key_mode = std::fs::metadata(cache_dir.join("privkey.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let acct_mode = std::fs::metadata(cache_dir.join("account.key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
        assert_eq!(acct_mode, 0o600);
    }

    // 8. Second check_and_renew(false) sees valid cached cert and does NOT create a new order.
    let second = manager.check_and_renew(false).await.unwrap();
    assert!(matches!(second, AcmeRenewalOutcome::StillValid { .. }));
    assert_eq!(mock_acme.state.orders_created.load(Ordering::SeqCst), 1);

    // 9. Forced renewal issues a new cert and increments renewals_completed.
    let forced = manager.check_and_renew(true).await.unwrap();
    assert!(matches!(forced, AcmeRenewalOutcome::Issued { .. }));
    assert_eq!(mock_acme.state.orders_created.load(Ordering::SeqCst), 2);
    assert_eq!(manager.status().renewals_completed, 2);

    // 10. Adding a second domain triggers automatic re-issuance covering both SANs.
    let mut expanded_cfg = tls_cfg.clone();
    expanded_cfg.domains = vec!["localhost".into(), "www.bebox.run".into()];
    let expanded_mgr = AcmeManager::new(
        expanded_cfg.clone(),
        Arc::clone(&tls),
        client.clone(),
        Some(format!("127.0.0.1:{http_port}")),
    )
    .with_polling(Duration::from_millis(20), Duration::from_secs(10));
    let expanded = expanded_mgr.check_and_renew(false).await.unwrap();
    assert!(matches!(expanded, AcmeRenewalOutcome::Issued { .. }));
    let info = inspect_leaf_cert_pem(&tls.resolver.active_cert_pem()).unwrap();
    assert!(info.covers_domains(&["localhost".into(), "www.bebox.run".into()]));

    // 11. Fresh TlsRuntime boot loads the persisted CA-signed cert directly from cache_dir.
    let restarted_tls = TlsRuntime::from_config(&expanded_cfg).expect("restart TlsRuntime");
    let restarted_info = inspect_leaf_cert_pem(&restarted_tls.resolver.active_cert_pem()).unwrap();
    assert!(!restarted_info.is_self_signed);
    assert!(restarted_info.covers_domains(&["localhost".into(), "www.bebox.run".into()]));

    https_task.abort();
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[tokio::test]
async fn http_companion_redirects_safely_and_serves_acme_challenges() {
    let acme = AcmeChallengeStore::new();
    acme.set("live-token-123", "live-token-123.thumbprint-abc");

    // 1. Port 443 target with domain allowlist.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _guard = spawn_http_companion_listener(
        listener,
        acme.clone(),
        HttpRedirectConfig {
            redirect_enabled: true,
            target_https_port: 443,
            allowed_domains: vec!["bebox.run".into(), "www.bebox.run".into()],
        },
    );

    let client = build_https_client(&[], false).unwrap();

    // ACME challenge returns 200 OK directly (never redirected).
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!(
                    "http://127.0.0.1:{port}/.well-known/acme-challenge/live-token-123"
                ))
                .header("host", "bebox.run")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "text/plain"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"live-token-123.thumbprint-abc");

    // Unknown ACME token returns 404 (not redirected).
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!(
                    "http://127.0.0.1:{port}/.well-known/acme-challenge/missing-token"
                ))
                .header("host", "bebox.run")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Allowed domain GET -> 308 Permanent Redirect preserving path & query (omitting :443).
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://127.0.0.1:{port}/docs/tls?tab=acme"))
                .header("host", "bebox.run:80")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "https://bebox.run/docs/tls?tab=acme"
    );

    // POST preserves method via 308.
    let resp = client
        .request(
            http::Request::builder()
                .method("POST")
                .uri(format!("http://127.0.0.1:{port}/api/demo"))
                .header("host", "www.bebox.run")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "https://www.bebox.run/api/demo"
    );

    // Forged Host header NOT in allowed_domains -> 421 Misdirected Request (no open redirect!).
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://127.0.0.1:{port}/login"))
                .header("host", "evil.example")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(resp.headers().get("location").is_none());

    // Malformed Host header with userinfo `@` -> 400 Bad Request.
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://127.0.0.1:{port}/"))
                .header("host", "bebox.run@evil.example")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Non-443 target port includes `:8443`, and `redirect_enabled = false` returns 426.
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2 = l2.local_addr().unwrap().port();
    let _g2 = spawn_http_companion_listener(
        l2,
        acme.clone(),
        HttpRedirectConfig {
            redirect_enabled: true,
            target_https_port: 8443,
            allowed_domains: Vec::new(),
        },
    );
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://127.0.0.1:{p2}/health"))
                .header("host", "localhost")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "https://localhost:8443/health"
    );

    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p3 = l3.local_addr().unwrap().port();
    let _g3 = spawn_http_companion_listener(
        l3,
        acme,
        HttpRedirectConfig {
            redirect_enabled: false,
            target_https_port: 443,
            allowed_domains: Vec::new(),
        },
    );
    let resp = client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://127.0.0.1:{p3}/"))
                .header("host", "bebox.run")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UPGRADE_REQUIRED);
}

#[tokio::test]
async fn serve_engine_runs_background_acme_redirect_hsts_and_admin_tls_endpoints() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cache_dir = unique_temp_dir("bebox-serve-acme");

    // Pick free ephemeral ports for HTTP companion and HTTPS main listener.
    let http_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_probe.local_addr().unwrap().port();
    drop(http_probe);

    let https_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = https_probe.local_addr().unwrap().port();
    drop(https_probe);

    let mock_acme = start_mock_acme_server(http_port, false).await;

    let toml = format!(
        r#"
[app]
name = "bebox-site"

[server]
listen = "127.0.0.1:{https_port}"

[admin]
token = "adm-secret-123"

[tls]
enabled = true
domains = ["localhost"]
acme_email = "ops@bebox.run"
acme_directory = "{}"
cache_dir = "{}"
http_listen = "127.0.0.1:{http_port}"
http_redirect = true
http3 = true

[[route]]
path = "/hello"
method = "GET"
auth = "none"
respond = {{ status = 200, json = {{ site = "bebox.run", tls = true }} }}
"#,
        mock_acme.directory_url,
        cache_dir.to_string_lossy().replace('\\', "/"),
    );

    let src = MemorySource::default().with_text("bebox.toml", toml);
    let sim = SimBox::start(&src, "bebox.toml", 42).expect("SimBox::start");
    let client = build_https_client(&[], false).unwrap();
    let engine = Arc::clone(&sim.engine);

    let srv_task = tokio::spawn(async move {
        let _ = serve_engine(engine, client, None, None).await;
    });

    // Wait for background ACME task to automatically issue and hot-swap the Mock CA cert.
    let ca_client = build_https_client(&[mock_acme.ca_pem.as_bytes()], false).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut https_ok = false;
    while tokio::time::Instant::now() < deadline {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("https://localhost:{https_port}/hello"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        if let Ok(resp) = ca_client.request(req).await
            && resp.status() == StatusCode::OK
        {
            // Verify HSTS and HTTP/3 Alt-Svc headers are emitted on HTTPS!
            assert_eq!(
                resp.headers()
                    .get("strict-transport-security")
                    .and_then(|v| v.to_str().ok()),
                Some("max-age=31536000")
            );
            assert_eq!(
                resp.headers().get("alt-svc").and_then(|v| v.to_str().ok()),
                Some(format!("h3=\":{https_port}\"; ma=86400").as_str())
            );
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let j: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(j["site"], "bebox.run");
            https_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        https_ok,
        "serve_engine should automatically provision ACME cert and serve verified HTTPS"
    );

    // Verify companion HTTP port redirects to HTTPS port with 308.
    let plain_resp = ca_client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("http://127.0.0.1:{http_port}/hello?from=http"))
                .header("host", "localhost")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        plain_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("https://localhost:{https_port}/hello?from=http")
    );

    // Verify authenticated `GET /_bebox/tls/status` reports ACME issuance state.
    let status_resp = ca_client
        .request(
            http::Request::builder()
                .method("GET")
                .uri(format!("https://localhost:{https_port}/_bebox/tls/status"))
                .header("authorization", "Bearer adm-secret-123")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(status_json["tls_enabled"], true);
    assert_eq!(status_json["acme_enabled"], true);
    assert_eq!(status_json["cert_source"], "acme_issued");
    assert_eq!(status_json["renewals_completed"], 1);

    // Verify authenticated `POST /_bebox/tls/renew` triggers live forced renewal.
    let renew_resp = ca_client
        .request(
            http::Request::builder()
                .method("POST")
                .uri(format!("https://localhost:{https_port}/_bebox/tls/renew"))
                .header("authorization", "Bearer adm-secret-123")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(renew_resp.status(), StatusCode::OK);
    let renew_json: serde_json::Value =
        serde_json::from_slice(&renew_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(renew_json["outcome"], "issued");
    assert_eq!(renew_json["status"]["renewals_completed"], 2);

    srv_task.abort();
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn tls_config_validation_and_http_listen_resolution() {
    // Valid staging config
    let src = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "site"

[tls]
enabled = true
domains = ["Bebox.Run", "www.bebox.run", "bebox.run"]
acme_staging = true
"#,
    );
    let compiled = compile_project(&src, "bebox.toml").expect("valid staging tls");
    let tls = compiled.tls.unwrap();
    assert!(tls.acme_enabled());
    assert_eq!(tls.domains, vec!["bebox.run", "www.bebox.run"]);
    assert_eq!(
        tls.effective_acme_directory(),
        LETS_ENCRYPT_STAGING_DIRECTORY
    );
    assert!(tls.effective_hsts());

    // Auto port-80 resolution when HTTPS is on :443, None on non-443 dev port.
    let addr_443: SocketAddr = "0.0.0.0:443".parse().unwrap();
    assert_eq!(
        resolve_http_listen_addr(&tls, addr_443).unwrap(),
        Some("0.0.0.0:80".parse().unwrap())
    );
    let addr_8443: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    assert_eq!(resolve_http_listen_addr(&tls, addr_8443).unwrap(), None);

    // Production directory default
    let prod = TlsConfig {
        enabled: true,
        domains: vec!["bebox.run".into()],
        ..TlsConfig::default()
    };
    assert_eq!(
        prod.effective_acme_directory(),
        LETS_ENCRYPT_PRODUCTION_DIRECTORY
    );

    // Wildcard domain rejected for HTTP-01
    let bad_wild = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "site"
[tls]
domains = ["*.bebox.run"]
"#,
    );
    let err = compile_project(&bad_wild, "bebox.toml").err().unwrap();
    assert!(err.contains("wildcard"), "unexpected error: {err}");

    // Cert without key rejected
    let bad_pair = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "site"
[tls]
cert = "cert.pem"
"#,
    );
    let err = compile_project(&bad_pair, "bebox.toml").err().unwrap();
    assert!(
        err.contains("must both be set together"),
        "unexpected error: {err}"
    );

    // Invalid http_listen rejected
    let bad_hl = MemorySource::default().with_text(
        "bebox.toml",
        r#"
[app]
name = "site"
[tls]
enabled = true
http_listen = "not-a-socket"
"#,
    );
    let err = compile_project(&bad_hl, "bebox.toml").err().unwrap();
    assert!(err.contains("http_listen"), "unexpected error: {err}");
}

struct CsrP256PublicKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrP256PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

fn read_der_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let lb = input[1];
    let (len, hdr) = if lb & 0x80 == 0 {
        (lb as usize, 2usize)
    } else {
        let cnt = (lb & 0x7F) as usize;
        let mut n = 0usize;
        for &b in &input[2..2 + cnt] {
            n = (n << 8) | (b as usize);
        }
        (n, 2 + cnt)
    };
    (tag, &input[hdr..hdr + len], &input[hdr + len..])
}

/// Extracts the raw uncompressed ECDSA public key bytes from a PKCS#10 DER CSR.
fn extract_csr_pubkey_bytes(csr_der: &[u8]) -> Vec<u8> {
    let (t, csr_seq, _) = read_der_tlv(csr_der);
    assert_eq!(t, 0x30);
    let (t, cri, _) = read_der_tlv(csr_seq);
    assert_eq!(t, 0x30);
    // version INTEGER
    let (_, _, rest) = read_der_tlv(cri);
    // subject Name SEQUENCE
    let (_, _, rest) = read_der_tlv(rest);
    // subjectPKInfo SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING }
    let (t, spki, _) = read_der_tlv(rest);
    assert_eq!(t, 0x30);
    let (_, _, spki_rest) = read_der_tlv(spki);
    let (t, bit_str, _) = read_der_tlv(spki_rest);
    assert_eq!(t, 0x03);
    // Leading byte of DER BIT STRING is unused-bits count (0).
    assert_eq!(bit_str[0], 0);
    bit_str[1..].to_vec()
}
