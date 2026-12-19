//! Native TLS 1.3 (HTTPS / HTTP/2), ACME (Let's Encrypt) HTTP-01 challenge +
//! live certificate hot-swapping, and HTTP/3 (QUIC via `quinn` + `h3`) for `bebox`.

use std::collections::HashMap;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bebox_core::config::TlsConfig;
use bytes::{Buf, Bytes};
use http::StatusCode;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;

use crate::engine::BeboxEngine;

/// Thread-safe ACME HTTP-01 challenge token store (`/.well-known/acme-challenge/{token}`).
#[derive(Debug, Default, Clone)]
pub struct AcmeChallengeStore {
    tokens: Arc<RwLock<HashMap<String, String>>>,
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an ACME HTTP-01 `token -> key_authorization` pair.
    pub fn set(&self, token: impl Into<String>, key_auth: impl Into<String>) {
        self.tokens
            .write()
            .unwrap()
            .insert(token.into(), key_auth.into());
    }

    /// Removes a completed ACME HTTP-01 token.
    pub fn remove(&self, token: &str) {
        self.tokens.write().unwrap().remove(token);
    }

    /// Looks up the `key_authorization` for an incoming `/.well-known/acme-challenge/{token}` request.
    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.read().unwrap().get(token).cloned()
    }
}

/// Live hot-swappable TLS certificate resolver supporting zero-downtime ACME renewals.
#[derive(Debug)]
pub struct DynamicCertResolver {
    state: RwLock<(Arc<CertifiedKey>, String)>,
}

impl DynamicCertResolver {
    pub fn new(key: CertifiedKey, cert_pem: String) -> Self {
        Self {
            state: RwLock::new((Arc::new(key), cert_pem)),
        }
    }

    /// Atomically swaps in a newly issued or renewed certificate chain (zero downtime).
    pub fn swap(&self, new_key: CertifiedKey, new_cert_pem: String) {
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = (Arc::new(new_key), new_cert_pem);
    }

    /// Returns the currently active PEM certificate chain (useful for tests/diagnostics).
    pub fn active_cert_pem(&self) -> String {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.state.read().unwrap_or_else(|e| e.into_inner()).0,
        ))
    }
}

/// Built TLS + HTTP/3 + ACME runtime bundle.
pub struct TlsRuntime {
    pub acceptor: TlsAcceptor,
    pub resolver: Arc<DynamicCertResolver>,
    pub acme_challenges: AcmeChallengeStore,
    pub quic_server_config: Option<quinn::ServerConfig>,
    pub cert_der: Vec<u8>,
    pub hsts: bool,
}

impl TlsRuntime {
    /// Initializes TLS 1.3 (ALPN `h2`, `http/1.1`) and optional HTTP/3 (`h3` QUIC)
    /// from `[tls]` in `bebox.toml`.
    pub fn from_config(cfg: &TlsConfig) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let (certs, key, cert_pem) = load_or_generate_certs(cfg)?;
        let cert_der = certs
            .first()
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default();

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| format!("invalid TLS private key: {e}"))?;
        let certified = CertifiedKey::new(certs, signing_key);
        let resolver = Arc::new(DynamicCertResolver::new(certified, cert_pem));

        // 1. TCP HTTPS ServerConfig (ALPN: h2, http/1.1)
        let mut tls_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        // 2. UDP HTTP/3 QUIC ServerConfig (ALPN: h3)
        let quic_server_config = if cfg.http3 {
            let mut h3_tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
            // Disable QUIC 0-RTT early data so mutating HTTP/3 requests cannot be replayed (`BBX-14`).
            h3_tls.max_early_data_size = 0;
            h3_tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic_crypto = QuicServerConfig::try_from(h3_tls)
                .map_err(|e| format!("failed to build HTTP/3 QUIC crypto config: {e}"))?;
            let mut transport = quinn::TransportConfig::default();
            transport.keep_alive_interval(Some(Duration::from_secs(15)));
            transport.max_concurrent_bidi_streams(256u32.into());
            transport.max_concurrent_uni_streams(64u32.into());
            if let Ok(idle) = Duration::from_secs(30).try_into() {
                transport.max_idle_timeout(Some(idle));
            }
            let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
            server_cfg.transport_config(Arc::new(transport));
            Some(server_cfg)
        } else {
            None
        };

        Ok(Self {
            acceptor,
            resolver,
            acme_challenges: AcmeChallengeStore::new(),
            quic_server_config,
            cert_der,
            hsts: cfg.effective_hsts(),
        })
    }

    /// Hot-swaps the active TLS certificate from PEM bytes (used by ACME renewal).
    pub fn swap_pem(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let (certs, key) = parse_pem_pair(cert_pem.as_bytes(), key_pem.as_bytes())?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| format!("invalid renewed private key: {e}"))?;
        self.resolver
            .swap(CertifiedKey::new(certs, signing_key), cert_pem.to_string());
        Ok(())
    }

    /// Binds a live HTTP/3 (QUIC) UDP endpoint on `addr` and spawns its server loop
    /// routing requests straight into [`BeboxEngine::handle_request`].
    pub fn start_http3(
        &self,
        addr: SocketAddr,
        engine: Arc<BeboxEngine>,
    ) -> Result<quinn::Endpoint, String> {
        let Some(ref qcfg) = self.quic_server_config else {
            return Err("HTTP/3 is disabled in `[tls]`".into());
        };
        let endpoint = quinn::Endpoint::server(qcfg.clone(), addr)
            .map_err(|e| format!("failed to bind HTTP/3 UDP socket `{addr}`: {e}"))?;
        let ep_bg = endpoint.clone();
        let hsts = self.hsts;
        tokio::spawn(async move {
            while let Some(incoming) = ep_bg.accept().await {
                let eng = Arc::clone(&engine);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let peer_ip = conn.remote_address().ip();
                    let h3_conn = h3_quinn::Connection::new(conn);
                    let Ok(mut server) = h3::server::builder().build::<_, Bytes>(h3_conn).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = server.accept().await {
                        let eng_req = Arc::clone(&eng);
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let path = req.uri().path().to_string();
                            if path == "/_bebox/health"
                                && (req.method() == http::Method::GET
                                    || req.method() == http::Method::HEAD)
                            {
                                let body = if req.method() == http::Method::HEAD {
                                    Bytes::new()
                                } else {
                                    Bytes::from(
                                        serde_json::to_vec(&crate::server::public_health_payload())
                                            .unwrap_or_default(),
                                    )
                                };
                                let resp = http::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("x-bebox-protocol", "h3")
                                    .body(())
                                    .unwrap();
                                if stream.send_response(resp).await.is_ok() {
                                    if !body.is_empty() {
                                        let _ = stream.send_data(body).await;
                                    }
                                    let _ = stream.finish().await;
                                }
                                return;
                            }
                            if path.starts_with("/_bebox/") {
                                let resp = http::Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .header("content-type", "application/json")
                                    .header("x-bebox-protocol", "h3")
                                    .body(())
                                    .unwrap();
                                if stream.send_response(resp).await.is_ok() {
                                    let _ = stream
                                        .send_data(Bytes::from_static(br#"{"error":"forbidden"}"#))
                                        .await;
                                    let _ = stream.finish().await;
                                }
                                return;
                            }
                            let max_body = eng_req.max_request_body_bytes();
                            let mut body_buf = Vec::new();
                            let body_deadline =
                                tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                            loop {
                                let next =
                                    tokio::time::timeout_at(body_deadline, stream.recv_data())
                                        .await;
                                let Some(mut chunk) = (match next {
                                    Ok(Ok(opt)) => opt,
                                    Ok(Err(_)) => break,
                                    Err(_) => {
                                        let resp = http::Response::builder()
                                            .status(StatusCode::REQUEST_TIMEOUT)
                                            .header("content-type", "application/json")
                                            .header("x-bebox-protocol", "h3")
                                            .body(())
                                            .unwrap();
                                        if stream.send_response(resp).await.is_ok() {
                                            let _ = stream
                                                .send_data(Bytes::from_static(
                                                    br#"{"error":"request body timed out"}"#,
                                                ))
                                                .await;
                                            let _ = stream.finish().await;
                                        }
                                        return;
                                    }
                                }) else {
                                    break;
                                };
                                if body_buf.len().saturating_add(chunk.remaining()) > max_body {
                                    let resp = http::Response::builder()
                                        .status(StatusCode::PAYLOAD_TOO_LARGE)
                                        .header("content-type", "application/json")
                                        .header("x-bebox-protocol", "h3")
                                        .body(())
                                        .unwrap();
                                    if stream.send_response(resp).await.is_ok() {
                                        let _ = stream
                                            .send_data(Bytes::from_static(
                                                br#"{"error":"payload too large"}"#,
                                            ))
                                            .await;
                                        let _ = stream.finish().await;
                                    }
                                    return;
                                }
                                while chunk.has_remaining() {
                                    let seg = chunk.chunk();
                                    body_buf.extend_from_slice(seg);
                                    chunk.advance(seg.len());
                                }
                            }
                            let (mut parts, _) = req.into_parts();
                            parts.headers.remove("x-bebox-forwarded");
                            parts.headers.remove("x-bebox-forwarded-sig");
                            parts.headers.remove("x-bebox-forwarded-ts");
                            parts.headers.remove("x-bebox-forwarded-nonce");
                            parts.headers.remove("x-bebox-client-ip");
                            if parts.method == http::Method::GET
                                && let Some(stream_cfg) = eng_req
                                    .compiled()
                                    .streams
                                    .iter()
                                    .find(|s| s.path == path)
                                    .cloned()
                            {
                                if !body_buf.is_empty() {
                                    let resp = http::Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .header("content-type", "application/json")
                                        .header("x-bebox-protocol", "h3")
                                        .body(())
                                        .unwrap();
                                    if stream.send_response(resp).await.is_ok() {
                                        let _ = stream
                                            .send_data(Bytes::from_static(
                                                br#"{"error":"GET SSE stream request must not include a body"}"#,
                                            ))
                                            .await;
                                        let _ = stream.finish().await;
                                    }
                                    return;
                                }
                                let preflight_req = http::Request::from_parts(parts, Bytes::new());
                                match eng_req
                                    .authorize_stream_request(
                                        &stream_cfg,
                                        preflight_req,
                                        peer_ip,
                                        true,
                                    )
                                    .await
                                {
                                    Ok((filter_key, preflight_headers, _permit)) => {
                                        let mut rx = crate::server::spawn_sse_channel(
                                            Arc::clone(&eng_req),
                                            stream_cfg,
                                            filter_key,
                                        );
                                        let mut rb = crate::server::build_sse_response_builder(
                                            &preflight_headers,
                                        )
                                        .header("x-bebox-protocol", "h3");
                                        if hsts
                                            && !preflight_headers
                                                .contains_key("strict-transport-security")
                                        {
                                            rb = rb.header(
                                                "strict-transport-security",
                                                "max-age=31536000",
                                            );
                                        }
                                        if let Ok(resp) = rb.body(())
                                            && stream.send_response(resp).await.is_ok()
                                        {
                                            let mut keepalive =
                                                tokio::time::interval(Duration::from_secs(15));
                                            keepalive.set_missed_tick_behavior(
                                                tokio::time::MissedTickBehavior::Delay,
                                            );
                                            keepalive.tick().await;
                                            loop {
                                                tokio::select! {
                                                    maybe_chunk = rx.recv() => {
                                                        match maybe_chunk {
                                                            Some(chunk) => {
                                                                if stream.send_data(chunk).await.is_err() {
                                                                    break;
                                                                }
                                                            }
                                                            None => break,
                                                        }
                                                    }
                                                    _ = keepalive.tick() => {
                                                        if stream
                                                            .send_data(Bytes::from_static(b": keepalive\n\n"))
                                                            .await
                                                            .is_err()
                                                        {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                            let _ = stream.finish().await;
                                        }
                                    }
                                    Err(handled) => {
                                        let mut rb = http::Response::builder()
                                            .status(handled.status)
                                            .header("x-bebox-protocol", "h3");
                                        for (k, v) in &handled.headers {
                                            rb = rb.header(k, v);
                                        }
                                        if let Ok(resp) = rb.body(())
                                            && stream.send_response(resp).await.is_ok()
                                        {
                                            if !handled.body.is_empty() {
                                                let _ = stream.send_data(handled.body).await;
                                            }
                                            let _ = stream.finish().await;
                                        }
                                    }
                                }
                                return;
                            }
                            let full_req = http::Request::from_parts(parts, Bytes::from(body_buf));
                            match eng_req.handle_request_live(full_req, peer_ip, true).await {
                                crate::engine::LiveHandledResponse::Stream(mut live) => {
                                    let mut rb = http::Response::builder()
                                        .status(live.status)
                                        .header("x-bebox-protocol", "h3");
                                    let mut has_hsts = false;
                                    for (k, v) in &live.headers {
                                        if k.as_str()
                                            .eq_ignore_ascii_case("strict-transport-security")
                                        {
                                            has_hsts = true;
                                        }
                                        rb = rb.header(k, v);
                                    }
                                    if hsts && !has_hsts {
                                        rb = rb.header(
                                            "strict-transport-security",
                                            "max-age=31536000",
                                        );
                                    }
                                    if let Ok(resp) = rb.body(())
                                        && stream.send_response(resp).await.is_ok()
                                    {
                                        while let Some(chunk) = live.rx.recv().await {
                                            if stream.send_data(chunk).await.is_err() {
                                                break;
                                            }
                                        }
                                        let _ = stream.finish().await;
                                    }
                                }
                                crate::engine::LiveHandledResponse::Buffered(handled) => {
                                    let mut rb = http::Response::builder()
                                        .status(handled.status)
                                        .header("x-bebox-protocol", "h3");
                                    let mut has_hsts = false;
                                    for (k, v) in &handled.headers {
                                        if k.as_str()
                                            .eq_ignore_ascii_case("strict-transport-security")
                                        {
                                            has_hsts = true;
                                        }
                                        rb = rb.header(k, v);
                                    }
                                    if hsts && !has_hsts {
                                        rb = rb.header(
                                            "strict-transport-security",
                                            "max-age=31536000",
                                        );
                                    }
                                    let resp = rb.body(()).unwrap_or_else(|_| {
                                        http::Response::builder()
                                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                                            .body(())
                                            .unwrap()
                                    });
                                    if stream.send_response(resp).await.is_ok() {
                                        if let Some((path, start, len)) = handled.disk_stream {
                                            let mut rx = crate::server::spawn_disk_file_stream(
                                                path, start, len,
                                            );
                                            while let Some(chunk) = rx.recv().await {
                                                if stream.send_data(chunk).await.is_err() {
                                                    break;
                                                }
                                            }
                                        } else if !handled.body.is_empty() {
                                            let _ = stream.send_data(handled.body).await;
                                        }
                                        let _ = stream.finish().await;
                                    }
                                }
                            }
                        });
                    }
                });
            }
        });
        Ok(endpoint)
    }
}

fn load_or_generate_certs(
    cfg: &TlsConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String), String> {
    // 1. Explicit static PEM cert/key paths.
    if let (Some(cert_path), Some(key_path)) = (&cfg.cert, &cfg.key) {
        let cert_bytes = std::fs::read(cert_path)
            .map_err(|e| format!("failed to read `[tls].cert` `{cert_path}`: {e}"))?;
        let key_bytes = std::fs::read(key_path)
            .map_err(|e| format!("failed to read `[tls].key` `{key_path}`: {e}"))?;
        let cert_pem = String::from_utf8_lossy(&cert_bytes).into_owned();
        let (certs, key) = parse_pem_pair(&cert_bytes, &key_bytes)?;
        return Ok((certs, key, cert_pem));
    }

    // 2. Cached ACME certificate on disk (`[tls].cache_dir` / `domains`).
    if !cfg.self_signed && !cfg.domains.is_empty() {
        let cache_dir = cfg.effective_cache_dir();
        let cached_cert = Path::new(cache_dir).join("fullchain.pem");
        let cached_key = Path::new(cache_dir).join("privkey.pem");
        if cached_cert.exists() && cached_key.exists() {
            match (std::fs::read(&cached_cert), std::fs::read(&cached_key)) {
                (Ok(cert_bytes), Ok(key_bytes)) => match parse_pem_pair(&cert_bytes, &key_bytes) {
                    Ok((certs, key)) => {
                        let cert_pem = String::from_utf8_lossy(&cert_bytes).into_owned();
                        return Ok((certs, key, cert_pem));
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %cached_cert.display(),
                            error = %err,
                            "cached ACME certificate is invalid; bootstrapping with temporary self-signed cert until ACME re-issues"
                        );
                    }
                },
                (Err(e), _) | (_, Err(e)) => {
                    tracing::warn!(
                        cache_dir,
                        error = %e,
                        "failed reading cached ACME cert/key; bootstrapping with temporary self-signed cert until ACME re-issues"
                    );
                }
            }
        }
    }

    // 3. Generate a self-signed certificate for the requested domains (or localhost)
    //    so TLS/HTTP3 boots immediately while ACME HTTP-01 provisions or in dev mode.
    let sans = if cfg.domains.is_empty() {
        vec!["localhost".to_string(), "127.0.0.1".to_string()]
    } else {
        cfg.domains.clone()
    };
    let generated = rcgen::generate_simple_self_signed(sans)
        .map_err(|e| format!("failed to generate self-signed TLS certificate: {e}"))?;
    let cert_pem = generated.cert.pem();
    let key_pem = generated.key_pair.serialize_pem();
    let (certs, key) = parse_pem_pair(cert_pem.as_bytes(), key_pem.as_bytes())?;
    Ok((certs, key, cert_pem))
}

fn parse_pem_pair(
    cert_bytes: &[u8],
    key_bytes: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let mut cert_reader = BufReader::new(cert_bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certificate: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in PEM file".into());
    }
    let mut key_reader = BufReader::new(key_bytes);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("invalid PEM private key: {e}"))?
        .ok_or_else(|| "no private key found in PEM file".to_string())?;
    Ok((certs, key))
}
