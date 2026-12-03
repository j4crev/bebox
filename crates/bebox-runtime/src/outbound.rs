//! Pooled HTTP/1.1 + HTTP/2 + TLS 1.2/1.3 (`hyper-rustls`) client and
//! production [`OutboundExecutor`] for `bebox`.
//!
//! Powers:
//! - `[outbound.<name>]` host-injected secret API calls (`ctx.fetch`) over `http://` & `https://`
//! - Remote JWKS & API-key verifier fetching (`[auth.jwt] url = "https://..."`)
//! - Reverse `proxy` route forwarding (`http://` & `https://` upstreams)
//! - `bebox deploy` and Raft follower-to-leader HTTP/HTTPS forwarding

use std::collections::BTreeMap;
use std::future::Future;
use std::io::BufReader;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bebox_abi::{OutboundRequest, OutboundResponse};
use bytes::Bytes;
use http::Method;
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use serde_json::Value;
use unsworn_core::pipeline::FetchError;

use crate::engine::OutboundExecutor;

/// Pooled HTTP/1.1 + HTTP/2 + HTTPS (`rustls`) client used across `bebox`.
pub type HttpsClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Builds a connection-pooled HTTP + HTTPS client backed by Mozilla's `webpki-roots`
/// (plus any PEM certificates in `extra_ca_pem` or `BEBOX_CA_CERT` / `SSL_CERT_FILE`).
///
/// Pass `danger_accept_invalid_certs = true` only when an explicit `--insecure` flag
/// is supplied (e.g., deploying to a local `[tls] self_signed = true` dev instance).
pub fn build_https_client(
    extra_ca_pem: &[&[u8]],
    danger_accept_invalid_certs: bool,
) -> Result<HttpsClient, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let tls_cfg = if danger_accept_invalid_certs {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        // Support custom/enterprise or local dev CA bundles via `BEBOX_CA_CERT` (strict)
        // or `SSL_CERT_FILE` (best-effort).
        if let Ok(ca_path) = std::env::var("BEBOX_CA_CERT")
            && !ca_path.trim().is_empty()
        {
            let bytes = std::fs::read(&ca_path)
                .map_err(|e| format!("failed to read `BEBOX_CA_CERT` at `{ca_path}`: {e}"))?;
            add_pem_roots(&mut roots, &bytes)?;
        } else if let Ok(ssl_file) = std::env::var("SSL_CERT_FILE")
            && !ssl_file.trim().is_empty()
            && let Ok(bytes) = std::fs::read(&ssl_file)
        {
            let _ = add_pem_roots(&mut roots, &bytes);
        }

        for pem in extra_ca_pem {
            add_pem_roots(&mut roots, pem)?;
        }

        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);

    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_cfg)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);

    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .build(https))
}

fn add_pem_roots(roots: &mut RootCertStore, pem_bytes: &[u8]) -> Result<usize, String> {
    let mut reader = BufReader::new(pem_bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM root certificate: {e}"))?;
    let mut added = 0usize;
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("failed adding root certificate: {e}"))?;
        added += 1;
    }
    Ok(added)
}

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Production HTTP + HTTPS outbound executor backed by `hyper-rustls` + `hyper-util`.
pub struct HyperOutbound {
    client: HttpsClient,
    handle: tokio::runtime::Handle,
}

impl HyperOutbound {
    /// Creates an HTTP + HTTPS outbound client trusting Mozilla's `webpki-roots`
    /// (plus `BEBOX_CA_CERT` if set in the environment).
    pub fn new(handle: tokio::runtime::Handle) -> Self {
        let client = build_https_client(&[], false)
            .expect("failed to initialize hyper-rustls HTTPS client");
        Self { client, handle }
    }

    /// Creates an HTTP + HTTPS outbound client trusting Mozilla's `webpki-roots`
    /// plus additional PEM-encoded root certificates (useful for internal CAs and tests).
    pub fn with_extra_roots(
        handle: tokio::runtime::Handle,
        extra_ca_pem: &[&[u8]],
    ) -> Result<Self, String> {
        let client = build_https_client(extra_ca_pem, false)?;
        Ok(Self { client, handle })
    }

    /// Creates an HTTP + HTTPS outbound client that skips TLS server certificate chain
    /// verification (for local `[tls] self_signed = true` development/testing only).
    pub fn new_insecure(handle: tokio::runtime::Handle) -> Self {
        let client = build_https_client(&[], true)
            .expect("failed to initialize insecure hyper-rustls client");
        Self { client, handle }
    }

    /// Returns a reference to the underlying pooled HTTP/HTTPS client.
    pub fn client(&self) -> &HttpsClient {
        &self.client
    }
}

impl OutboundExecutor for HyperOutbound {
    fn execute(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
    ) -> Result<OutboundResponse, String> {
        let base = service_url.trim_end_matches('/');
        let path = if req.path.starts_with('/') {
            req.path.clone()
        } else {
            format!("/{}", req.path)
        };
        let full_url = format!("{base}{path}");
        let method = Method::from_bytes(req.method.as_bytes())
            .map_err(|e| format!("invalid outbound HTTP method `{}`: {e}", req.method))?;

        let mut builder = http::Request::builder().method(method).uri(&full_url);
        for (k, v) in &req.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        // Host-injected credentials always override handler-supplied headers.
        for (k, v) in injected_headers {
            builder = builder.header(k.as_str(), v.as_str());
        }

        let body_bytes = match &req.body {
            Some(v) if !v.is_null() => {
                builder = builder.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(v).map_err(|e| e.to_string())?)
            }
            _ => Bytes::new(),
        };

        let http_req = builder
            .body(Full::new(body_bytes))
            .map_err(|e| format!("failed to build outbound request: {e}"))?;

        let client = self.client.clone();
        let handle = self.handle.clone();
        let fut = async move {
            let resp = client
                .request(http_req)
                .await
                .map_err(|e| format!("outbound HTTP call to `{full_url}` failed: {e}"))?;
            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(s) = v.to_str() {
                    headers.insert(k.as_str().to_string(), s.to_string());
                }
            }
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| format!("failed reading outbound response body: {e}"))?
                .to_bytes();
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes)
                    .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
            };
            Ok(OutboundResponse {
                status,
                headers,
                body,
            })
        };

        if let Ok(cur) = tokio::runtime::Handle::try_current() {
            if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| handle.block_on(fut))
            } else {
                std::thread::scope(|s| s.spawn(|| handle.block_on(fut)).join().unwrap())
            }
        } else {
            handle.block_on(fut)
        }
    }

    fn fetch_raw(
        &self,
        request: http::Request<Bytes>,
        timeout: Duration,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Bytes>, FetchError>> + Send + '_>> {
        let client = self.client.clone();
        Box::pin(async move {
            let call = async move {
                let resp = client
                    .request(request.map(Full::new))
                    .await
                    .map_err(|e| FetchError::Connect(e.to_string()))?;
                let (parts, body) = resp.into_parts();
                let bytes = Limited::new(body, limit)
                    .collect()
                    .await
                    .map_err(|e| FetchError::Read(e.to_string()))?
                    .to_bytes();
                Ok(http::Response::from_parts(parts, bytes))
            };
            tokio::time::timeout(timeout, call)
                .await
                .unwrap_or(Err(FetchError::Timeout))
        })
    }

    fn proxy_raw(
        &self,
        request: http::Request<Bytes>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Bytes>, String>> + Send + '_>> {
        let client = self.client.clone();
        Box::pin(async move {
            let call = async move {
                let resp = client
                    .request(request.map(Full::new))
                    .await
                    .map_err(|e| e.to_string())?;
                let (parts, body) = resp.into_parts();
                let bytes = body
                    .collect()
                    .await
                    .map_err(|e| format!("failed reading upstream response body: {e}"))?
                    .to_bytes();
                Ok(http::Response::from_parts(parts, bytes))
            };
            match tokio::time::timeout(timeout, call).await {
                Ok(res) => res,
                Err(_) => Err("upstream timed out".to_string()),
            }
        })
    }
}
