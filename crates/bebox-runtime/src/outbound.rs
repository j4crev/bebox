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

use bebox_abi::{OutboundRequest, OutboundResponse, decode_base64, encode_base64};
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

use crate::engine::{OutboundByteStream, OutboundExecutor};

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
    http.set_connect_timeout(Some(Duration::from_secs(10)));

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

fn run_on_handle<F, T>(handle: &tokio::runtime::Handle, fut: F) -> Result<T, String>
where
    F: Future<Output = Result<T, String>>,
{
    if let Ok(cur) = tokio::runtime::Handle::try_current() {
        if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        if cur.id() == handle.id() {
            return Err(
                "cannot block synchronously on a single-threaded Tokio runtime".to_string(),
            );
        }
    }
    handle.block_on(fut)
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
        let client =
            build_https_client(&[], false).expect("failed to initialize hyper-rustls HTTPS client");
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

pub fn validate_outbound_target_and_headers(
    service_url: &str,
    injected_headers: &BTreeMap<String, String>,
    req: &OutboundRequest,
) -> Result<(http::Uri, http::HeaderMap), String> {
    let base = service_url.trim_end_matches('/');
    let base_uri: http::Uri = base
        .parse()
        .map_err(|e| format!("invalid outbound service base URL `{service_url}`: {e}"))?;
    let raw_path = req.path.as_str();
    if raw_path.starts_with("//")
        || raw_path.contains('\\')
        || raw_path.contains('#')
        || raw_path.chars().any(|c| c.is_control())
    {
        return Err(format!("unsafe outbound request path `{raw_path}`"));
    }
    let path_only = raw_path.split('?').next().unwrap_or(raw_path);
    let path_lower = path_only.to_ascii_lowercase();
    if path_lower.contains("%2f") || path_lower.contains("%5c") {
        return Err(format!(
            "encoded path separator is forbidden in outbound path `{raw_path}`"
        ));
    }
    for seg in path_only.split('/') {
        let decoded = seg.replace("%2e", ".").replace("%2E", ".");
        if decoded == ".." {
            return Err(format!(
                "path traversal `..` is forbidden in outbound path `{raw_path}`"
            ));
        }
    }
    let path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    let full_url = format!("{base}{path}");
    let full_uri: http::Uri = full_url
        .parse()
        .map_err(|e| format!("invalid outbound URL `{full_url}`: {e}"))?;
    if full_uri.scheme() != base_uri.scheme() || full_uri.authority() != base_uri.authority() {
        return Err(format!(
            "outbound path `{raw_path}` attempted to redirect authority away from `{base}`"
        ));
    }

    let mut hdrs = http::HeaderMap::new();
    for (k, v) in &req.headers {
        let lower = k.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
        ) {
            continue;
        }
        if injected_headers
            .keys()
            .any(|ik| ik.eq_ignore_ascii_case(&lower))
        {
            continue;
        }
        let hn = http::header::HeaderName::from_bytes(lower.as_bytes())
            .map_err(|e| format!("invalid outbound header name `{k}`: {e}"))?;
        let hv = http::HeaderValue::from_str(v)
            .map_err(|e| format!("invalid outbound header value for `{k}`: {e}"))?;
        hdrs.insert(hn, hv);
    }
    // Host-injected PKU credentials unconditionally overwrite via `insert`!
    for (k, v) in injected_headers {
        let hn = http::header::HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|e| format!("invalid injected header name `{k}`: {e}"))?;
        let hv = http::HeaderValue::from_str(v)
            .map_err(|e| format!("invalid injected header value for `{k}`: {e}"))?;
        hdrs.insert(hn, hv);
    }
    Ok((full_uri, hdrs))
}

fn build_outbound_body_bytes(
    req: &OutboundRequest,
    hdrs: &mut http::HeaderMap,
) -> Result<Bytes, String> {
    if let Some(ref b64) = req.body_base64 {
        let raw = decode_base64(b64)?;
        if !hdrs.contains_key(http::header::CONTENT_TYPE) {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/octet-stream"),
            );
        }
        return Ok(Bytes::from(raw));
    }
    if let Some(ref text) = req.body_text {
        if !hdrs.contains_key(http::header::CONTENT_TYPE) {
            hdrs.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        return Ok(Bytes::from(text.clone()));
    }
    match &req.body {
        Some(v) if !v.is_null() => {
            if !hdrs.contains_key(http::header::CONTENT_TYPE) {
                hdrs.insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
            }
            Ok(Bytes::from(
                serde_json::to_vec(v).map_err(|e| e.to_string())?,
            ))
        }
        _ => Ok(Bytes::new()),
    }
}

pub(crate) fn collect_response_headers(
    map: &http::HeaderMap,
) -> (BTreeMap<String, String>, Vec<(String, String)>) {
    let mut headers = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (k, v) in map {
        if let Ok(s) = v.to_str() {
            let name = k.as_str().to_string();
            *counts.entry(name.clone()).or_insert(0) += 1;
            headers.insert(name, s.to_string());
        }
    }
    let has_dups = counts.values().any(|&c| c > 1);
    let mut multi_headers = Vec::new();
    if has_dups {
        for (k, v) in map {
            if let Ok(s) = v.to_str()
                && counts.get(k.as_str()).copied().unwrap_or(0) > 1
            {
                multi_headers.push((k.as_str().to_string(), s.to_string()));
            }
        }
    }
    (headers, multi_headers)
}

fn is_binary_content_type(ct: &str) -> bool {
    let lower = ct.to_ascii_lowercase();
    !(lower.starts_with("text/")
        || lower.starts_with("application/json")
        || lower.contains("+json")
        || lower.starts_with("application/xml")
        || lower.contains("+xml")
        || lower.starts_with("application/x-www-form-urlencoded")
        || lower.starts_with("application/javascript"))
}

struct HyperByteStream {
    incoming: hyper::body::Incoming,
    pending: Vec<u8>,
    handle: tokio::runtime::Handle,
    timeout: Duration,
}

impl OutboundByteStream for HyperByteStream {
    fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        let cap = max_bytes.clamp(1024, 4 * 1024 * 1024);
        if !self.pending.is_empty() {
            let take = self.pending.len().min(cap);
            let out: Vec<u8> = self.pending.drain(..take).collect();
            return Ok(Some(out));
        }
        let handle = self.handle.clone();
        let dur = self.timeout.max(Duration::from_millis(50));
        let run_next = |incoming: &mut hyper::body::Incoming| -> Result<Option<Bytes>, String> {
            let fut = async {
                loop {
                    match tokio::time::timeout(dur, incoming.frame()).await {
                        Ok(Some(Ok(frame))) => {
                            if let Ok(data) = frame.into_data()
                                && !data.is_empty()
                            {
                                return Ok(Some(data));
                            }
                        }
                        Ok(Some(Err(e))) => {
                            return Err(format!("outbound stream read failed: {e}"));
                        }
                        Ok(None) => return Ok(None),
                        Err(_) => return Err("outbound stream read timed out".to_string()),
                    }
                }
            };
            run_on_handle(&handle, fut)
        };
        match run_next(&mut self.incoming)? {
            None => Ok(None),
            Some(data) => {
                if data.len() <= cap {
                    Ok(Some(data.to_vec()))
                } else {
                    let out = data[..cap].to_vec();
                    self.pending.extend_from_slice(&data[cap..]);
                    Ok(Some(out))
                }
            }
        }
    }
}

impl OutboundExecutor for HyperOutbound {
    fn execute(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
    ) -> Result<OutboundResponse, String> {
        self.execute_with_limits(
            service_url,
            injected_headers,
            req,
            Duration::from_secs(30),
            16 * 1024 * 1024,
        )
    }

    fn execute_with_limits(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
        timeout: Duration,
        max_response: usize,
    ) -> Result<OutboundResponse, String> {
        let (full_uri, mut hdrs) =
            validate_outbound_target_and_headers(service_url, injected_headers, req)?;
        let full_url = full_uri.to_string();
        let method = Method::from_bytes(req.method.as_bytes())
            .map_err(|e| format!("invalid outbound HTTP method `{}`: {e}", req.method))?;

        let body_bytes = build_outbound_body_bytes(req, &mut hdrs)?;

        let mut http_req = http::Request::builder()
            .method(method)
            .uri(full_uri)
            .body(Full::new(body_bytes))
            .map_err(|e| format!("failed to build outbound request: {e}"))?;
        *http_req.headers_mut() = hdrs;

        let client = self.client.clone();
        let handle = self.handle.clone();
        let cap = max_response.max(1024);
        let dur = timeout.max(Duration::from_millis(50));
        let fut = async move {
            let call = async {
                let resp = client
                    .request(http_req)
                    .await
                    .map_err(|e| format!("outbound HTTP call to `{full_url}` failed: {e}"))?;
                let status = resp.status().as_u16();
                let (headers, multi_headers) = collect_response_headers(resp.headers());
                let ct = headers
                    .get("content-type")
                    .map(String::as_str)
                    .unwrap_or("");
                let bytes = Limited::new(resp.into_body(), cap)
                    .collect()
                    .await
                    .map_err(|e| {
                        format!("failed reading outbound response body (max {cap} bytes): {e}")
                    })?
                    .to_bytes();
                let (body, body_base64) = if bytes.is_empty() {
                    (Value::Null, None)
                } else if !ct.is_empty() && is_binary_content_type(ct) {
                    (Value::Null, Some(encode_base64(&bytes)))
                } else if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                    (v, None)
                } else if let Ok(text) = std::str::from_utf8(&bytes) {
                    (Value::String(text.to_string()), None)
                } else {
                    (Value::Null, Some(encode_base64(&bytes)))
                };
                Ok(OutboundResponse {
                    status,
                    headers,
                    multi_headers,
                    body,
                    body_base64,
                })
            };
            tokio::time::timeout(dur, call)
                .await
                .map_err(|_| format!("outbound HTTP call to `{full_url}` timed out"))?
        };

        run_on_handle(&handle, fut)
    }

    fn execute_stream(
        &self,
        service_url: &str,
        injected_headers: &BTreeMap<String, String>,
        req: &OutboundRequest,
        timeout: Duration,
    ) -> Result<(u16, BTreeMap<String, String>, Box<dyn OutboundByteStream>), String> {
        let (full_uri, mut hdrs) =
            validate_outbound_target_and_headers(service_url, injected_headers, req)?;
        let full_url = full_uri.to_string();
        let method = Method::from_bytes(req.method.as_bytes())
            .map_err(|e| format!("invalid outbound HTTP method `{}`: {e}", req.method))?;
        let body_bytes = build_outbound_body_bytes(req, &mut hdrs)?;

        let mut http_req = http::Request::builder()
            .method(method)
            .uri(full_uri)
            .body(Full::new(body_bytes))
            .map_err(|e| format!("failed to build outbound stream request: {e}"))?;
        *http_req.headers_mut() = hdrs;

        let client = self.client.clone();
        let handle = self.handle.clone();
        let dur = timeout.max(Duration::from_millis(50));
        let fut = async move {
            let resp = tokio::time::timeout(dur, client.request(http_req))
                .await
                .map_err(|_| format!("outbound HTTP stream to `{full_url}` timed out"))?
                .map_err(|e| format!("outbound HTTP stream to `{full_url}` failed: {e}"))?;
            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(s) = v.to_str() {
                    headers.insert(k.as_str().to_string(), s.to_string());
                }
            }
            Ok::<_, String>((status, headers, resp.into_body()))
        };

        let (status, headers, incoming) = run_on_handle(&handle, fut)?;

        Ok((
            status,
            headers,
            Box::new(HyperByteStream {
                incoming,
                pending: Vec::new(),
                handle: self.handle.clone(),
                timeout: dur,
            }),
        ))
    }

    fn execute_all(
        &self,
        items: Vec<(
            String,
            BTreeMap<String, String>,
            OutboundRequest,
            Duration,
            usize,
        )>,
    ) -> Result<Vec<OutboundResponse>, String> {
        if items.len() <= 1 {
            let mut out = Vec::with_capacity(items.len());
            for (url, hdrs, req, dur, cap) in items {
                out.push(self.execute_with_limits(&url, &hdrs, &req, dur, cap)?);
            }
            return Ok(out);
        }
        let client = self.client.clone();
        let handle = self.handle.clone();
        let fut = async move {
            let mut set = tokio::task::JoinSet::new();
            let total = items.len();
            for (idx, (service_url, injected_headers, req, timeout, max_response)) in
                items.into_iter().enumerate()
            {
                let c = client.clone();
                set.spawn(async move {
                    let (full_uri, mut hdrs) = validate_outbound_target_and_headers(
                        &service_url,
                        &injected_headers,
                        &req,
                    )?;
                    let full_url = full_uri.to_string();
                    let method = Method::from_bytes(req.method.as_bytes()).map_err(|e| {
                        format!("invalid outbound HTTP method `{}`: {e}", req.method)
                    })?;
                    let body_bytes = build_outbound_body_bytes(&req, &mut hdrs)?;
                    let mut http_req = http::Request::builder()
                        .method(method)
                        .uri(full_uri)
                        .body(Full::new(body_bytes))
                        .map_err(|e| format!("failed to build outbound request: {e}"))?;
                    *http_req.headers_mut() = hdrs;

                    let cap = max_response.max(1024);
                    let dur = timeout.max(Duration::from_millis(50));
                    let resp = tokio::time::timeout(dur, async {
                        let resp = c.request(http_req).await.map_err(|e| {
                            format!("outbound HTTP call to `{full_url}` failed: {e}")
                        })?;
                        let status = resp.status().as_u16();
                        let (headers, multi_headers) = collect_response_headers(resp.headers());
                        let ct = headers
                            .get("content-type")
                            .map(String::as_str)
                            .unwrap_or("");
                        let bytes = Limited::new(resp.into_body(), cap)
                            .collect()
                            .await
                            .map_err(|e| {
                                format!(
                                    "failed reading outbound response body (max {cap} bytes): {e}"
                                )
                            })?
                            .to_bytes();
                        let (body, body_base64) = if bytes.is_empty() {
                            (Value::Null, None)
                        } else if !ct.is_empty() && is_binary_content_type(ct) {
                            (Value::Null, Some(encode_base64(&bytes)))
                        } else if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                            (v, None)
                        } else if let Ok(text) = std::str::from_utf8(&bytes) {
                            (Value::String(text.to_string()), None)
                        } else {
                            (Value::Null, Some(encode_base64(&bytes)))
                        };
                        Ok::<OutboundResponse, String>(OutboundResponse {
                            status,
                            headers,
                            multi_headers,
                            body,
                            body_base64,
                        })
                    })
                    .await
                    .map_err(|_| format!("outbound HTTP call to `{full_url}` timed out"))??;
                    Ok::<(usize, OutboundResponse), String>((idx, resp))
                });
            }
            let mut ordered: Vec<Option<OutboundResponse>> = vec![None; total];
            while let Some(joined) = set.join_next().await {
                let (idx, resp) =
                    joined.map_err(|e| format!("concurrent outbound task panicked: {e}"))??;
                ordered[idx] = Some(resp);
            }
            Ok::<Vec<OutboundResponse>, String>(ordered.into_iter().map(Option::unwrap).collect())
        };
        run_on_handle(&handle, fut)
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
                let bytes = Limited::new(body, 64 * 1024 * 1024)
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

#[cfg(test)]
mod tests {
    use super::collect_response_headers;
    use http::{HeaderMap, HeaderValue, header};

    #[test]
    fn collect_response_headers_preserves_duplicate_set_cookie_and_link() {
        let mut map = HeaderMap::new();
        map.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        map.append(header::SET_COOKIE, HeaderValue::from_static("a=1; Path=/"));
        map.append(
            header::SET_COOKIE,
            HeaderValue::from_static("b=2; HttpOnly"),
        );
        map.append(header::LINK, HeaderValue::from_static("</p1>; rel=next"));
        map.append(header::LINK, HeaderValue::from_static("</p2>; rel=last"));

        let (single, multi) = collect_response_headers(&map);
        assert_eq!(
            single.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            single.get("set-cookie").map(String::as_str),
            Some("b=2; HttpOnly")
        );
        assert_eq!(
            multi,
            vec![
                ("set-cookie".to_string(), "a=1; Path=/".to_string()),
                ("set-cookie".to_string(), "b=2; HttpOnly".to_string()),
                ("link".to_string(), "</p1>; rel=next".to_string()),
                ("link".to_string(), "</p2>; rel=last".to_string()),
            ]
        );
    }
}
