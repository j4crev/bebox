//! Companion plaintext HTTP listener for ACME HTTP-01 challenges and safe HTTPS redirects.

#[cfg(feature = "tls")]
use std::convert::Infallible;
#[cfg(feature = "tls")]
use std::net::SocketAddr;
#[cfg(feature = "tls")]
use std::sync::Arc;

#[cfg(feature = "tls")]
use bytes::Bytes;
#[cfg(feature = "tls")]
use http::StatusCode;
#[cfg(feature = "tls")]
use hyper::service::service_fn;
#[cfg(feature = "tls")]
use hyper_util::rt::{TokioExecutor, TokioIo};
#[cfg(feature = "tls")]
use hyper_util::server::conn::auto::Builder as ConnBuilder;
#[cfg(feature = "tls")]
use tokio::net::TcpListener;

#[cfg(feature = "tls")]
use super::{BoxBody, full_body, json_resp};
#[cfg(feature = "tls")]
use crate::tls::AcmeChallengeStore;

/// Configuration for the companion plaintext HTTP listener (ACME HTTP-01 + HTTP → HTTPS redirect).
#[derive(Debug, Clone)]
pub struct HttpRedirectConfig {
    /// Redirect non-challenge plaintext HTTP requests to `https://` (`308 Permanent Redirect`).
    pub redirect_enabled: bool,
    /// Target HTTPS port (omitted from `Location` header when `443`).
    pub target_https_port: u16,
    /// Optional domain allowlist (e.g. `[tls].domains`). When non-empty, requests whose `Host`
    /// header does not match an allowed domain are rejected with `421 Misdirected Request`
    /// to prevent Host-header open redirects.
    pub allowed_domains: Vec<String>,
}

/// Drop guard stopping the companion HTTP listener task.
pub struct HttpCompanionHandle {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for HttpCompanionHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Resolves the companion plaintext HTTP bind address for ACME HTTP-01 challenges
/// and HTTP → HTTPS redirects when `[tls]` is active.
///
/// Precedence:
/// 1. `BEBOX_HTTP_LISTEN` environment variable (`"off"` or `"none"` disables it)
/// 2. Explicit `[tls].http_listen` in `bebox.toml`
/// 3. Automatic `<https-ip>:80` when HTTPS binds port `443` and (`http_redirect` or ACME is enabled)
#[cfg(feature = "tls")]
pub fn resolve_http_listen_addr(
    tls: &bebox_core::config::TlsConfig,
    https_addr: SocketAddr,
) -> Result<Option<SocketAddr>, String> {
    if let Ok(env_val) = std::env::var("BEBOX_HTTP_LISTEN") {
        let trimmed = env_val.trim();
        if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
            return Ok(None);
        }
        if !trimmed.is_empty() {
            let parsed: SocketAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid `BEBOX_HTTP_LISTEN` address `{trimmed}`: {e}"))?;
            if parsed == https_addr {
                return Err(format!(
                    "`BEBOX_HTTP_LISTEN` (`{parsed}`) cannot be identical to HTTPS listener (`{https_addr}`)"
                ));
            }
            return Ok(Some(parsed));
        }
    }

    if let Some(raw) = tls
        .http_listen
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed: SocketAddr = raw
            .parse()
            .map_err(|e| format!("invalid `[tls].http_listen` address `{raw}`: {e}"))?;
        if parsed == https_addr {
            return Err(format!(
                "`[tls].http_listen` (`{parsed}`) cannot be identical to HTTPS listener (`{https_addr}`)"
            ));
        }
        return Ok(Some(parsed));
    }

    if https_addr.port() == 443 && (tls.http_redirect || tls.acme_enabled()) {
        return Ok(Some(SocketAddr::new(https_addr.ip(), 80)));
    }

    Ok(None)
}

/// Spawns the companion plaintext HTTP listener handling `/.well-known/acme-challenge/{token}`
/// and optional `308 Permanent Redirect` upgrades to `https://`.
#[cfg(feature = "tls")]
pub fn spawn_http_companion_listener(
    listener: TcpListener,
    acme: AcmeChallengeStore,
    redirect_cfg: HttpRedirectConfig,
) -> HttpCompanionHandle {
    let redirect_cfg = Arc::new(redirect_cfg);
    let handle = tokio::spawn(async move {
        const MAX_COMPANION_CONNS: usize = 1_024;
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_COMPANION_CONNS));
        while let Ok((stream, _peer)) = listener.accept().await {
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let io = TokioIo::new(stream);
            let acme = acme.clone();
            let redirect_cfg = Arc::clone(&redirect_cfg);
            tokio::spawn(async move {
                let _permit = permit;
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let acme = acme.clone();
                    let redirect_cfg = Arc::clone(&redirect_cfg);
                    async move {
                        let (parts, _body) = req.into_parts();
                        Ok::<_, Infallible>(serve_http_companion_parts(
                            &parts,
                            &acme,
                            &redirect_cfg,
                        ))
                    }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    HttpCompanionHandle { handle }
}

/// Pure request handler for the companion plaintext HTTP listener (ACME HTTP-01 + 308 HTTPS redirect).
#[cfg(feature = "tls")]
pub fn serve_http_companion_parts(
    parts: &http::request::Parts,
    acme: &AcmeChallengeStore,
    redirect_cfg: &HttpRedirectConfig,
) -> http::Response<BoxBody> {
    let path = parts.uri.path();

    // 1. Always serve ACME HTTP-01 challenges directly without redirecting.
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if parts.method != http::Method::GET && parts.method != http::Method::HEAD {
            return http::Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(http::header::ALLOW, "GET, HEAD")
                .body(full_body(Bytes::new()))
                .unwrap();
        }
        if let Some(key_auth) = acme.get(token) {
            let len = key_auth.len().to_string();
            let body = if parts.method == http::Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from(key_auth)
            };
            return http::Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .header(http::header::CACHE_CONTROL, "no-store")
                .header(http::header::CONTENT_LENGTH, len)
                .body(full_body(body))
                .unwrap();
        }
        return http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(full_body(Bytes::from_static(
                b"ACME challenge token not found",
            )))
            .unwrap();
    }

    // 2. If redirect is disabled, reject plaintext HTTP cleanly.
    if !redirect_cfg.redirect_enabled {
        return json_resp(
            StatusCode::UPGRADE_REQUIRED,
            serde_json::json!({ "error": "HTTPS is required for this server" }),
        );
    }

    // 3. Extract and validate host from `Host` header (or URI authority) to prevent open redirects.
    let raw_host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| parts.uri.authority().map(|a| a.as_str()));

    let Some(host) = raw_host.and_then(extract_safe_redirect_host) else {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "missing or invalid Host header" }),
        );
    };

    if !redirect_cfg.allowed_domains.is_empty() {
        if !redirect_cfg
            .allowed_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&host))
        {
            return json_resp(
                StatusCode::MISDIRECTED_REQUEST,
                serde_json::json!({ "error": "unrecognized Host for HTTPS redirect" }),
            );
        }
    } else if !matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]"
    ) {
        return json_resp(
            StatusCode::MISDIRECTED_REQUEST,
            serde_json::json!({ "error": "unrecognized Host for HTTPS redirect without configured [tls].domains" }),
        );
    }

    // 4. Construct safe `https://` redirect Location preserving path and query.
    let pq = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if !pq.starts_with('/') || pq.chars().any(|c| c.is_control()) {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "invalid request target" }),
        );
    }

    let location = if redirect_cfg.target_https_port == 443 {
        format!("https://{host}{pq}")
    } else {
        format!("https://{host}:{}{pq}", redirect_cfg.target_https_port)
    };

    let Ok(loc_val) = http::HeaderValue::from_str(&location) else {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "invalid redirect target" }),
        );
    };

    http::Response::builder()
        .status(StatusCode::PERMANENT_REDIRECT)
        .header(http::header::LOCATION, loc_val)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(full_body(Bytes::new()))
        .unwrap()
}

/// Extracts a safe host (without port) from an HTTP `Host` header value, rejecting
/// userinfo (`@`), paths (`/`), backslashes, whitespace, and control characters.
#[cfg(feature = "tls")]
fn extract_safe_redirect_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    // Bracketed IPv6 literal: `[::1]` or `[::1]:80`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?;
        }
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(format!("[{inner}]"));
    }

    // Hostname or IPv4 with optional `:port`
    let host_part = match trimmed.rsplit_once(':') {
        Some((h, port_str)) if !h.contains(':') => {
            port_str.parse::<u16>().ok()?;
            h
        }
        Some(_) => return None, // unbracketed multi-colon IPv6 is invalid in Host
        None => trimmed,
    };

    if host_part.is_empty() {
        return None;
    }
    if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(host_part.to_string());
    }
    if host_part.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return Some(host_part.to_ascii_lowercase());
    }
    None
}
