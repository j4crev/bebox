//! Pure-Rust RFC 8555 ACME v2 client (HTTP-01) and automatic certificate
//! issuance / renewal manager for `bebox`.
//!
//! Built directly on `bebox`'s existing `ring` (ECDSA P-256 / ES256), `rcgen` (CSR),
//! `hyper-rustls`, and `sha2` stack — zero external ACME crate dependencies.

use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bebox_core::config::TlsConfig;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full, Limited};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::outbound::HttpsClient;
use crate::tls::{AcmeChallengeStore, TlsRuntime};

const MAX_ACME_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const USER_AGENT: &str = concat!("bebox/", env!("CARGO_PKG_VERSION"));

/// Parsed metadata from an X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub san_dns_names: Vec<String>,
    pub is_self_signed: bool,
}

impl CertInfo {
    /// Returns `true` if every domain in `required` is covered by this certificate's SANs.
    pub fn covers_domains(&self, required: &[String]) -> bool {
        required.iter().all(|req| {
            let needle = req.trim().to_ascii_lowercase();
            self.san_dns_names.iter().any(|san| {
                let s = san.to_ascii_lowercase();
                if s == needle {
                    return true;
                }
                // RFC 6125 single-label wildcard matching (`*.example.com`).
                if let Some(suffix) = s.strip_prefix("*.")
                    && let Some(idx) = needle.find('.')
                {
                    let rest = &needle[idx + 1..];
                    return !rest.is_empty() && rest == suffix && !needle[..idx].is_empty();
                }
                false
            })
        })
    }

    /// Returns `true` if the certificate is still valid beyond `now_unix + renew_before_secs`.
    pub fn is_fresh_at(&self, now_unix: u64, renew_before_secs: u64) -> bool {
        self.not_after_unix > now_unix.saturating_add(renew_before_secs)
    }
}

/// Live status snapshot exposed via `GET /_bebox/tls/status`.
#[derive(Debug, Clone, Serialize)]
pub struct AcmeStatus {
    pub tls_enabled: bool,
    pub acme_enabled: bool,
    pub http3_enabled: bool,
    pub http_listen: Option<String>,
    pub http_redirect: bool,
    pub domains: Vec<String>,
    pub directory: String,
    pub cache_dir: String,
    pub renew_before_days: u64,
    pub cert_source: String,
    pub cert_domains: Vec<String>,
    pub cert_not_after_unix: Option<u64>,
    pub cert_expires_in_secs: Option<i64>,
    pub last_check_unix: Option<u64>,
    pub last_renewal_unix: Option<u64>,
    pub last_error: Option<String>,
    pub renewals_completed: u64,
}

/// Outcome of a single [`AcmeManager::check_and_renew`] run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeRenewalOutcome {
    /// Cached certificate is valid and covers all configured domains.
    StillValid { not_after_unix: u64 },
    /// A new certificate was issued, persisted atomically, and hot-swapped live.
    Issued { not_after_unix: u64 },
}

/// Drop handle stopping the background ACME renewal task.
pub struct AcmeBackgroundHandle {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for AcmeBackgroundHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Coordinates ACME HTTP-01 issuance, atomic disk caching, and live TLS/HTTP3 hot-swapping.
pub struct AcmeManager {
    cfg: TlsConfig,
    tls: Arc<TlsRuntime>,
    client: HttpsClient,
    status: RwLock<AcmeStatus>,
    provision_lock: tokio::sync::Mutex<()>,
    poll_interval: Duration,
    poll_timeout: Duration,
}

impl AcmeManager {
    /// Creates an [`AcmeManager`] for an already-initialized [`TlsRuntime`].
    pub fn new(
        cfg: TlsConfig,
        tls: Arc<TlsRuntime>,
        client: HttpsClient,
        http_listen: Option<String>,
    ) -> Self {
        let cert_pem = tls.resolver.active_cert_pem();
        let parsed = inspect_leaf_cert_pem(&cert_pem).ok();
        let now = now_unix_secs();

        let cert_source = if cfg.cert.is_some() && cfg.key.is_some() {
            "static"
        } else if cfg.self_signed {
            "self_signed"
        } else {
            let cache = Path::new(cfg.effective_cache_dir());
            if cache.join("fullchain.pem").exists() && cache.join("privkey.pem").exists() {
                "acme_cached"
            } else {
                "self_signed_bootstrap"
            }
        };

        let status = AcmeStatus {
            tls_enabled: cfg.is_active(),
            acme_enabled: cfg.acme_enabled(),
            http3_enabled: tls.quic_server_config.is_some(),
            http_listen,
            http_redirect: cfg.http_redirect,
            domains: cfg.domains.clone(),
            directory: cfg.effective_acme_directory().to_string(),
            cache_dir: cfg.effective_cache_dir().to_string(),
            renew_before_days: cfg.renew_before_days,
            cert_source: cert_source.to_string(),
            cert_domains: parsed
                .as_ref()
                .map(|c| c.san_dns_names.clone())
                .unwrap_or_default(),
            cert_not_after_unix: parsed.as_ref().map(|c| c.not_after_unix),
            cert_expires_in_secs: parsed
                .as_ref()
                .map(|c| c.not_after_unix as i64 - now as i64),
            last_check_unix: None,
            last_renewal_unix: None,
            last_error: None,
            renewals_completed: 0,
        };

        Self {
            cfg,
            tls,
            client,
            status: RwLock::new(status),
            provision_lock: tokio::sync::Mutex::new(()),
            poll_interval: Duration::from_secs(2),
            poll_timeout: Duration::from_secs(90),
        }
    }

    /// Overrides challenge/order polling intervals (useful for fast deterministic tests).
    pub fn with_polling(mut self, poll_interval: Duration, poll_timeout: Duration) -> Self {
        self.poll_interval = poll_interval;
        self.poll_timeout = poll_timeout;
        self
    }

    /// Returns a live status snapshot for admin diagnostics (`GET /_bebox/tls/status`).
    pub fn status(&self) -> AcmeStatus {
        let mut st = self.status.read().unwrap().clone();
        if let Some(not_after) = st.cert_not_after_unix {
            st.cert_expires_in_secs = Some(not_after as i64 - now_unix_secs() as i64);
        }
        st
    }

    /// Returns `true` if ACME auto-issuance is enabled for this configuration.
    pub fn acme_enabled(&self) -> bool {
        self.cfg.acme_enabled()
    }

    /// Inspects the cached certificate and provisions or renews via ACME HTTP-01 if missing,
    /// expiring within `renew_before_days`, missing any configured domain, or `force == true`.
    pub async fn check_and_renew(&self, force: bool) -> Result<AcmeRenewalOutcome, String> {
        if !self.cfg.acme_enabled() {
            return Err(
                "ACME auto-issuance is not active (configure `[tls].domains` without static `cert`/`key` or `self_signed`)"
                    .into(),
            );
        }

        let _guard = self.provision_lock.lock().await;
        let now = now_unix_secs();
        let cache_dir = PathBuf::from(self.cfg.effective_cache_dir());
        let renew_before_secs = self.cfg.renew_before_days.saturating_mul(86_400);

        // 1. Check cached certificate on disk unless forced.
        if !force
            && let Ok(cached_pem) = std::fs::read_to_string(cache_dir.join("fullchain.pem"))
            && let Ok(cached_key) = std::fs::read_to_string(cache_dir.join("privkey.pem"))
            && let Ok(info) = inspect_leaf_cert_pem(&cached_pem)
            && info.covers_domains(&self.cfg.domains)
            && info.is_fresh_at(now, renew_before_secs)
        {
            if self.tls.resolver.active_cert_pem() != cached_pem {
                self.tls.swap_pem(&cached_pem, &cached_key)?;
            }
            let mut st = self.status.write().unwrap();
            st.last_check_unix = Some(now);
            st.last_error = None;
            st.cert_domains = info.san_dns_names;
            st.cert_not_after_unix = Some(info.not_after_unix);
            st.cert_expires_in_secs = Some(info.not_after_unix as i64 - now as i64);
            if st.cert_source == "self_signed_bootstrap" {
                st.cert_source = "acme_cached".to_string();
            }
            return Ok(AcmeRenewalOutcome::StillValid {
                not_after_unix: info.not_after_unix,
            });
        }

        // 2. Run RFC 8555 ACME v2 HTTP-01 issuance.
        let directory_url = self.cfg.effective_acme_directory().to_string();
        let account_key = AcmeAccountKey::load_or_create(&cache_dir)?;
        let mut acme = AcmeClient::new(
            self.client.clone(),
            directory_url.clone(),
            account_key,
            self.poll_interval,
            self.poll_timeout,
        );

        let result = acme
            .issue_certificate(
                &self.cfg.domains,
                self.cfg.acme_email.as_deref(),
                &self.tls.acme_challenges,
            )
            .await;

        let (cert_pem, key_pem) = match result {
            Ok(pair) => pair,
            Err(err) => {
                let mut st = self.status.write().unwrap();
                st.last_check_unix = Some(now_unix_secs());
                st.last_error = Some(err.clone());
                return Err(err);
            }
        };

        // 3. Validate domain coverage, persist atomically to cache_dir, then hot-swap live.
        let info = inspect_leaf_cert_pem(&cert_pem)?;
        if !info.covers_domains(&self.cfg.domains) {
            let err = format!(
                "issued ACME certificate SANs {:?} do not cover configured domains {:?}",
                info.san_dns_names, self.cfg.domains
            );
            let mut st = self.status.write().unwrap();
            st.last_check_unix = Some(now_unix_secs());
            st.last_error = Some(err.clone());
            return Err(err);
        }
        persist_cert_pair_atomic(&cache_dir, &cert_pem, &key_pem)?;
        self.tls.swap_pem(&cert_pem, &key_pem)?;

        let finished = now_unix_secs();
        {
            let mut st = self.status.write().unwrap();
            st.last_check_unix = Some(finished);
            st.last_renewal_unix = Some(finished);
            st.last_error = None;
            st.cert_source = "acme_issued".to_string();
            st.cert_domains = info.san_dns_names;
            st.cert_not_after_unix = Some(info.not_after_unix);
            st.cert_expires_in_secs = Some(info.not_after_unix as i64 - finished as i64);
            st.renewals_completed = st.renewals_completed.saturating_add(1);
        }

        Ok(AcmeRenewalOutcome::Issued {
            not_after_unix: info.not_after_unix,
        })
    }
}

/// Spawns the background ACME issuance and renewal task.
///
/// Checks immediately on startup (so fresh hosts provision certificates right after
/// the HTTP challenge listener binds) and then re-checks every `check_interval`
/// (with exponential retry backoff on transient errors).
pub fn spawn_background_acme(
    manager: Arc<AcmeManager>,
    check_interval: Duration,
) -> AcmeBackgroundHandle {
    let handle = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(10);
        let max_backoff = Duration::from_secs(3600);
        loop {
            match manager.check_and_renew(false).await {
                Ok(AcmeRenewalOutcome::Issued { not_after_unix }) => {
                    tracing::info!(
                        domains = ?manager.cfg.domains,
                        not_after_unix,
                        "ACME certificate issued and hot-swapped live"
                    );
                    backoff = Duration::from_secs(10);
                    tokio::time::sleep(check_interval).await;
                }
                Ok(AcmeRenewalOutcome::StillValid { not_after_unix }) => {
                    tracing::debug!(
                        domains = ?manager.cfg.domains,
                        not_after_unix,
                        "ACME cached certificate is valid"
                    );
                    backoff = Duration::from_secs(10);
                    tokio::time::sleep(check_interval).await;
                }
                Err(err) => {
                    tracing::warn!(
                        domains = ?manager.cfg.domains,
                        retry_in_secs = backoff.as_secs(),
                        error = %err,
                        "ACME certificate issuance/renewal failed; will retry"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(max_backoff);
                }
            }
        }
    });
    AcmeBackgroundHandle { handle }
}

// ---------------------------------------------------------------------------
// RFC 8555 ACME v2 protocol client
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthorization {
    status: String,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

struct AcmeHttpResponse {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

struct ChallengeCleanupGuard {
    store: AcmeChallengeStore,
    tokens: Vec<String>,
}

impl ChallengeCleanupGuard {
    fn new(store: AcmeChallengeStore) -> Self {
        Self {
            store,
            tokens: Vec::new(),
        }
    }

    fn install(&mut self, token: String, key_auth: String) {
        self.store.set(token.clone(), key_auth);
        self.tokens.push(token);
    }
}

impl Drop for ChallengeCleanupGuard {
    fn drop(&mut self) {
        for token in &self.tokens {
            self.store.remove(token);
        }
    }
}

/// Low-level RFC 8555 ACME v2 HTTP-01 client.
pub struct AcmeClient {
    http: HttpsClient,
    directory_url: String,
    account_key: AcmeAccountKey,
    nonce: Option<String>,
    poll_interval: Duration,
    poll_timeout: Duration,
}

impl AcmeClient {
    pub fn new(
        http: HttpsClient,
        directory_url: String,
        account_key: AcmeAccountKey,
        poll_interval: Duration,
        poll_timeout: Duration,
    ) -> Self {
        Self {
            http,
            directory_url,
            account_key,
            nonce: None,
            poll_interval,
            poll_timeout,
        }
    }

    /// Executes the full RFC 8555 HTTP-01 issuance flow and returns `(fullchain_pem, privkey_pem)`.
    pub async fn issue_certificate(
        &mut self,
        domains: &[String],
        email: Option<&str>,
        challenges: &AcmeChallengeStore,
    ) -> Result<(String, String), String> {
        if domains.is_empty() {
            return Err("cannot issue ACME certificate for empty domain list".into());
        }
        validate_acme_url(&self.directory_url)?;

        // 1. Fetch ACME directory.
        let dir = self.fetch_directory().await?;
        validate_acme_url(&dir.new_nonce)?;
        validate_acme_url(&dir.new_account)?;
        validate_acme_url(&dir.new_order)?;

        // 2. Register or retrieve existing ACME account (`kid`).
        let kid = self.ensure_account(&dir, email).await?;

        // 3. Create new order for all requested DNS identifiers.
        let identifiers: Vec<serde_json::Value> = domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let order_resp = self
            .signed_post(
                &dir.new_nonce,
                &dir.new_order,
                Some(&kid),
                Some(&serde_json::json!({ "identifiers": identifiers })),
            )
            .await?;
        if !order_resp.status.is_success() {
            return Err(format_acme_error("newOrder", &order_resp));
        }
        let order_url = header_str(&order_resp.headers, "location")
            .ok_or_else(|| "ACME newOrder response missing `Location` header".to_string())?;
        validate_acme_url(&order_url)?;
        let mut order: AcmeOrder = serde_json::from_slice(&order_resp.body)
            .map_err(|e| format!("failed parsing ACME order response: {e}"))?;
        validate_acme_url(&order.finalize)?;

        // 4. Fulfill HTTP-01 authorizations with RAII token cleanup.
        {
            let mut cleanup = ChallengeCleanupGuard::new(challenges.clone());
            let thumbprint = self.account_key.jwk_thumbprint();

            for authz_url in &order.authorizations {
                validate_acme_url(authz_url)?;
                let authz_resp = self
                    .signed_post(&dir.new_nonce, authz_url, Some(&kid), None)
                    .await?;
                if !authz_resp.status.is_success() {
                    return Err(format_acme_error("authorization", &authz_resp));
                }
                let authz: AcmeAuthorization = serde_json::from_slice(&authz_resp.body)
                    .map_err(|e| format!("failed parsing ACME authorization: {e}"))?;
                if authz.status == "valid" {
                    continue;
                }
                if authz.status != "pending" {
                    return Err(format!(
                        "ACME authorization `{authz_url}` is in unexpected status `{}`",
                        authz.status
                    ));
                }
                let http01 = authz
                    .challenges
                    .iter()
                    .find(|c| c.kind == "http-01")
                    .ok_or_else(|| {
                        format!("ACME authorization `{authz_url}` offered no `http-01` challenge")
                    })?;
                validate_acme_url(&http01.url)?;

                let key_auth = format!("{}.{thumbprint}", http01.token);
                cleanup.install(http01.token.clone(), key_auth);

                // Signal readiness to ACME server (`{}` payload per RFC 8555 §7.5.1).
                let trig = self
                    .signed_post(
                        &dir.new_nonce,
                        &http01.url,
                        Some(&kid),
                        Some(&serde_json::json!({})),
                    )
                    .await?;
                if !trig.status.is_success() {
                    return Err(format_acme_error("challenge respond", &trig));
                }

                // Poll authorization until valid / invalid.
                let deadline = tokio::time::Instant::now() + self.poll_timeout;
                loop {
                    let poll = self
                        .signed_post(&dir.new_nonce, authz_url, Some(&kid), None)
                        .await?;
                    if !poll.status.is_success() {
                        return Err(format_acme_error("authorization poll", &poll));
                    }
                    let polled: AcmeAuthorization = serde_json::from_slice(&poll.body)
                        .map_err(|e| format!("failed parsing polled ACME authorization: {e}"))?;
                    match polled.status.as_str() {
                        "valid" => break,
                        "invalid" => {
                            let detail = polled
                                .challenges
                                .iter()
                                .find(|c| c.kind == "http-01")
                                .and_then(|c| c.error.as_ref())
                                .map(|e| e.to_string())
                                .unwrap_or_else(|| "validation failed".into());
                            return Err(format!(
                                "ACME HTTP-01 challenge failed for `{authz_url}`: {detail}"
                            ));
                        }
                        _ => {
                            if tokio::time::Instant::now() >= deadline {
                                return Err(format!(
                                    "timed out waiting for ACME authorization `{authz_url}` (last status: `{}`)",
                                    polled.status
                                ));
                            }
                            let wait = retry_after_duration(&poll.headers, self.poll_interval);
                            tokio::time::sleep(wait).await;
                        }
                    }
                }
            }
        }

        // 5. Generate fresh ECDSA P-256 domain key + PKCS#10 CSR and finalize order.
        let domain_key = rcgen::KeyPair::generate()
            .map_err(|e| format!("failed generating TLS domain key pair: {e}"))?;
        let mut csr_params = rcgen::CertificateParams::new(domains.to_vec())
            .map_err(|e| format!("failed building CSR params: {e}"))?;
        csr_params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = csr_params
            .serialize_request(&domain_key)
            .map_err(|e| format!("failed serializing ACME CSR: {e}"))?;
        let csr_b64 = base64url_encode(csr.der().as_ref());

        if order.status != "valid" {
            let fin_resp = self
                .signed_post(
                    &dir.new_nonce,
                    &order.finalize,
                    Some(&kid),
                    Some(&serde_json::json!({ "csr": csr_b64 })),
                )
                .await?;
            if !fin_resp.status.is_success() {
                return Err(format_acme_error("order finalize", &fin_resp));
            }
            order = serde_json::from_slice(&fin_resp.body)
                .map_err(|e| format!("failed parsing finalized ACME order: {e}"))?;
        }

        // 6. Poll order URL until certificate URL is ready.
        let deadline = tokio::time::Instant::now() + self.poll_timeout;
        let mut last_wait = self.poll_interval;
        let cert_url = loop {
            if order.status == "valid"
                && let Some(ref url) = order.certificate
            {
                validate_acme_url(url)?;
                break url.clone();
            }
            if order.status == "invalid" {
                return Err(format!(
                    "ACME order became invalid: {}",
                    order
                        .error
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unknown error".into())
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for ACME order `{order_url}` certificate (last status: `{}`)",
                    order.status
                ));
            }
            tokio::time::sleep(last_wait).await;
            let poll = self
                .signed_post(&dir.new_nonce, &order_url, Some(&kid), None)
                .await?;
            if !poll.status.is_success() {
                return Err(format_acme_error("order poll", &poll));
            }
            last_wait = retry_after_duration(&poll.headers, self.poll_interval);
            order = serde_json::from_slice(&poll.body)
                .map_err(|e| format!("failed parsing polled ACME order: {e}"))?;
        };

        // 7. Download full PEM certificate chain (POST-as-GET).
        let cert_resp = self
            .signed_post_with_accept(
                &dir.new_nonce,
                &cert_url,
                Some(&kid),
                None,
                Some("application/pem-certificate-chain"),
            )
            .await?;
        if !cert_resp.status.is_success() {
            return Err(format_acme_error("certificate download", &cert_resp));
        }
        let cert_pem = String::from_utf8(cert_resp.body.to_vec())
            .map_err(|e| format!("ACME certificate chain is not valid UTF-8 PEM: {e}"))?;
        let key_pem = domain_key.serialize_pem();

        Ok((cert_pem, key_pem))
    }

    async fn fetch_directory(&mut self) -> Result<AcmeDirectory, String> {
        validate_acme_url(&self.directory_url)?;
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(&self.directory_url)
            .header(http::header::USER_AGENT, USER_AGENT)
            .header(http::header::ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid ACME directory URL `{}`: {e}", self.directory_url))?;
        let resp = self.send_raw(req).await?;
        if !resp.status.is_success() {
            return Err(format_acme_error("directory", &resp));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| format!("failed parsing ACME directory JSON: {e}"))
    }

    async fn fetch_nonce(&mut self, new_nonce_url: &str) -> Result<String, String> {
        let req = http::Request::builder()
            .method(http::Method::HEAD)
            .uri(new_nonce_url)
            .header(http::header::USER_AGENT, USER_AGENT)
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid ACME newNonce URL `{new_nonce_url}`: {e}"))?;
        let resp = self.send_raw(req).await?;
        if !resp.status.is_success() {
            return Err(format_acme_error("newNonce", &resp));
        }
        header_str(&resp.headers, "replay-nonce")
            .ok_or_else(|| "ACME newNonce response missing `Replay-Nonce` header".to_string())
    }

    async fn ensure_account(
        &mut self,
        dir: &AcmeDirectory,
        email: Option<&str>,
    ) -> Result<String, String> {
        let mut payload = serde_json::json!({ "termsOfServiceAgreed": true });
        if let Some(raw_email) = email.map(str::trim).filter(|s| !s.is_empty()) {
            let contact = if raw_email.starts_with("mailto:") {
                raw_email.to_string()
            } else {
                format!("mailto:{raw_email}")
            };
            payload["contact"] = serde_json::json!([contact]);
        }
        let resp = self
            .signed_post(&dir.new_nonce, &dir.new_account, None, Some(&payload))
            .await?;
        if !resp.status.is_success() {
            return Err(format_acme_error("newAccount", &resp));
        }
        header_str(&resp.headers, "location")
            .ok_or_else(|| "ACME newAccount response missing `Location` header".to_string())
    }

    async fn signed_post(
        &mut self,
        new_nonce_url: &str,
        url: &str,
        kid: Option<&str>,
        payload: Option<&serde_json::Value>,
    ) -> Result<AcmeHttpResponse, String> {
        self.signed_post_with_accept(new_nonce_url, url, kid, payload, None)
            .await
    }

    async fn signed_post_with_accept(
        &mut self,
        new_nonce_url: &str,
        url: &str,
        kid: Option<&str>,
        payload: Option<&serde_json::Value>,
        accept: Option<&str>,
    ) -> Result<AcmeHttpResponse, String> {
        // RFC 8555 §6.5: retry up to 3 times on `badNonce`.
        for attempt in 0..4 {
            let nonce = match self.nonce.take() {
                Some(n) => n,
                None => self.fetch_nonce(new_nonce_url).await?,
            };
            let body_bytes = self.account_key.sign_jws(url, &nonce, kid, payload)?;
            let mut builder = http::Request::builder()
                .method(http::Method::POST)
                .uri(url)
                .header(http::header::USER_AGENT, USER_AGENT)
                .header(http::header::CONTENT_TYPE, "application/jose+json");
            if let Some(acc) = accept {
                builder = builder.header(http::header::ACCEPT, acc);
            }
            let req = builder
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| format!("invalid ACME request URL `{url}`: {e}"))?;
            let resp = self.send_raw(req).await?;
            if let Some(fresh) = header_str(&resp.headers, "replay-nonce") {
                self.nonce = Some(fresh);
            }
            if resp.status == StatusCode::BAD_REQUEST && is_bad_nonce(&resp.body) && attempt < 3 {
                continue;
            }
            return Ok(resp);
        }
        Err("ACME request failed after repeated `badNonce` retries".into())
    }

    async fn send_raw(&self, req: http::Request<Full<Bytes>>) -> Result<AcmeHttpResponse, String> {
        let uri = req.uri().to_string();
        let fut = async {
            let resp = self
                .http
                .request(req)
                .await
                .map_err(|e| format!("ACME HTTP request to `{uri}` failed: {e}"))?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = Limited::new(resp.into_body(), MAX_ACME_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|e| format!("failed reading ACME response from `{uri}`: {e}"))?
                .to_bytes();
            Ok::<_, String>(AcmeHttpResponse {
                status,
                headers,
                body,
            })
        };
        tokio::time::timeout(Duration::from_secs(30), fut)
            .await
            .map_err(|_| format!("ACME HTTP request to `{uri}` timed out"))?
    }
}

fn is_bad_nonce(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("type")?.as_str().map(|s| s.ends_with(":badNonce")))
        .unwrap_or(false)
}

fn format_acme_error(stage: &str, resp: &AcmeHttpResponse) -> String {
    let body_text = String::from_utf8_lossy(&resp.body);
    let snippet = body_text.trim();
    if snippet.is_empty() {
        format!("ACME {stage} failed with HTTP {}", resp.status.as_u16())
    } else {
        format!(
            "ACME {stage} failed with HTTP {}: {snippet}",
            resp.status.as_u16()
        )
    }
}

fn header_str(headers: &http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn retry_after_duration(headers: &http::HeaderMap, default: Duration) -> Duration {
    if default < Duration::from_secs(1) {
        return default;
    }
    if let Some(raw) = header_str(headers, "retry-after")
        && let Ok(secs) = raw.parse::<u64>()
    {
        return Duration::from_secs(secs.clamp(1, 10));
    }
    default
}

// ---------------------------------------------------------------------------
// ECDSA P-256 (ES256) Account Key & JWS Signer
// ---------------------------------------------------------------------------

/// Persistent ECDSA P-256 ACME account key supporting RFC 7515 ES256 JWS signing.
pub struct AcmeAccountKey {
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
    x_b64: String,
    y_b64: String,
    thumbprint: String,
}

impl AcmeAccountKey {
    /// Loads `cache_dir/account.key.pem` or generates and persists a new ECDSA P-256 account key.
    pub fn load_or_create(cache_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(cache_dir).map_err(|e| {
            format!(
                "failed creating ACME cache dir `{}`: {e}",
                cache_dir.display()
            )
        })?;
        let key_path = cache_dir.join("account.key.pem");
        let rng = SystemRandom::new();
        let pkcs8_bytes = if key_path.exists() {
            let pem_bytes = std::fs::read(&key_path).map_err(|e| {
                format!(
                    "failed reading ACME account key `{}`: {e}",
                    key_path.display()
                )
            })?;
            let mut reader = BufReader::new(pem_bytes.as_slice());
            let key = rustls_pemfile::private_key(&mut reader)
                .map_err(|e| format!("invalid ACME account key PEM: {e}"))?
                .ok_or_else(|| "no private key found in ACME account.key.pem".to_string())?;
            key.secret_der().to_vec()
        } else {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|e| format!("failed generating ACME ECDSA P-256 account key: {e}"))?;
            let pem = encode_pem("PRIVATE KEY", doc.as_ref());
            write_atomic_file(&key_path, pem.as_bytes(), true)?;
            doc.as_ref().to_vec()
        };

        Self::from_pkcs8(&pkcs8_bytes)
    }

    /// Generates an ephemeral in-memory ECDSA P-256 account key (useful in unit tests).
    pub fn generate_ephemeral() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| format!("failed generating ACME ECDSA P-256 account key: {e}"))?;
        Self::from_pkcs8(doc.as_ref())
    }

    fn from_pkcs8(pkcs8_bytes: &[u8]) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_bytes, &rng)
                .map_err(|e| format!("invalid PKCS#8 ECDSA P-256 ACME account key: {e}"))?;
        let pub_bytes = key_pair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err("unexpected P-256 uncompressed public key length".into());
        }
        let x_b64 = base64url_encode(&pub_bytes[1..33]);
        let y_b64 = base64url_encode(&pub_bytes[33..65]);
        // RFC 7638 canonical JWK thumbprint (exact lexicographical member order: crv, kty, x, y).
        let canonical_jwk = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
        let thumbprint = base64url_encode(&Sha256::digest(canonical_jwk.as_bytes()));
        Ok(Self {
            key_pair,
            rng,
            x_b64,
            y_b64,
            thumbprint,
        })
    }

    /// Returns the RFC 7638 SHA-256 JWK thumbprint used in HTTP-01 key authorizations.
    pub fn jwk_thumbprint(&self) -> String {
        self.thumbprint.clone()
    }

    fn jwk_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": self.x_b64,
            "y": self.y_b64,
        })
    }

    /// Signs a Flattened JWS request body per RFC 8555 §6.2.
    pub fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let protected_json = match kid {
            Some(k) => serde_json::json!({
                "alg": "ES256",
                "kid": k,
                "nonce": nonce,
                "url": url,
            }),
            None => serde_json::json!({
                "alg": "ES256",
                "jwk": self.jwk_json(),
                "nonce": nonce,
                "url": url,
            }),
        };
        let protected_bytes = serde_json::to_vec(&protected_json)
            .map_err(|e| format!("failed encoding JWS protected header: {e}"))?;
        let protected_b64 = base64url_encode(&protected_bytes);

        let payload_b64 = match payload {
            Some(v) => {
                let payload_bytes = serde_json::to_vec(v)
                    .map_err(|e| format!("failed encoding JWS payload: {e}"))?;
                base64url_encode(&payload_bytes)
            }
            None => String::new(), // POST-as-GET (RFC 8555 §6.3)
        };

        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = self
            .key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|e| format!("ECDSA P-256 JWS signing failed: {e}"))?;
        let signature_b64 = base64url_encode(sig.as_ref());

        serde_json::to_vec(&serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
        .map_err(|e| format!("failed encoding JWS envelope: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Atomic Disk Persistence (0o600 for private keys on Unix)
// ---------------------------------------------------------------------------

fn persist_cert_pair_atomic(cache_dir: &Path, cert_pem: &str, key_pem: &str) -> Result<(), String> {
    std::fs::create_dir_all(cache_dir).map_err(|e| {
        format!(
            "failed creating ACME cache dir `{}`: {e}",
            cache_dir.display()
        )
    })?;
    write_atomic_file(&cache_dir.join("privkey.pem"), key_pem.as_bytes(), true)?;
    write_atomic_file(&cache_dir.join("fullchain.pem"), cert_pem.as_bytes(), false)?;
    Ok(())
}

fn write_atomic_file(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("acme"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);

    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        if secret {
            opts.mode(0o600);
        } else {
            opts.mode(0o644);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating `{}`: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed writing `{}`: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed syncing `{}`: {e}", tmp_path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let _ = secret;
        std::fs::write(&tmp_path, bytes)
            .map_err(|e| format!("failed writing `{}`: {e}", tmp_path.display()))?;
    }

    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "failed renaming `{}` -> `{}`: {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

// ---------------------------------------------------------------------------
// Minimal Bounds-Checked X.509 DER Leaf Inspector
// ---------------------------------------------------------------------------

/// Parses the leaf certificate in `pem` and extracts its validity window and SAN DNS names.
pub fn inspect_leaf_cert_pem(pem: &str) -> Result<CertInfo, String> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certificate: {e}"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| "PEM contains no certificates".to_string())?;
    inspect_x509_der(leaf.as_ref())
}

/// Parses an X.509 v3 DER certificate to extract `Validity`, `SubjectAltName` DNS entries,
/// and whether `issuer == subject`.
pub fn inspect_x509_der(der: &[u8]) -> Result<CertInfo, String> {
    let (cert_body, _) = read_tlv(der, 0x30)?;
    let (tbs_body, _) = read_tlv(cert_body, 0x30)?;

    let mut cur = tbs_body;
    // Optional explicit [0] version
    if cur.first() == Some(&0xA0) {
        let (_, rest) = read_tlv(cur, 0xA0)?;
        cur = rest;
    }
    // serialNumber (INTEGER)
    let (_, cur) = read_tlv(cur, 0x02)?;
    // signature (SEQUENCE)
    let (_, cur) = read_tlv(cur, 0x30)?;
    // issuer (SEQUENCE)
    let (issuer_body, cur) = read_tlv(cur, 0x30)?;
    // validity (SEQUENCE { notBefore, notAfter })
    let (validity_body, cur) = read_tlv(cur, 0x30)?;
    let (not_before_unix, val_rest) = parse_x509_time(validity_body)?;
    let (not_after_unix, _) = parse_x509_time(val_rest)?;
    // subject (SEQUENCE)
    let (subject_body, mut cur) = read_tlv(cur, 0x30)?;
    // subjectPublicKeyInfo (SEQUENCE)
    let (_, rest) = read_tlv(cur, 0x30)?;
    cur = rest;

    let mut san_dns_names = Vec::new();
    while !cur.is_empty() {
        let tag = cur[0];
        let (val, rest) = read_any_tlv(cur)?;
        cur = rest;
        if tag == 0xA3 {
            // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension
            let (mut exts, _) = read_tlv(val, 0x30)?;
            while !exts.is_empty() {
                let (ext_body, ext_rest) = read_tlv(exts, 0x30)?;
                exts = ext_rest;
                let (oid, mut ext_cur) = read_tlv(ext_body, 0x06)?;
                // Optional critical BOOLEAN
                if ext_cur.first() == Some(&0x01) {
                    let (_, after_bool) = read_tlv(ext_cur, 0x01)?;
                    ext_cur = after_bool;
                }
                let (extn_value, _) = read_tlv(ext_cur, 0x04)?;
                // OID 2.5.29.17 (id-ce-subjectAltName) => [0x55, 0x1D, 0x11]
                if oid == [0x55, 0x1D, 0x11] {
                    let (mut gns, _) = read_tlv(extn_value, 0x30)?;
                    while !gns.is_empty() {
                        let gn_tag = gns[0];
                        let (gn_val, gn_rest) = read_any_tlv(gns)?;
                        gns = gn_rest;
                        // [2] IMPLICIT IA5String (dNSName)
                        if gn_tag == 0x82
                            && let Ok(dns) = std::str::from_utf8(gn_val)
                        {
                            let lower = dns.trim().to_ascii_lowercase();
                            if !lower.is_empty() && !san_dns_names.contains(&lower) {
                                san_dns_names.push(lower);
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(CertInfo {
        not_before_unix,
        not_after_unix,
        san_dns_names,
        is_self_signed: issuer_body == subject_body,
    })
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    let first = *input
        .first()
        .ok_or_else(|| "unexpected EOF in ASN.1 DER".to_string())?;
    if first != expected_tag {
        return Err(format!(
            "unexpected ASN.1 tag 0x{first:02x} (expected 0x{expected_tag:02x})"
        ));
    }
    read_any_tlv(input)
}

fn read_any_tlv(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 TLV".into());
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err("invalid ASN.1 DER length".into());
        }
        let mut n = 0usize;
        for &b in &input[2..2 + count] {
            n = (n << 8) | (b as usize);
        }
        (n, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "ASN.1 length overflow".to_string())?;
    if end > input.len() {
        return Err("truncated ASN.1 value".into());
    }
    Ok((&input[header_len..end], &input[end..]))
}

fn parse_x509_time(input: &[u8]) -> Result<(u64, &[u8]), String> {
    let tag = *input
        .first()
        .ok_or_else(|| "missing X.509 time element".to_string())?;
    let (val, rest) = read_any_tlv(input)?;
    let s = std::str::from_utf8(val).map_err(|_| "non-UTF8 X.509 time".to_string())?;
    let s = s
        .strip_suffix('Z')
        .ok_or_else(|| format!("X.509 time missing trailing Z: `{s}`"))?;
    if !s.is_ascii() {
        return Err(format!("non-ASCII X.509 time `{s}`"));
    }
    let (year, tail) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if s.len() < 12 {
                return Err(format!("short X.509 UTCTime `{s}`"));
            }
            let yy: i64 = s[0..2].parse().map_err(|_| "invalid UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() < 14 {
                return Err(format!("short X.509 GeneralizedTime `{s}`"));
            }
            let year: i64 = s[0..4]
                .parse()
                .map_err(|_| "invalid GeneralizedTime year")?;
            (year, &s[4..])
        }
        _ => return Err(format!("unexpected X.509 time tag 0x{tag:02x}")),
    };
    let month: u32 = tail[0..2].parse().map_err(|_| "invalid X.509 month")?;
    let day: u32 = tail[2..4].parse().map_err(|_| "invalid X.509 day")?;
    let hour: u64 = tail[4..6].parse().map_err(|_| "invalid X.509 hour")?;
    let min: u64 = tail[6..8].parse().map_err(|_| "invalid X.509 minute")?;
    let sec: u64 = tail[8..10].parse().map_err(|_| "invalid X.509 second")?;
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return Ok((0, rest));
    }
    let unix = (days as u64) * 86_400 + hour * 3600 + min * 60 + sec;
    Ok((unix, rest))
}

/// Rejects plaintext `http://` ACME URLs except for loopback addresses (`127.0.0.1`, `localhost`, `[::1]`)
/// used by local mock ACME servers in tests.
fn validate_acme_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host = if authority.starts_with('[') {
            authority
                .split(']')
                .next()
                .map(|h| h.trim_start_matches('['))
                .unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Ok(());
        }
    }
    Err(format!(
        "refusing insecure non-HTTPS ACME URL `{trimmed}` (only `https://` or loopback `http://` allowed)"
    ))
}

/// Howard Hinnant's exact civil-date to Unix days algorithm (1970-01-01 = 0).
fn days_from_civil(year: i64, month: u32, day: u32) -> Result<i64, String> {
    if !(1..=12).contains(&month) {
        return Err(format!("invalid date {year}-{month:02}-{day:02}"));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if day < 1 || day > max_day {
        return Err(format!("invalid date {year}-{month:02}-{day:02}"));
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + (doe as i64) - 719_468)
}

// ---------------------------------------------------------------------------
// Zero-dependency Base64URL & PEM Encoders
// ---------------------------------------------------------------------------

pub(crate) fn base64url_encode(input: &[u8]) -> String {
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

fn base64_std_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64_std_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url_encode(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn x509_inspector_reads_rcgen_validity_and_sans() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "bebox.run".to_string(),
            "www.bebox.run".to_string(),
        ])
        .unwrap();
        let info = inspect_leaf_cert_pem(&cert.cert.pem()).expect("parse rcgen cert");
        assert!(info.is_self_signed);
        assert!(info.covers_domains(&["bebox.run".into(), "www.bebox.run".into()]));
        assert!(!info.covers_domains(&["api.bebox.run".into()]));
        assert!(info.not_after_unix > now_unix_secs());
    }

    #[test]
    fn account_key_persists_and_reloads_with_identical_thumbprint() {
        let dir = std::env::temp_dir().join(format!(
            "bebox-acme-key-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let k1 = AcmeAccountKey::load_or_create(&dir).expect("create account key");
        let k2 = AcmeAccountKey::load_or_create(&dir).expect("reload account key");
        assert_eq!(k1.jwk_thumbprint(), k2.jwk_thumbprint());
        assert_eq!(k1.jwk_thumbprint().len(), 43); // SHA-256 = 32 bytes => 43 base64url chars
        let _ = std::fs::remove_dir_all(&dir);
    }
}
