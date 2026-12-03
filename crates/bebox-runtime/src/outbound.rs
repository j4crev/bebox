//! Real HTTP `OutboundExecutor` for production `bebox serve`.
//!
//! Uses `hyper-util`'s legacy HTTP client to forward declared `[outbound.<name>]`
//! calls with host-injected credentials (which handlers never hold).

use std::collections::BTreeMap;

use bebox_abi::{OutboundRequest, OutboundResponse};
use bytes::Bytes;
use http::Method;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

use crate::engine::OutboundExecutor;

/// Production HTTP outbound executor backed by `hyper-util`.
pub struct HyperOutbound {
    client: Client<HttpConnector, Full<Bytes>>,
    handle: tokio::runtime::Handle,
}

impl HyperOutbound {
    pub fn new(handle: tokio::runtime::Handle) -> Self {
        let connector = HttpConnector::new();
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self { client, handle }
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
}
