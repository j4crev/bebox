//! Native `[[ws]]` RFC 6455 WebSocket upgrade and connection lifecycle loop.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use hyper_util::rt::TokioIo;
use tokio::sync::{mpsc, watch};

use super::{BoxBody, ServerState, full_body};
use crate::branch::decode_base64;
use crate::engine::BeboxEngine;

pub(super) async fn handle_ws_upgrade(
    state: Arc<ServerState>,
    ws_cfg: bebox_core::WsRoute,
    ws_params: std::collections::BTreeMap<String, String>,
    req: http::Request<hyper::body::Incoming>,
    peer_ip: IpAddr,
    is_tls: bool,
) -> http::Response<BoxBody> {
    let is_upgrade = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let has_connection_upgrade = req
        .headers()
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
    let valid_ws_version = req
        .headers()
        .get("sec-websocket-version")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| v.trim() == "13");
    let ws_key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| bebox_abi::decode_base64(s).is_ok_and(|bytes| bytes.len() == 16))
        .map(str::to_string);

    if !is_upgrade || !has_connection_upgrade || !valid_ws_version || ws_key.is_none() {
        return http::Response::builder()
            .status(StatusCode::UPGRADE_REQUIRED)
            .header(http::header::UPGRADE, "websocket")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from_static(
                br#"{"error":"WebSocket upgrade required (Upgrade: websocket, Connection: upgrade, Sec-WebSocket-Version: 13, 16-byte Sec-WebSocket-Key)"}"#,
            )))
            .unwrap();
    }
    let ws_key = ws_key.unwrap();

    // Clone request metadata for `unsworn` preflight while keeping `req` intact for `hyper::upgrade::on`.
    let mut preflight_builder = http::Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    if let Some(hdrs) = preflight_builder.headers_mut() {
        *hdrs = req.headers().clone();
    }
    let preflight_req = preflight_builder.body(Bytes::new()).unwrap();

    let mut header_map = std::collections::BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let mut query_map = serde_json::Map::new();
    for (k, v) in crate::engine::dispatch::decode_query_pairs(req.uri().query()) {
        query_map.insert(k, serde_json::Value::String(v));
    }

    let (auth, preflight_headers, permit) = match state
        .engine
        .authorize_ws_request(&ws_cfg, preflight_req, peer_ip, is_tls)
        .await
    {
        Ok(ok) => ok,
        Err(handled) => {
            let mut builder = http::Response::builder().status(handled.status);
            for (k, v) in &handled.headers {
                builder = builder.header(k, v);
            }
            return builder.body(full_body(handled.body)).unwrap();
        }
    };

    let accept_key =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let conn_id = state.engine.ws_hub.next_connection_id();
    let outbound_rx = state.engine.ws_hub.register(&conn_id);
    let on_upgrade = hyper::upgrade::on(req);
    let engine = Arc::clone(&state.engine);
    let shutdown_rx = state.shutdown_rx.clone();

    tokio::spawn(async move {
        run_ws_connection(
            engine,
            ws_cfg,
            conn_id,
            auth,
            ws_params,
            query_map,
            header_map,
            on_upgrade,
            outbound_rx,
            shutdown_rx,
            permit,
        )
        .await;
    });

    let mut resp_builder = http::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key);
    for (k, v) in &preflight_headers {
        let name = k.as_str();
        if name.starts_with("access-control-")
            || name.eq_ignore_ascii_case("vary")
            || name.eq_ignore_ascii_case("x-ratelimit-limit")
            || name.eq_ignore_ascii_case("x-ratelimit-remaining")
        {
            resp_builder = resp_builder.header(k, v);
        }
    }
    resp_builder.body(full_body(Bytes::new())).unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_connection(
    engine: Arc<BeboxEngine>,
    ws_cfg: bebox_core::WsRoute,
    conn_id: String,
    auth: serde_json::Value,
    params: std::collections::BTreeMap<String, String>,
    query: serde_json::Map<String, serde_json::Value>,
    headers: std::collections::BTreeMap<String, String>,
    on_upgrade: hyper::upgrade::OnUpgrade,
    mut outbound_rx: mpsc::Receiver<crate::ws::WsOutboundCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
    _permit: crate::ws::WsPermit,
) {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::protocol::{
        CloseFrame, Message, Role, WebSocketConfig, frame::coding::CloseCode,
    };

    let upgraded = match on_upgrade.await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket HTTP upgrade failed");
            engine.ws_hub.unregister(&conn_id);
            return;
        }
    };

    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(ws_cfg.max_message_bytes);
    config.max_frame_size = Some(ws_cfg.max_message_bytes);

    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        TokioIo::new(upgraded),
        Role::Server,
        Some(config),
    )
    .await;

    // 1. Lifecycle hook: `onConnect`
    let connect_res = {
        let eng = Arc::clone(&engine);
        let cfg = ws_cfg.clone();
        let cid = conn_id.clone();
        let a = auth.clone();
        let p = params.clone();
        let q = query.clone();
        let h = headers.clone();
        tokio::task::spawn_blocking(move || {
            eng.dispatch_ws_event(
                &cfg,
                &cid,
                "onConnect",
                serde_json::Value::Null,
                None,
                a,
                p,
                q,
                h,
            )
        })
        .await
    };
    match connect_res {
        Ok(Ok(Some(resp))) => {
            if resp.status >= 400 {
                let reason = resp
                    .text
                    .or_else(|| resp.json.map(|j| j.to_string()))
                    .unwrap_or_else(|| "rejected".to_string());
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Policy,
                        reason: reason.into(),
                    })))
                    .await;
                engine.ws_hub.unregister(&conn_id);
                return;
            }
            if let Some(msg) = handler_response_to_ws_message(resp) {
                let _ = ws.send(msg).await;
            }
        }
        Ok(Ok(None)) => {}
        Ok(Err(e)) => {
            tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket onConnect handler failed");
            let _ = ws
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Error,
                    reason: "connect handler error".into(),
                })))
                .await;
            engine.ws_hub.unregister(&conn_id);
            return;
        }
        Err(_) => {
            engine.ws_hub.unregister(&conn_id);
            return;
        }
    }

    // 2. Main bidirectional message + hub broadcast + keepalive loop.
    let ping_dur = if ws_cfg.ping_interval_secs > 0 {
        Duration::from_secs(ws_cfg.ping_interval_secs)
    } else {
        Duration::from_secs(3600 * 24)
    };
    let mut ping_interval = tokio::time::interval(ping_dur);
    ping_interval.tick().await; // consume immediate first tick
    let mut awaiting_pong = false;

    loop {
        tokio::select! {
            maybe_cmd = outbound_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    crate::ws::WsOutboundCommand::Text(s) => {
                        if ws.send(Message::Text(s.as_ref().into())).await.is_err() {
                            break;
                        }
                    }
                    crate::ws::WsOutboundCommand::Binary(b) => {
                        if ws.send(Message::Binary(b)).await.is_err() {
                            break;
                        }
                    }
                    crate::ws::WsOutboundCommand::Close { code, reason } => {
                        let _ = ws.send(Message::Close(Some(CloseFrame {
                            code: CloseCode::from(code),
                            reason: reason.as_ref().into(),
                        }))).await;
                        break;
                    }
                }
            }
            maybe_msg = ws.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        let text_str = text.to_string();
                        let body = serde_json::from_str::<serde_json::Value>(&text_str)
                            .unwrap_or(serde_json::Value::String(text_str));
                        let eng = Arc::clone(&engine);
                        let cfg = ws_cfg.clone();
                        let cid = conn_id.clone();
                        let a = auth.clone();
                        let p = params.clone();
                        let q = query.clone();
                        let h = headers.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            eng.dispatch_ws_event(&cfg, &cid, "onMessage", body, None, a, p, q, h)
                        }).await;
                        match res {
                            Ok(Ok(Some(resp))) => {
                                if let Some(reply) = handler_response_to_ws_message(resp)
                                    && ws.send(reply).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket onMessage handler error");
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        let b64 = encode_ws_base64(&bin);
                        let eng = Arc::clone(&engine);
                        let cfg = ws_cfg.clone();
                        let cid = conn_id.clone();
                        let a = auth.clone();
                        let p = params.clone();
                        let q = query.clone();
                        let h = headers.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            eng.dispatch_ws_event(
                                &cfg,
                                &cid,
                                "onMessage",
                                serde_json::Value::Null,
                                Some(b64),
                                a,
                                p,
                                q,
                                h,
                            )
                        }).await;
                        match res {
                            Ok(Ok(Some(resp))) => {
                                if let Some(reply) = handler_response_to_ws_message(resp)
                                    && ws.send(reply).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(conn_id = %conn_id, error = %e, "WebSocket binary onMessage handler error");
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        awaiting_pong = false;
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                }
            }
            _ = ping_interval.tick(), if ws_cfg.ping_interval_secs > 0 => {
                if awaiting_pong {
                    tracing::debug!(conn_id = %conn_id, "closing WebSocket after missed pong");
                    break;
                }
                if ws.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
                awaiting_pong = true;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = ws.send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Away,
                        reason: "server shutting down".into(),
                    }))).await;
                    break;
                }
            }
        }
    }

    // 3. Lifecycle hook: `onClose` + hub cleanup.
    let eng = Arc::clone(&engine);
    let cfg = ws_cfg.clone();
    let cid = conn_id.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = eng.dispatch_ws_event(
            &cfg,
            &cid,
            "onClose",
            serde_json::Value::Null,
            None,
            auth,
            params,
            query,
            headers,
        );
    })
    .await;
    engine.ws_hub.unregister(&conn_id);
}

fn handler_response_to_ws_message(
    resp: bebox_abi::HandlerResponse,
) -> Option<tokio_tungstenite::tungstenite::Message> {
    use tokio_tungstenite::tungstenite::Message;
    if resp.status == 204 {
        return None;
    }
    if let Some(b64) = resp.body_base64
        && let Ok(bytes) = decode_base64(&b64)
    {
        return Some(Message::Binary(bytes.into()));
    }
    if let Some(text) = resp.text {
        return Some(Message::Text(text.into()));
    }
    if let Some(json) = resp.json
        && let Ok(s) = serde_json::to_string(&json)
    {
        return Some(Message::Text(s.into()));
    }
    None
}

use bebox_abi::encode_base64 as encode_ws_base64;
