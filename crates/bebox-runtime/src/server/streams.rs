//! Reactive `[[stream]]` SSE producers and chunked disk file streaming helpers.

use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use tokio::sync::mpsc;

use super::BoxBody;
use crate::engine::BeboxEngine;

/// Spawns a live SSE producer channel backed by `dimedb` (`[state]`) or `rodedb` (`[sql]`)
/// change feeds; the caller holds the [`crate::engine::StreamPermit`] until the client disconnects.
pub(crate) fn spawn_sse_channel(
    engine: Arc<BeboxEngine>,
    stream_cfg: bebox_core::StreamRoute,
    filter_key: Option<String>,
) -> mpsc::Receiver<Bytes> {
    let (tx, rx_chunks) = mpsc::channel::<Bytes>(64);

    if let Some(sql_table) = stream_cfg.sql_table.clone() {
        let mut rx = engine.subscribe_sql_changes();
        tokio::spawn(async move {
            if tx
                .send(Bytes::from_static(b": bebox-sql-stream connected\n\n"))
                .await
                .is_err()
            {
                return;
            }
            loop {
                let ev = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(dropped)) => {
                        tracing::warn!(dropped, stream = %stream_cfg.path, "sql SSE subscriber lagged");
                        let msg = format!("event: lagged\ndata: {{\"dropped\":{dropped}}}\n\n");
                        if tx.send(Bytes::from(msg)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                if sql_table != "*" && ev.table != sql_table {
                    continue;
                }
                if let Some(ref fk) = filter_key {
                    let key_ok = match &ev.key {
                        Some(k) => {
                            k.as_str() == Some(fk.as_str()) || k.to_string().as_str() == fk.as_str()
                        }
                        None => false,
                    };
                    if !key_ok {
                        continue;
                    }
                }
                let payload = serde_json::json!({
                    "seq": ev.seq,
                    "table": ev.table,
                    "kind": ev.kind,
                    "key": ev.key,
                    "row": ev.row,
                });
                let line = format!("event: change\ndata: {payload}\n\n");
                if tx.send(Bytes::from(line)).await.is_err() {
                    break;
                }
            }
        });
    } else {
        #[cfg(feature = "state")]
        {
            let state_table = stream_cfg.state_table.clone().unwrap_or_default();
            let mut rx = engine.subscribe_changes();
            tokio::spawn(async move {
                if tx
                    .send(Bytes::from_static(b": bebox-stream connected\n\n"))
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    let ev = match rx.recv().await {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(dropped)) => {
                            tracing::warn!(dropped, stream = %stream_cfg.path, "state SSE subscriber lagged");
                            let msg = format!("event: lagged\ndata: {{\"dropped\":{dropped}}}\n\n");
                            if tx.send(Bytes::from(msg)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let matching: Vec<_> = ev
                        .changes
                        .iter()
                        .filter(|c| {
                            let table_ok = state_table == "*" || c.table == state_table;
                            let key_ok = match &filter_key {
                                None => true,
                                Some(fk) => {
                                    c.key.as_str() == Some(fk.as_str())
                                        || c.key.to_string().as_str() == fk.as_str()
                                }
                            };
                            table_ok && key_ok
                        })
                        .collect();
                    if matching.is_empty() {
                        continue;
                    }
                    let payload = serde_json::json!({
                        "seq": ev.seq,
                        "now_ms": ev.now_ms,
                        "changes": matching,
                    });
                    let line = format!("event: change\ndata: {payload}\n\n");
                    if tx.send(Bytes::from(line)).await.is_err() {
                        break;
                    }
                }
            });
        }
        #[cfg(not(feature = "state"))]
        {
            let _ = (tx, filter_key, stream_cfg);
        }
    }

    rx_chunks
}

/// Builds the common SSE `200 OK` HTTP response headers (shared by HTTP/1.1, HTTP/2, and HTTP/3).
pub(crate) fn build_sse_response_builder(
    preflight_headers: &http::HeaderMap,
) -> http::response::Builder {
    let mut rb = http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .header("x-content-type-options", "nosniff");
    for (k, v) in preflight_headers {
        if matches!(
            k.as_str(),
            "content-type"
                | "content-length"
                | "transfer-encoding"
                | "cache-control"
                | "x-content-type-options"
        ) {
            continue;
        }
        rb = rb.header(k, v);
    }
    rb
}

pub(super) fn serve_sse(
    engine: Arc<BeboxEngine>,
    stream_cfg: bebox_core::StreamRoute,
    filter_key: Option<String>,
    preflight_headers: &http::HeaderMap,
    permit: crate::engine::StreamPermit,
) -> http::Response<BoxBody> {
    let rx_chunks = spawn_sse_channel(engine, stream_cfg, filter_key);
    let stream = ReceiverStream(rx_chunks, permit);
    build_sse_response_builder(preflight_headers)
        .body(StreamBody::new(stream).boxed())
        .unwrap()
}

pub(super) struct ChannelStream(pub(super) mpsc::Receiver<Bytes>);

impl futures_core::Stream for ChannelStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0
            .poll_recv(cx)
            .map(|opt| opt.map(|b| Ok(Frame::data(b))))
    }
}

/// Streams a byte range from a disk-backed static file in 64 KiB chunks asynchronously.
pub(crate) fn spawn_disk_file_stream(
    path: std::path::PathBuf,
    start: u64,
    len: u64,
) -> mpsc::Receiver<Bytes> {
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
        let Ok(mut file) = tokio::fs::File::open(&path).await else {
            return;
        };
        if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
            return;
        }
        let mut remaining = len;
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            match file.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    remaining -= n as u64;
                    if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

struct ReceiverStream(
    mpsc::Receiver<Bytes>,
    #[allow(dead_code)] crate::engine::StreamPermit,
);

impl futures_core::Stream for ReceiverStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0
            .poll_recv(cx)
            .map(|opt| opt.map(|b| Ok(Frame::data(b))))
    }
}
