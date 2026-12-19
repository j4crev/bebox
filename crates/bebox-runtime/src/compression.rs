//! Automatic HTTP response compression (`zstd`, `br`, `gzip`) negotiated via `Accept-Encoding`.

use std::io::Write as _;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};

/// Minimum uncompressed payload size (1 KiB) below which compression overhead outweighs savings.
pub const MIN_COMPRESS_BYTES: usize = 1024;
/// Maximum payload size (16 MiB) eligible for automatic in-process response compression.
pub const MAX_COMPRESS_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Zstd,
    Brotli,
    Gzip,
}

impl ContentEncoding {
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// Negotiates the best supported encoding from an HTTP `Accept-Encoding` header
/// honoring RFC 9110 quality values (`q=...`), explicit `q=0` rejections, and wildcards (`*`).
/// Preference order on equal quality: `zstd` > `br` > `gzip`.
pub fn negotiate_encoding(accept_encoding: Option<&str>) -> Option<ContentEncoding> {
    let raw = accept_encoding?.trim();
    if raw.is_empty() {
        return None;
    }

    let mut q_zstd: Option<f32> = None;
    let mut q_br: Option<f32> = None;
    let mut q_gzip: Option<f32> = None;
    let mut q_wild: Option<f32> = None;

    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let token = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        for param in parts {
            let p = param.trim();
            if let Some(val) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                && let Ok(parsed) = val.trim().parse::<f32>()
                && parsed.is_finite()
                && (0.0..=1.0).contains(&parsed)
            {
                q = parsed;
            }
        }
        match token.as_str() {
            "zstd" => q_zstd = Some(q),
            "br" => q_br = Some(q),
            "gzip" | "x-gzip" => q_gzip = Some(q),
            "*" => q_wild = Some(q),
            _ => {}
        }
    }

    let eff_zstd = q_zstd.or(q_wild).unwrap_or(0.0);
    let eff_br = q_br.or(q_wild).unwrap_or(0.0);
    let eff_gzip = q_gzip.or(q_wild).unwrap_or(0.0);

    let candidates = [
        (ContentEncoding::Zstd, eff_zstd),
        (ContentEncoding::Brotli, eff_br),
        (ContentEncoding::Gzip, eff_gzip),
    ];

    let mut best: Option<(ContentEncoding, f32)> = None;
    for (enc, score) in candidates {
        if score <= 0.0 {
            continue;
        }
        match best {
            None => best = Some((enc, score)),
            Some((_, best_score)) if score > best_score => best = Some((enc, score)),
            _ => {}
        }
    }
    best.map(|(enc, _)| enc)
}

/// Returns `true` when `content_type` represents a compressible text/structured/Wasm payload.
pub fn is_compressible_mime(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let mime = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() || mime == "text/event-stream" {
        return false;
    }
    if mime.starts_with("text/") {
        return true;
    }
    matches!(
        mime.as_str(),
        "application/json"
            | "application/javascript"
            | "application/ecmascript"
            | "application/xml"
            | "application/wasm"
            | "application/x-www-form-urlencoded"
            | "application/graphql-response+json"
            | "application/problem+json"
            | "image/svg+xml"
    ) || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

/// Appends `token` to a comma-separated `Vary` header without creating duplicates.
pub fn append_vary_header(headers: &mut HeaderMap, token: &str) {
    let mut parts: Vec<String> = Vec::new();
    let mut already_present = false;
    for hv in headers.get_all(header::VARY) {
        let Ok(val) = hv.to_str() else {
            continue;
        };
        for part in val.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case(token) || trimmed == "*" {
                already_present = true;
            }
            parts.push(trimmed.to_string());
        }
    }
    if already_present {
        return;
    }
    parts.push(token.to_string());
    if let Ok(hv) = HeaderValue::from_str(&parts.join(", ")) {
        headers.insert(header::VARY, hv);
    }
}

/// Compresses `body` using `encoding`, returning `None` on error.
pub fn compress_bytes(encoding: ContentEncoding, body: &[u8]) -> Option<Vec<u8>> {
    match encoding {
        ContentEncoding::Zstd => zstd::bulk::compress(body, 3).ok(),
        ContentEncoding::Brotli => {
            let mut out = Vec::with_capacity(body.len() / 2);
            {
                let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
                writer.write_all(body).ok()?;
                writer.flush().ok()?;
            }
            Some(out)
        }
        ContentEncoding::Gzip => {
            let mut encoder = flate2::write::GzEncoder::new(
                Vec::with_capacity(body.len() / 2),
                flate2::Compression::fast(),
            );
            encoder.write_all(body).ok()?;
            encoder.finish().ok()
        }
    }
}

/// Automatically negotiates and applies HTTP response compression (`zstd` / `br` / `gzip`)
/// to eligible buffered responses, updating `Content-Encoding`, `Content-Length`, `Vary`,
/// and weakening strong `ETag` validators per RFC 9110.
pub fn maybe_compress_response(
    req_method: &Method,
    accept_encoding: Option<&str>,
    status: StatusCode,
    headers: &mut HeaderMap,
    body: Bytes,
) -> Bytes {
    if req_method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::PARTIAL_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || body.len() < MIN_COMPRESS_BYTES
        || body.len() > MAX_COMPRESS_BYTES
    {
        return body;
    }

    if headers.contains_key(header::CONTENT_ENCODING) || headers.contains_key(header::CONTENT_RANGE)
    {
        return body;
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    if !is_compressible_mime(content_type) {
        return body;
    }

    // Even if the client didn't request compression, caches must know this representation
    // varies by Accept-Encoding.
    append_vary_header(headers, "Accept-Encoding");

    let Some(encoding) = negotiate_encoding(accept_encoding) else {
        return body;
    };

    let Some(compressed) = compress_bytes(encoding, &body) else {
        return body;
    };

    if compressed.len() >= body.len() {
        return body;
    }

    headers.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(encoding.as_header_value()),
    );
    if let Ok(len_hv) = HeaderValue::from_str(&compressed.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_hv);
    }

    // RFC 9110 §8.8.3.2: applying content-coding invalidates a strong ETag validator;
    // weaken it to `W/"..."` if present.
    if let Some(etag) = headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        && etag.starts_with('"')
        && let Ok(weak) = HeaderValue::from_str(&format!("W/{etag}"))
    {
        headers.insert(header::ETAG, weak);
    }

    Bytes::from(compressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_encoding_negotiation_respects_quality_and_priority() {
        assert_eq!(
            negotiate_encoding(Some("gzip, deflate, br, zstd")),
            Some(ContentEncoding::Zstd)
        );
        assert_eq!(
            negotiate_encoding(Some("gzip, deflate, br")),
            Some(ContentEncoding::Brotli)
        );
        assert_eq!(
            negotiate_encoding(Some("gzip;q=0.9, br;q=0.5")),
            Some(ContentEncoding::Gzip)
        );
        assert_eq!(negotiate_encoding(Some("zstd;q=0, br;q=0, gzip;q=0")), None);
        assert_eq!(negotiate_encoding(Some("*")), Some(ContentEncoding::Zstd));
        assert_eq!(negotiate_encoding(None), None);
    }

    #[test]
    fn skips_small_and_non_compressible_payloads_and_weakens_etag() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        hdrs.insert(header::ETAG, HeaderValue::from_static("\"v1\""));

        let small = Bytes::from_static(b"{\"ok\":true}");
        let res_small = maybe_compress_response(
            &Method::GET,
            Some("gzip"),
            StatusCode::OK,
            &mut hdrs,
            small.clone(),
        );
        assert_eq!(res_small, small);
        assert!(!hdrs.contains_key(header::CONTENT_ENCODING));

        let big = Bytes::from(format!("{{\"data\":\"{}\"}}", "hello bebox ".repeat(200)));
        let compressed = maybe_compress_response(
            &Method::GET,
            Some("gzip, br, zstd"),
            StatusCode::OK,
            &mut hdrs,
            big.clone(),
        );
        assert!(compressed.len() < big.len());
        assert_eq!(hdrs.get(header::CONTENT_ENCODING).unwrap(), "zstd");
        assert_eq!(hdrs.get(header::ETAG).unwrap(), "W/\"v1\"");
        assert!(
            hdrs.get(header::VARY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Accept-Encoding")
        );
    }
}
