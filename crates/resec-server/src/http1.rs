//! Offline HTTP/1.1 keep-alive + chunked SSE codec over `tokio::net::TcpStream` (`httparse` + `http`).

use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use http::header::{
    HeaderName, HeaderValue, CONNECTION, CONTENT_LENGTH, ORIGIN, TRANSFER_ENCODING,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::Body as _;
use http_body_util::BodyExt as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::auth::{apply_cors_headers, resolve_cors_origin};
use crate::config::MAX_BODY_BYTES;
use crate::router::handle_request;
use crate::routes::{error_response, AppState, ResponseBody};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;

#[derive(Debug)]
struct ParsedHead {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    content_length: Option<usize>,
    chunked: bool,
    keep_alive: bool,
    expect_continue: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadError {
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
}

fn validate_and_extract_headers(
    raw_headers: &[httparse::Header<'_>],
    version: Version,
) -> Result<(HeaderMap, Option<usize>, bool, bool, bool), HeadError> {
    let mut headers = HeaderMap::new();
    let mut content_length: Option<usize> = None;
    let mut saw_content_length = false;
    let mut chunked = false;
    let mut saw_te = false;
    let mut expect_continue = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for hdr in raw_headers {
        let name = HeaderName::from_bytes(hdr.name.as_bytes())
            .map_err(|_| HeadError::BadRequest("Invalid HTTP header name"))?;
        let value = HeaderValue::from_bytes(hdr.value)
            .map_err(|_| HeadError::BadRequest("Invalid HTTP header value"))?;
        let val_str = value.to_str().unwrap_or("");
        if name == CONTENT_LENGTH {
            if saw_content_length {
                return Err(HeadError::BadRequest("Duplicate Content-Length header"));
            }
            saw_content_length = true;
            let len = val_str
                .trim()
                .parse::<usize>()
                .map_err(|_| HeadError::BadRequest("Invalid Content-Length header"))?;
            content_length = Some(len);
        } else if name == TRANSFER_ENCODING {
            saw_te = true;
            if val_str
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            } else {
                return Err(HeadError::BadRequest("Unsupported Transfer-Encoding"));
            }
        } else if name == CONNECTION {
            for token in val_str.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        } else if name.as_str() == "expect" && val_str.trim().eq_ignore_ascii_case("100-continue") {
            expect_continue = true;
        }
        headers.append(name, value);
    }

    if saw_te && saw_content_length {
        return Err(HeadError::BadRequest(
            "Conflicting Transfer-Encoding and Content-Length headers",
        ));
    }
    if content_length.is_some_and(|len| len > MAX_BODY_BYTES) {
        return Err(HeadError::PayloadTooLarge);
    }
    let keep_alive = if conn_close {
        false
    } else if version == Version::HTTP_11 {
        true
    } else {
        conn_keep_alive
    };
    Ok((
        headers,
        content_length,
        chunked,
        keep_alive,
        expect_continue,
    ))
}

fn try_parse_head(buf: &BytesMut) -> Result<Option<(ParsedHead, usize)>, HeadError> {
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut raw_headers);
    let head_len = match req.parse(buf) {
        Ok(httparse::Status::Partial) => {
            if buf.len() > MAX_HEADER_BYTES {
                return Err(HeadError::HeadersTooLarge);
            }
            return Ok(None);
        }
        Ok(httparse::Status::Complete(len)) => {
            if len > MAX_HEADER_BYTES {
                return Err(HeadError::HeadersTooLarge);
            }
            len
        }
        Err(_) => return Err(HeadError::BadRequest("Malformed HTTP request")),
    };

    let method_str = req
        .method
        .ok_or(HeadError::BadRequest("Missing HTTP method"))?;
    let path_str = req.path.ok_or(HeadError::BadRequest("Missing HTTP path"))?;
    let version = match req.version {
        Some(0) => Version::HTTP_10,
        Some(1) => Version::HTTP_11,
        _ => return Err(HeadError::BadRequest("Unsupported HTTP version")),
    };
    let method = Method::from_bytes(method_str.as_bytes())
        .map_err(|_| HeadError::BadRequest("Invalid method"))?;
    let uri: Uri = path_str
        .parse()
        .map_err(|_| HeadError::BadRequest("Invalid request URI"))?;
    let (headers, content_length, chunked, keep_alive, expect_continue) =
        validate_and_extract_headers(req.headers, version)?;

    Ok(Some((
        ParsedHead {
            method,
            uri,
            version,
            headers,
            content_length,
            chunked,
            keep_alive,
            expect_continue,
        },
        head_len,
    )))
}

async fn read_crlf_line(stream: &mut TcpStream, buf: &mut BytesMut) -> Result<String, HeadError> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line_bytes = buf.split_to(pos);
            buf.advance(2);
            return std::str::from_utf8(&line_bytes)
                .map(str::to_string)
                .map_err(|_| HeadError::BadRequest("Non-UTF8 chunk header"));
        }
        if buf.len() > 8192 {
            return Err(HeadError::BadRequest("Oversized chunk header"));
        }
        let read = stream
            .read_buf(buf)
            .await
            .map_err(|_| HeadError::BadRequest("Unexpected EOF reading chunk header"))?;
        if read == 0 {
            return Err(HeadError::BadRequest("Unexpected EOF reading chunked body"));
        }
    }
}

async fn read_exact_bytes(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    len: usize,
) -> Result<Bytes, HeadError> {
    while buf.len() < len {
        let read = stream
            .read_buf(buf)
            .await
            .map_err(|_| HeadError::BadRequest("Socket read failed during body"))?;
        if read == 0 {
            return Err(HeadError::BadRequest("Unexpected EOF reading request body"));
        }
    }
    Ok(buf.split_to(len).freeze())
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    limit: usize,
) -> Result<Bytes, HeadError> {
    let mut out = Vec::new();
    loop {
        let line = read_crlf_line(stream, buf).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HeadError::BadRequest("Invalid chunk size"))?;
        if chunk_size == 0 {
            while !read_crlf_line(stream, buf).await?.is_empty() {}
            return Ok(Bytes::from(out));
        }
        if out.len().saturating_add(chunk_size) > limit {
            return Err(HeadError::PayloadTooLarge);
        }
        let chunk = read_exact_bytes(stream, buf, chunk_size).await?;
        out.extend_from_slice(&chunk);
        let crlf = read_exact_bytes(stream, buf, 2).await?;
        if crlf.as_ref() != b"\r\n" {
            return Err(HeadError::BadRequest("Missing CRLF after chunk payload"));
        }
    }
}

fn head_error_response(
    err: HeadError,
    origin_hdr: Option<&HeaderValue>,
    state: &AppState,
) -> Response<ResponseBody> {
    let mut resp = match err {
        HeadError::BadRequest(msg) => error_response(StatusCode::BAD_REQUEST, "bad_request", msg),
        HeadError::HeadersTooLarge => error_response(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "headers_too_large",
            "Request headers exceed maximum size",
        ),
        HeadError::PayloadTooLarge => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds maximum allowed size",
        ),
    };
    if let Some(origin) = origin_hdr {
        let mut temp = HeaderMap::new();
        temp.insert(ORIGIN, origin.clone());
        let allowed = resolve_cors_origin(&temp, &state.config.cors_origins);
        apply_cors_headers(resp.headers_mut(), allowed.as_deref());
    }
    resp
}

fn format_response_head(
    response: &Response<ResponseBody>,
    exact_len: Option<u64>,
    keep_alive: bool,
) -> Vec<u8> {
    let status = response.status();
    let reason = status.canonical_reason().unwrap_or("");
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", status.as_u16()).into_bytes();
    for (name, value) in response.headers() {
        if *name == CONTENT_LENGTH || *name == CONNECTION || *name == TRANSFER_ENCODING {
            continue;
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    match exact_len {
        Some(len) => {
            if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
                out.extend_from_slice(format!("content-length: {len}\r\n").as_bytes());
            }
            let conn = if keep_alive { "keep-alive" } else { "close" };
            out.extend_from_slice(format!("connection: {conn}\r\n\r\n").as_bytes());
        }
        None => {
            out.extend_from_slice(b"transfer-encoding: chunked\r\nconnection: close\r\n\r\n");
        }
    }
    out
}

async fn write_http_response(
    stream: &mut TcpStream,
    response: Response<ResponseBody>,
    keep_alive: bool,
    shutdown: &CancellationToken,
) -> bool {
    let exact_len = response.body().size_hint().exact();
    let head_bytes = format_response_head(&response, exact_len, keep_alive);
    if stream.write_all(&head_bytes).await.is_err() {
        return false;
    }

    let mut body = response.into_body();
    if exact_len.is_some() {
        while let Some(frame_res) = body.frame().await {
            let Ok(frame) = frame_res;
            if let Some(data) = frame.data_ref() {
                if !data.is_empty() && stream.write_all(data).await.is_err() {
                    return false;
                }
            }
        }
        return stream.flush().await.is_ok() && keep_alive;
    }

    if stream.flush().await.is_err() {
        return false;
    }
    loop {
        let next = tokio::select! {
            () = shutdown.cancelled() => break,
            frame = body.frame() => frame,
        };
        let Some(frame_res) = next else {
            break;
        };
        let Ok(frame) = frame_res;
        if let Some(data) = frame.data_ref() {
            if data.is_empty() {
                continue;
            }
            let prefix = format!("{:x}\r\n", data.len());
            if stream.write_all(prefix.as_bytes()).await.is_err()
                || stream.write_all(data).await.is_err()
                || stream.write_all(b"\r\n").await.is_err()
                || stream.flush().await.is_err()
            {
                return false;
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
    false
}

async fn graceful_close(mut stream: TcpStream) {
    let _ = stream.shutdown().await;
    let mut scratch = [0u8; 4096];
    let _ = tokio::time::timeout(std::time::Duration::from_millis(250), async {
        loop {
            match stream.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}

/// Serve HTTP/1.1 requests on a single TCP connection until EOF, close, or server shutdown.
pub(crate) async fn serve_connection(
    mut stream: TcpStream,
    state: Arc<AppState>,
    shutdown: CancellationToken,
) {
    let mut buf = BytesMut::with_capacity(8192);
    loop {
        let (head, head_len) = loop {
            match try_parse_head(&buf) {
                Ok(Some(parsed)) => break parsed,
                Ok(None) => {
                    let read_res = tokio::select! {
                        () = shutdown.cancelled() => return,
                        res = stream.read_buf(&mut buf) => res,
                    };
                    match read_res {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
                Err(err) => {
                    let resp = head_error_response(err, None, &state);
                    let _ = write_http_response(&mut stream, resp, false, &shutdown).await;
                    graceful_close(stream).await;
                    return;
                }
            }
        };
        buf.advance(head_len);

        if head.expect_continue
            && stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .is_err()
        {
            return;
        }
        let body_res = if head.chunked {
            read_chunked_body(&mut stream, &mut buf, MAX_BODY_BYTES).await
        } else if let Some(len) = head.content_length {
            read_exact_bytes(&mut stream, &mut buf, len).await
        } else {
            Ok(Bytes::new())
        };
        let body = match body_res {
            Ok(body) => body,
            Err(err) => {
                let origin = head.headers.get(ORIGIN);
                let resp = head_error_response(err, origin, &state);
                let _ = write_http_response(&mut stream, resp, false, &shutdown).await;
                graceful_close(stream).await;
                return;
            }
        };

        let mut req = Request::new(body);
        *req.method_mut() = head.method;
        *req.uri_mut() = head.uri;
        *req.version_mut() = head.version;
        *req.headers_mut() = head.headers;

        let response = handle_request(Arc::clone(&state), req).await;
        if !write_http_response(&mut stream, response, head.keep_alive, &shutdown).await {
            graceful_close(stream).await;
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn rejects_smuggling_headers_and_oversized_content_length() {
        let conflicting = BytesMut::from(
            "POST /session HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert_eq!(
            try_parse_head(&conflicting).unwrap_err(),
            HeadError::BadRequest("Conflicting Transfer-Encoding and Content-Length headers")
        );

        let dup_cl = BytesMut::from(
            "POST /session HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
        );
        assert_eq!(
            try_parse_head(&dup_cl).unwrap_err(),
            HeadError::BadRequest("Duplicate Content-Length header")
        );

        let huge = BytesMut::from(
            format!(
                "POST /session HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                MAX_BODY_BYTES + 1
            )
            .as_str(),
        );
        assert_eq!(
            try_parse_head(&huge).unwrap_err(),
            HeadError::PayloadTooLarge
        );
    }

    #[tokio::test]
    async fn chunked_decoder_handles_valid_stream_and_enforces_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
                .await
                .unwrap();
            s
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let mut buf = BytesMut::new();
        let decoded = read_chunked_body(&mut server, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(decoded.as_ref(), b"hello world");
        drop(client.await.unwrap());

        let client2 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"a\r\n0123456789\r\n0\r\n\r\n").await.unwrap();
            s
        });
        let (mut server2, _) = listener.accept().await.unwrap();
        let mut buf2 = BytesMut::new();
        let too_big = read_chunked_body(&mut server2, &mut buf2, 5)
            .await
            .unwrap_err();
        assert_eq!(too_big, HeadError::PayloadTooLarge);
        drop(client2.await.unwrap());
    }
}
