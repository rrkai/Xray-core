use crate::app::App;
use crate::inbound::HttpInbound;
use crate::net::Destination;
use crate::proxy::{BoxedStream, LimitUploadStream, PrefixedStream};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn handle(
    app: Arc<App>,
    tag: &str,
    cfg: &HttpInbound,
    stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    handle_prefixed(app, tag, cfg, stream, peer, local, Vec::new()).await
}

pub async fn handle_prefixed(
    app: Arc<App>,
    tag: &str,
    cfg: &HttpInbound,
    stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
    prefix: Vec<u8>,
) -> Result<(), String> {
    let mut stream: BoxedStream = if prefix.is_empty() {
        stream
    } else {
        Box::new(PrefixedStream::new(prefix, stream))
    };
    let mut hs_timeout = app.policy.user_policy(cfg.user_level).handshake;
    if hs_timeout.is_zero() {
        hs_timeout = std::time::Duration::from_secs(60);
    }
    let head = match tokio::time::timeout(hs_timeout, read_http_head(&mut stream)).await {
        Ok(r) => r?,
        Err(_) => return Err("http header read timeout".to_string()),
    };
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let sp: Vec<&str> = request_line.split(' ').collect();
    if sp.len() != 3 || sp.iter().any(|s| s.is_empty()) || (sp[2] != "HTTP/1.1" && sp[2] != "HTTP/1.0") {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("malformed http request line".to_string());
    }
    let method = sp[0].to_string();
    let target_raw = sp[1].to_string();
    let version = sp[2].to_string();
    if !method.bytes().all(is_tchar) || target_raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("invalid method or target characters".to_string());
    }

    let mut conn_tokens: HashSet<String> = HashSet::new();
    let mut raw_headers: Vec<(&str, &str, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err("obsolete header line folding rejected".to_string());
        }
        if line.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err("control character in http header".to_string());
        }
        let Some((k, v)) = line.split_once(':') else {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err("http header line without colon".to_string());
        };
        let key = k.trim();
        if key.is_empty() || !key.bytes().all(is_tchar) {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err("invalid http header name".to_string());
        }
        let kl = key.to_ascii_lowercase();
        if kl == "connection" {
            for tok in v.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    conn_tokens.insert(t);
                }
            }
        }
        raw_headers.push((key, v, kl));
    }

    let mut auth_header = None;
    let mut host_header: Option<String> = None;
    let mut passthrough_headers = Vec::new();
    let mut cl_values: Vec<String> = Vec::new();
    let mut has_te = false;
    for (key, v, kl) in &raw_headers {
        if kl == "proxy-authorization" {
            auth_header = Some(v.trim().to_string());
            continue;
        }
        if kl == "proxy-connection"
            || kl == "connection"
            || kl == "keep-alive"
            || kl == "proxy-authenticate"
            || kl == "upgrade"
            || kl == "te"
            || kl == "trailer"
            || conn_tokens.contains(kl.as_str())
        {
            continue;
        }
        if kl == "transfer-encoding" {
            if !v.trim().is_empty() {
                has_te = true;
            }
            continue;
        }
        if kl == "content-length" {
            for part in v.split(',') {
                cl_values.push(part.trim().to_string());
            }
            continue;
        }
        if kl == "host" {
            if host_header.is_some() {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return Err("duplicate Host header".to_string());
            }
            host_header = Some(v.trim().to_string());
            continue;
        }
        passthrough_headers.push(format!("{}:{}", key, v));
    }

    if cl_values.len() > 1
        || cl_values
            .first()
            .map(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false)
        || (!cl_values.is_empty() && has_te)
    {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("ambiguous Content-Length / Transfer-Encoding".to_string());
    }
    let content_length: Option<u64> = match cl_values.first() {
        Some(s) => match s.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return Err("invalid Content-Length".to_string());
            }
        },
        None => None,
    };

    let mut auth_user: Option<String> = None;
    if !cfg.accounts.is_empty() {
        let parsed = auth_header.as_deref().and_then(parse_basic_auth);
        let ok = match parsed.as_ref() {
            Some((u, p)) => cfg.accounts.get(u).map(|pw| pw == p).unwrap_or(false),
            None => false,
        };
        if !ok {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err("http proxy authentication required".to_string());
        }
        auth_user = parsed.map(|(u, _)| u);
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = Destination::parse_host_port(&target_raw, 443)
            .map_err(|e| format!("invalid CONNECT target {target_raw}: {e}"))?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        app.handle_tcp(
            tag,
            "http",
            auth_user,
            peer,
            local,
            0,
            target,
            stream,
            Vec::new(),
        )
        .await;
        return Ok(());
    }

    let lower_target = target_raw.to_ascii_lowercase();
    if lower_target.contains("://") && !lower_target.starts_with("http://") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    if has_te {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err("http Transfer-Encoding request body is not supported".to_string());
    }
    let (target, path, authority) = if lower_target.starts_with("http://") {
        parse_absolute_http_url(&target_raw)?
    } else if cfg.allow_transparent {
        let host = host_header
            .as_deref()
            .map(|h| h.trim())
            .filter(|h| !h.is_empty() && !h.contains('@') && !h.contains(char::is_whitespace))
            .ok_or_else(|| "http transparent request missing Host header".to_string())?;
        let target = Destination::parse_host_port(host, 80)?;
        let path = if target_raw.starts_with('/') {
            target_raw.clone()
        } else {
            format!("/{}", target_raw)
        };
        (target, path, host.to_string())
    } else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nProxy-Connection: close\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let mut rewritten = Vec::with_capacity(head.len() + 32);
    rewritten.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    rewritten.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    for h in &passthrough_headers {
        rewritten.extend_from_slice(h.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    let upload_limit = Some(content_length.unwrap_or(0));
    let limited: BoxedStream = Box::new(LimitUploadStream::new(stream, upload_limit));
    app.handle_tcp(tag, "http", auth_user, peer, local, 0, target, limited, rewritten)
        .await;
    Ok(())
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

async fn read_http_head(stream: &mut BoxedStream) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        if b[0] == b'\n' && !buf.last().is_some_and(|&prev| prev == b'\r') {
            return Err("bare LF in http header".to_string());
        }
        if let Some(&prev) = buf.last() {
            if prev == b'\r' && b[0] != b'\n' {
                return Err("bare CR in http header".to_string());
            }
        }
        buf.push(b[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if buf.len() > 65536 {
            return Err("http header too large".to_string());
        }
    }
    Ok(buf)
}

fn parse_absolute_http_url(url: &str) -> Result<(Destination, String, String), String> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if let Some(r) = url.strip_prefix("HTTP://") {
        r
    } else {
        return Err(format!("unsupported http proxy target {url}"));
    };
    let (authority, path): (&str, String) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        },
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('#')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("invalid authority in http proxy URL".to_string());
    }
    let target = Destination::parse_host_port(authority, 80)?;
    Ok((target, path, authority.to_string()))
}

fn parse_basic_auth(value: &str) -> Option<(String, String)> {
    let value = value.trim();
    let rest = if value.len() >= 6 && value[..6].eq_ignore_ascii_case("basic ") {
        &value[6..]
    } else {
        return None;
    };
    let decoded = base64_decode(rest.trim())?;
    let s = String::from_utf8(decoded).ok()?;
    let (u, p) = s.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (i, c) in ALPHA.iter().enumerate() {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for b in bytes {
        if b == b'=' {
            break;
        }
        let v = table[b as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}
