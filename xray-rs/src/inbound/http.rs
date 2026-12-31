use crate::app::App;
use crate::inbound::HttpInbound;
use crate::net::Destination;
use crate::proxy::BoxedStream;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn handle(
    app: Arc<App>,
    tag: &str,
    cfg: &HttpInbound,
    mut stream: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    let head = read_http_head(&mut stream).await?;
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target_raw = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    if method.is_empty() || target_raw.is_empty() {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("malformed http proxy request".to_string());
    }

    let mut auth_header = None;
    let mut host_header: Option<String> = None;
    let mut passthrough_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let kl = key.to_ascii_lowercase();
            if kl == "proxy-authorization" {
                auth_header = Some(v.trim().to_string());
                continue;
            }
            if kl == "proxy-connection" {
                continue;
            }
            if kl == "host" {
                host_header = Some(v.trim().to_string());
            }
            passthrough_headers.push(format!("{}:{}", key, v));
        }
    }

    if !cfg.accounts.is_empty() {
        let ok = auth_header
            .as_deref()
            .and_then(parse_basic_auth)
            .map(|(u, p)| cfg.accounts.get(&u).map(|pw| pw == &p).unwrap_or(false))
            .unwrap_or(false);
        if !ok {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err("http proxy authentication required".to_string());
        }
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
            None,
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

    // Plain HTTP proxy request: rewrite absolute-form request line to origin-form.
    let lower_target = target_raw.to_ascii_lowercase();
    if lower_target.contains("://") && !lower_target.starts_with("http://") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let (target, path) = if lower_target.starts_with("http://") {
        parse_absolute_http_url(&target_raw)?
    } else if cfg.allow_transparent {
        let host = host_header
            .as_deref()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "http transparent request missing Host header".to_string())?;
        let target = Destination::parse_host_port(host, 80)?;
        let path = if target_raw.starts_with('/') {
            target_raw.clone()
        } else {
            format!("/{}", target_raw)
        };
        (target, path)
    } else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nProxy-Connection: close\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let mut rewritten = Vec::with_capacity(head.len() + 16);
    rewritten.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    for h in &passthrough_headers {
        rewritten.extend_from_slice(h.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    app.handle_tcp(tag, "http", None, peer, local, 0, target, stream, rewritten)
        .await;
    Ok(())
}

async fn read_http_head(stream: &mut BoxedStream) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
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

fn parse_absolute_http_url(url: &str) -> Result<(Destination, String), String> {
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
    let target = Destination::parse_host_port(authority, 80)?;
    Ok((target, path))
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
