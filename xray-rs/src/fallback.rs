use crate::proxy::BoxedStream;
use crate::transport::TlsInfo;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_PREFIX: usize = 16384;

#[derive(Clone, Debug, Default)]
pub struct FallbackConfig {
    pub name: String,
    pub alpn: String,
    pub path: String,
    pub kind: String,
    pub dest: String,
    pub xver: u64,
}

impl FallbackConfig {
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let dest = v.get("dest")?.as_str()?.to_string();
        if dest.is_empty() {
            return None;
        }
        Some(Self {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase(),
            alpn: v
                .get("alpn")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase(),
            path: v
                .get("path")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            kind: v
                .get("type")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            dest,
            xver: v.get("xver").and_then(|x| x.as_u64()).unwrap_or(0),
        })
    }
}

pub fn parse_fallbacks(settings: &serde_json::Value) -> Vec<FallbackConfig> {
    settings
        .get("fallbacks")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(FallbackConfig::from_json).collect())
        .unwrap_or_default()
}

pub struct TeeStream {
    inner: BoxedStream,
    prefix: Vec<u8>,
    recording: bool,
    overflow: bool,
}

impl TeeStream {
    pub fn new(inner: BoxedStream) -> Self {
        Self {
            inner,
            prefix: Vec::new(),
            recording: true,
            overflow: false,
        }
    }

    pub fn stop_recording(&mut self) {
        self.recording = false;
        self.prefix.clear();
    }

    pub fn into_inner(self) -> BoxedStream {
        self.inner
    }

    pub async fn gather_prefix(&mut self, want: usize) {
        let mut tmp = [0u8; 512];
        while self.recording && !self.overflow && self.prefix.len() < want {
            match tokio::time::timeout(
                std::time::Duration::from_millis(50),
                self.read(&mut tmp),
            )
            .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(_)) => {}
                Ok(Err(_)) => break,
            }
        }
    }

    fn into_replay(self) -> BoxedStream {
        let inner = self.inner;
        if self.prefix.is_empty() {
            inner
        } else {
            Box::new(PrefixStream {
                prefix: self.prefix,
                pos: 0,
                inner,
            })
        }
    }
}

impl AsyncRead for TeeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if this.recording {
                    let added = &buf.filled()[before..];
                    if this.prefix.len() + added.len() > MAX_PREFIX {
                        this.overflow = true;
                        this.recording = false;
                    } else {
                        this.prefix.extend_from_slice(added);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for TeeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) struct PrefixStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl PrefixStream {
    pub(crate) fn new(prefix: Vec<u8>, inner: BoxedStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = std::cmp::min(buf.remaining(), this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos >= this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn extract_path(prefix: &[u8]) -> Option<String> {
    if prefix.len() < 18 || prefix.get(4) == Some(&b'*') {
        return None;
    }
    for i in 4..=8 {
        if i < prefix.len() && prefix[i] == b'/' && i > 0 && prefix[i - 1] == b' ' {
            let search = prefix.len().min(64);
            for j in (i + 1)..search {
                let k = prefix[j];
                if k == b'\r' || k == b'\n' {
                    break;
                }
                if k == b'?' || k == b' ' {
                    return Some(String::from_utf8_lossy(&prefix[i..j]).to_string());
                }
            }
            break;
        }
    }
    None
}

pub fn select_fallback(
    fallbacks: &[FallbackConfig],
    tls: Option<&TlsInfo>,
    prefix: &[u8],
) -> Option<FallbackConfig> {
    if fallbacks.is_empty() {
        return None;
    }
    let name = tls
        .and_then(|t| t.server_name.clone())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let alpn = tls
        .and_then(|t| t.alpn.clone())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let names: Vec<&str> = fallbacks.iter().map(|f| f.name.as_str()).collect();
    let has_empty_name = names.iter().any(|n| n.is_empty());
    let chosen_name = if fallbacks.len() > 1 || !has_empty_name {
        if !name.is_empty() && names.iter().any(|n| *n == name) {
            name.clone()
        } else {
            let mut best = "";
            for n in &names {
                if !n.is_empty() && name.contains(*n) && n.len() > best.len() {
                    best = n;
                }
            }
            if names.iter().any(|n| *n == best) && !best.is_empty() {
                best.to_string()
            } else if has_empty_name {
                String::new()
            } else {
                return None;
            }
        }
    } else {
        String::new()
    };
    let group: Vec<&FallbackConfig> = fallbacks
        .iter()
        .filter(|f| f.name == chosen_name)
        .collect();
    if group.is_empty() {
        return None;
    }
    let has_empty_alpn = group.iter().any(|f| f.alpn.is_empty());
    let chosen_alpn = if !alpn.is_empty() && group.iter().any(|f| f.alpn == alpn) {
        alpn
    } else if has_empty_alpn {
        String::new()
    } else {
        return None;
    };
    let group: Vec<&FallbackConfig> = group
        .into_iter()
        .filter(|f| f.alpn == chosen_alpn)
        .collect();
    if group.is_empty() {
        return None;
    }
    let has_empty_path = group.iter().any(|f| f.path.is_empty());
    let chosen_path = if group.len() > 1 || !has_empty_path {
        let path = extract_path(prefix).unwrap_or_default();
        if !path.is_empty() && group.iter().any(|f| f.path == path) {
            path
        } else if has_empty_path {
            String::new()
        } else {
            return None;
        }
    } else {
        String::new()
    };
    group
        .into_iter()
        .find(|f| f.path == chosen_path)
        .cloned()
}

fn proxy_header(xver: u64, peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match xver {
        1 => match (peer.ip(), local.ip()) {
            (std::net::IpAddr::V4(r), std::net::IpAddr::V4(l)) => {
                out.extend_from_slice(
                    format!(
                        "PROXY TCP4 {} {} {} {}\r\n",
                        r,
                        l,
                        peer.port(),
                        local.port()
                    )
                    .as_bytes(),
                );
            }
            (std::net::IpAddr::V6(r), std::net::IpAddr::V6(l)) => {
                out.extend_from_slice(
                    format!(
                        "PROXY TCP6 {} {} {} {}\r\n",
                        r,
                        l,
                        peer.port(),
                        local.port()
                    )
                    .as_bytes(),
                );
            }
            _ => out.extend_from_slice(b"PROXY UNKNOWN\r\n"),
        },
        2 => {
            out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            match (peer.ip(), local.ip()) {
                (std::net::IpAddr::V4(r), std::net::IpAddr::V4(l)) => {
                    out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                    out.extend_from_slice(&r.octets());
                    out.extend_from_slice(&l.octets());
                    out.extend_from_slice(&peer.port().to_be_bytes());
                    out.extend_from_slice(&local.port().to_be_bytes());
                }
                (std::net::IpAddr::V6(r), std::net::IpAddr::V6(l)) => {
                    out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                    out.extend_from_slice(&r.octets());
                    out.extend_from_slice(&l.octets());
                    out.extend_from_slice(&peer.port().to_be_bytes());
                    out.extend_from_slice(&local.port().to_be_bytes());
                }
                _ => out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]),
            }
        }
        _ => {}
    }
    out
}

pub async fn run_fallback(
    fallbacks: &[FallbackConfig],
    tls: Option<&TlsInfo>,
    tee: TeeStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(), String> {
    if tee.overflow {
        return Err("fallback request header exceeded prefix buffer".to_string());
    }
    let fb = select_fallback(fallbacks, tls, &tee.prefix)
        .ok_or_else(|| "failed to find a matching fallback".to_string())?;
    let target = if fb.kind.eq_ignore_ascii_case("unix") || fb.dest.starts_with('/') {
        if fb.dest.starts_with('/') {
            fb.dest.clone()
        } else {
            fb.dest
                .strip_prefix("unix:")
                .unwrap_or(&fb.dest)
                .to_string()
        }
    } else {
        fb.dest.clone()
    };
    let mut server: BoxedStream = if fb.kind.eq_ignore_ascii_case("unix")
        || (target.starts_with('/') && !target.contains(':'))
    {
        #[cfg(unix)]
        {
            let s = tokio::net::UnixStream::connect(&target)
                .await
                .map_err(|e| format!("failed to dial fallback unix {}: {}", target, e))?;
            Box::new(s)
        }
        #[cfg(not(unix))]
        {
            return Err("unix fallback is not supported on this platform".to_string());
        }
    } else {
        let s = tokio::net::TcpStream::connect(&target)
            .await
            .map_err(|e| format!("failed to dial fallback {}: {}", target, e))?;
        let _ = s.set_nodelay(true);
        Box::new(s)
    };
    if fb.xver != 0 {
        let hdr = proxy_header(fb.xver, peer, local);
        server
            .write_all(&hdr)
            .await
            .map_err(|e| format!("failed to write PROXY header: {e}"))?;
    }
    let mut client = tee.into_replay();
    tokio::io::copy_bidirectional(&mut client, &mut server)
        .await
        .map_err(|e| format!("fallback relay failed: {e}"))?;
    Ok(())
}

// Silence unused import warnings for trait bounds used in generic helpers.
#[allow(dead_code)]
fn _assert_future<T: Future>(_: T) {}
